// Copyright (c) 2026 Brad Fitzpatrick. All rights reserved.
// SPDX-License-Identifier: MIT

// Package qcow2 provides read-only access to qcow2 disk images,
// including images with deflate or zstd compression.
// Writing qcow2 images is not supported.
package qcow2

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"expvar"
	"fmt"
	"io"
	"sync"

	"github.com/klauspost/compress/zstd"
)

const (
	qcowMagic       = 0x514649fb
	oflagCompressed = uint64(1) << 62
	oflagZero       = uint64(1)
	l1eOffsetMask   = uint64(0x00fffffffffffe00)
	l2eOffsetMask   = uint64(0x00fffffffffffe00)
	// defaultCompCacheMax is the maximum number of decompressed
	// clusters to cache. Each entry is one cluster (typically 64 KB),
	// so 64 entries uses up to 4 MB with default cluster sizes. This
	// avoids re-decompressing the same cluster on back-to-back reads
	// within a cluster boundary. When full, all entries are evicted
	// and their buffers returned to the sync.Pool for reuse.
	//
	// TODO: maybe make this tunable by the user, if profiles ever
	// suggest that matters.
	defaultCompCacheMax = 64

	// l2CacheMax is the maximum number of L2 tables to cache. Each
	// L2 table is one cluster (typically 64 KB) and maps one
	// cluster's worth of L2 entries, covering clusterSize/8 *
	// clusterSize bytes of virtual space (512 MB with 64 KB
	// clusters). 1024 cached tables thus covers up to 512 GB of
	// virtual address space. Without a cap, a malicious image with
	// many distinct L1→L2 pointers could cause unbounded memory
	// growth. When the cache is full we discard all entries; this is
	// simple and acceptable because L2 tables are cheap to re-read.
	l2CacheMax = 1024

	// maxL1Bytes is the maximum L1 table size we'll allocate. 32 MB
	// covers virtual images up to 256 TB with 64 KB clusters, which
	// is far beyond any realistic image.
	maxL1Bytes = 32 << 20
)

var _ io.ReaderAt = (*Image)(nil)

// Stats contains counters for an [Image]. All fields are safe for
// concurrent access.
type Stats struct {
	Reads              expvar.Int // number of ReadAt calls
	BytesRead          expvar.Int // total virtual bytes returned
	ClusterReads       expvar.Int // total cluster-level read operations
	ClusterHoles       expvar.Int // reads served from unallocated or zero clusters
	ClusterStandard    expvar.Int // reads served from standard (uncompressed) clusters
	ClusterCompressed  expvar.Int // reads served from compressed clusters
	L2CacheHits        expvar.Int // L2 table found in cache
	L2CacheMisses      expvar.Int // L2 table read from underlying reader
	L2CacheEvictions   expvar.Int // L2 cache full clears
	CompCacheHits      expvar.Int // decompressed cluster found in cache
	CompCacheMisses    expvar.Int // cluster required decompression
	CompCacheEvictions expvar.Int // decompressed cluster cache full clears
}

// Image is a read-only qcow2 disk image.
// It implements [io.ReaderAt] over the virtual disk contents.
type Image struct {
	// Stats are incremented by the library during reads. Exporting
	// them to expvar, Prometheus, or other monitoring systems is
	// left to the caller.
	Stats

	r           io.ReaderAt
	size        int64
	clusterBits uint32
	clusterSize int64
	l1Table     []uint64

	csizeShift        uint
	csizeMask         uint64
	clusterOffsetMask uint64

	mu      sync.Mutex
	l2Cache map[uint64][]uint64

	compMu    sync.Mutex
	compCache map[int64]*[]byte

	compressionType uint8 // 0 = deflate, 1 = zstd
	zstdDec         *zstd.Decoder
	bufPool         sync.Pool // *[]byte of len clusterSize
}

// Open opens a qcow2 image for reading.
// The returned [*Image] is safe for concurrent use.
func Open(r io.ReaderAt) (*Image, error) {

	var buf [112]byte
	n, _ := r.ReadAt(buf[:], 0)
	if n < 72 {
		return nil, errors.New("qcow2: file too small for header")
	}

	magic := binary.BigEndian.Uint32(buf[0:4])
	if magic != qcowMagic {
		return nil, fmt.Errorf("qcow2: invalid magic number 0x%08x", magic)
	}

	version := binary.BigEndian.Uint32(buf[4:8])
	if version != 2 && version != 3 {
		return nil, fmt.Errorf("qcow2: unsupported version %d", version)
	}

	backingFileOffset := binary.BigEndian.Uint64(buf[8:16])
	if backingFileOffset != 0 {
		return nil, errors.New("qcow2: backing files not supported")
	}

	clusterBits := binary.BigEndian.Uint32(buf[20:24])
	if clusterBits < 9 || clusterBits > 21 {
		return nil, fmt.Errorf("qcow2: invalid cluster_bits %d", clusterBits)
	}

	vsize := binary.BigEndian.Uint64(buf[24:32])
	if int64(vsize) <= 0 {
		return nil, fmt.Errorf("qcow2: invalid image size %d", vsize)
	}

	cryptMethod := binary.BigEndian.Uint32(buf[32:36])
	if cryptMethod != 0 {
		return nil, errors.New("qcow2: encrypted images not supported")
	}

	l1Size := binary.BigEndian.Uint32(buf[36:40])
	if int64(l1Size)*8 > maxL1Bytes {
		return nil, fmt.Errorf("qcow2: L1 table too large: %d entries (%d bytes)", l1Size, int64(l1Size)*8)
	}
	// Verify L1 size is consistent with the virtual image size.
	// Each L2 table covers (clusterSize/8) clusters, so the L1 table
	// needs ceil(totalClusters / l2Entries) entries.
	clusterSize := int64(1) << clusterBits
	l2Entries := clusterSize / 8
	maxL1Entries := (int64(vsize) + clusterSize*l2Entries - 1) / (clusterSize * l2Entries)
	if int64(l1Size) > maxL1Entries {
		return nil, fmt.Errorf("qcow2: L1 table size %d exceeds maximum %d for image size %d", l1Size, maxL1Entries, vsize)
	}
	l1TableOffset := binary.BigEndian.Uint64(buf[40:48])

	if version == 3 {
		if n < 104 {
			return nil, errors.New("qcow2: v3 header too small")
		}
		incompatFeatures := binary.BigEndian.Uint64(buf[72:80])
		const (
			incompatDirty    = uint64(1) << 0
			incompatCorrupt  = uint64(1) << 1
			incompatExtData  = uint64(1) << 2
			incompatCompType = uint64(1) << 3
			incompatExtL2    = uint64(1) << 4
		)
		if incompatFeatures&incompatCorrupt != 0 {
			return nil, errors.New("qcow2: image is marked corrupt")
		}
		if incompatFeatures&incompatExtData != 0 {
			return nil, errors.New("qcow2: external data files not supported")
		}
		if incompatFeatures&incompatExtL2 != 0 {
			return nil, errors.New("qcow2: extended L2 entries not supported")
		}
		known := incompatDirty | incompatCorrupt | incompatExtData | incompatCompType | incompatExtL2
		if unknown := incompatFeatures &^ known; unknown != 0 {
			return nil, fmt.Errorf("qcow2: unknown incompatible features 0x%x", unknown)
		}
		if incompatFeatures&incompatCompType != 0 {
			if n < 105 {
				return nil, errors.New("qcow2: v3 header too small for compression type")
			}
			if buf[104] > 1 {
				return nil, fmt.Errorf("qcow2: unsupported compression type %d", buf[104])
			}
		}
	}

	img := &Image{
		r:                 r,
		size:              int64(vsize),
		clusterBits:       clusterBits,
		clusterSize:       clusterSize,
		csizeShift:        uint(62 - (clusterBits - 8)),
		csizeMask:         (1 << (clusterBits - 8)) - 1,
		clusterOffsetMask: (1 << uint(62-(clusterBits-8))) - 1,
		l2Cache:           make(map[uint64][]uint64),
		compCache:         make(map[int64]*[]byte),
		compressionType:   buf[104],
	}

	img.bufPool = sync.Pool{
		New: func() any {
			b := make([]byte, clusterSize)
			return &b
		},
	}

	if img.compressionType == 1 {
		dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(0))
		if err != nil {
			return nil, fmt.Errorf("qcow2: initializing zstd decoder: %w", err)
		}
		img.zstdDec = dec
	}

	l1Bytes := make([]byte, int(l1Size)*8)
	if _, err := r.ReadAt(l1Bytes, int64(l1TableOffset)); err != nil {
		return nil, fmt.Errorf("qcow2: reading L1 table: %w", err)
	}
	img.l1Table = make([]uint64, l1Size)
	for i := range img.l1Table {
		img.l1Table[i] = binary.BigEndian.Uint64(l1Bytes[i*8 : i*8+8])
	}

	return img, nil
}

// Size returns the virtual size of the disk image in bytes.
func (img *Image) Size() int64 {
	return img.size
}

// ReadAt reads from the virtual disk image at the given offset.
// It implements [io.ReaderAt].
func (img *Image) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("qcow2: negative offset")
	}
	if off >= img.size {
		return 0, io.EOF
	}

	img.Reads.Add(1)

	total := 0
	for len(p) > 0 && off < img.size {
		inCluster := off & (img.clusterSize - 1)
		canRead := min(img.clusterSize-inCluster, int64(len(p)), img.size-off)

		n, err := img.readFromCluster(p[:canRead], off)
		total += n
		off += int64(n)
		p = p[n:]
		if err != nil {
			return total, err
		}
	}

	img.BytesRead.Add(int64(total))
	if len(p) > 0 {
		return total, io.EOF
	}
	return total, nil
}

func (img *Image) readFromCluster(p []byte, off int64) (int, error) {
	ci := off >> img.clusterBits
	inCluster := off & (img.clusterSize - 1)
	l2Count := img.clusterSize / 8
	l1i := ci / l2Count
	l2i := ci % l2Count

	img.ClusterReads.Add(1)

	if l1i >= int64(len(img.l1Table)) {
		img.ClusterHoles.Add(1)
		clear(p)
		return len(p), nil
	}

	l2Off := img.l1Table[l1i] & l1eOffsetMask
	if l2Off == 0 {
		img.ClusterHoles.Add(1)
		clear(p)
		return len(p), nil
	}

	l2, err := img.getL2Table(l2Off)
	if err != nil {
		return 0, err
	}

	entry := l2[l2i]

	if entry&oflagCompressed != 0 {
		img.ClusterCompressed.Add(1)
		return img.readCompressed(p, ci, entry, inCluster)
	}

	if entry&oflagZero != 0 {
		img.ClusterHoles.Add(1)
		clear(p)
		return len(p), nil
	}

	host := entry & l2eOffsetMask
	if host == 0 {
		img.ClusterHoles.Add(1)
		clear(p)
		return len(p), nil
	}

	img.ClusterStandard.Add(1)
	n, err := img.r.ReadAt(p, int64(host)+inCluster)
	if n == len(p) {
		return n, nil
	}
	return n, err
}

func (img *Image) getL2Table(off uint64) ([]uint64, error) {
	img.mu.Lock()
	if t, ok := img.l2Cache[off]; ok {
		img.mu.Unlock()
		img.L2CacheHits.Add(1)
		return t, nil
	}
	img.mu.Unlock()
	img.L2CacheMisses.Add(1)

	buf := make([]byte, img.clusterSize)
	if _, err := img.r.ReadAt(buf, int64(off)); err != nil {
		return nil, fmt.Errorf("qcow2: reading L2 table at 0x%x: %w", off, err)
	}

	count := int(img.clusterSize / 8)
	t := make([]uint64, count)
	for i := range t {
		t[i] = binary.BigEndian.Uint64(buf[i*8 : i*8+8])
	}

	img.mu.Lock()
	if len(img.l2Cache) >= l2CacheMax {
		clear(img.l2Cache)
		img.L2CacheEvictions.Add(1)
	}
	img.l2Cache[off] = t
	img.mu.Unlock()

	return t, nil
}

func (img *Image) readCompressed(p []byte, ci int64, entry uint64, inCluster int64) (int, error) {
	img.compMu.Lock()
	if bp, ok := img.compCache[ci]; ok {
		n := copy(p, (*bp)[inCluster:])
		img.compMu.Unlock()
		img.CompCacheHits.Add(1)
		return n, nil
	}
	img.compMu.Unlock()
	img.CompCacheMisses.Add(1)

	desc := entry & 0x3fffffffffffffff
	coffset := int64(desc & img.clusterOffsetMask)
	nbSectors := int64((desc>>img.csizeShift)&img.csizeMask) + 1
	csize := nbSectors*512 - (coffset & 511)

	if coffset < 0 {
		return 0, fmt.Errorf("qcow2: invalid compressed offset for cluster %d", ci)
	}
	if csize <= 0 || csize > img.clusterSize*2 {
		return 0, fmt.Errorf("qcow2: invalid compressed size %d for cluster %d", csize, ci)
	}

	// Use a pooled buffer for the compressed data read when it fits.
	var cbuf []byte
	var cbufp *[]byte
	if csize <= img.clusterSize {
		cbufp = img.bufPool.Get().(*[]byte)
		cbuf = (*cbufp)[:csize]
	} else {
		cbuf = make([]byte, csize)
	}

	if _, err := img.r.ReadAt(cbuf, coffset); err != nil && err != io.EOF {
		if cbufp != nil {
			img.bufPool.Put(cbufp)
		}
		return 0, fmt.Errorf("qcow2: reading compressed cluster %d: %w", ci, err)
	}

	// Get a pooled buffer for the decompressed output.
	bp := img.bufPool.Get().(*[]byte)

	switch img.compressionType {
	case 0: // deflate
		dec := flate.NewReader(bytes.NewReader(cbuf))
		dn, err := io.ReadFull(dec, *bp)
		dec.Close()
		if cbufp != nil {
			img.bufPool.Put(cbufp)
		}
		if err != nil && err != io.ErrUnexpectedEOF {
			img.bufPool.Put(bp)
			return 0, fmt.Errorf("qcow2: decompressing cluster %d: %w", ci, err)
		}
		if int64(dn) < img.clusterSize {
			clear((*bp)[dn:])
		}
	case 1: // zstd
		result, err := img.zstdDec.DecodeAll(cbuf, (*bp)[:0])
		if cbufp != nil {
			img.bufPool.Put(cbufp)
		}
		if err != nil && int64(len(result)) < img.clusterSize {
			img.bufPool.Put(bp)
			return 0, fmt.Errorf("qcow2: decompressing cluster %d: %w", ci, err)
		}
		if n := int64(len(result)); n < img.clusterSize {
			result = result[:img.clusterSize]
			clear(result[n:])
		}
		*bp = result
	}

	img.compMu.Lock()
	if len(img.compCache) >= defaultCompCacheMax {
		img.CompCacheEvictions.Add(1)
		for k, v := range img.compCache {
			img.bufPool.Put(v)
			delete(img.compCache, k)
		}
	}
	img.compCache[ci] = bp
	n := copy(p, (*bp)[inCluster:])
	img.compMu.Unlock()

	return n, nil
}
