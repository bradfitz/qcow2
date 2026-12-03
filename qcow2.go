// Copyright (c) 2026 Brad Fitzpatrick. All rights reserved.
// SPDX-License-Identifier: MIT

// Package qcow2 provides read-only access to qcow2 disk images,
// including images with deflate or zstd compression and images with
// backing files (see [OpenOptions]).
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

	// maxBackingNameLen is the maximum length of a backing file name,
	// per the qcow2 spec.
	maxBackingNameLen = 1023

	// extBackingFormat is the header extension type of the backing
	// file's format name.
	extBackingFormat = 0xe2792aca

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
	ClusterHoles       expvar.Int // reads served from unallocated or zero clusters, without a backing image
	ClusterBacking     expvar.Int // reads of unallocated clusters served from the backing image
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

	backing     SizeReaderAt // or nil
	backingSize int64        // backing.Size()
}

// SizeReaderAt is an [io.ReaderAt] with a size, such as the backing image
// of a qcow2 image with a backing file. A [*Image] is a SizeReaderAt.
type SizeReaderAt interface {
	io.ReaderAt
	Size() int64 // the size in bytes
}

// Options are options for [OpenOptions].
type Options struct {
	// OpenBacking opens the backing image of an image with a backing
	// file. name is the backing file name recorded in the image, which
	// QEMU resolves relative to the image's directory unless it's
	// absolute. format is the recorded format of the backing file, such
	// as "qcow2" or "raw", or "" if none is recorded.
	//
	// Reads of the image's unallocated clusters are served from the
	// backing image, and read as zeros past its end. The caller owns
	// the returned SizeReaderAt, and must keep it open while using the
	// image.
	//
	// If nil, opening an image with a backing file fails.
	OpenBacking func(name, format string) (SizeReaderAt, error)
}

// Open opens a qcow2 image for reading. It fails for images with
// backing files; see [OpenOptions].
// The returned [*Image] is safe for concurrent use.
func Open(r io.ReaderAt) (*Image, error) {
	return OpenOptions(r, Options{})
}

// OpenOptions opens a qcow2 image for reading with the given options.
// The returned [*Image] is safe for concurrent use.
func OpenOptions(r io.ReaderAt, opts Options) (*Image, error) {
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
	backingFileSize := binary.BigEndian.Uint32(buf[16:20])
	if backingFileOffset != 0 && opts.OpenBacking == nil {
		return nil, errors.New("qcow2: image has a backing file, but no Options.OpenBacking")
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

	if backingFileOffset != 0 {
		if err := img.openBacking(r, version, buf[:n], backingFileOffset, backingFileSize, opts.OpenBacking); err != nil {
			return nil, err
		}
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

// openBacking reads the backing file's name and format from the image and
// opens it with open. hdr is the start of the header, of the given version.
func (img *Image) openBacking(r io.ReaderAt, version uint32, hdr []byte, nameOff uint64, nameLen uint32, open func(name, format string) (SizeReaderAt, error)) error {
	if nameLen == 0 || nameLen > maxBackingNameLen {
		return fmt.Errorf("qcow2: invalid backing file name length %d", nameLen)
	}
	if nameOff >= uint64(img.clusterSize) {
		return fmt.Errorf("qcow2: backing file name at offset %d, past the first cluster", nameOff)
	}
	name := make([]byte, nameLen)
	if _, err := r.ReadAt(name, int64(nameOff)); err != nil {
		return fmt.Errorf("qcow2: reading backing file name: %w", err)
	}
	format, err := readBackingFormat(r, version, hdr, img.clusterSize)
	if err != nil {
		return err
	}
	b, err := open(string(name), format)
	if err != nil {
		return fmt.Errorf("qcow2: opening backing file %q: %w", name, err)
	}
	img.backing = b
	img.backingSize = b.Size()
	return nil
}

// readBackingFormat returns the backing format name from the image's header
// extensions, or "" if there is none. Header extensions follow the header
// and end at the first cluster's end, if not before.
func readBackingFormat(r io.ReaderAt, version uint32, hdr []byte, clusterSize int64) (string, error) {
	off := int64(72) // a v2 header's length
	if version == 3 {
		off = int64(binary.BigEndian.Uint32(hdr[100:104]))
		if off < 104 || off >= clusterSize {
			return "", fmt.Errorf("qcow2: invalid header length %d", off)
		}
	}
	var ext [8]byte
	for off+8 <= clusterSize {
		if _, err := r.ReadAt(ext[:], off); err != nil {
			return "", fmt.Errorf("qcow2: reading header extension: %w", err)
		}
		typ := binary.BigEndian.Uint32(ext[0:4])
		n := int64(binary.BigEndian.Uint32(ext[4:8]))
		off += 8
		if typ == 0 {
			break
		}
		if off+n > clusterSize {
			return "", fmt.Errorf("qcow2: header extension 0x%x of %d bytes overruns the first cluster", typ, n)
		}
		if typ == extBackingFormat {
			if n > 64 {
				return "", fmt.Errorf("qcow2: backing format name of %d bytes is too long", n)
			}
			b := make([]byte, n)
			if _, err := r.ReadAt(b, off); err != nil {
				return "", fmt.Errorf("qcow2: reading backing format: %w", err)
			}
			return string(b), nil
		}
		off += (n + 7) &^ 7
	}
	return "", nil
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
		return img.readUnallocated(p, off)
	}

	l2Off := img.l1Table[l1i] & l1eOffsetMask
	if l2Off == 0 {
		return img.readUnallocated(p, off)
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
		return img.readUnallocated(p, off)
	}

	img.ClusterStandard.Add(1)
	n, err := img.r.ReadAt(p, int64(host)+inCluster)
	if n == len(p) {
		return n, nil
	}
	return n, err
}

// readUnallocated reads p at virtual offset off within an unallocated
// cluster, from the backing image if there is one, and as zeros otherwise.
func (img *Image) readUnallocated(p []byte, off int64) (int, error) {
	if img.backing == nil {
		img.ClusterHoles.Add(1)
		clear(p)
		return len(p), nil
	}
	img.ClusterBacking.Add(1)
	n := 0
	if off < img.backingSize {
		want := int(min(int64(len(p)), img.backingSize-off))
		var err error
		n, err = img.backing.ReadAt(p[:want], off)
		if n < want {
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			return n, fmt.Errorf("qcow2: reading backing image: %w", err)
		}
	}
	clear(p[n:])
	return len(p), nil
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
