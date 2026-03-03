// Package qcow2 reads qcow2 disk images.
package qcow2

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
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
	compCacheMax    = 64
)

var _ io.ReaderAt = (*Image)(nil)

// Image is a read-only qcow2 disk image.
// It implements [io.ReaderAt] over the virtual disk contents.
type Image struct {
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

// NewImage opens a qcow2 image for reading. The provided context is
// only used for the duration of this call. The returned [*Image] is
// safe for concurrent use.
func NewImage(ctx context.Context, r io.ReaderAt) (*Image, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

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

	cryptMethod := binary.BigEndian.Uint32(buf[32:36])
	if cryptMethod != 0 {
		return nil, errors.New("qcow2: encrypted images not supported")
	}

	l1Size := binary.BigEndian.Uint32(buf[36:40])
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
		clusterSize:       1 << clusterBits,
		csizeShift:        uint(62 - (clusterBits - 8)),
		csizeMask:         (1 << (clusterBits - 8)) - 1,
		clusterOffsetMask: (1 << uint(62-(clusterBits-8))) - 1,
		l2Cache:           make(map[uint64][]uint64),
		compCache:         make(map[int64]*[]byte),
		compressionType:   buf[104],
	}

	clusterSize := img.clusterSize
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

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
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

	if l1i >= int64(len(img.l1Table)) {
		clear(p)
		return len(p), nil
	}

	l2Off := img.l1Table[l1i] & l1eOffsetMask
	if l2Off == 0 {
		clear(p)
		return len(p), nil
	}

	l2, err := img.getL2Table(l2Off)
	if err != nil {
		return 0, err
	}

	entry := l2[l2i]

	if entry&oflagCompressed != 0 {
		return img.readCompressed(p, ci, entry, inCluster)
	}

	if entry&oflagZero != 0 {
		clear(p)
		return len(p), nil
	}

	host := entry & l2eOffsetMask
	if host == 0 {
		clear(p)
		return len(p), nil
	}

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
		return t, nil
	}
	img.mu.Unlock()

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
	img.l2Cache[off] = t
	img.mu.Unlock()

	return t, nil
}

func (img *Image) readCompressed(p []byte, ci int64, entry uint64, inCluster int64) (int, error) {
	img.compMu.Lock()
	if bp, ok := img.compCache[ci]; ok {
		n := copy(p, (*bp)[inCluster:])
		img.compMu.Unlock()
		return n, nil
	}
	img.compMu.Unlock()

	desc := entry & 0x3fffffffffffffff
	coffset := int64(desc & img.clusterOffsetMask)
	nbSectors := int64((desc>>img.csizeShift)&img.csizeMask) + 1
	csize := nbSectors*512 - (coffset & 511)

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
	if len(img.compCache) >= compCacheMax {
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
