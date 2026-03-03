// Copyright (c) 2026 Brad Fitzpatrick. All rights reserved.
// SPDX-License-Identifier: MIT

package qcow2_test

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/bradfitz/qcow2"
)

var (
	benchFile    = flag.String("bench-file", "", "qcow2 file to use for BenchmarkRead")
	compareRaw   = flag.String("compare-raw", "", "raw image for TestCompareWithRaw")
	compareQcow2 = flag.String("compare-qcow2", "", "qcow2 image for TestCompareWithRaw")
)

func requireQemuImg(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img not found in PATH")
	}
}

func qemuConvert(t *testing.T, rawPath, qcow2Path string, extra ...string) {
	t.Helper()
	args := []string{"convert", "-f", "raw", "-O", "qcow2"}
	args = append(args, extra...)
	args = append(args, rawPath, qcow2Path)
	out, err := exec.Command("qemu-img", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("qemu-img convert: %v\n%s", err, out)
	}
}

func openImage(t *testing.T, path string) *qcow2.Image {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	img, err := qcow2.Open(f)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func readAll(t *testing.T, img *qcow2.Image) []byte {
	t.Helper()
	buf := make([]byte, img.Size())
	n, err := img.ReadAt(buf, 0)
	if err != nil && err != io.EOF {
		t.Fatal(err)
	}
	if int64(n) != img.Size() {
		t.Fatalf("read %d bytes, want %d", n, img.Size())
	}
	return buf
}

func writeRaw(t *testing.T, dir string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, "test.raw")
	if err := os.WriteFile(p, data, 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func diffOffset(a, b []byte) int {
	for i := range a {
		if i >= len(b) || a[i] != b[i] {
			return i
		}
	}
	if len(b) > len(a) {
		return len(a)
	}
	return -1
}

// assertSparse checks that the qcow2 file on disk is significantly smaller
// than the virtual image size, confirming that qemu-img actually produced a
// sparse image rather than writing out all the zero regions.
func assertSparse(t *testing.T, path string, virtualSize int64) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() >= virtualSize/2 {
		t.Fatalf("qcow2 file is %d bytes on disk for %d byte virtual size; not sparse", fi.Size(), virtualSize)
	}
}

func TestImage(t *testing.T) {
	requireQemuImg(t)
	dir := t.TempDir()

	const size = 1 << 20 // 1 MB
	data := make([]byte, size)
	rand.Read(data)

	rawPath := writeRaw(t, dir, data)
	qcow2Path := filepath.Join(dir, "test.qcow2")
	qemuConvert(t, rawPath, qcow2Path)

	img := openImage(t, qcow2Path)
	if img.Size() != size {
		t.Fatalf("Size() = %d, want %d", img.Size(), size)
	}

	got := readAll(t, img)
	if !bytes.Equal(got, data) {
		t.Fatalf("data mismatch at offset %d", diffOffset(got, data))
	}
}

func TestImageCompressed(t *testing.T) {
	requireQemuImg(t)
	dir := t.TempDir()

	const size = 1 << 20
	data := make([]byte, size)
	rand.Read(data)

	rawPath := writeRaw(t, dir, data)
	qcow2Path := filepath.Join(dir, "test.qcow2")
	qemuConvert(t, rawPath, qcow2Path, "-c")

	img := openImage(t, qcow2Path)
	if img.Size() != size {
		t.Fatalf("Size() = %d, want %d", img.Size(), size)
	}

	got := readAll(t, img)
	if !bytes.Equal(got, data) {
		t.Fatalf("data mismatch at offset %d", diffOffset(got, data))
	}
}

func TestSparse(t *testing.T) {
	requireQemuImg(t)
	dir := t.TempDir()

	const size = 10 << 20 // 10 MB
	data := make([]byte, size)
	// Write random data at a few spots, leave the rest as zeros.
	rand.Read(data[0:4096])
	rand.Read(data[1<<20 : 1<<20+4096])
	rand.Read(data[5<<20 : 5<<20+8192])
	rand.Read(data[size-4096:])

	rawPath := writeRaw(t, dir, data)
	qcow2Path := filepath.Join(dir, "sparse.qcow2")
	qemuConvert(t, rawPath, qcow2Path)
	assertSparse(t, qcow2Path, size)

	img := openImage(t, qcow2Path)
	if img.Size() != size {
		t.Fatalf("Size() = %d, want %d", img.Size(), size)
	}

	got := readAll(t, img)
	if !bytes.Equal(got, data) {
		t.Fatalf("data mismatch at offset %d", diffOffset(got, data))
	}
}

func TestSparseCompressed(t *testing.T) {
	requireQemuImg(t)
	dir := t.TempDir()

	const size = 10 << 20
	data := make([]byte, size)
	rand.Read(data[0:4096])
	rand.Read(data[1<<20 : 1<<20+4096])
	rand.Read(data[5<<20 : 5<<20+8192])
	rand.Read(data[size-4096:])

	rawPath := writeRaw(t, dir, data)
	qcow2Path := filepath.Join(dir, "sparse.qcow2")
	qemuConvert(t, rawPath, qcow2Path, "-c")
	assertSparse(t, qcow2Path, size)

	img := openImage(t, qcow2Path)
	if img.Size() != size {
		t.Fatalf("Size() = %d, want %d", img.Size(), size)
	}

	got := readAll(t, img)
	if !bytes.Equal(got, data) {
		t.Fatalf("data mismatch at offset %d", diffOffset(got, data))
	}
}

func TestPartialReads(t *testing.T) {
	requireQemuImg(t)
	dir := t.TempDir()

	const size = 1 << 20
	data := make([]byte, size)
	rand.Read(data)

	rawPath := writeRaw(t, dir, data)
	qcow2Path := filepath.Join(dir, "test.qcow2")
	qemuConvert(t, rawPath, qcow2Path)

	img := openImage(t, qcow2Path)

	offsets := []int64{0, 1, 511, 512, 4095, 4096, 65535, 65536, 65537, size / 2, size - 100}
	sizes := []int{1, 7, 512, 4096, 65536, 100000}

	for _, off := range offsets {
		for _, sz := range sizes {
			if off+int64(sz) > size {
				continue
			}
			buf := make([]byte, sz)
			n, err := img.ReadAt(buf, off)
			if err != nil {
				t.Errorf("ReadAt(off=%d, size=%d): %v", off, sz, err)
				continue
			}
			if n != sz {
				t.Errorf("ReadAt(off=%d, size=%d): got %d bytes", off, sz, n)
				continue
			}
			if !bytes.Equal(buf, data[off:off+int64(sz)]) {
				t.Errorf("ReadAt(off=%d, size=%d): data mismatch", off, sz)
			}
		}
	}
}

func TestReadPastEnd(t *testing.T) {
	requireQemuImg(t)
	dir := t.TempDir()

	const size = 1 << 20
	data := make([]byte, size)
	rand.Read(data)

	rawPath := writeRaw(t, dir, data)
	qcow2Path := filepath.Join(dir, "test.qcow2")
	qemuConvert(t, rawPath, qcow2Path)

	img := openImage(t, qcow2Path)

	// Read straddling the end.
	buf := make([]byte, 100)
	n, err := img.ReadAt(buf, size-50)
	if err != io.EOF {
		t.Fatalf("expected io.EOF, got %v", err)
	}
	if n != 50 {
		t.Fatalf("expected 50 bytes, got %d", n)
	}
	if !bytes.Equal(buf[:50], data[size-50:]) {
		t.Fatal("data mismatch for partial read at end")
	}

	// Read exactly at the end.
	n, err = img.ReadAt(buf, size)
	if err != io.EOF {
		t.Fatalf("expected io.EOF at end, got %v", err)
	}
	if n != 0 {
		t.Fatalf("expected 0 bytes at end, got %d", n)
	}
}

func TestSmallClusterCompressed(t *testing.T) {
	requireQemuImg(t)
	dir := t.TempDir()

	const size = 256 << 10 // 256 KB
	data := make([]byte, size)
	rand.Read(data)

	rawPath := writeRaw(t, dir, data)
	qcow2Path := filepath.Join(dir, "test.qcow2")
	qemuConvert(t, rawPath, qcow2Path, "-o", "cluster_size=4096", "-c")

	img := openImage(t, qcow2Path)
	if img.Size() != size {
		t.Fatalf("Size() = %d, want %d", img.Size(), size)
	}

	got := readAll(t, img)
	if !bytes.Equal(got, data) {
		t.Fatalf("data mismatch at offset %d", diffOffset(got, data))
	}
}

func TestAllZeros(t *testing.T) {
	requireQemuImg(t)
	dir := t.TempDir()

	const size = 1 << 20
	data := make([]byte, size) // all zeros

	rawPath := writeRaw(t, dir, data)
	qcow2Path := filepath.Join(dir, "zeros.qcow2")
	qemuConvert(t, rawPath, qcow2Path)
	assertSparse(t, qcow2Path, size)

	img := openImage(t, qcow2Path)
	if img.Size() != size {
		t.Fatalf("Size() = %d, want %d", img.Size(), size)
	}

	got := readAll(t, img)
	if !bytes.Equal(got, data) {
		t.Fatalf("data mismatch at offset %d", diffOffset(got, data))
	}
}

func TestZstdCompressed(t *testing.T) {
	requireQemuImg(t)
	dir := t.TempDir()

	const size = 1 << 20
	data := make([]byte, size)
	rand.Read(data)

	rawPath := writeRaw(t, dir, data)
	qcow2Path := filepath.Join(dir, "test.qcow2")
	qemuConvert(t, rawPath, qcow2Path, "-c", "-o", "compression_type=zstd")

	img := openImage(t, qcow2Path)
	if img.Size() != size {
		t.Fatalf("Size() = %d, want %d", img.Size(), size)
	}

	got := readAll(t, img)
	if !bytes.Equal(got, data) {
		t.Fatalf("data mismatch at offset %d", diffOffset(got, data))
	}
}

func TestZstdSparseCompressed(t *testing.T) {
	requireQemuImg(t)
	dir := t.TempDir()

	const size = 10 << 20
	data := make([]byte, size)
	rand.Read(data[0:4096])
	rand.Read(data[1<<20 : 1<<20+4096])
	rand.Read(data[5<<20 : 5<<20+8192])
	rand.Read(data[size-4096:])

	rawPath := writeRaw(t, dir, data)
	qcow2Path := filepath.Join(dir, "sparse.qcow2")
	qemuConvert(t, rawPath, qcow2Path, "-c", "-o", "compression_type=zstd")
	assertSparse(t, qcow2Path, size)

	img := openImage(t, qcow2Path)
	if img.Size() != size {
		t.Fatalf("Size() = %d, want %d", img.Size(), size)
	}

	got := readAll(t, img)
	if !bytes.Equal(got, data) {
		t.Fatalf("data mismatch at offset %d", diffOffset(got, data))
	}
}

func TestZstdSmallCluster(t *testing.T) {
	requireQemuImg(t)
	dir := t.TempDir()

	const size = 256 << 10
	data := make([]byte, size)
	rand.Read(data)

	rawPath := writeRaw(t, dir, data)
	qcow2Path := filepath.Join(dir, "test.qcow2")
	qemuConvert(t, rawPath, qcow2Path, "-c", "-o", "cluster_size=4096,compression_type=zstd")

	img := openImage(t, qcow2Path)
	if img.Size() != size {
		t.Fatalf("Size() = %d, want %d", img.Size(), size)
	}

	got := readAll(t, img)
	if !bytes.Equal(got, data) {
		t.Fatalf("data mismatch at offset %d", diffOffset(got, data))
	}
}

func BenchmarkRead(b *testing.B) {
	if *benchFile == "" {
		b.Skip("no --bench-file provided")
	}

	f, err := os.Open(*benchFile)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { f.Close() })

	img, err := qcow2.Open(f)
	if err != nil {
		b.Fatal(err)
	}

	const readSize = 2 << 20 // 2 MB
	maxOff := img.Size() - readSize
	if maxOff <= 0 {
		b.Fatalf("image too small (%d bytes) for 2 MB reads", img.Size())
	}

	b.SetBytes(readSize)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		buf := make([]byte, readSize)
		for pb.Next() {
			off := mathrand.Int64N(maxOff)
			if _, err := img.ReadAt(buf, off); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// qcow2Extent is a single entry from qemu-img map --output=json.
type qcow2Extent struct {
	Start      int64 `json:"start"`
	Length     int64 `json:"length"`
	Zero       bool  `json:"zero"`
	Data       bool  `json:"data"`
	Compressed bool  `json:"compressed"`
}

func (e qcow2Extent) kind() string {
	if e.Compressed {
		return "compressed"
	}
	if e.Data {
		return "data"
	}
	return "zero"
}

// makeSyntheticPair creates a 100 MB raw image with a mix of holes
// and data regions, converts it to a zstd-compressed qcow2, and
// returns the paths to both files.
func makeSyntheticPair(t *testing.T) (rawPath, qcow2Path string) {
	t.Helper()
	dir := t.TempDir()
	rawPath = filepath.Join(dir, "test.raw")
	qcow2Path = filepath.Join(dir, "test.qcow2")

	const imageSize = 100 << 20 // 100 MB

	f, err := os.Create(rawPath)
	if err != nil {
		t.Fatal(err)
	}

	// Truncate to full size (creates a sparse file — all holes).
	if err := f.Truncate(imageSize); err != nil {
		f.Close()
		t.Fatal(err)
	}

	// Write data at various offsets to create an interesting extent
	// layout: data at the start, middle, end, and a few spots in
	// between with varying sizes so we get multiple transitions.
	writes := []struct {
		off  int64
		size int
	}{
		{0, 128 << 10},              // 128 KB at start
		{1 << 20, 64 << 10},         // 64 KB at 1 MB
		{5 << 20, 256 << 10},        // 256 KB at 5 MB
		{10 << 20, 1 << 20},         // 1 MB at 10 MB
		{20 << 20, 512 << 10},       // 512 KB at 20 MB
		{30<<20 - 4096, 8192},       // 8 KB straddling 30 MB
		{50 << 20, 2 << 20},         // 2 MB at 50 MB
		{75 << 20, 64 << 10},        // 64 KB at 75 MB
		{imageSize - 128<<10, 128 << 10}, // 128 KB at end
	}
	for _, w := range writes {
		buf := make([]byte, w.size)
		rand.Read(buf)
		if _, err := f.WriteAt(buf, w.off); err != nil {
			f.Close()
			t.Fatal(err)
		}
	}
	f.Close()

	// Convert to zstd-compressed qcow2.
	qemuConvert(t, rawPath, qcow2Path, "-c", "-o", "compression_type=zstd")

	return rawPath, qcow2Path
}

// TestCompareWithRaw reads from a raw disk image and a qcow2 image at
// the same offsets and compares the results. It uses the qcow2 extent
// map to find interesting boundaries between data, zero, and
// compressed regions, then generates reads of various sizes and
// alignments around those boundaries.
//
// By default it creates a synthetic 100 MB image (skipped with
// -short). To test against real images:
//
//	go test -run=TestCompareWithRaw \
//	  --compare-raw=/path/to/image.raw \
//	  --compare-qcow2=/path/to/image.qcow2
func TestCompareWithRaw(t *testing.T) {
	requireQemuImg(t)

	if (*compareRaw == "") != (*compareQcow2 == "") {
		t.Fatal("--compare-raw and --compare-qcow2 must both be set or both be empty")
	}

	rawPath := *compareRaw
	qcow2Path := *compareQcow2

	if rawPath == "" {
		if testing.Short() {
			t.Skip("skipping in -short mode")
		}
		rawPath, qcow2Path = makeSyntheticPair(t)
	}

	// Parse extent map.
	out, err := exec.Command("qemu-img", "map", "--output=json", qcow2Path).Output()
	if err != nil {
		t.Fatalf("qemu-img map: %v", err)
	}
	var extents []qcow2Extent
	if err := json.Unmarshal(out, &extents); err != nil {
		t.Fatalf("parsing extent map: %v", err)
	}
	t.Logf("extent map: %d extents", len(extents))

	// Open raw image.
	rf, err := os.Open(rawPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rf.Close() })

	// Open qcow2 image.
	qf, err := os.Open(qcow2Path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { qf.Close() })

	img, err := qcow2.Open(qf)
	if err != nil {
		t.Fatal(err)
	}
	imageSize := img.Size()

	compareRead := func(t *testing.T, off int64, sz int) {
		t.Helper()
		rawBuf := make([]byte, sz)
		qcowBuf := make([]byte, sz)
		rn, _ := rf.ReadAt(rawBuf, off)
		qn, _ := img.ReadAt(qcowBuf, off)
		if rn != qn {
			t.Fatalf("byte count: raw=%d qcow2=%d", rn, qn)
		}
		if !bytes.Equal(rawBuf[:rn], qcowBuf[:qn]) {
			for i := 0; i < rn; i++ {
				if rawBuf[i] != qcowBuf[i] {
					t.Fatalf("mismatch at +%d (abs 0x%x): raw=0x%02x qcow2=0x%02x",
						i, off+int64(i), rawBuf[i], qcowBuf[i])
				}
			}
		}
	}

	readSizes := []int{
		512,     // sub-page
		4095,    // just under page
		4096,    // page
		4097,    // just over page
		65535,   // just under cluster
		65536,   // cluster
		65537,   // just over cluster
		2 << 20, // 2 MB
		4 << 20, // 4 MB
	}

	// Find transitions between extent types, keeping the first few
	// of each transition kind.
	type transition struct {
		offset   int64
		from, to string
	}
	seen := map[string]int{}
	var transitions []transition
	for i := 1; i < len(extents); i++ {
		from := extents[i-1].kind()
		to := extents[i].kind()
		key := from + "→" + to
		if seen[key] < 3 {
			transitions = append(transitions, transition{
				offset: extents[i].Start,
				from:   from,
				to:     to,
			})
			seen[key]++
		}
	}
	t.Logf("testing %d boundary transitions", len(transitions))

	// Reads around each boundary.
	for _, tr := range transitions {
		for _, sz := range readSizes {
			cases := []struct {
				tag string
				off int64
			}{
				{"end_at_boundary", tr.offset - int64(sz)},
				{"1into", tr.offset - int64(sz) + 1},
				{"half", tr.offset - int64(sz/2)},
				{"1before", tr.offset - 1},
				{"start_at_boundary", tr.offset},
			}
			for _, c := range cases {
				if c.off < 0 || c.off+int64(sz) > imageSize {
					continue
				}
				name := fmt.Sprintf("boundary/%s→%s/0x%x/%s/sz=%d",
					tr.from, tr.to, tr.offset, c.tag, sz)
				t.Run(name, func(t *testing.T) {
					compareRead(t, c.off, sz)
				})
			}
		}
	}

	// Reads entirely within a single region type.
	seenKinds := map[string]bool{}
	for _, e := range extents {
		k := e.kind()
		if seenKinds[k] || e.Length < 8<<20 {
			continue
		}
		seenKinds[k] = true
		mid := e.Start + e.Length/2
		for _, sz := range readSizes {
			off := mid - int64(sz/2)
			if off < e.Start || off+int64(sz) > e.Start+e.Length {
				continue
			}
			name := fmt.Sprintf("within/%s/sz=%d", k, sz)
			t.Run(name, func(t *testing.T) {
				compareRead(t, off, sz)
			})
		}
	}

	// Reads at image start and end.
	for _, sz := range readSizes {
		if int64(sz) <= imageSize {
			t.Run(fmt.Sprintf("start/sz=%d", sz), func(t *testing.T) {
				compareRead(t, 0, sz)
			})
		}
		off := imageSize - int64(sz)
		if off >= 0 {
			t.Run(fmt.Sprintf("end/sz=%d", sz), func(t *testing.T) {
				compareRead(t, off, sz)
			})
		}
	}
}
