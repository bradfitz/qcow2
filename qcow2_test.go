// Copyright (c) 2026 Brad Fitzpatrick. All rights reserved.
// SPDX-License-Identifier: MIT

package qcow2_test

import (
	"bytes"
	"crypto/rand"
	"flag"
	"io"
	mathrand "math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/bradfitz/qcow2"
)

var benchFile = flag.String("bench-file", "", "qcow2 file to use for BenchmarkRead")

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
