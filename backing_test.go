// Copyright (c) 2026 Brad Fitzpatrick. All rights reserved.
// SPDX-License-Identifier: MIT

package qcow2_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/bradfitz/qcow2"
)

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %q: %v\n%s", name, args, err, out)
	}
}

// rawFile is a [qcow2.SizeReaderAt] of a raw image file.
type rawFile struct {
	*os.File
	size int64
}

func (f rawFile) Size() int64 { return f.size }

// openChain opens the qcow2 image at path, opening its backing files
// relative to its directory, and returns it along with the backing formats
// seen, outermost first.
func openChain(t *testing.T, path string) (*qcow2.Image, []string) {
	t.Helper()
	var formats []string
	var open func(path string) (*qcow2.Image, error)
	open = func(path string) (*qcow2.Image, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { f.Close() })
		return qcow2.OpenOptions(f, qcow2.Options{
			OpenBacking: func(name, format string) (qcow2.SizeReaderAt, error) {
				formats = append(formats, format)
				if !filepath.IsAbs(name) {
					name = filepath.Join(filepath.Dir(path), name)
				}
				switch format {
				case "qcow2":
					return open(name)
				case "raw":
					f, err := os.Open(name)
					if err != nil {
						return nil, err
					}
					t.Cleanup(func() { f.Close() })
					fi, err := f.Stat()
					if err != nil {
						return nil, err
					}
					return rawFile{f, fi.Size()}, nil
				}
				return nil, errors.New("unknown format " + format)
			},
		})
	}
	img, err := open(path)
	if err != nil {
		t.Fatal(err)
	}
	return img, formats
}

func TestBacking(t *testing.T) {
	requireQemuImg(t)
	if _, err := exec.LookPath("qemu-io"); err != nil {
		t.Skip("qemu-io not found in PATH")
	}

	const baseSize = 4 << 20
	base := make([]byte, baseSize)
	rand.Read(base)

	tests := []struct {
		name        string
		baseFormat  string   // of the backing file
		overlayOpts []string // qemu-img create -o options
		wantFormats []string
	}{
		{"qcow2", "qcow2", nil, []string{"qcow2"}},
		{"raw", "raw", nil, []string{"raw"}},
		{"v2", "qcow2", []string{"-o", "compat=0.10"}, []string{"qcow2"}},
		{"chain", "qcow2", nil, []string{"qcow2", "qcow2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			rawPath := writeRaw(t, dir, base)
			backing := rawPath
			if tt.baseFormat == "qcow2" {
				backing = filepath.Join(dir, "base.qcow2")
				qemuConvert(t, rawPath, backing)
			}
			if tt.name == "chain" {
				mid := filepath.Join(dir, "mid.qcow2")
				run(t, "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", filepath.Base(backing), mid)
				run(t, "qemu-io", "-f", "qcow2", "-c", "write -P 0x5a 3M 64k", mid)
				backing = mid
			}

			// The overlay is larger than its backing file, and names it
			// relative to its own directory, like QEMU's snapshot overlays.
			overlay := filepath.Join(dir, "overlay.qcow2")
			args := []string{"create", "-q", "-f", "qcow2", "-F", tt.baseFormat, "-b", filepath.Base(backing)}
			args = append(args, tt.overlayOpts...)
			run(t, "qemu-img", append(args, overlay, "6M")...)
			if tt.name == "chain" {
				run(t, "qemu-img", "rebase", "-u", "-f", "qcow2", "-F", "qcow2", "-b", "mid.qcow2", overlay)
			}
			for _, cmd := range []string{
				"write -P 0xab 1M 64k",     // over the backing file's data
				"write -P 0xcd 1150976 3k", // part of a cluster, 100k into 1M, read-modify-write by QEMU
				"write -z 2M 128k",         // zeros over the backing file's data
				"write -P 0xef 5M 4k",      // past the backing file's end
			} {
				run(t, "qemu-io", "-f", "qcow2", "-c", cmd, overlay)
			}
			wantPath := filepath.Join(dir, "want.raw")
			run(t, "qemu-img", "convert", "-f", "qcow2", "-O", "raw", overlay, wantPath)
			want, err := os.ReadFile(wantPath)
			if err != nil {
				t.Fatal(err)
			}

			img, formats := openChain(t, overlay)
			if img.Size() != 6<<20 {
				t.Fatalf("Size = %d; want %d", img.Size(), 6<<20)
			}
			if got := readAll(t, img); !bytes.Equal(got, want) {
				t.Fatalf("data mismatch at offset %d", diffOffset(got, want))
			}
			if !slicesEqual(formats, tt.wantFormats) {
				t.Errorf("backing formats = %q; want %q", formats, tt.wantFormats)
			}
			if img.ClusterBacking.Value() == 0 {
				t.Error("no reads served from the backing image")
			}

			f, err := os.Open(overlay)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := qcow2.Open(f); err == nil {
				t.Error("Open of an image with a backing file succeeded")
			}
		})
	}
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
