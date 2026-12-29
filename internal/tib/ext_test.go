package tib

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The source disk has ext4 (1 KiB blocks), ext4 (4 KiB blocks, 64-byte
// descriptors, metadata_csum) and ext2 volumes of five block groups each.
// Inodes are in use in groups 0 and 2 only.
func TestExtInodeBitmapGroups(t *testing.T) {
	t.Parallel()
	src := sourceDisk(t, "source-ext-groups-disk.img.bz2")
	for _, name := range []string{"ext-groups-disk.tib", "tibx-ext-groups-disk.tibx"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sl := openDiskSlice(t, openArchive(t, filepath.Join(fixturesDir(t), name)), SnapshotOptions{
				Warn: func(s string) { t.Errorf("unexpected warning: %s", s) },
			})
			d, err := sl.OpenDisk(DiskOptions{})
			if err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(t.TempDir(), "disk.img")
			if _, err := sl.Rebuild(t.Context(), RebuildOptions{Output: out}); err != nil {
				t.Fatal(err)
			}
			rebuilt, err := os.Open(out)
			if err != nil {
				t.Fatal(err)
			}
			defer rebuilt.Close()

			for _, b := range d.extBitmaps {
				want := src[b.offset:][:b.blockSize]
				for _, image := range []io.ReaderAt{d, rebuilt} {
					got := make([]byte, b.blockSize)
					if err := readFullAt(image, got, b.offset); err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(got, want) {
						t.Errorf("inode bitmap at %d differs from the source", b.offset)
					}
				}
			}
			// The second volume has three groups marked INODE_UNINIT.
			if n := len(d.extBitmaps); n != 12 {
				t.Errorf("restored %d inode bitmaps, want 12", n)
			}
		})
	}
}

// buildExtVolume returns a volume of two block groups with 1 KiB blocks, whose
// inode bitmaps are in blocks 5 and 6.
func buildExtVolume() []byte {
	v := make([]byte, 16*1024)
	le := binary.LittleEndian
	sb := v[1024:]
	le.PutUint32(sb[0x00:], 32) // inodes
	le.PutUint32(sb[0x14:], 1)  // first block
	le.PutUint32(sb[0x20:], 8)  // blocks per group
	le.PutUint32(sb[0x28:], 16) // inodes per group
	le.PutUint16(sb[0x38:], 0xef53)
	le.PutUint32(v[2048+0x04:], 5)
	le.PutUint32(v[2048+32+0x04:], 6)
	return v
}

func TestExtInodeBitmap(t *testing.T) {
	const first, second = 5 * 1024, 6 * 1024
	block := func(b ...byte) []byte { return append(b, bytes.Repeat([]byte{0xff}, 1024-len(b))...) }
	for _, tc := range []struct {
		name          string
		edit          func(v []byte)
		stored        []byte
		err           error
		first, second []byte // nil if left as is
		warn          string
	}{
		{name: "both groups", stored: []byte{1, 2, 3}, first: block(1, 2), second: block(3, 0)},
		{name: "ends in first group", stored: []byte{1}, first: block(1, 0), second: block(0, 0)},
		{name: "uninitialized group", edit: func(v []byte) { v[2048+32+0x12] = 1 }, stored: []byte{1}, first: block(1, 0)},
		{name: "not ext", edit: func(v []byte) { v[1024+0x38] = 0 }, stored: []byte{1}},
		{name: "too long", stored: make([]byte, 5), warn: "stored bitmap is 5 bytes"},
		{name: "read error", err: errors.New("damaged"), warn: "damaged"},
		{name: "outside volume", edit: func(v []byte) { v[2048+0x04] = 16 }, stored: []byte{1}, warn: "outside the volume"},
		{name: "bad superblock", edit: func(v []byte) { v[1024+0x28] = 0 }, stored: []byte{1}, warn: "invalid ext superblock"},
		{name: "meta_bg", edit: func(v []byte) { v[1024+0x60] = extIncompatMetaBG }, stored: []byte{1}, warn: "meta_bg"},
		{name: "meta_bg without stored bitmap", edit: func(v []byte) { v[1024+0x60] = extIncompatMetaBG }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vol := buildExtVolume()
			if tc.edit != nil {
				tc.edit(vol)
			}
			want := bytes.Clone(vol)
			if tc.first != nil {
				copy(want[first:], tc.first)
			}
			if tc.second != nil {
				copy(want[second:], tc.second)
			}
			got, warns := serveAndRebuild(t, diskLayout{
				size: int64(len(vol)), sectorSize: 512,
				layers: []diskLayer{{
					size: int64(len(vol)), src: bytesLayer(vol),
					inodeBitmap: func() ([]byte, error) { return tc.stored, tc.err },
				}},
			})
			if !bytes.Equal(got, want) {
				t.Error("image contents mismatch")
			}
			if all := strings.Join(warns, "\n"); (tc.warn == "") != (all == "") || !strings.Contains(all, tc.warn) {
				t.Errorf("warnings %q, want %q", warns, tc.warn)
			}
		})
	}
}

func TestMalformedInodeBitmapTags(t *testing.T) {
	m, ok, err := parseSliceMap(map[uint16][]byte{
		tagOffset: {1}, tagLength: {1},
		tagInodeBits: bytes.Repeat([]byte{1}, 9), tagInodeBitsLen: {1},
	})
	if !ok || err != nil {
		t.Fatalf("parseSliceMap = %v, %v", ok, err)
	}
	if _, err := m.inodeBitmapReader(bytes.NewReader(nil))(); err == nil {
		t.Error("no error for a malformed offset")
	}
}
