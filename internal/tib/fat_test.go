package tib

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type memLayer []byte

func (m memLayer) readInto(dst []byte, off int64) error {
	clear(dst)
	if off < int64(len(m)) {
		copy(dst, m[off:])
	}
	return nil
}

func (m memLayer) rebuildStats() (int, int64) { return 1, int64(len(m)) }

func (m memLayer) writeTo(_ context.Context, dst layerWriteTarget, _ int, _ *rebuildProgress) error {
	_, err := dst.w.WriteAt(m, dst.outOffset)
	return err
}

// serveAndRebuild returns the image of layout after checking that serving and
// rebuilding produce the same bytes and the same warnings.
func serveAndRebuild(t *testing.T, layout diskLayout) ([]byte, []string) {
	t.Helper()
	var serveWarns, rebuildWarns []string
	d, err := openDiskFromLayout(layout, func(s string) { serveWarns = append(serveWarns, s) })
	if err != nil {
		t.Fatal(err)
	}
	served := make([]byte, d.Size())
	const stride = 777
	for off := 0; off < len(served); off += stride {
		if _, err := d.ReadAt(served[off:min(off+stride, len(served))], int64(off)); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "out.img")
	if _, err := rebuildDiskLayout(t.Context(), layout, RebuildOptions{
		Output: out, Jobs: 1, Warn: func(s string) { rebuildWarns = append(rebuildWarns, s) },
	}); err != nil {
		t.Fatal(err)
	}
	rebuilt, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(served, rebuilt) {
		t.Fatal("served image differs from rebuilt image")
	}
	if strings.Join(serveWarns, "\n") != strings.Join(rebuildWarns, "\n") {
		t.Fatalf("serve warnings %q, rebuild warnings %q", serveWarns, rebuildWarns)
	}
	return served, serveWarns
}

const (
	testFATStart = 4 * 512
	testFATSize  = 3 * 512
	testVolSize  = 64 * 512
)

func buildFAT32Volume() []byte {
	v := make([]byte, testVolSize)
	le := binary.LittleEndian
	copy(v, []byte{0xeb, 0x58, 0x90})
	le.PutUint16(v[11:], 512)
	v[13] = 1
	le.PutUint16(v[14:], testFATStart/512)
	v[16] = 2
	v[21] = 0xf8
	le.PutUint32(v[32:], testVolSize/512)
	le.PutUint32(v[36:], testFATSize/512)
	v[510], v[511] = 0x55, 0xaa
	le.PutUint32(v[testFATStart:], 0x0ffffff8)
	le.PutUint32(v[testFATStart+testFATSize-4:], 0x0fffffff)
	return v
}

func TestFATMirror(t *testing.T) {
	fat2 := testFATStart + testFATSize
	for _, tc := range []struct {
		name   string
		edit   func(v []byte)
		mirror bool
	}{
		{"omitted copy", func([]byte) {}, true},
		{"stored copy", func(v []byte) { v[fat2+testFATSize-1] = 1 }, false},
		{"mirroring disabled", func(v []byte) { v[40] = 0x80 }, false},
		{"single FAT", func(v []byte) { v[16] = 1 }, false},
		{"first FAT missing", func(v []byte) { clear(v[testFATStart:fat2]) }, false},
		{"FATs exceed volume", func(v []byte) { v[37] = 1 }, false},
		{"not a boot sector", func(v []byte) { v[510] = 0 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vol := buildFAT32Volume()
			tc.edit(vol)
			want := bytes.Clone(vol)
			if tc.mirror {
				copy(want[fat2:], vol[testFATStart:fat2])
			}
			got, warns := serveAndRebuild(t, diskLayout{
				size: testVolSize, sectorSize: 512,
				layers: []diskLayer{{size: testVolSize, src: memLayer(vol)}},
			})
			if !bytes.Equal(got, want) {
				t.Fatal("image contents mismatch")
			}
			if len(warns) != 0 {
				t.Fatalf("unexpected warnings: %q", warns)
			}
		})
	}
}

func TestMissingPartitionTableWarning(t *testing.T) {
	const partOff = 8 * 512
	mbr := func(typ byte) []byte {
		b := make([]byte, 1024)
		b[450], b[510], b[511] = typ, 0x55, 0xaa
		return b
	}
	withGPT := mbr(0xee)
	copy(withGPT[512:], "EFI PART")
	for _, tc := range []struct {
		name string
		base []byte
		want string
	}{
		{"MBR", mbr(0x0c), ""},
		{"protective MBR only", mbr(0xee), "no GPT header"},
		{"empty sector 0", make([]byte, 1024), "no partition table"},
		{"GPT", withGPT, "cannot reconstruct secondary GPT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vol := buildFAT32Volume()
			got, warns := serveAndRebuild(t, diskLayout{
				size: partOff + testVolSize, sectorSize: 512, wantGPT: true,
				layers: []diskLayer{
					{size: partOff + testVolSize, src: memLayer(tc.base)},
					{offset: partOff, size: testVolSize, src: memLayer(vol)},
				},
			})
			if tc.want == "" && len(warns) != 0 ||
				tc.want != "" && (len(warns) != 1 || !strings.Contains(warns[0], tc.want)) {
				t.Fatalf("warnings = %q, want %q", warns, tc.want)
			}
			fat1 := got[partOff+testFATStart:][:testFATSize]
			if !bytes.Equal(got[partOff+testFATStart+testFATSize:][:testFATSize], fat1) {
				t.Fatal("second FAT was not filled")
			}
		})
	}
}

func TestFATMirrorFixtures(t *testing.T) {
	for _, tc := range []struct {
		file      string
		partition int
	}{
		{"tibx-fat16-partition.tibx", 1},
		{"tibx-mbr-disk-arch-v7.tibx", 2},
		{"tibx-two-disks.tibx", 2},
		{"fat16-partition-no-compression.tib", 0},
	} {
		t.Run(tc.file, func(t *testing.T) {
			arch, err := Open(filepath.Join(fixturesDir(t), tc.file))
			if err != nil {
				t.Fatal(err)
			}
			defer arch.Close()
			d, err := arch.(DiskArchive).OpenDisk(DiskOptions{Partition: tc.partition})
			if err != nil {
				t.Fatal(err)
			}
			img := make([]byte, d.Size())
			if _, err := d.ReadAt(img, 0); err != nil {
				t.Fatal(err)
			}
			first, size, copies, ok := parseFATGeometry(img[:512], d.Size())
			if !ok || copies != 2 || len(d.fatMirrors) != 1 {
				t.Fatalf("geometry ok=%v copies=%d mirrors=%d", ok, copies, len(d.fatMirrors))
			}
			if !bytes.Equal(img[first:first+size], img[first+size:first+2*size]) {
				t.Fatal("FAT copies differ")
			}
		})
	}
}
