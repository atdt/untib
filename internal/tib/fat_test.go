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

func (m memLayer) writeTo(_ context.Context, dst layerWriteTarget, _ int, _ *rebuildProgress, _ damageFunc) error {
	_, err := dst.w.WriteAt(m, dst.outOffset)
	return err
}

func openAndRebuild(t *testing.T, layout diskLayout) (*Disk, []byte, []string, []string) {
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
		Output: out, Jobs: 1,
	}, func(s string) { rebuildWarns = append(rebuildWarns, s) }); err != nil {
		t.Fatal(err)
	}
	rebuilt, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(served, rebuilt) {
		t.Fatal("served image differs from rebuilt image")
	}
	return d, served, serveWarns, rebuildWarns
}

// serveAndRebuild returns the image of layout after checking that serving and
// rebuilding produce the same bytes and the same warnings.
func serveAndRebuild(t *testing.T, layout diskLayout) ([]byte, []string) {
	t.Helper()
	_, served, serveWarns, rebuildWarns := openAndRebuild(t, layout)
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
		name        string
		base        []byte
		wantMissing string
		wantRebuild string
		wantServe   string
	}{
		{"MBR", mbr(0x0c), "", "", ""},
		{"protective MBR only", mbr(0xee), "no GPT header", "no GPT header", ""},
		{"empty sector 0", make([]byte, 1024), "no partition table", "no partition table", ""},
		{"GPT", withGPT, "", "cannot reconstruct secondary GPT", "cannot reconstruct secondary GPT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vol := buildFAT32Volume()
			d, got, serveWarns, rebuildWarns := openAndRebuild(t, diskLayout{
				desc: DiskDescriptor{Kind: "disk"}, size: partOff + testVolSize, sectorSize: 512, wantGPT: true,
				layers: []diskLayer{
					{desc: DiskDescriptor{Kind: "disk"}, size: partOff + testVolSize, src: memLayer(tc.base)},
					{desc: DiskDescriptor{Kind: "partition", Partition: 1}, offset: partOff, size: testVolSize, src: memLayer(vol)},
				},
			})
			err := d.CheckPartitionTable()
			if tc.wantMissing == "" {
				if err != nil {
					t.Fatalf("CheckPartitionTable = %v, want nil", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantMissing) {
				t.Fatalf("CheckPartitionTable = %v, want %q", err, tc.wantMissing)
			}
			if parts := d.Partitions(); len(parts) != 1 || parts[0].Partition != 1 {
				t.Fatalf("Partitions = %v, want [partition 1]", parts)
			}
			checkWarns := func(label string, warns []string, want string) {
				if want == "" && len(warns) != 0 ||
					want != "" && (len(warns) != 1 || !strings.Contains(warns[0], want)) {
					t.Fatalf("%s warnings = %q, want %q", label, warns, want)
				}
			}
			checkWarns("rebuild", rebuildWarns, tc.wantRebuild)
			checkWarns("serve", serveWarns, tc.wantServe)
			fat1 := got[partOff+testFATStart:][:testFATSize]
			if !bytes.Equal(got[partOff+testFATStart+testFATSize:][:testFATSize], fat1) {
				t.Fatal("second FAT was not filled")
			}
		})
	}
}

func TestCheckPartitionTable(t *testing.T) {
	const partOff = 8 * 512
	vol := buildFAT32Volume()

	t.Run("partitions sorted by number", func(t *testing.T) {
		var warns []string
		d, err := openDiskFromLayout(diskLayout{
			desc: DiskDescriptor{Kind: "disk"}, size: partOff + 2*testVolSize, sectorSize: 512, wantGPT: true,
			layers: []diskLayer{
				{desc: DiskDescriptor{Kind: "disk"}, size: partOff + 2*testVolSize, src: memLayer(make([]byte, 1024))},
				{desc: DiskDescriptor{Kind: "partition", Partition: 2}, offset: partOff, size: testVolSize, src: memLayer(vol)},
				{desc: DiskDescriptor{Kind: "partition", Partition: 1}, offset: partOff + testVolSize, size: testVolSize, src: memLayer(vol)},
			},
		}, func(s string) { warns = append(warns, s) })
		if err != nil {
			t.Fatal(err)
		}
		if err := d.CheckPartitionTable(); err == nil || !strings.Contains(err.Error(), "no partition table") {
			t.Fatalf("CheckPartitionTable = %v, want no partition table", err)
		}
		if parts := d.Partitions(); len(parts) != 2 || parts[0].Partition != 1 || parts[1].Partition != 2 {
			t.Fatalf("Partitions = %v, want partitions [1 2]", parts)
		}
		if len(warns) != 0 {
			t.Fatalf("unexpected warnings: %q", warns)
		}
	})

	t.Run("no disk base layer with one partition", func(t *testing.T) {
		var warns []string
		d, err := openDiskFromLayout(diskLayout{
			desc: DiskDescriptor{Kind: "disk"}, size: partOff + testVolSize, sectorSize: 512, wantGPT: true,
			layers: []diskLayer{
				{desc: DiskDescriptor{Kind: "partition", Partition: 1}, offset: partOff, size: testVolSize, src: memLayer(vol)},
			},
		}, func(s string) { warns = append(warns, s) })
		if err != nil {
			t.Fatal(err)
		}
		if err := d.CheckPartitionTable(); err == nil || !strings.Contains(err.Error(), "no partition table") {
			t.Fatalf("CheckPartitionTable = %v, want no partition table", err)
		}
		if parts := d.Partitions(); len(parts) != 1 || parts[0].Partition != 1 {
			t.Fatalf("Partitions = %v, want [partition 1]", parts)
		}
		if len(warns) != 0 {
			t.Fatalf("unexpected warnings: %q", warns)
		}
	})

	for _, file := range []string{"tibx-exfat-partition.tibx", "windows-exfat-partition.tib"} {
		t.Run(file, func(t *testing.T) {
			arch := openArchive(t, filepath.Join(fixturesDir(t), file))
			var warns []string
			ds := openDiskSlice(t, arch, SnapshotOptions{
				Warn: func(s string) { warns = append(warns, s) },
			})
			d, err := ds.OpenDisk(DiskOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if err := d.CheckPartitionTable(); err == nil || !strings.Contains(err.Error(), "no GPT header") {
				t.Fatalf("CheckPartitionTable = %v, want no GPT header", err)
			}
			if parts := d.Partitions(); len(parts) != 1 || parts[0].Partition != 1 {
				t.Fatalf("Partitions = %v, want [partition 1]", parts)
			}
			part, err := ds.OpenDisk(DiskOptions{Partition: 1})
			if err != nil {
				t.Fatal(err)
			}
			if err := part.CheckPartitionTable(); err != nil {
				t.Fatalf("partition CheckPartitionTable = %v, want nil", err)
			}
			if parts := part.Partitions(); len(parts) != 0 {
				t.Fatalf("partition Partitions = %v, want nil", parts)
			}
			if len(warns) != 0 {
				t.Fatalf("unexpected warnings: %q", warns)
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
			arch := openArchive(t, filepath.Join(fixturesDir(t), tc.file))
			d, err := openDiskSlice(t, arch, SnapshotOptions{}).OpenDisk(DiskOptions{Partition: tc.partition})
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
