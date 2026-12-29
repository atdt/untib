package tib

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// damageFirstChunk copies a fixture and edits the first chunk of a chunk map.
func damageFirstChunk(t *testing.T, fixture string, mapNum int, edit func(chunk []byte)) (vol string) {
	t.Helper()
	vol = copyFixture(t, fixture)
	a := openArchive(t, vol).(*trailerArchive)
	loaded, err := loadSectorSlices(a.segs, a.sliceBounds(), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	m := loaded.slices[0].maps[mapNum]
	cm, err := loadChunkMap(loaded.reader, m.MapOffset, m.MapEnd)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(vol)
	if err != nil {
		t.Fatal(err)
	}
	edit(data[volumeHeaderLen(t, vol)+cm.Chunks[0].Offset:][:cm.Chunks[0].Size])
	if err := os.WriteFile(vol, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return vol
}

// rebuildDamaged rebuilds a fixture and a damaged copy of it. Outside the
// ranges in the warnings, the images must match, except that a failed repair
// can leave zeros in its destination.
func rebuildDamaged(t *testing.T, fixture, damaged string, opts RebuildOptions) (want, got []byte, warns []string) {
	t.Helper()
	var layout diskLayout
	rebuild := func(path string) []byte {
		warns = nil
		ds := openDiskSlice(t, openArchive(t, path), SnapshotOptions{Warn: func(s string) { warns = append(warns, s) }}).(*diskSlice)
		opts.Output = filepath.Join(t.TempDir(), "rebuilt.img")
		sum, err := ds.Rebuild(t.Context(), opts)
		if err != nil || sum.Problems != len(warns) {
			t.Fatalf("Rebuild %s: %d problems, warnings %q, err = %v", path, sum.Problems, warns, err)
		}
		if layout.size == 0 {
			if layout, err = ds.image.planLayout(opts.Disk, opts.Partition, opts.Size); err != nil {
				t.Fatal(err)
			}
		}
		img, err := os.ReadFile(opts.Output)
		if err != nil {
			t.Fatal(err)
		}
		return img
	}
	want = rebuild(filepath.Join(fixturesDir(t), fixture))
	if len(warns) != 0 {
		t.Fatalf("warnings for the intact archive: %q", warns)
	}
	d, err := openDiskFromLayout(layout, nil)
	if err != nil {
		t.Fatal(err)
	}
	got = rebuild(damaged)
	masked := bytes.Clone(got)
	mask := func(off, size int64, onlyZeros bool) {
		for i := off; i < off+size; i++ {
			if !onlyZeros || masked[i] == 0 {
				masked[i] = want[i]
			}
		}
	}
	for _, w := range warns {
		for _, l := range layout.layers {
			var start, last int64
			if n, _ := fmt.Sscanf(w, l.name()+", bytes %d-%d:", &start, &last); n == 2 {
				mask(l.offset+start, last+1-start, false)
			}
			if strings.HasPrefix(w, "cannot restore inode bitmaps of "+l.name()+": ") {
				for _, b := range d.extBitmaps {
					if b.offset >= l.offset && b.offset < l.offset+l.size {
						mask(b.offset, b.blockSize, true)
					}
				}
			}
		}
		if strings.HasPrefix(w, "cannot check FAT copies") {
			for _, m := range d.fatMirrors {
				mask(m.dst, m.size, true)
			}
		}
		if strings.HasPrefix(w, "disk: the secondary GPT") {
			mask(d.gptOffset, int64(len(d.gptPatch)), true)
		}
	}
	if !bytes.Equal(masked, want) {
		t.Errorf("images differ outside the damage in warnings %q", warns)
	}
	return want, got, warns
}

func TestRebuildKeepsDataBeforeDamage(t *testing.T) {
	t.Parallel()
	const fixture = "windows-gpt-disk.tib"
	vol := damageFirstChunk(t, fixture, 1, func(c []byte) { clear(c[len(c)*3/4:][:64]) })
	want, got, _ := rebuildDamaged(t, fixture, vol, RebuildOptions{Partition: 1})
	n := 0
	for n < len(want) && got[n] == want[n] {
		n++
	}
	if n < 4096 || n == len(want) {
		t.Errorf("the first %d of %d bytes match, want some of the damaged chunk", n, len(want))
	}
}

func TestRebuildDamagedIndex(t *testing.T) {
	t.Parallel()
	const bs = 512
	m := &ChunkMap{BlockSize: bs, PerChunk: 3, Indexed: true, Uncompressed: true}
	var stored []byte
	// The second chunk's first and last indexes are damaged.
	for i, blocks := range [][]uint32{{0}, {0, 3, 6}, {5}} {
		var b []byte
		for _, n := range blocks {
			b = binary.LittleEndian.AppendUint32(b, n)
			b = append(b, bytes.Repeat([]byte{byte(i) + 1}, bs)...)
		}
		sum := adler32.Checksum(b)
		if i == 1 {
			sum++
		}
		b = binary.LittleEndian.AppendUint32(b, sum)
		m.Chunks = append(m.Chunks, Chunk{Block: []uint64{0, 2, 5}[i], Offset: int64(len(stored)), Size: len(b)})
		stored = append(stored, b...)
	}
	img := make([]byte, 8*bs)
	var ranges []string
	err := writeChunks(t.Context(), bytes.NewReader(stored), m, layerWriteTarget{w: &sliceWriterAt{dst: img}, size: 8 * bs}, 1, nil,
		func(start, end int64, _ error) { ranges = append(ranges, fmt.Sprintf("%d-%d", start, end)) })
	if err != nil || len(ranges) != 1 || ranges[0] != "1024-2560" {
		t.Errorf("damaged ranges %q, want 1024-2560, err = %v", ranges, err)
	}
	for i, want := range []byte{1, 0, 0, 2, 0, 3, 0, 0} {
		if img[i*bs] != want {
			t.Errorf("block %d holds %d, want %d", i, img[i*bs], want)
		}
	}
}

func TestRebuildDamagedTibxSegment(t *testing.T) {
	t.Parallel()
	const fixture = "tibx-ext-groups-disk.tibx"
	vol := copyFixture(t, fixture)
	arch := openArchive(t, vol)
	ds := openDiskSlice(t, arch, SnapshotOptions{}).(*diskSlice)
	layout, err := ds.image.planLayout(0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := layout.layers[len(layout.layers)-1].src.(*tibxStream)
	idx, err := s.store.lookupSegment(s.runs[0].segID)
	if err != nil {
		t.Fatal(err)
	}
	flipFileByte(t, vol, int64(idx.globalOffset)+tibxPageHdrSize+tibxSegHeaderSize+5)
	rebuildDamaged(t, fixture, vol, RebuildOptions{Jobs: 2})
}

// Rebuild restores some structures from data elsewhere in the image, so damage
// can affect bytes outside its own range.
func TestRebuildDamagedMetadata(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		fixture   string
		mapNum    int
		pos, flip byte
		want      string
	}{
		{"windows-gpt-disk.tib", 0, 0, 0xff, "disk: the secondary GPT"},
		{"ext-groups-disk.tib", 3, 0, 0xff, "cannot restore inode bitmaps of partition 3: "},
		// The FAT count becomes 130.
		{"fat16-partition-no-compression.tib", 0, 60, 0x80, "cannot check FAT copies of partition 1: "},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			t.Parallel()
			vol := damageFirstChunk(t, tc.fixture, tc.mapNum, func(c []byte) { c[tc.pos] ^= tc.flip })
			_, _, warns := rebuildDamaged(t, tc.fixture, vol, RebuildOptions{})
			if len(warns) != 2 || !strings.HasPrefix(warns[1], tc.want) {
				t.Errorf("warnings %q, want a damaged range and %q", warns, tc.want)
			}
		})
	}
}

func TestRebuildUnreadableInodeBitmap(t *testing.T) {
	t.Parallel()
	var warns []string
	ds := openDiskSlice(t, openArchive(t, filepath.Join(fixturesDir(t), "ext-groups-disk.tib")), SnapshotOptions{
		Warn: func(s string) { warns = append(warns, s) },
	}).(*diskSlice)
	ds.image.(*sectorDiskImage).maps[3].tags[tagInodeBits] = []byte{0, 0, 0, 0, 1}
	sum, err := ds.Rebuild(t.Context(), RebuildOptions{Output: filepath.Join(t.TempDir(), "out.img")})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Problems != 1 || len(warns) != 1 || !strings.Contains(warns[0], "cannot restore inode bitmaps") {
		t.Errorf("Problems = %d, warnings %q", sum.Problems, warns)
	}
}

// damagedLayer reports damage in bytes [start, end).
type damagedLayer struct {
	bytesLayer
	start, end int64
}

func (l damagedLayer) writeTo(ctx context.Context, dst layerWriteTarget, jobs int, p *rebuildProgress, damaged damageFunc) error {
	damaged(l.start, l.end, errors.New("damaged"))
	return l.bytesLayer.writeTo(ctx, dst, jobs, p, damaged)
}

func extLayer(partition int, offset int64, src diskLayerSource) diskLayer {
	return diskLayer{
		desc:   DiskDescriptor{Kind: "partition", Partition: partition},
		offset: offset, size: int64(len(buildExtVolume())), src: src,
		inodeBitmap: func() ([]byte, error) { return []byte{1, 2, 3}, nil },
	}
}

func rebuildLayers(t *testing.T, layers ...diskLayer) (img []byte, warns []string) {
	t.Helper()
	last := layers[len(layers)-1]
	wantGPT := layers[0].desc.Kind == "disk"
	out := filepath.Join(t.TempDir(), "out.img")
	sum, err := rebuildDiskLayout(t.Context(), diskLayout{size: last.offset + last.size, sectorSize: 512, layers: layers, wantGPT: wantGPT},
		RebuildOptions{Output: out}, func(s string) { warns = append(warns, s) })
	if err != nil {
		t.Fatal(err)
	}
	if sum.Problems != len(warns) {
		t.Errorf("Problems = %d, warnings %q", sum.Problems, warns)
	}
	img, err = os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return img, warns
}

// Without a disk layer, the first of several layers is a partition.
func TestRebuildSkipsDamagedDestinations(t *testing.T) {
	t.Parallel()
	vol := buildExtVolume()
	size := int64(len(vol))
	img, warns := rebuildLayers(t, extLayer(1, 0, damagedLayer{bytesLayer(vol), 0, 4096}), extLayer(2, size, bytesLayer(vol)))
	if !bytes.Equal(img[:size], vol) {
		t.Error("wrote a bitmap at an offset from damaged metadata")
	}
	if len(warns) != 3 || !strings.HasPrefix(warns[1], "cannot check FAT copies of partition 1: ") ||
		!strings.HasPrefix(warns[2], "cannot restore inode bitmaps of partition 1: ") {
		t.Errorf("warnings %q", warns)
	}
}

func TestRebuildInvalidGPT(t *testing.T) {
	t.Parallel()
	disk := make([]byte, 64*512)
	copy(disk[512:], "EFI PART")
	for _, src := range []diskLayerSource{bytesLayer(disk), damagedLayer{bytesLayer(disk), 0, 4096}} {
		_, warns := rebuildLayers(t, diskLayer{desc: DiskDescriptor{Kind: "disk", FSType: "NTFS"}, size: int64(len(disk)), src: src})
		if all := strings.Join(warns, "\n"); strings.Count(all, "secondary GPT") != 1 || !strings.Contains(all, "cannot reconstruct") {
			t.Errorf("warnings %q", warns)
		}
	}
}

// Partition repairs don't depend on the disk map.
func TestRebuildDamagedDiskKeepsPartitionRepairs(t *testing.T) {
	t.Parallel()
	vol := buildExtVolume()
	disk := make([]byte, 1024+len(vol))
	img, _ := rebuildLayers(t,
		diskLayer{desc: DiskDescriptor{Kind: "disk"}, size: int64(len(disk)), src: damagedLayer{bytesLayer(disk), 0, int64(len(disk))}},
		extLayer(1, 1024, bytesLayer(vol)))
	if first, second := img[1024+5*1024], img[1024+6*1024]; first != 1 || second != 3 {
		t.Errorf("inode bitmaps start with %d and %d, want 1 and 3", first, second)
	}
}

func TestRebuildFATMirrorWithDamage(t *testing.T) {
	t.Parallel()
	const fat2 = testFATStart + testFATSize
	vol := buildFAT32Volume()
	partition := func(start, end int64) diskLayer {
		return diskLayer{desc: DiskDescriptor{Kind: "partition", Partition: 1}, offset: 512, size: testVolSize, src: damagedLayer{vol[:fat2], start, end}}
	}
	disk := make([]byte, 512+testVolSize)
	disk[450], disk[510], disk[511] = 0x0c, 0x55, 0xaa // MBR
	diskLayer := diskLayer{desc: DiskDescriptor{Kind: "disk"}, size: int64(len(disk)), src: bytesLayer(disk)}
	elsewhere := partition(testVolSize-512, testVolSize)

	img, warns := rebuildLayers(t, diskLayer, elsewhere)
	if !bytes.Equal(img[512+fat2:][:testFATSize], vol[testFATStart:fat2]) {
		t.Errorf("damage elsewhere prevented the copy, warnings %q", warns)
	}
	img, warns = rebuildLayers(t, diskLayer, partition(testFATStart+512, testFATStart+1024))
	if !isAllZero(img[512+fat2:][:testFATSize]) || !strings.HasPrefix(warns[1], "cannot restore FAT copy at offset ") {
		t.Errorf("copied a damaged FAT, warnings %q", warns)
	}
	// A FAT copy must not replace nonzero bytes from the disk layer.
	disk[512+fat2+600] = 7
	if img, _ = rebuildLayers(t, diskLayer, elsewhere); !bytes.Equal(img[512+fat2:][:testFATSize], disk[512+fat2:][:testFATSize]) {
		t.Error("overwrote data from the disk layer")
	}
}
