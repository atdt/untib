package tib

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestDiskBoundsAndErrors(t *testing.T) {
	fix := fixturesDir(t)

	// File-level archive rejected by OpenDisk.
	farch, err := Open(filepath.Join(fix, "files.tib"))
	if err != nil {
		t.Fatal(err)
	}
	defer farch.Close()
	if _, err := farch.(DiskArchive).OpenDisk(DiskOptions{}); err == nil || !strings.Contains(err.Error(), "not a disk image") {
		t.Fatalf("OpenDisk on file-level archive err = %v", err)
	}

	arch, err := Open(filepath.Join(fix, "windows-gpt-disk.tib"))
	if err != nil {
		t.Fatal(err)
	}
	defer arch.Close()
	disk, err := arch.(DiskArchive).OpenDisk(DiskOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := disk.ReadAt(make([]byte, 4), -1); err == nil {
		t.Fatal("expected error for negative offset")
	}
	if n, err := disk.ReadAt(nil, 0); n != 0 || err != nil {
		t.Fatalf("empty ReadAt = (%d, %v), want (0, nil)", n, err)
	}
	if n, err := disk.ReadAt(make([]byte, 4), disk.Size()); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt at size = (%d, %v), want (0, io.EOF)", n, err)
	}
	if n, err := disk.ReadAt(make([]byte, 4), disk.Size()+10); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt past size = (%d, %v), want (0, io.EOF)", n, err)
	}

	// Read straddling EOF fills the tail (including reconstructed backup GPT) and returns io.EOF.
	tail := make([]byte, 1024)
	n, err := disk.ReadAt(tail, disk.Size()-512)
	if n != 512 || !errors.Is(err, io.EOF) {
		t.Fatalf("straddling EOF ReadAt = (%d, %v), want (512, io.EOF)", n, err)
	}
	if !bytes.HasPrefix(tail[:8], []byte("EFI PART")) {
		t.Fatalf("expected reconstructed secondary GPT header at last sector, got %x", tail[:8])
	}
}

func TestOverlappingWideChunksAndZeroOverwrite(t *testing.T) {
	const bs = 512
	nonzero := bytes.Repeat([]byte{0xAA}, bs)
	zero := make([]byte, bs)

	t.Run("overlapping wide chunks", func(t *testing.T) {
		b3Old := bytes.Repeat([]byte{0x22}, bs)
		b3New := bytes.Repeat([]byte{0x33}, bs)
		b4New := bytes.Repeat([]byte{0x44}, bs)

		// Chunk 0 covers blocks [0..4): sets 0, 2, 3 (leaving 1 a hole).
		// Chunk 1 overlaps at [2..6): explicitly zeroes 2, overwrites 3, adds 4.
		c0 := buildPartitionChunk(t, 4, map[int][]byte{0: nonzero, 2: nonzero, 3: b3Old}, true)
		c1 := buildPartitionChunk(t, 4, map[int][]byte{0: zero, 1: b3New, 2: b4New}, true)

		var stream []byte
		off0 := int64(len(stream))
		stream = append(stream, c0...)
		off1 := int64(len(stream))
		stream = append(stream, c1...)

		var hdrTags []byte
		hdrTags = append(hdrTags, encodeUintTag(tagSectorSize, bs)...)
		hdrTags = append(hdrTags, encodeUintTag(tagClusterSectors, 1)...)
		hdrTags = append(hdrTags, encodeUintTag(tagWidePerChunkA, 4)...)
		hdrTags = append(hdrTags, encodeUintTag(tagEntries, 2)...)
		hdrTags = append(hdrTags, encodeTag(tagUncompressed, nil)...)

		mapOff := int64(len(stream))
		stream = append(stream, buildChunkMapRecord(t, hdrTags, []synthMapEntry{
			{offset: off0, size: uint32(len(c0)), key: 0},
			{offset: off1, size: uint32(len(c1)), key: 2},
		}, 20, false, true)...)
		mapEnd := int64(len(stream))

		r := bytes.NewReader(stream)
		size := int64(6 * bs)
		slices := []sectorSlice{{
			maps: []SliceMap{{
				DiskDescriptor: DiskDescriptor{Kind: "partition", Partition: 1, Size: size, HasSize: true},
				MapOffset:      mapOff,
				MapEnd:         mapEnd,
			}},
		}}

		out := filepath.Join(t.TempDir(), "wide.img")
		if _, err := rebuildDiskImage(context.Background(), r, slices, nil, RebuildOptions{Output: out, Jobs: 2}); err != nil {
			t.Fatalf("rebuildDiskImage: %v", err)
		}
		rebuilt, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		disk, err := openDisk(r, slices, DiskOptions{})
		if err != nil {
			t.Fatalf("openDisk: %v", err)
		}
		served := make([]byte, size)
		if n, err := disk.ReadAt(served, 0); err != nil || n != len(served) {
			t.Fatalf("ReadAt = (%d, %v)", n, err)
		}

		for name, got := range map[string][]byte{"rebuild": rebuilt, "serve": served} {
			if !bytes.Equal(got[0:bs], nonzero) ||
				!isAllZero(got[bs:2*bs]) ||
				!isAllZero(got[2*bs:3*bs]) ||
				!bytes.Equal(got[3*bs:4*bs], b3New) ||
				!bytes.Equal(got[4*bs:5*bs], b4New) ||
				!isAllZero(got[5*bs:6*bs]) {
				t.Errorf("%s: overlapping wide chunk contents mismatch", name)
			}
		}
	})

	t.Run("indexed duplicate block", func(t *testing.T) {
		c0 := buildIndexedChunk(t, []struct {
			idx  uint32
			data []byte
		}{{idx: 0, data: nonzero}, {idx: 1, data: nonzero}}, true)
		c1 := buildIndexedChunk(t, []struct {
			idx  uint32
			data []byte
		}{{idx: 1, data: zero}}, true)

		var stream []byte
		off0 := int64(len(stream))
		stream = append(stream, c0...)
		off1 := int64(len(stream))
		stream = append(stream, c1...)

		var hdrTags []byte
		hdrTags = append(hdrTags, encodeUintTag(tagSectorSize, bs)...)
		hdrTags = append(hdrTags, encodeUintTag(tagPerChunk, 4)...)
		hdrTags = append(hdrTags, encodeUintTag(tagEntries, 2)...)
		hdrTags = append(hdrTags, encodeTag(tagUncompressed, nil)...)

		mapOff := int64(len(stream))
		stream = append(stream, buildChunkMapRecord(t, hdrTags, []synthMapEntry{
			{offset: off0, size: uint32(len(c0)), key: 0},
			{offset: off1, size: uint32(len(c1)), key: 1},
		}, 16, true, true)...)
		mapEnd := int64(len(stream))

		r := bytes.NewReader(stream)
		size := int64(2 * bs)
		slices := []sectorSlice{{
			maps: []SliceMap{{
				DiskDescriptor: DiskDescriptor{Kind: "disk", SectorSize: bs, HasSectorSize: true, Size: size, HasSize: true},
				MapOffset:      mapOff,
				MapEnd:         mapEnd,
			}},
		}}

		out := filepath.Join(t.TempDir(), "indexed.img")
		if _, err := rebuildDiskImage(context.Background(), r, slices, nil, RebuildOptions{Output: out, Jobs: 2}); err != nil {
			t.Fatalf("rebuildDiskImage: %v", err)
		}
		rebuilt, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		disk, err := openDisk(r, slices, DiskOptions{})
		if err != nil {
			t.Fatalf("openDisk: %v", err)
		}
		served := make([]byte, size)
		if n, err := disk.ReadAt(served, 0); err != nil || n != len(served) {
			t.Fatalf("ReadAt = (%d, %v)", n, err)
		}

		for name, got := range map[string][]byte{"rebuild": rebuilt, "serve": served} {
			if !bytes.Equal(got[0:bs], nonzero) || !isAllZero(got[bs:2*bs]) {
				t.Errorf("%s: explicit zero block did not overwrite stale data at block 1", name)
			}
		}
	})

	t.Run("partition layer overwrites base disk layer", func(t *testing.T) {
		// Base disk writes sector 0 (outside partitions) and sector 2 (inside partition 1).
		diskChunk := buildIndexedChunk(t, []struct {
			idx  uint32
			data []byte
		}{{idx: 0, data: nonzero}, {idx: 2, data: nonzero}}, true)
		// Partition 1 at sectors [2..4) explicitly zeroes sector 2.
		p1Chunk := buildPartitionChunk(t, 2, map[int][]byte{0: zero, 1: nonzero}, true)
		// Partition 2 at sectors [4..6) is untouched by the base disk and has an all-zero block
		// that should remain sparse on rebuild.
		p2Chunk := buildPartitionChunk(t, 2, map[int][]byte{0: zero, 1: nonzero}, true)

		var stream []byte
		diskOff := int64(len(stream))
		stream = append(stream, diskChunk...)
		p1Off := int64(len(stream))
		stream = append(stream, p1Chunk...)
		p2Off := int64(len(stream))
		stream = append(stream, p2Chunk...)

		var diskHdr []byte
		diskHdr = append(diskHdr, encodeUintTag(tagSectorSize, bs)...)
		diskHdr = append(diskHdr, encodeUintTag(tagPerChunk, 4)...)
		diskHdr = append(diskHdr, encodeUintTag(tagEntries, 1)...)
		diskHdr = append(diskHdr, encodeTag(tagUncompressed, nil)...)
		diskMapOff := int64(len(stream))
		stream = append(stream, buildChunkMapRecord(t, diskHdr, []synthMapEntry{
			{offset: diskOff, size: uint32(len(diskChunk)), key: 0},
		}, 16, true, true)...)
		diskMapEnd := int64(len(stream))

		var partHdr []byte
		partHdr = append(partHdr, encodeUintTag(tagSectorSize, bs)...)
		partHdr = append(partHdr, encodeUintTag(tagClusterSectors, 1)...)
		partHdr = append(partHdr, encodeUintTag(tagPerChunk, 2)...)
		partHdr = append(partHdr, encodeUintTag(tagEntries, 1)...)
		partHdr = append(partHdr, encodeTag(tagUncompressed, nil)...)
		p1MapOff := int64(len(stream))
		stream = append(stream, buildChunkMapRecord(t, partHdr, []synthMapEntry{
			{offset: p1Off, size: uint32(len(p1Chunk))},
		}, 12, false, true)...)
		p1MapEnd := int64(len(stream))
		p2MapOff := int64(len(stream))
		stream = append(stream, buildChunkMapRecord(t, partHdr, []synthMapEntry{
			{offset: p2Off, size: uint32(len(p2Chunk))},
		}, 12, false, true)...)
		p2MapEnd := int64(len(stream))

		r := bytes.NewReader(stream)
		diskSize := int64(6 * bs)
		slices := []sectorSlice{{
			maps: []SliceMap{
				{
					DiskDescriptor: DiskDescriptor{Kind: "disk", SectorSize: bs, HasSectorSize: true, Size: diskSize, HasSize: true},
					MapOffset:      diskMapOff,
					MapEnd:         diskMapEnd,
				},
				{
					DiskDescriptor: DiskDescriptor{Kind: "partition", Partition: 1, FirstSector: 2, HasFirstSector: true, Size: 2 * bs, HasSize: true},
					MapOffset:      p1MapOff,
					MapEnd:         p1MapEnd,
				},
				{
					DiskDescriptor: DiskDescriptor{Kind: "partition", Partition: 2, FirstSector: 4, HasFirstSector: true, Size: 2 * bs, HasSize: true},
					MapOffset:      p2MapOff,
					MapEnd:         p2MapEnd,
				},
			},
		}}

		out := filepath.Join(t.TempDir(), "layered.img")
		sum, err := rebuildDiskImage(context.Background(), r, slices, nil, RebuildOptions{Output: out, Jobs: 2})
		if err != nil {
			t.Fatalf("rebuildDiskImage: %v", err)
		}
		rebuilt, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		disk, err := openDisk(r, slices, DiskOptions{})
		if err != nil {
			t.Fatalf("openDisk: %v", err)
		}
		served := make([]byte, diskSize)
		if n, err := disk.ReadAt(served, 0); err != nil || n != len(served) {
			t.Fatalf("ReadAt = (%d, %v)", n, err)
		}

		for name, got := range map[string][]byte{"rebuild": rebuilt, "serve": served} {
			if !bytes.Equal(got[0:bs], nonzero) ||
				!isAllZero(got[bs:2*bs]) ||
				!isAllZero(got[2*bs:3*bs]) ||
				!bytes.Equal(got[3*bs:4*bs], nonzero) ||
				!isAllZero(got[4*bs:5*bs]) ||
				!bytes.Equal(got[5*bs:6*bs], nonzero) {
				t.Errorf("%s: layered disk image contents mismatch", name)
			}
		}
		// Base disk wrote 2 blocks (sectors 0 and 2), partition 1 wrote 2 blocks
		// (sectors 2 and 3, skipZero disabled), partition 2 wrote 1 block (sector 5,
		// sector 4 stayed sparse).
		if wantWritten := int64(5 * bs); sum.Written != wantWritten {
			t.Errorf("sum.Written = %d, want %d", sum.Written, wantWritten)
		}
	})
}

func TestDiskConcurrentReads(t *testing.T) {
	t.Parallel()
	volPath := filepath.Join(fixturesDir(t), "whole-disk-aes256-password-tibpass.tib")
	arch, err := Open(volPath)
	if err != nil {
		t.Fatal(err)
	}
	defer arch.Close()
	da := arch.(DiskArchive)
	pw := StaticPassword("tibpass")

	imgPath := filepath.Join(t.TempDir(), "ref.img")
	if _, err := da.Rebuild(context.Background(), RebuildOptions{Output: imgPath, Password: pw}); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	disk, err := da.OpenDisk(DiskOptions{Password: pw})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for id := range 8 {
		wg.Go(func() {
			rng := rand.New(rand.NewPCG(uint64(id+1), 99))
			buf := make([]byte, 32<<10)
			for range 25 {
				off := rng.Int64N(disk.Size() - int64(len(buf)))
				n, err := disk.ReadAt(buf, off)
				if err != nil || n != len(buf) {
					t.Errorf("goroutine %d ReadAt(0x%x): n=%d err=%v", id, off, n, err)
					return
				}
				if !bytes.Equal(buf, want[off:off+int64(len(buf))]) {
					t.Errorf("goroutine %d ReadAt(0x%x): data mismatch", id, off)
					return
				}
			}
		})
	}
	wg.Wait()
}
