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

func TestDiskParityWithRebuild(t *testing.T) {
	fix := fixturesDir(t)

	cases := []struct {
		name      string
		file      string
		pw        string
		slice     int
		partition int
	}{
		{"win-gpt-disk", "windows-gpt-disk.tib", "", 0, 0},
		{"win-gpt-diff-s2", "windows-gpt-disk-differential.tib", "", 2, 0},
		{"win-gpt-p1", "windows-gpt-disk.tib", "", 0, 1},
		{"win-gpt-p2", "windows-gpt-disk.tib", "", 0, 2},
		{"4468-whole-disk", "whole-disk.tib", "", 0, 0},
		{"4468-split", "whole-disk-split-64kb-volume1.tib", "", 0, 0},
		{"4468-inc-s1", "whole-disk-incremental.tib", "", 1, 0},
		{"4468-inc-s2", "whole-disk-incremental.tib", "", 2, 0},
		{"4468-aes256", "whole-disk-aes256-password-tibpass.tib", "tibpass", 0, 0},
		{"win-gpt-aes256-inc", "windows-gpt-disk-aes256-pbkdf2-password-tibpass-incremental.tib", "tibpass", 2, 0},
		{"win-whole-disk", "windows-whole-disk.tib", "", 0, 0},
		{"win-whole-disk-inc-s2", "windows-whole-disk-incremental.tib", "", 2, 0},
		{"win-whole-disk-aes256", "windows-whole-disk-aes256-password-tibpass.tib", "tibpass", 0, 0},
		{"win-wide-map", "windows-whole-disk-wide-map.tib", "", 0, 0},
		{"win-sector-by-sector", "windows-whole-disk-sector-by-sector.tib", "", 0, 0},
		{"win-nonstop-disk-image", filepath.Join("windows-nonstop-disk", "image.data"), "", 0, 0},
		{"fat16-uncompressed", "fat16-partition-no-compression.tib", "", 0, 0},
		{"fat16-pw-only", "fat16-partition-password-tibpass.tib", "", 0, 0},
		{"ntfs-partition", "ntfs-partition.tib", "", 0, 0},
		{"win-ntfs-disk", "windows-ntfs-partition.tib", "", 0, 0},
		{"win-ntfs-p1", "windows-ntfs-partition.tib", "", 0, 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			volPath := filepath.Join(fix, tc.file)
			var pwFn PasswordFunc
			if tc.pw != "" {
				pwFn = StaticPassword(tc.pw)
			}

			arch, err := Open(volPath)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer arch.Close()
			da := arch.(DiskArchive)

			imgPath := filepath.Join(t.TempDir(), "ref.img")
			sum, err := da.Rebuild(context.Background(), RebuildOptions{
				Output:    imgPath,
				Slice:     tc.slice,
				Partition: tc.partition,
				Jobs:      2,
				Password:  pwFn,
			})
			if err != nil {
				t.Fatalf("Rebuild: %v", err)
			}
			want, err := os.ReadFile(imgPath)
			if err != nil {
				t.Fatal(err)
			}

			disk, err := da.OpenDisk(DiskOptions{
				Slice:     tc.slice,
				Partition: tc.partition,
				Password:  pwFn,
			})
			if err != nil {
				t.Fatalf("OpenDisk: %v", err)
			}
			if disk.Size() != sum.Size {
				t.Fatalf("disk.Size() = %d, want %d", disk.Size(), sum.Size)
			}

			// Full-disk read using an unaligned stride so every chunk and partition
			// boundary is crossed mid-read.
			const stride = 65537
			got := make([]byte, len(want))
			for off := 0; off < len(got); off += stride {
				end := min(off+stride, len(got))
				n, err := disk.ReadAt(got[off:end], int64(off))
				if err != nil || n != end-off {
					t.Fatalf("ReadAt(%d, %d) = %d, %v", off, end-off, n, err)
				}
			}
			if !bytes.Equal(got, want) {
				for i := range want {
					if got[i] != want[i] {
						t.Fatalf("first mismatch at byte 0x%x: got 0x%02x, want 0x%02x", i, got[i], want[i])
					}
				}
			}

			// Deterministic random unaligned reads (1 B up to 512 KiB).
			rng := rand.New(rand.NewPCG(1, 2))
			for range 40 {
				off := rng.Int64N(disk.Size())
				length := int(rng.Int64N(min(disk.Size()-off, 512<<10)) + 1)
				buf := make([]byte, length)
				n, err := disk.ReadAt(buf, off)
				if err != nil || n != length {
					t.Fatalf("random ReadAt(0x%x, %d) = %d, %v", off, length, n, err)
				}
				if !bytes.Equal(buf, want[off:off+int64(length)]) {
					t.Fatalf("random ReadAt(0x%x, %d) data mismatch", off, length)
				}
			}
		})
	}
}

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

func TestDiskOverlappingWideChunksLastWins(t *testing.T) {
	const bs = 512
	b0Old := bytes.Repeat([]byte{0x11}, bs)
	b2Old := bytes.Repeat([]byte{0x22}, bs)
	b2New := bytes.Repeat([]byte{0x33}, bs)
	b3New := bytes.Repeat([]byte{0x44}, bs)

	// Chunk 0 covers blocks [0..4): sets block 0 and block 2.
	// Chunk 1 overlaps starting at block 2 [2..6): overrides block 2 and sets block 3.
	c0 := buildPartitionChunk(t, 4, map[int][]byte{0: b0Old, 2: b2Old}, true)
	c1 := buildPartitionChunk(t, 4, map[int][]byte{0: b2New, 1: b3New}, true)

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

	cm, err := loadChunkMap(bytes.NewReader(stream), mapOff, mapEnd)
	if err != nil {
		t.Fatal(err)
	}
	d := &Disk{
		r: bytes.NewReader(stream),
		layout: diskLayout{
			size:       6 * bs,
			sectorSize: bs,
			layers:     []diskLayer{{offset: 0, size: 6 * bs, m: cm}},
		},
		indexed: make([][]blockRun, 1),
	}

	got := make([]byte, 4*bs)
	if n, err := d.ReadAt(got, 0); err != nil || n != len(got) {
		t.Fatalf("ReadAt = (%d, %v)", n, err)
	}
	if !bytes.Equal(got[0:bs], b0Old) ||
		!isAllZero(got[bs:2*bs]) ||
		!bytes.Equal(got[2*bs:3*bs], b2New) ||
		!bytes.Equal(got[3*bs:4*bs], b3New) {
		t.Fatal("overlapping wide chunks did not match last-chunk-wins order")
	}
}

func TestDiskConcurrentReads(t *testing.T) {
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
