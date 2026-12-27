package tib

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"context"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestInflateZlibAndSectorLimits(t *testing.T) {
	// Zlib bomb for entry table: claims nEntries=1 (width=12 -> 12 bytes), but inflates to 4096 bytes.
	var hdrTags []byte
	hdrTags = append(hdrTags, encodeUintTag(tagSectorSize, 512)...)
	hdrTags = append(hdrTags, encodeUintTag(tagClusterSectors, 1)...)
	hdrTags = append(hdrTags, encodeUintTag(tagPerChunk, 4)...)
	hdrTags = append(hdrTags, encodeUintTag(tagEntries, 1)...)
	bombTable := zlibCompress(t, make([]byte, 4096))
	rawMap := append([]byte{byte(len(hdrTags))}, hdrTags...)
	rawMap = append(rawMap, bombTable...)

	if _, err := loadChunkMap(bytes.NewReader(rawMap), 0, int64(len(rawMap))); !errors.Is(err, errDecompressedLimit) {
		t.Fatalf("entry table overflow: got %v, want errDecompressedLimit", err)
	}

	// Non-indexed chunk bomb: bitmap marks 1 block present (512 bytes), zlib expands to 4096 bytes.
	chunk := append([]byte{0x01}, zlibCompress(t, make([]byte, 4096))...)
	cm := &ChunkMap{BlockSize: 512, PerChunk: 4, Indexed: false}
	if _, err := decodeChunk(bytes.NewReader(chunk), Chunk{Block: 0, Offset: 0, Size: len(chunk)}, cm, new(decodeBuffers), nil); !errors.Is(err, errDecompressedLimit) {
		t.Fatalf("partition chunk overflow: got %v, want errDecompressedLimit", err)
	}

	// Indexed chunk bomb: perChunk=2, blockSize=512 (max 2*(4+512)=1032 bytes), zlib expands to 4096 bytes.
	idxChunk := zlibCompress(t, make([]byte, 4096))
	cmIdx := &ChunkMap{BlockSize: 512, PerChunk: 2, Indexed: true}
	if _, err := decodeChunk(bytes.NewReader(idxChunk), Chunk{Block: 0, Offset: 0, Size: len(idxChunk)}, cmIdx, new(decodeBuffers), nil); !errors.Is(err, errDecompressedLimit) {
		t.Fatalf("indexed chunk overflow: got %v, want errDecompressedLimit", err)
	}

	// Huge tagEntries rejected before allocating.
	var hugeTags []byte
	hugeTags = append(hugeTags, encodeUintTag(tagSectorSize, 512)...)
	hugeTags = append(hugeTags, encodeUintTag(tagClusterSectors, 1)...)
	hugeTags = append(hugeTags, encodeUintTag(tagPerChunk, 4)...)
	hugeTags = append(hugeTags, encodeUintTag(tagEntries, 1<<50)...)
	hugeMap := append([]byte{byte(len(hugeTags))}, hugeTags...)
	if _, err := loadChunkMap(bytes.NewReader(hugeMap), 0, int64(len(hugeMap))); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("huge tagEntries: got %v", err)
	}

	// Huge perChunk * blockSize rejected.
	var geomTags []byte
	geomTags = append(geomTags, encodeUintTag(tagSectorSize, 1<<20)...)
	geomTags = append(geomTags, encodeUintTag(tagClusterSectors, 1)...)
	geomTags = append(geomTags, encodeUintTag(tagPerChunk, 1<<20)...)
	geomTags = append(geomTags, encodeUintTag(tagEntries, 1)...)
	geomMap := append([]byte{byte(len(geomTags))}, geomTags...)
	if _, err := loadChunkMap(bytes.NewReader(geomMap), 0, int64(len(geomMap))); err == nil || !strings.Contains(err.Error(), "invalid geometry") {
		t.Fatalf("huge geometry: got %v", err)
	}
}

func TestWinStreamLimits(t *testing.T) {
	rec := packWinRecord(t, recBlob, bytes.Repeat([]byte("X"), 4096))
	sr := bytes.NewReader(rec)

	if _, err := readWinRecord(sr, 0, 1024); !errors.Is(err, errDecompressedLimit) {
		t.Fatalf("readWinRecord limit: got %v, want errDecompressedLimit", err)
	}
	if _, _, err := readWinBlob(sr, 0, winBlob{recordOffset: 0}, 64); err == nil || !strings.Contains(err.Error(), "overruns the stream") {
		t.Fatalf("blob overrun: got %v", err)
	}
}

func TestAtomicFileIsolationAndConcurrency(t *testing.T) {
	dir := t.TempDir()

	// 1. Preexisting unrelated files (including older .untib-partial names and
	// symlinks) are never deleted or modified by extractor or createAtomicFile.
	dest := filepath.Join(dir, "ext")
	x, err := newExtractor(ExtractOptions{Dest: dest}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer x.close()

	subDir := filepath.Join(dest, "C", "sub")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	unrelated := filepath.Join(subDir, "note.txt.untib-partial")
	if err := os.WriteFile(unrelated, []byte("keep-unrelated"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideTarget := filepath.Join(dir, "outside.txt")
	if err := os.WriteFile(outsideTarget, []byte("keep-outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	symNeighbor := filepath.Join(subDir, "sym.txt.untib-partial")
	if err := os.Symlink(outsideTarget, symNeighbor); err != nil {
		t.Fatal(err)
	}

	comps := []string{"C:", "sub", "note.txt"}
	af, err := x.createFile(comps)
	if err != nil {
		t.Fatalf("createFile: %v", err)
	}
	if _, err := af.file.Write([]byte("fresh")); err != nil {
		t.Fatal(err)
	}
	if err := x.commit(af, displayPath(comps), time.Time{}); err != nil {
		t.Fatalf("commit: %v", err)
	}
	af.close()

	got, err := os.ReadFile(filepath.Join(subDir, "note.txt"))
	if err != nil || string(got) != "fresh" {
		t.Fatalf("extracted content = %q, err = %v", got, err)
	}
	if data, err := os.ReadFile(unrelated); err != nil || string(data) != "keep-unrelated" {
		t.Fatalf("unrelated file was modified or deleted: %q, err = %v", data, err)
	}
	if _, err := os.Lstat(symNeighbor); err != nil {
		t.Fatalf("neighbor symlink was removed: %v", err)
	}
	if data, err := os.ReadFile(outsideTarget); err != nil || string(data) != "keep-outside" {
		t.Fatalf("outside symlink target was modified: %q, err = %v", data, err)
	}

	outImg := filepath.Join(dir, "disk.img")
	unrelatedImg := outImg + ".untib-partial"
	if err := os.WriteFile(unrelatedImg, []byte("keep-img-sibling"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 2. Interruption (close without commit) removes only our temp file and allows retry.
	aborted, err := createAtomicFile(outImg)
	if err != nil {
		t.Fatalf("createAtomicFile (aborted): %v", err)
	}
	aborted.file.Write([]byte("incomplete"))
	if err := aborted.close(); err != nil {
		t.Fatalf("close aborted: %v", err)
	}
	assertNotExist(t, outImg)
	assertNoTempFiles(t, dir)

	retry, err := createAtomicFile(outImg)
	if err != nil {
		t.Fatalf("createAtomicFile (retry): %v", err)
	}
	retry.file.Write([]byte("rebuilt"))
	if err := retry.commit(); err != nil {
		t.Fatalf("commit retry: %v", err)
	}
	retry.close()
	if data, err := os.ReadFile(outImg); err != nil || string(data) != "rebuilt" {
		t.Fatalf("rebuilt content = %q, err = %v", data, err)
	}
	if data, err := os.ReadFile(unrelatedImg); err != nil || string(data) != "keep-img-sibling" {
		t.Fatalf("unrelated rebuild sibling was modified or deleted: %q, err = %v", data, err)
	}
	assertNoTempFiles(t, dir)

	// 3. Concurrent writers targeting the same path: exactly one wins, all
	// others get os.ErrExist, content is intact, and no temp files remain.
	raceDir := filepath.Join(dir, "race")
	raceTarget := filepath.Join(raceDir, "contested.bin")
	if err := os.MkdirAll(raceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const workers = 16
	start := make(chan struct{})
	var wins atomic.Int32
	var wg sync.WaitGroup
	for id := range workers {
		wg.Go(func() {
			<-start
			w, err := createAtomicFile(raceTarget)
			if err != nil {
				t.Errorf("worker %d createAtomicFile: %v", id, err)
				return
			}
			defer w.close()
			payload := bytes.Repeat([]byte(fmt.Sprintf("worker-%02d\n", id)), 256)
			if _, err := w.file.Write(payload); err != nil {
				t.Errorf("worker %d write: %v", id, err)
				return
			}
			err = w.commit()
			if err == nil {
				wins.Add(1)
			} else if !errors.Is(err, os.ErrExist) {
				t.Errorf("worker %d unexpected commit err: %v", id, err)
			}
		})
	}
	close(start)
	wg.Wait()

	if wins.Load() != 1 {
		t.Fatalf("concurrent commit winners = %d, want 1", wins.Load())
	}
	gotRace, err := os.ReadFile(raceTarget)
	if err != nil {
		t.Fatalf("read contested file: %v", err)
	}
	matched := false
	for id := range workers {
		want := bytes.Repeat([]byte(fmt.Sprintf("worker-%02d\n", id)), 256)
		if bytes.Equal(gotRace, want) {
			matched = true
			break
		}
	}
	if !matched {
		t.Fatalf("contested file content was corrupted (%d bytes)", len(gotRace))
	}
	assertNoTempFiles(t, raceDir)
}

func TestRawMapStreamOffsets(t *testing.T) {
	const sectorSize = 512
	const sectors = 4
	blk0 := bytes.Repeat([]byte{0x11}, sectorSize)
	blk2 := bytes.Repeat([]byte{0x22}, sectorSize)

	chunk := buildPartitionChunk(t, 4, map[int][]byte{0: blk0, 2: blk2}, false)
	var stream []byte
	chunkOff := int64(len(stream))
	stream = append(stream, chunk...)

	var hdrTags []byte
	hdrTags = append(hdrTags, encodeUintTag(tagSectorSize, sectorSize)...)
	hdrTags = append(hdrTags, encodeUintTag(tagClusterSectors, 1)...)
	hdrTags = append(hdrTags, encodeUintTag(tagPerChunk, 4)...)
	hdrTags = append(hdrTags, encodeUintTag(tagEntries, 1)...)

	mapOff := int64(len(stream))
	stream = append(stream, buildChunkMapRecord(t, hdrTags, []synthMapEntry{
		{offset: chunkOff, size: uint32(len(chunk))},
	}, 12, false, false)...)
	mapEnd := int64(len(stream))

	// Test both raw (no volume trailer) 0xA2B9 (0x20 header) and 0x4468 (0x0c header).
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"raw-windows", wrapSingleWinVolume(stream, true)},
		{"raw-4468", wrapSingle4468Volume(stream, true)},
		{"trailer-windows", wrapSingleWinVolume(stream, false)},
		{"trailer-4468", wrapSingle4468Volume(stream, false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			volPath := filepath.Join(t.TempDir(), tc.name+".tib")
			if err := os.WriteFile(volPath, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			cm, err := InspectRawMap(volPath, MapRange{Offset: mapOff, End: mapEnd}, nil)
			if err != nil {
				t.Fatalf("InspectRawMap: %v", err)
			}
			if len(cm.Chunks) != 1 || cm.Chunks[0].Offset != chunkOff {
				t.Fatalf("unexpected chunk map: %+v", cm.Chunks)
			}

			outPath := filepath.Join(t.TempDir(), "out.img")
			sz := int64(sectors * sectorSize)
			sum, err := RebuildRawDisk(context.Background(), volPath, MapRange{Offset: mapOff, End: mapEnd}, nil, nil, RebuildOptions{
				Output: outPath,
				Size:   &sz,
			})
			if err != nil {
				t.Fatalf("RebuildRawDisk: %v", err)
			}
			if sum.Size != sz {
				t.Fatalf("size = %d, want %d", sum.Size, sz)
			}
			img, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(img[0:512], blk0) ||
				!isAllZero(img[512:1024]) ||
				!bytes.Equal(img[1024:1536], blk2) ||
				!isAllZero(img[1536:2048]) {
				t.Fatalf("rebuilt image blocks mismatch")
			}
		})
	}
}

func TestReadTagsBit15AndLongLengths(t *testing.T) {
	longVal := bytes.Repeat([]byte{0xAB}, 300)
	var raw []byte
	raw = append(raw, encodeTag(0x8001, []byte{0x42})...)
	raw = append(raw, encodeTag(0x0022, longVal)...)

	tags, err := readTags(raw)
	if err != nil {
		t.Fatalf("readTags: %v", err)
	}
	if !bytes.Equal(tags[0x8001], []byte{0x42}) {
		t.Fatalf("bit-15 tag value = %x", tags[0x8001])
	}
	if !bytes.Equal(tags[0x0022], longVal) {
		t.Fatalf("long tag length = %d, want 300", len(tags[0x0022]))
	}
}

func TestWideAndIndexed64AndSectorOffset(t *testing.T) {
	const sectorSize = 512

	// 1. 20-byte wide partition map (tagWidePerChunkA) with sector offset tag 5 = 1 (512B padding).
	blk0 := bytes.Repeat([]byte{0xAA}, sectorSize) // padded away by tagSectorOffset=1
	blk1 := bytes.Repeat([]byte{0xBB}, sectorSize) // lands at byte 0
	blk5 := bytes.Repeat([]byte{0xCC}, sectorSize) // lands at byte 4*512

	c0 := buildPartitionChunk(t, 4, map[int][]byte{0: blk0, 1: blk1}, true)
	c1 := buildPartitionChunk(t, 4, map[int][]byte{1: blk5}, true)

	var stream []byte
	off0 := int64(len(stream))
	stream = append(stream, c0...)
	off1 := int64(len(stream))
	stream = append(stream, c1...)

	var hdrTags []byte
	hdrTags = append(hdrTags, encodeUintTag(tagSectorSize, sectorSize)...)
	hdrTags = append(hdrTags, encodeUintTag(tagClusterSectors, 1)...)
	hdrTags = append(hdrTags, encodeUintTag(tagWidePerChunkA, 4)...)
	hdrTags = append(hdrTags, encodeUintTag(tagSectorOffset, 1)...)
	hdrTags = append(hdrTags, encodeUintTag(tagEntries, 2)...)
	hdrTags = append(hdrTags, encodeTag(tagUncompressed, nil)...)

	mapOff := int64(len(stream))
	stream = append(stream, buildChunkMapRecord(t, hdrTags, []synthMapEntry{
		{offset: off0, size: uint32(len(c0)), key: 0},
		{offset: off1, size: uint32(len(c1)), key: 4},
	}, 20, false, true)...)
	mapEnd := int64(len(stream))

	cm, err := loadChunkMap(bytes.NewReader(stream), mapOff, mapEnd)
	if err != nil {
		t.Fatalf("loadChunkMap wide: %v", err)
	}
	if cm.ByteOffset != sectorSize || !cm.Uncompressed || cm.Indexed {
		t.Fatalf("unexpected wide ChunkMap: %+v", cm)
	}
	var gotBlocks = make(map[uint64][]byte)
	for _, c := range cm.Chunks {
		_, err := decodeChunk(bytes.NewReader(stream), c, cm, new(decodeBuffers), func(absBlock uint64, data []byte) error {
			for off := 0; off < len(data); off += cm.BlockSize {
				gotBlocks[absBlock+uint64(off/cm.BlockSize)] = bytes.Clone(data[off : off+cm.BlockSize])
			}
			return nil
		})
		if err != nil {
			t.Fatalf("decodeChunk wide: %v", err)
		}
	}
	if !bytes.Equal(gotBlocks[1], blk1) || !bytes.Equal(gotBlocks[5], blk5) {
		t.Fatalf("wide chunk blocks mismatch")
	}

	// 2. 20-byte indexed64 disk chunk map with high 64-bit block key (> 0xFFFFFFFF).
	highKey := uint64(0x1_0000_0005)
	idxBlk := bytes.Repeat([]byte{0xDD}, sectorSize)
	ic := buildIndexedChunk(t, []struct {
		idx  uint32
		data []byte
	}{{idx: 5, data: idxBlk}}, false)

	var istream []byte
	ioff := int64(len(istream))
	istream = append(istream, ic...)

	var ihdr []byte
	ihdr = append(ihdr, encodeUintTag(tagSectorSize, sectorSize)...)
	ihdr = append(ihdr, encodeUintTag(tagPerChunk, 8)...)
	ihdr = append(ihdr, encodeUintTag(tagEntries, 1)...)
	ihdr = append(ihdr, encodeTag(tagIndexed64, nil)...)

	imapOff := int64(len(istream))
	istream = append(istream, buildChunkMapRecord(t, ihdr, []synthMapEntry{
		{offset: ioff, size: uint32(len(ic)), key: highKey},
	}, 20, true, false)...)
	imapEnd := int64(len(istream))

	icm, err := loadChunkMap(bytes.NewReader(istream), imapOff, imapEnd)
	if err != nil {
		t.Fatalf("loadChunkMap indexed64: %v", err)
	}
	if !icm.Indexed || len(icm.Chunks) != 1 || icm.Chunks[0].Block != highKey {
		t.Fatalf("unexpected indexed64 map: %+v", icm.Chunks)
	}
	var emittedBlock uint64
	if _, err := decodeChunk(bytes.NewReader(istream), icm.Chunks[0], icm, new(decodeBuffers), func(absBlock uint64, data []byte) error {
		emittedBlock = absBlock
		return nil
	}); err != nil {
		t.Fatalf("decodeChunk indexed64: %v", err)
	}
	if emittedBlock != highKey {
		t.Fatalf("emitted block = 0x%x, want 0x%x", emittedBlock, highKey)
	}
}

func TestChunkMapValidationErrors(t *testing.T) {
	// Invalid ranges
	if _, err := loadChunkMap(bytes.NewReader(nil), -1, 10); err == nil {
		t.Fatal("expected error for negative start")
	}
	if _, err := loadChunkMap(bytes.NewReader(nil), 10, 10); err == nil {
		t.Fatal("expected error for empty range")
	}
	// Missing required tags
	mMissing := []byte{0}
	if _, err := loadChunkMap(bytes.NewReader(mMissing), 0, 1); err == nil || !strings.Contains(err.Error(), "missing required tags") {
		t.Fatalf("missing tags: got %v", err)
	}
	// Bad Adler-32 on uncompressed entry table
	var hdrTags []byte
	hdrTags = append(hdrTags, encodeUintTag(tagSectorSize, 512)...)
	hdrTags = append(hdrTags, encodeUintTag(tagClusterSectors, 1)...)
	hdrTags = append(hdrTags, encodeUintTag(tagPerChunk, 4)...)
	hdrTags = append(hdrTags, encodeUintTag(tagEntries, 1)...)
	hdrTags = append(hdrTags, encodeTag(tagUncompressed, nil)...)
	badMap := buildChunkMapRecord(t, hdrTags, []synthMapEntry{{offset: 0, size: 10}}, 12, false, true)
	badMap[len(badMap)-1] ^= 0xFF
	if _, err := loadChunkMap(bytes.NewReader(badMap), 0, int64(len(badMap))); err == nil || !strings.Contains(err.Error(), "Adler-32") {
		t.Fatalf("bad Adler-32: got %v", err)
	}

	// Non-increasing key in indexed map
	table := encodeTransposedTable([]synthMapEntry{
		{offset: 0, size: 10, key: 5},
		{offset: 10, size: 10, key: 3},
	}, 16, true)
	if _, err := decodeEntries(table, 2, 16, 4, true); err == nil || !strings.Contains(err.Error(), "non-increasing") {
		t.Fatalf("non-increasing key: got %v", err)
	}

	// Size 0 in indexed map
	tableZero := encodeTransposedTable([]synthMapEntry{{offset: 0, size: 0, key: 0}}, 16, true)
	if _, err := decodeEntries(tableZero, 1, 16, 4, true); err == nil || !strings.Contains(err.Error(), "size 0") {
		t.Fatalf("zero size in indexed map: got %v", err)
	}

	// Negative delta offset
	tableNeg := encodeTransposedTable([]synthMapEntry{{offset: -10, size: 10, key: 0}}, 12, false)
	if _, err := decodeEntries(tableNeg, 1, 12, 4, false); err == nil || !strings.Contains(err.Error(), "negative offset") {
		t.Fatalf("negative offset: got %v", err)
	}
}

func TestSectorLayoutAndSelectionErrors(t *testing.T) {
	// Multiple disks rejected
	_, _, err := selectRebuildMaps([]SliceMap{{DiskDescriptor: DiskDescriptor{Kind: "disk"}}, {DiskDescriptor: DiskDescriptor{Kind: "disk"}}}, 0)
	if err == nil || !strings.Contains(err.Error(), "multiple disks") {
		t.Fatalf("multiple disks: got %v", err)
	}
	// Multiple partitions without disk requires -partition
	_, _, err = selectRebuildMaps([]SliceMap{{DiskDescriptor: DiskDescriptor{Kind: "partition", Partition: 1}}, {DiskDescriptor: DiskDescriptor{Kind: "partition", Partition: 2}}}, 0)
	if err == nil || !strings.Contains(err.Error(), "-partition") {
		t.Fatalf("multiple partitions: got %v", err)
	}
	// Out-of-range partition
	_, _, err = selectRebuildMaps([]SliceMap{{DiskDescriptor: DiskDescriptor{Kind: "partition", Partition: 1}}}, 2)
	if err == nil || !strings.Contains(err.Error(), "no partition 2") {
		t.Fatalf("out-of-range partition: got %v", err)
	}

	// Overlapping partitions rejected
	_, err = computePartitionLayout([]SliceMap{
		{DiskDescriptor: DiskDescriptor{Kind: "partition", Partition: 1, HasFirstSector: true, FirstSector: 1, HasSize: true, Size: 2048}},
		{DiskDescriptor: DiskDescriptor{Kind: "partition", Partition: 2, HasFirstSector: true, FirstSector: 2, HasSize: true, Size: 1024}},
	}, 512, 16384)
	if err == nil || !strings.Contains(err.Error(), "overlapping") {
		t.Fatalf("overlapping partitions: got %v", err)
	}

	// Partition extending beyond disk rejected
	_, err = computePartitionLayout([]SliceMap{
		{DiskDescriptor: DiskDescriptor{Kind: "partition", Partition: 1, HasFirstSector: true, FirstSector: 10, HasSize: true, Size: 4096}},
	}, 512, 4096)
	if err == nil || !strings.Contains(err.Error(), "beyond the disk") {
		t.Fatalf("partition beyond disk: got %v", err)
	}

	// Chunk beyond image size names partition number
	cm := &ChunkMap{BlockSize: 512, PerChunk: 1, Chunks: []Chunk{{Block: 10}}}
	if err := checkChunks(cm, 4096, 2); err == nil || !strings.Contains(err.Error(), "partition 2") {
		t.Fatalf("chunk beyond image: got %v", err)
	}
}

func TestGPTGuardrails(t *testing.T) {
	const sectorSize = 512
	const totalSectors = 100
	const diskSize = totalSectors * sectorSize

	// Last sector already has data -> restoreBackupGPT must not overwrite it.
	f, err := os.CreateTemp(t.TempDir(), "gpt-guard-*.img")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(diskSize); err != nil {
		t.Fatal(err)
	}
	hdr := make([]byte, sectorSize)
	copy(hdr[0:8], "EFI PART")
	f.WriteAt(hdr, sectorSize)
	f.WriteAt([]byte("KEEP"), (totalSectors-1)*sectorSize)

	var warns []string
	if err := restoreBackupGPT(f, sectorSize, diskSize, func(m string) { warns = append(warns, m) }); err != nil {
		t.Fatal(err)
	}
	if len(warns) != 0 {
		t.Fatalf("unexpected warnings when last sector is non-zero: %v", warns)
	}
	var tail [4]byte
	if err := readFullAt(f, tail[:], (totalSectors-1)*sectorSize); err != nil {
		t.Fatal(err)
	}
	if string(tail[:]) != "KEEP" {
		t.Fatalf("last sector was clobbered: %q", tail[:])
	}
}

func discardWinEntry(winEntry) error { return nil }

func TestWinParsersAndCorruptionErrors(t *testing.T) {
	// Config trailing bytes rejected.
	cfg := append(buildWinConfigV52(nil), 0x99)
	if _, err := parseWinConfig(cfg); err == nil {
		t.Fatal("expected error for trailing bytes in config")
	}

	// Tree listing malformed input rejected.
	if err := parseWinTreeListingStream(bytes.NewReader([]byte{1, 0, 0, 0}), winVersion{3, 0}, discardWinEntry); err == nil {
		t.Fatal("expected error for truncated tree listing")
	}

	// Later block maps merge into existing streams (overriding offset and size).
	type bmEntry = struct {
		streamOff uint64
		recOff    uint64
		digest    [16]byte
	}
	streams := make(map[string]winStream)
	bm1 := buildWinBlockMap("", 10, []bmEntry{{streamOff: 0, recOff: 100}, {streamOff: 5, recOff: 200}})
	bm2 := buildWinBlockMap("", 20, []bmEntry{{streamOff: 5, recOff: 300}, {streamOff: 10, recOff: 400}})
	if err := parseBlockMapStream(bytes.NewReader(bm1), streams); err != nil {
		t.Fatalf("parseBlockMapStream(bm1): %v", err)
	}
	if err := parseBlockMapStream(bytes.NewReader(bm2), streams); err != nil {
		t.Fatalf("parseBlockMapStream(bm2): %v", err)
	}
	if streams[""].size != 20 || streams[""].blobs[0].recordOffset != 100 || streams[""].blobs[5].recordOffset != 300 || streams[""].blobs[10].recordOffset != 400 {
		t.Fatalf("merged block map mismatch: %+v", streams[""])
	}

	// Bad volume header checksum detected by Verify.
	dir := t.TempDir()
	volPath := buildSyntheticWinFileArchive(t, dir, "corrupt.tib", []synthWinFile{
		{path: "C:/a.txt", name: "a.txt", data: []byte("hello")},
	})
	raw, err := os.ReadFile(volPath)
	if err != nil {
		t.Fatal(err)
	}
	raw[0x18] ^= 0xFF // corrupt header Adler-32
	if err := os.WriteFile(volPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Note: reversing header in volume trailer must still match raw header for discoverWindows,
	// so also update the reversed checksum byte in the volume trailer.
	trailerHdrStart := len(raw) - 0x20
	raw[trailerHdrStart+(0x20-1-0x18)] ^= 0xFF
	if err := os.WriteFile(volPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	arch := openArchive(t, volPath)
	if _, err := arch.Verify(context.Background(), VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("expected header checksum error, got %v", err)
	}
}

func TestSequentialDiscoveryAndChecksumErrors(t *testing.T) {
	// Mismatched archive key across numbered volumes.
	dir := t.TempDir()
	v1 := filepath.Join(dir, "bak1.tib")
	v2 := filepath.Join(dir, "bak2.tib")
	if err := os.WriteFile(v1, append(build4468Header(0x11111111, 1), packSeqPath(t, `C:\`, seqKindDir, 0)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v2, build4468Header(0x22222222, 2), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(v1); err == nil || !strings.Contains(err.Error(), "archive key") {
		t.Fatalf("expected archive key mismatch, got %v", err)
	}

	// Bad field checksum (neither CRC-32 nor Adler-32) rejected with diagnostic.
	dir2 := t.TempDir()
	badVol := filepath.Join(dir2, "bad1.tib")
	comp := rawDeflate(t, []byte("payload"))
	wantCRC := crc32.ChecksumIEEE([]byte("payload"))
	wantAdler := adler32.Checksum([]byte("payload"))
	badSum := wantCRC ^ wantAdler ^ 0xDEADBEEF
	field := append([]byte{seqTagPath}, comp...)
	field = binary.LittleEndian.AppendUint32(field, badSum)
	if err := os.WriteFile(badVol, append(build4468Header(0x11111111, 1), field...), 0o600); err != nil {
		t.Fatal(err)
	}
	arch := openArchive(t, badVol)
	wantDiag := fmt.Sprintf("stored=%08x crc32=%08x adler32=%08x", badSum, wantCRC, wantAdler)
	if _, err := arch.Verify(context.Background(), VerifyOptions{Snapshot: 1}); err == nil || !strings.Contains(err.Error(), wantDiag) {
		t.Fatalf("expected bad checksum diagnostic %q, got %v", wantDiag, err)
	}
}

type recordingWriterAt struct {
	buf    []byte
	writes [][2]int64 // (offset, length)
}

func (w *recordingWriterAt) WriteAt(p []byte, off int64) (int, error) {
	copy(w.buf[off:], p)
	w.writes = append(w.writes, [2]int64{off, int64(len(p))})
	return len(p), nil
}

func TestWriteChunksCoalescing(t *testing.T) {
	const bs = 512
	b0 := bytes.Repeat([]byte{0x11}, bs)
	b1 := bytes.Repeat([]byte{0x22}, bs)
	b2 := make([]byte, bs) // all-zero: must split the run and stay sparse
	b3 := bytes.Repeat([]byte{0x33}, bs)
	// b4 absent in bitmap: must split the run
	b5 := bytes.Repeat([]byte{0x44}, bs)
	b6 := bytes.Repeat([]byte{0x55}, bs)

	chunk := buildPartitionChunk(t, 8, map[int][]byte{
		0: b0, 1: b1, 2: b2, 3: b3, 5: b5, 6: b6,
	}, false)
	cm := &ChunkMap{
		BlockSize: bs,
		PerChunk:  8,
		Chunks:    []Chunk{{Block: 0, Offset: 0, Size: len(chunk)}},
	}

	// Clip at 6.5 blocks to exercise tail clipping on a coalesced run.
	size := int64(6*bs + bs/2)
	rec := &recordingWriterAt{buf: make([]byte, size)}
	if err := writeChunks(context.Background(), bytes.NewReader(chunk), cm, layerWriteTarget{w: rec, outOffset: 0, size: size, skipZero: true}, 1, nil, func(_, _ int64, err error) { t.Error(err) }); err != nil {
		t.Fatalf("writeChunks: %v", err)
	}

	wantWrites := [][2]int64{
		{0, 2 * bs},         // b0 + b1 coalesced
		{3 * bs, bs},        // b3 alone (b2 zero, b4 absent)
		{5 * bs, bs + bs/2}, // b5 + clipped b6 coalesced
	}
	if !slices.Equal(rec.writes, wantWrites) {
		t.Fatalf("writes = %v, want %v", rec.writes, wantWrites)
	}
	if !bytes.Equal(rec.buf[0:bs], b0) ||
		!bytes.Equal(rec.buf[bs:2*bs], b1) ||
		!isAllZero(rec.buf[2*bs:3*bs]) ||
		!bytes.Equal(rec.buf[3*bs:4*bs], b3) ||
		!isAllZero(rec.buf[4*bs:5*bs]) ||
		!bytes.Equal(rec.buf[5*bs:6*bs], b5) ||
		!bytes.Equal(rec.buf[6*bs:], b6[:bs/2]) {
		t.Fatalf("reconstructed buffer contents mismatch")
	}
}

func TestExtractSkipsExistingWithoutReadingBlobs(t *testing.T) {
	dir := t.TempDir()
	// Build a Windows archive whose blob has a bad MD5 digest; if Extract
	// attempts to read the blob for an already-existing file, it will fail.
	var stream []byte
	blobOff := uint64(len(stream))
	stream = append(stream, packWinRecord(t, recBlob, []byte("archive-data"))...)
	stream = append(stream, packWinRecord(t, recBlobSuffix, nil)...)
	metaOff := int64(len(stream))
	stream = append(stream, packWinRecord(t, recFirstMeta, []byte{0})...)
	attr1 := make([]byte, 4)
	binary.LittleEndian.PutUint32(attr1, 0x20)
	stream = append(stream, packWinRecord(t, attrFileAttributes, attr1)...)
	bm := buildWinBlockMap("", 12, []struct {
		streamOff uint64
		recOff    uint64
		digest    [16]byte
	}{{streamOff: 0, recOff: blobOff, digest: [16]byte{0xFF}}}) // deliberately wrong MD5
	stream = append(stream, packWinRecord(t, recBlockMap, bm)...)
	stream = append(stream, packWinRecord(t, recDataEnd, nil)...)

	metaStart := uint64(len(stream))
	stream = append(stream, packWinRecord(t, recConfig, buildWinConfigV52(nil))...)
	stream = append(stream, packWinRecord(t, recListing, buildWinListingV4([]winEntry{{
		path: "C:/keep.txt", name: "keep.txt", size: 12, metaOffset: metaOff, state: 1,
	}}))...)
	stream = append(stream, packWinRecord(t, recEnd, nil)...)
	stream = binary.LittleEndian.AppendUint64(stream, metaStart)
	stream = append(stream, trailerFile[:]...)

	volPath := filepath.Join(dir, "badblob.tib")
	if err := os.WriteFile(volPath, wrapSingleWinVolume(stream, false), 0o600); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(dir, "out")
	if err := os.MkdirAll(filepath.Join(dest, "C"), 0o700); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(dest, "C", "keep.txt")
	if err := os.WriteFile(existing, []byte("already-here"), 0o600); err != nil {
		t.Fatal(err)
	}

	arch := openArchive(t, volPath)
	sum, err := openSlice(t, arch, SnapshotOptions{}).Extract(context.Background(), ExtractOptions{Dest: dest})
	if err != nil {
		t.Fatalf("Extract should have skipped existing file before reading blob: %v", err)
	}
	if sum.Extracted != 0 || sum.Existing != 1 || sum.Skipped != 0 {
		t.Fatalf("summary = %+v, want extracted=0 existing=1 skipped=0", sum)
	}
	got, _ := os.ReadFile(existing)
	if string(got) != "already-here" {
		t.Fatalf("existing file modified: %q", got)
	}
}

func TestParseSliceDirectoryPartitions(t *testing.T) {
	// Partition numbers are assigned 1-based per slice.
	var dir []byte
	dir = append(dir, buildSliceDirRecord(encodeUintTag(tagSliceTime, 1700000000))...)
	partTags := func(off uint64) []byte {
		var b []byte
		b = append(b, encodeUintTag(tagOffset, off)...)
		b = append(b, encodeUintTag(tagLength, 0x40)...)
		b = append(b, encodeUintTag(tagSectorSize, 512)...)
		b = append(b, encodeUintTag(tagSectors, 1024)...)
		return b
	}
	dir = append(dir, buildSliceDirRecord(partTags(0x100))...)
	dir = append(dir, buildSliceDirRecord(partTags(0x200))...)

	got, err := parseSliceDirectory(dir)
	if err != nil {
		t.Fatalf("parseSliceDirectory: %v", err)
	}
	if len(got) != 1 || len(got[0].maps) != 2 {
		t.Fatalf("unexpected slices: %+v", got)
	}
	if got[0].maps[0].Partition != 1 || got[0].maps[1].Partition != 2 {
		t.Fatalf("partition numbers = [%d, %d], want [1, 2]", got[0].maps[0].Partition, got[0].maps[1].Partition)
	}
}

func TestDiskGeometryOverflow(t *testing.T) {
	// 1. parseSliceDirectory rejects map offset+length overflow, image size
	// (sectorSize*sectors) overflow, and disk sectorSize > MaxInt64.
	mkDir := func(tags ...[]byte) []byte {
		var body []byte
		for _, tag := range tags {
			body = append(body, tag...)
		}
		return buildSliceDirRecord(body)
	}
	if _, err := parseSliceDirectory(mkDir(
		encodeUintTag(tagOffset, math.MaxInt64),
		encodeUintTag(tagLength, 16),
	)); err == nil || !strings.Contains(err.Error(), "overflows") {
		t.Fatalf("map range overflow: got %v", err)
	}
	if _, err := parseSliceDirectory(mkDir(
		encodeUintTag(tagOffset, 0x100),
		encodeUintTag(tagLength, 0x40),
		encodeUintTag(tagSectorSize, 512),
		encodeUintTag(tagSectors, 1<<55), // 512 * (1<<55) wraps uint64 to 0
	)); err == nil || !strings.Contains(err.Error(), "overflows") {
		t.Fatalf("sectorSize*sectors uint64 wrap: got %v", err)
	}
	if _, err := parseSliceDirectory(mkDir(
		encodeUintTag(tagOffset, 0x100),
		encodeUintTag(tagLength, 0x40),
		encodeUintTag(tagSectorSize, 512),
		encodeUintTag(tagSectors, 1<<54), // 512 * (1<<54) == 1<<63 > MaxInt64
	)); err == nil || !strings.Contains(err.Error(), "overflows") {
		t.Fatalf("sectorSize*sectors int64 overflow: got %v", err)
	}
	if _, err := parseSliceDirectory(mkDir(
		encodeUintTag(tagOffset, 0x100),
		encodeUintTag(tagLength, 0x40),
		encodeTag(tagDisk, nil),
		encodeUintTag(tagSectorSize, uint64(math.MaxInt64)+1),
	)); err == nil || !strings.Contains(err.Error(), "overflows") {
		t.Fatalf("disk sectorSize overflow: got %v", err)
	}

	// 2. usedSize returns false on cluster-byte or total-byte overflow.
	u16Bytes := func(v uint64) []byte {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], v)
		return b[:]
	}
	if _, ok, err := usedSize(map[uint16][]byte{
		tagClusters:       u16Bytes(10),
		tagFreeClusters:   u16Bytes(0),
		tagClusterSectors: u16Bytes(1 << 55),
	}, 512, true); ok || err != nil {
		t.Fatalf("usedSize should return false when sectorSize*spc overflows (ok=%v err=%v)", ok, err)
	}
	if _, ok, err := usedSize(map[uint16][]byte{
		tagClusters:       u16Bytes(1 << 54),
		tagFreeClusters:   u16Bytes(0),
		tagClusterSectors: u16Bytes(1),
	}, 512, true); ok || err != nil {
		t.Fatalf("usedSize should return false when (total-free)*clusterBytes overflows (ok=%v err=%v)", ok, err)
	}

	// 3. ChunkMap.NominalEnd returns false for indexed maps and on block or byte overflow.
	cmIndexed := &ChunkMap{BlockSize: 512, PerChunk: 4, Indexed: true, Chunks: []Chunk{{Block: 0}}}
	if _, ok := cmIndexed.NominalEnd(); ok {
		t.Fatal("NominalEnd should return false for indexed maps")
	}
	cmAddOv := &ChunkMap{BlockSize: 512, PerChunk: 4, Chunks: []Chunk{{Block: math.MaxUint64 - 1}}}
	if _, ok := cmAddOv.NominalEnd(); ok {
		t.Fatal("NominalEnd should return false when last+PerChunk overflows uint64")
	}
	cmMulOv := &ChunkMap{BlockSize: 512, PerChunk: 1, Chunks: []Chunk{{Block: 1 << 54}}}
	if _, ok := cmMulOv.NominalEnd(); ok {
		t.Fatal("NominalEnd should return false when span overflows int64")
	}

	// 4. computePartitionLayout rejects FirstSector*sectorSize and start+Size overflow.
	if _, err := computePartitionLayout([]SliceMap{
		{DiskDescriptor: DiskDescriptor{Kind: "partition", Partition: 1, HasFirstSector: true, FirstSector: 1 << 55, HasSize: true, Size: 512}},
	}, 512, 1<<20); err == nil || !strings.Contains(err.Error(), "beyond the disk") {
		t.Fatalf("FirstSector*sectorSize wrap: got %v", err)
	}
	if _, err := computePartitionLayout([]SliceMap{
		{DiskDescriptor: DiskDescriptor{Kind: "partition", Partition: 1, HasFirstSector: true, FirstSector: (math.MaxInt64 / 512), HasSize: true, Size: 1024}},
	}, 512, math.MaxInt64); err == nil || !strings.Contains(err.Error(), "beyond the disk") {
		t.Fatalf("start+Size int64 overflow: got %v", err)
	}

	// 5. checkChunks rejects last*BlockSize overflow (wraps to 0 without checked mul).
	cmWrap := &ChunkMap{BlockSize: 512, PerChunk: 1, Chunks: []Chunk{{Block: 1 << 55}}}
	if err := checkChunks(cmWrap, 4096, 1); err == nil || !strings.Contains(err.Error(), "lies beyond") {
		t.Fatalf("checkChunks wrap: got %v", err)
	}

	// 6. decodeEntries rejects end=off+size overflow and uint64 key wrap.
	tblOffOv := encodeTransposedTable([]synthMapEntry{
		{offset: math.MaxInt64 - 4, size: 10, key: 0},
	}, 12, false)
	if _, err := decodeEntries(tblOffOv, 1, 12, 4, false); err == nil || !strings.Contains(err.Error(), "overflow") {
		t.Fatalf("decodeEntries end overflow: got %v", err)
	}
	tblIdxWrap := encodeTransposedTable([]synthMapEntry{
		{offset: 0, size: 10, key: math.MaxUint64},
		{offset: 10, size: 10, key: 0},
	}, 20, true)
	if _, err := decodeEntries(tblIdxWrap, 2, 20, 4, true); err == nil || !strings.Contains(err.Error(), "non-increasing") {
		t.Fatalf("decodeEntries MaxUint64 key wrap: got %v", err)
	}

	// 7. backupGPT rejects a primary header whose (Backup+1)*sectorSize wraps to diskSize.
	const sectorSize = 512
	const totalSectors = 100
	const diskSize = totalSectors * sectorSize
	img := make([]byte, diskSize)
	h := gptHeader{
		Signature: [8]byte{'E', 'F', 'I', ' ', 'P', 'A', 'R', 'T'},
		Revision:  0x00010000,
		Length:    92,
		Current:   1,
		Backup:    (1 << 55) + totalSectors - 1, // (Backup+1)*512 wraps mod 2^64 to diskSize
		First:     34,
		Last:      66,
		Table:     2,
		Count:     128,
		Stride:    128,
	}
	_, _ = binary.Encode(img[sectorSize:sectorSize+92], binary.LittleEndian, h)
	binary.LittleEndian.PutUint32(img[sectorSize+16:sectorSize+20], crc32.ChecksumIEEE(img[sectorSize:sectorSize+92]))
	var warns []string
	_, patch, err := backupGPT(bytes.NewReader(img), sectorSize, diskSize, func(m string) { warns = append(warns, m) })
	if err != nil {
		t.Fatalf("backupGPT wrap err: %v", err)
	}
	if len(patch) != 0 || len(warns) != 1 {
		t.Fatalf("backupGPT wrap: patch=%d warns=%v, want empty patch and 1 warning", len(patch), warns)
	}
}

func TestMixedTrailerSliceDiskCapabilities(t *testing.T) {
	const sectorSize = 512
	blk0 := bytes.Repeat([]byte{0x5A}, sectorSize)
	chunk := buildPartitionChunk(t, 4, map[int][]byte{0: blk0}, false)

	var mapHdr []byte
	mapHdr = append(mapHdr, encodeUintTag(tagSectorSize, sectorSize)...)
	mapHdr = append(mapHdr, encodeUintTag(tagClusterSectors, 1)...)
	mapHdr = append(mapHdr, encodeUintTag(tagPerChunk, 4)...)
	mapHdr = append(mapHdr, encodeUintTag(tagEntries, 1)...)

	buildDiskSlice := func(base uint64) []byte {
		var s []byte
		chunkOff := int64(base)
		s = append(s, chunk...)
		mapOff := base + uint64(len(s))
		s = append(s, buildChunkMapRecord(t, mapHdr, []synthMapEntry{{offset: chunkOff, size: uint32(len(chunk))}}, 12, false, false)...)
		mapLen := base + uint64(len(s)) - mapOff

		var partTags []byte
		partTags = append(partTags, encodeUintTag(tagOffset, mapOff)...)
		partTags = append(partTags, encodeUintTag(tagLength, mapLen)...)
		partTags = append(partTags, encodeUintTag(tagSectorSize, sectorSize)...)
		partTags = append(partTags, encodeUintTag(tagSectors, 4)...)
		dir := buildSliceDirRecord(encodeUintTag(tagSliceTime, 1700000000))
		dir = append(dir, buildSliceDirRecord(partTags)...)
		dirOff := base + uint64(len(s))
		s = append(s, dir...)

		var trailerTags []byte
		trailerTags = append(trailerTags, encodeUintTag(tagOffset, dirOff)...)
		trailerTags = append(trailerTags, encodeUintTag(tagLength, uint64(len(dir)))...)
		return append(s, buildSectorTrailer(trailerTags)...)
	}
	buildFileSlice := func(base uint64) []byte {
		var s []byte
		s = append(s, packWinRecord(t, recConfig, buildWinConfigV52([]ConfigAttr{{Key: "k", Value: "v"}}))...)
		s = append(s, packWinRecord(t, recListing, buildWinListingV4(nil))...)
		s = append(s, packWinRecord(t, recEnd, nil)...)
		s = binary.LittleEndian.AppendUint64(s, base)
		return append(s, 0x2C, 0x8A, 0xE1, 0x94)
	}
	writeTwoSlice := func(s1, s2 []byte) Archive {
		ak := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
		vk1 := [4]byte{1, 0, 0, 1}
		vk2 := [4]byte{2, 0, 0, 2}
		h1 := buildWinHeader(ak, vk1, 1)
		f1 := buildWinTrailer(h1, []trailerEntry{{vk1, uint64(len(s1))}})
		h2 := buildWinHeader(ak, vk2, 2)
		f2 := buildWinTrailer(h2, []trailerEntry{{vk1, uint64(len(s1))}, {vk2, uint64(len(s2))}})
		dir := t.TempDir()
		v1 := filepath.Join(dir, "mixed_full_b1_s1_v1.tib")
		v2 := filepath.Join(dir, "mixed_inc_b1_s2_v1.tib")
		if err := os.WriteFile(v1, append(append(bytes.Clone(h1), s1...), f1...), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(v2, append(append(bytes.Clone(h2), s2...), f2...), 0o600); err != nil {
			t.Fatal(err)
		}
		return openArchive(t, v2)
	}

	// Slice 1 is a disk image and slice 2 is file-level: only slice 1 implements DiskSnapshot.
	s1 := buildDiskSlice(0)
	s2 := buildFileSlice(uint64(len(s1)))
	arch := writeTwoSlice(s1, s2)

	sl1, err := arch.OpenSnapshot(t.Context(), SnapshotOptions{Number: 1})
	if err != nil {
		t.Fatalf("OpenSnapshot(1): %v", err)
	}
	if sl1.Number() != 1 {
		t.Fatalf("sl1.Number() = %d, want 1", sl1.Number())
	}
	ds1, ok := sl1.(DiskSnapshot)
	if !ok {
		t.Fatalf("slice 1 (%T) does not implement DiskSnapshot", sl1)
	}

	d, err := ds1.OpenDisk(DiskOptions{})
	if err != nil {
		t.Fatalf("sl1.OpenDisk: %v", err)
	}
	gotBlk := make([]byte, sectorSize)
	if _, err := d.ReadAt(gotBlk, 0); err != nil || !bytes.Equal(gotBlk, blk0) {
		t.Fatalf("sl1.OpenDisk ReadAt = err:%v match:%v", err, bytes.Equal(gotBlk, blk0))
	}

	outImg := filepath.Join(t.TempDir(), "slice1.img")
	sum, err := ds1.Rebuild(t.Context(), RebuildOptions{Output: outImg})
	if err != nil {
		t.Fatalf("sl1.Rebuild: %v", err)
	}
	if sum.Size != 4*sectorSize {
		t.Fatalf("Rebuild size = %d, want %d", sum.Size, 4*sectorSize)
	}
	img, err := os.ReadFile(outImg)
	if err != nil || !bytes.Equal(img[:sectorSize], blk0) {
		t.Fatalf("rebuilt slice 1 block 0 mismatch (err=%v)", err)
	}

	slDef, err := arch.OpenSnapshot(t.Context(), SnapshotOptions{})
	if err != nil {
		t.Fatalf("OpenSnapshot(0): %v", err)
	}
	if slDef.Number() != 2 {
		t.Fatalf("slDef.Number() = %d, want 2", slDef.Number())
	}
	if _, ok := slDef.(DiskSnapshot); ok {
		t.Fatal("default file-level slice should not implement DiskSnapshot")
	}
	sl2, err := arch.OpenSnapshot(t.Context(), SnapshotOptions{Number: 2})
	if err != nil {
		t.Fatalf("OpenSnapshot(2): %v", err)
	}
	if sl2.Number() != 2 {
		t.Fatalf("sl2.Number() = %d, want 2", sl2.Number())
	}
	if _, ok := sl2.(DiskSnapshot); ok {
		t.Fatal("slice 2 (file-level) should not implement DiskSnapshot")
	}
	for _, err := range sl2.List(t.Context(), ListOptions{}) {
		if err != nil {
			t.Fatalf("sl2.List: %v", err)
		}
	}

	// Slice 1 remains usable after opening slice 2.
	clear(gotBlk)
	if _, err := d.ReadAt(gotBlk, 0); err != nil || !bytes.Equal(gotBlk, blk0) {
		t.Fatalf("sl1 ReadAt after opening slice 2 = err:%v match:%v", err, bytes.Equal(gotBlk, blk0))
	}
	dAgain, err := ds1.OpenDisk(DiskOptions{})
	if err != nil {
		t.Fatalf("sl1.OpenDisk after opening slice 2: %v", err)
	}
	clear(gotBlk)
	if _, err := dAgain.ReadAt(gotBlk, 0); err != nil || !bytes.Equal(gotBlk, blk0) {
		t.Fatalf("sl1.OpenDisk again ReadAt = err:%v match:%v", err, bytes.Equal(gotBlk, blk0))
	}

	// Reverse order: file slice 1 followed by disk slice 2 keeps original number 2
	// even though the disk slice is the only sector slice loaded.
	rev1 := buildFileSlice(0)
	rev2 := buildDiskSlice(uint64(len(rev1)))
	revArch := writeTwoSlice(rev1, rev2)
	revDiskSl, err := revArch.OpenSnapshot(t.Context(), SnapshotOptions{})
	if err != nil {
		t.Fatalf("revArch.OpenSnapshot(0): %v", err)
	}
	if revDiskSl.Number() != 2 {
		t.Fatalf("revDiskSl.Number() = %d, want 2", revDiskSl.Number())
	}
	revDisk, err := revDiskSl.(DiskSnapshot).OpenDisk(DiskOptions{})
	if err != nil {
		t.Fatalf("revDiskSl.OpenDisk: %v", err)
	}
	clear(gotBlk)
	if _, err := revDisk.ReadAt(gotBlk, 0); err != nil || !bytes.Equal(gotBlk, blk0) {
		t.Fatalf("revDisk.ReadAt = err:%v match:%v", err, bytes.Equal(gotBlk, blk0))
	}
}

func appendWin32Stream(dst []byte, id, attrs uint32, name []byte, payload []byte) []byte {
	dst = binary.LittleEndian.AppendUint32(dst, id)
	dst = binary.LittleEndian.AppendUint32(dst, attrs)
	dst = binary.LittleEndian.AppendUint64(dst, uint64(len(payload)))
	dst = binary.LittleEndian.AppendUint32(dst, uint32(len(name)))
	dst = append(dst, name...)
	return append(dst, payload...)
}

func TestNTFSStreamDecoderChunked(t *testing.T) {
	// Security descriptor + sparse default stream with two runs and trailing
	// EOF marker + named alternate data stream, fed 1 byte at a time.
	var payload []byte
	payload = appendWin32Stream(payload, 3, 0, nil, []byte("sec-desc"))
	payload = appendWin32Stream(payload, ntfsData, ntfsSparseFlag, nil, nil)
	var run1 []byte
	run1 = binary.LittleEndian.AppendUint64(run1, 16)
	run1 = append(run1, []byte("ABCD")...)
	payload = appendWin32Stream(payload, ntfsSparseBlock, 0, nil, run1)
	var run2 []byte
	run2 = binary.LittleEndian.AppendUint64(run2, 64)
	run2 = append(run2, []byte("EFGH")...)
	payload = appendWin32Stream(payload, ntfsSparseBlock, 0, nil, run2)
	var eofBlock []byte
	eofBlock = binary.LittleEndian.AppendUint64(eofBlock, 128)
	payload = appendWin32Stream(payload, ntfsSparseBlock, 0, nil, eofBlock)
	adsName := encodeUTF16LEBytes(":secret:$DATA")
	payload = appendWin32Stream(payload, ntfsAlternateData, 0, adsName, []byte("hidden"))

	f, err := os.CreateTemp(t.TempDir(), "ntfs-*")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	dec := &ntfsStreamDecoder{dst: f, collectNamed: true}
	for i := range payload {
		if n, err := dec.Write(payload[i : i+1]); err != nil || n != 1 {
			t.Fatalf("Write byte %d: n=%d err=%v", i, n, err)
		}
	}
	if err := dec.finalize(); err != nil {
		t.Fatalf("finalize: %v", err)
	}
	if !dec.hasDefault || dec.size != 128 || dec.writtenEnd != 68 {
		t.Fatalf("summary: hasDefault=%v size=%d writtenEnd=%d", dec.hasDefault, dec.size, dec.writtenEnd)
	}
	if len(dec.named) != 1 || decodeUTF16LE(dec.named[0]) != ":secret:$DATA" {
		t.Fatalf("named = %v, want [:secret:$DATA]", dec.named)
	}
	if err := f.Truncate(dec.size); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, 128)
	copy(want[16:], "ABCD")
	copy(want[64:], "EFGH")
	if !bytes.Equal(got, want) {
		t.Fatalf("decoded sparse file mismatch")
	}

	// Truncated payloads fail at finalize.
	for _, cut := range []int{1, 19, 25, len(payload) - 1} {
		var d ntfsStreamDecoder
		_, werr := d.Write(payload[:cut])
		ferr := d.finalize()
		if werr == nil && ferr == nil {
			t.Fatalf("cut=%d: expected error, got nil", cut)
		}
	}

	// Aggregate alternate stream name limit: skipped when collectNamed is false
	// (verification), enforced when collectNamed is true (extraction).
	bigName := encodeUTF16LEBytes(strings.Repeat("a", 2048)) // 4 KiB UTF-16LE
	oneNamed := appendWin32Stream(nil, ntfsAlternateData, 0, bigName, nil)
	repeats := maxNTFSNamedBytes/len(bigName) + 2

	var verifyDec ntfsStreamDecoder
	for range repeats {
		if _, err := verifyDec.Write(oneNamed); err != nil {
			t.Fatalf("verifyDec.Write: %v", err)
		}
	}
	if err := verifyDec.finalize(); err != nil {
		t.Fatalf("verifyDec.finalize: %v", err)
	}
	if len(verifyDec.named) != 0 {
		t.Fatalf("verifyDec retained %d names, want 0", len(verifyDec.named))
	}

	extractDec := &ntfsStreamDecoder{collectNamed: true}
	var limitErr error
	for range repeats {
		if _, err := extractDec.Write(oneNamed); err != nil {
			limitErr = err
			break
		}
	}
	if limitErr == nil || !strings.Contains(limitErr.Error(), "exceed") {
		t.Fatalf("extractDec aggregate name limit err = %v, want limit error", limitErr)
	}
}

func TestWinListingSizeDriftAccepted(t *testing.T) {
	t.Parallel()
	attr1File := make([]byte, 4)
	binary.LittleEndian.PutUint32(attr1File, 0x20)

	cases := []struct {
		name       string
		kind       string // "raw", "ntfs", "ntfs-nodata", "blockmap"
		listedSize int64
		actualSize int
	}{
		{"raw-oversize", "raw", 1, 1024},
		{"raw-undersize", "raw", 100, 10},
		{"ntfs-oversize", "ntfs", 0, 114},
		{"ntfs-undersize", "ntfs", 100, 10},
		{"ntfs-truncated-empty", "ntfs-nodata", 100, 0},
		{"blockmap-oversize", "blockmap", 10, 100},
		{"blockmap-undersize", "blockmap", 100, 10},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			want := bytes.Repeat([]byte("A"), tc.actualSize)
			var stream []byte
			var blobOff uint64
			if tc.kind == "blockmap" {
				blobOff = uint64(len(stream))
				stream = append(stream, packWinRecord(t, recBlob, want)...)
				stream = append(stream, packWinRecord(t, recBlobSuffix, nil)...)
			}

			metaOff := int64(len(stream))
			stream = append(stream, packWinRecord(t, recFirstMeta, []byte{0})...)
			stream = append(stream, packWinRecord(t, attrFileAttributes, attr1File)...)
			switch tc.kind {
			case "raw":
				stream = append(stream, packWinRecord(t, attrFileDataRaw, want)...)
			case "ntfs":
				body := appendWin32Stream(nil, ntfsData, 0, nil, want)
				stream = append(stream, packWinRecord(t, attrFileDataNTFS, body)...)
			case "ntfs-nodata":
				body := appendWin32Stream(nil, 3, 0, nil, []byte("sec-desc"))
				stream = append(stream, packWinRecord(t, attrFileDataNTFS, body)...)
			case "blockmap":
				bm := buildWinBlockMap("", uint64(len(want)), []struct {
					streamOff uint64
					recOff    uint64
					digest    [16]byte
				}{{streamOff: 0, recOff: blobOff, digest: md5.Sum(want)}})
				stream = append(stream, packWinRecord(t, recBlockMap, bm)...)
			}
			stream = append(stream, packWinRecord(t, recDataEnd, nil)...)

			entries := []winEntry{{
				path:       "C:/LIVE.LOG",
				name:       "LIVE.LOG",
				timeMs:     1700000000000,
				size:       tc.listedSize,
				metaOffset: metaOff,
				state:      1,
			}}
			metaStart := uint64(len(stream))
			stream = append(stream, packWinRecord(t, recConfig, buildWinConfigV52(nil))...)
			stream = append(stream, packWinRecord(t, recListing, buildWinListingV4(entries))...)
			stream = append(stream, packWinRecord(t, recEnd, nil)...)
			stream = binary.LittleEndian.AppendUint64(stream, metaStart)
			stream = append(stream, trailerFile[:]...)

			volPath := filepath.Join(t.TempDir(), tc.name+".tib")
			if err := os.WriteFile(volPath, wrapSingleWinVolume(stream, false), 0o600); err != nil {
				t.Fatal(err)
			}

			arch := openArchive(t, volPath)

			rep, err := arch.Verify(context.Background(), VerifyOptions{})
			if err != nil || rep.Files != 1 {
				t.Fatalf("Verify = %+v, err = %v; want 1 file, nil err", rep, err)
			}

			dest := t.TempDir()
			sum, err := openSlice(t, arch, SnapshotOptions{}).Extract(context.Background(), ExtractOptions{Dest: dest})
			if err != nil || sum.Extracted != 1 {
				t.Fatalf("Extract = %+v, err = %v; want 1 extracted, nil err", sum, err)
			}
			got, err := os.ReadFile(filepath.Join(dest, "C", "LIVE.LOG"))
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("extracted len = %d, want %d", len(got), len(want))
			}
		})
	}
}

func TestWinLargeStreamingListingAndBlockMap(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping >256 MiB streaming test in -short mode")
	}
	t.Parallel()
	attr1File := make([]byte, 4)
	binary.LittleEndian.PutUint32(attr1File, 0x20)
	want := []byte("hello-large-streaming")

	var stream []byte
	blobOff := uint64(len(stream))
	stream = append(stream, packWinRecord(t, recBlob, want)...)
	stream = append(stream, packWinRecord(t, recBlobSuffix, nil)...)

	metaOff := int64(len(stream))
	stream = append(stream, packWinRecord(t, recFirstMeta, []byte{0})...)
	stream = append(stream, packWinRecord(t, attrFileAttributes, attr1File)...)

	// Pack a >256 MiB recBlockMap (108) with trailing bytes.
	bmHeader := buildWinBlockMap("", uint64(len(want)), []struct {
		streamOff uint64
		recOff    uint64
		digest    [16]byte
	}{{streamOff: 0, recOff: blobOff, digest: md5.Sum(want)}})
	var bmBuf bytes.Buffer
	bmBuf.WriteByte(recBlockMap)
	zw, err := zlib.NewWriterLevel(&bmBuf, zlib.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(bmHeader); err != nil {
		t.Fatal(err)
	}
	zeros := make([]byte, 1<<20)
	for rem := int(defaultMaxRecordSize) + (64 << 10); rem > 0; {
		chunk := min(rem, len(zeros))
		if _, err := zw.Write(zeros[:chunk]); err != nil {
			t.Fatal(err)
		}
		rem -= chunk
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	stream = append(stream, bmBuf.Bytes()...)
	stream = append(stream, packWinRecord(t, recDataEnd, nil)...)

	// Pack a >256 MiB recListing (103) using 1040 entries of ~256 KiB each.
	const totalEntries = 1040
	padShortName := strings.Repeat("A", 128<<10) // 256 KiB in UTF-16LE
	var listingBuf bytes.Buffer
	listingBuf.WriteByte(recListing)
	fw, err := flate.NewWriter(&listingBuf, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	crc := crc32.NewIEEE()
	lw := io.MultiWriter(fw, crc)
	var countBytes [4]byte
	binary.LittleEndian.PutUint32(countBytes[:], totalEntries)
	if _, err := lw.Write(countBytes[:]); err != nil {
		t.Fatal(err)
	}

	writeEntry := func(e winEntry, shortName string) {
		if _, err := lw.Write(appendWinListingV4Entry(nil, e, shortName)); err != nil {
			t.Fatal(err)
		}
	}

	writeEntry(winEntry{
		path:       "C:/first.txt",
		name:       "first.txt",
		timeMs:     1700000000000,
		size:       int64(len(want)),
		metaOffset: metaOff,
		state:      1,
	}, padShortName)
	for i := 1; i < totalEntries-1; i++ {
		writeEntry(winEntry{
			path:       fmt.Sprintf("C:/del%04d.txt", i),
			name:       fmt.Sprintf("del%04d.txt", i),
			timeMs:     1700000000000,
			size:       0,
			metaOffset: 0,
			state:      winStateDeleted,
		}, padShortName)
	}
	writeEntry(winEntry{
		path:       "C:/last.txt",
		name:       "last.txt",
		timeMs:     1700000000000,
		size:       int64(len(want)),
		metaOffset: metaOff,
		state:      1,
	}, padShortName)

	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	var crcBytes [4]byte
	binary.LittleEndian.PutUint32(crcBytes[:], crc.Sum32())
	listingBuf.Write(crcBytes[:])

	metaStart := uint64(len(stream))
	stream = append(stream, packWinRecord(t, recConfig, buildWinConfigV52(nil))...)
	stream = append(stream, listingBuf.Bytes()...)
	stream = append(stream, packWinRecord(t, recEnd, nil)...)
	stream = binary.LittleEndian.AppendUint64(stream, metaStart)
	stream = append(stream, trailerFile[:]...)

	volPath := filepath.Join(t.TempDir(), "large-meta.tib")
	if err := os.WriteFile(volPath, wrapSingleWinVolume(stream, false), 0o600); err != nil {
		t.Fatal(err)
	}

	arch := openArchive(t, volPath)

	info, err := arch.Info(InfoOptions{})
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if len(info.Snapshots) != 1 || info.Snapshots[0].FileCount != 2 || info.Snapshots[0].TotalFileSize != int64(2*len(want)) {
		t.Fatalf("Info slice = %+v, want 2 files totaling %d", info.Snapshots, 2*len(want))
	}

	sl := openSlice(t, arch, SnapshotOptions{})
	// Early stop in List succeeds cleanly.
	var firstItem ListItem
	for item, err := range sl.List(t.Context(), ListOptions{Patterns: mustPatterns(t, "**")}) {
		if err != nil {
			t.Fatalf("List early break: %v", err)
		}
		firstItem = item
		break
	}
	if firstItem.Path != "C:/first.txt" {
		t.Fatalf("List first item = %q, want C:/first.txt", firstItem.Path)
	}

	// Full List yields both active entries.
	var paths []string
	for item, err := range sl.List(t.Context(), ListOptions{Patterns: mustPatterns(t, "**")}) {
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		paths = append(paths, item.Path)
	}
	if !slices.Equal(paths, []string{"C:/first.txt", "C:/last.txt"}) {
		t.Fatalf("List paths = %v, want [C:/first.txt C:/last.txt]", paths)
	}

	rep, err := arch.Verify(context.Background(), VerifyOptions{})
	if err != nil || rep.Files != 2 || rep.Blobs != 1 {
		t.Fatalf("Verify = %+v, err = %v; want 2 files, 1 blob", rep, err)
	}

	dest := t.TempDir()
	sum, err := sl.Extract(context.Background(), ExtractOptions{Dest: dest, Limit: 1})
	if err != nil || sum.Extracted != 1 {
		t.Fatalf("Extract(Limit:1) = %+v, err = %v", sum, err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "C", "first.txt"))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("extracted first.txt = %q, err = %v; want %q", got, err, want)
	}
}

func TestWinListingParserBounds(t *testing.T) {
	t.Parallel()
	// Oversized UTF-16 path length rejected without huge allocation.
	var badPath []byte
	badPath = binary.LittleEndian.AppendUint32(badPath, 1)
	badPath = binary.LittleEndian.AppendUint32(badPath, maxWinListingFieldUnits+1)
	if err := parseWinListingStream(bytes.NewReader(badPath), discardWinEntry); err == nil {
		t.Fatal("expected error for oversized listing path length")
	}

	// Oversized subUnits length rejected.
	var badSub []byte
	badSub = binary.LittleEndian.AppendUint32(badSub, 1)
	badSub = append(badSub, encodeUTF16U32("C:/a")...)
	badSub = binary.LittleEndian.AppendUint32(badSub, maxWinListingFieldUnits+1)
	if err := parseWinListingStream(bytes.NewReader(badSub), discardWinEntry); err == nil {
		t.Fatal("expected error for oversized listing subUnits")
	}

	// Trailing bytes rejected in v4 listing.
	valid := buildWinListingV4(nil)
	if err := parseWinListingStream(bytes.NewReader(append(valid, 0x00)), discardWinEntry); err == nil {
		t.Fatal("expected error for trailing bytes in v4 listing")
	}

	// Excessively deep tree listing rejected.
	var deep []byte
	for range maxWinTreeDepth + 2 {
		deep = binary.LittleEndian.AppendUint32(deep, 1)
	}
	if err := parseWinTreeListingStream(bytes.NewReader(deep), winVersion{3, 1}, discardWinEntry); err == nil {
		t.Fatal("expected error for excessively deep tree listing")
	}
}

func TestWinExternalListingCorruptCRCAndEarlyStop(t *testing.T) {
	t.Parallel()
	attr1 := binary.LittleEndian.AppendUint32(nil, 0x20)

	writeArchive := func(t *testing.T, packListing func([]winEntry) []byte) Archive {
		t.Helper()
		var stream []byte
		var entries []winEntry
		for _, name := range []string{"a.txt", "b.txt"} {
			metaOff := int64(len(stream))
			data := []byte("data-" + name)
			stream = append(stream, packWinRecord(t, recFirstMeta, []byte{0})...)
			stream = append(stream, packWinRecord(t, attrFileAttributes, attr1)...)
			stream = append(stream, packWinRecord(t, attrFileDataRaw, data)...)
			entries = append(entries, winEntry{
				path: "C:/" + name, name: name, timeMs: 1700000000000,
				size: int64(len(data)), metaOffset: metaOff, state: 1,
			})
		}
		stream = append(stream, packWinRecord(t, recDataEnd, nil)...)
		listingOff := uint64(len(stream))
		stream = append(stream, packListing(entries)...)
		metaStart := uint64(len(stream))
		stream = append(stream, packWinRecord(t, recConfig, buildWinConfigV52At(listingOff, nil))...)
		stream = append(stream, packWinRecord(t, recEnd, nil)...)
		stream = binary.LittleEndian.AppendUint64(stream, metaStart)
		stream = append(stream, trailerFile[:]...)

		p := filepath.Join(t.TempDir(), "ext.tib")
		if err := os.WriteFile(p, wrapSingleWinVolume(stream, false), 0o600); err != nil {
			t.Fatal(err)
		}
		return openArchive(t, p)
	}

	t.Run("corrupt-crc-extract-publishes-nothing", func(t *testing.T) {
		t.Parallel()
		arch := writeArchive(t, func(entries []winEntry) []byte {
			rec := packWinRecord(t, recListing, buildWinListingV4(entries))
			rec[len(rec)-1] ^= 0xFF
			return rec
		})
		sl := openSlice(t, arch, SnapshotOptions{})
		for _, limit := range []int{0, 1} {
			dest := t.TempDir()
			sum, err := sl.Extract(context.Background(), ExtractOptions{Dest: dest, Limit: limit})
			if err == nil || !strings.Contains(err.Error(), "CRC-32") || sum.Extracted != 0 {
				t.Fatalf("Extract(Limit:%d) = %+v, err = %v; want CRC-32 error and 0 extracted", limit, sum, err)
			}
			if ents, err := os.ReadDir(dest); err != nil || len(ents) != 0 {
				t.Fatalf("Extract(Limit:%d) left entries in dest: %v (err=%v)", limit, ents, err)
			}
		}
	})

	t.Run("list-early-stop-on-corrupt-deflate-no-panic", func(t *testing.T) {
		t.Parallel()
		arch := writeArchive(t, func(entries []winEntry) []byte {
			// Stored block with entry 1 followed by invalid BTYPE=11 (0x06).
			payload := binary.LittleEndian.AppendUint32(nil, uint32(len(entries)))
			payload = appendWinListingV4Entry(payload, entries[0], "")
			n := uint16(len(payload))
			rec := []byte{recListing, 0x00}
			rec = binary.LittleEndian.AppendUint16(rec, n)
			rec = binary.LittleEndian.AppendUint16(rec, ^n)
			return append(append(rec, payload...), 0x06)
		})
		var first string
		for item, err := range openSlice(t, arch, SnapshotOptions{}).List(t.Context(), ListOptions{Patterns: mustPatterns(t, "**")}) {
			if err != nil {
				t.Fatalf("unexpected error on first entry: %v", err)
			}
			first = item.Path
			break
		}
		if first != "C:/a.txt" {
			t.Fatalf("first listed path = %q, want C:/a.txt", first)
		}
	})
}

func TestZlibDecoderReuse(t *testing.T) {
	var d zlibDecoder
	bufs := new(decodeBuffers)
	long := bytes.Repeat([]byte("long"), 50000)
	stored := zlibCompress(t, long)
	badChecksum := bytes.Clone(stored)
	badChecksum[len(badChecksum)-1] ^= 1

	checkValid := func(after string) {
		t.Helper()
		for _, want := range [][]byte{long, []byte("short"), {}} {
			got, err := d.inflate(zlibCompress(t, want), int64(len(want)), bufs)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("after %s: got %d bytes, err %v, want %d bytes", after, len(got), err, len(want))
			}
		}
	}
	checkValid("creation")
	for _, tc := range []struct {
		name  string
		raw   []byte
		limit int
		want  error
	}{
		{"bad checksum", badChecksum, len(long), zlib.ErrChecksum},
		{"bad header", []byte{1, 2, 3}, len(long), zlib.ErrHeader},
		{"bad block type", []byte{0x78, 0x9c, 0x07}, len(long), flate.CorruptInputError(1)},
		{"truncated data", stored[:20], len(long), io.ErrUnexpectedEOF},
		{"empty input", nil, len(long), io.ErrUnexpectedEOF},
		{"output one byte over limit", stored, len(long) - 1, errDecompressedLimit},
		{"output far over limit", stored, 10, errDecompressedLimit},
	} {
		if _, err := d.inflate(tc.raw, int64(tc.limit), bufs); !errors.Is(err, tc.want) {
			t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
		}
		checkValid(tc.name)
	}
}
