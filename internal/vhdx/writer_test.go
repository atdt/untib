package vhdx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

type parsedVHDX struct {
	virtualSize  uint64
	blockSize    uint32
	logicalSect  uint32
	physicalSect uint32
	chunkRatio   uint64
	batOffset    uint64
	batLength    uint32
	fileSize     int64
	f            *os.File
}

// verifyAndOpen parses a VHDX file from scratch and validates every MS-VHDX
// header, region table, metadata item, checksum, and alignment constraint.
func verifyAndOpen(t *testing.T, path string) *parsedVHDX {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}

	// File Type Identifier.
	var fid [520]byte
	if _, err := f.ReadAt(fid[:], 0); err != nil {
		t.Fatalf("read file ID: %v", err)
	}
	if string(fid[:8]) != "vhdxfile" {
		t.Fatalf("signature = %q, want vhdxfile", fid[:8])
	}

	// Both headers at 64 KiB and 128 KiB.
	for i, off := range []int64{header1Offset, header2Offset} {
		var hdr [headerSize]byte
		if _, err := f.ReadAt(hdr[:], off); err != nil {
			t.Fatalf("read header %d: %v", i+1, err)
		}
		if string(hdr[0:4]) != "head" {
			t.Fatalf("header %d sig = %q", i+1, hdr[0:4])
		}
		wantCRC := binary.LittleEndian.Uint32(hdr[4:8])
		clear(hdr[4:8])
		if got := crc32.Checksum(hdr[:], crc32c); got != wantCRC {
			t.Fatalf("header %d crc = %#x, want %#x", i+1, got, wantCRC)
		}
		if seq := binary.LittleEndian.Uint64(hdr[8:16]); seq != uint64(i+1) {
			t.Fatalf("header %d seq = %d, want %d", i+1, seq, i+1)
		}
		if isAllZero(hdr[16:32]) || isAllZero(hdr[32:48]) {
			t.Fatalf("header %d has zero FileWriteGuid or DataWriteGuid", i+1)
		}
		if !isAllZero(hdr[48:64]) {
			t.Fatalf("header %d LogGuid should be zero", i+1)
		}
		if binary.LittleEndian.Uint16(hdr[64:66]) != 0 {
			t.Fatalf("header %d LogVersion != 0", i+1)
		}
		if binary.LittleEndian.Uint16(hdr[66:68]) != 1 {
			t.Fatalf("header %d Version != 1", i+1)
		}
		lLen := binary.LittleEndian.Uint32(hdr[68:72])
		lOff := binary.LittleEndian.Uint64(hdr[72:80])
		if lLen < mib || lLen%mib != 0 || lOff < mib || lOff%mib != 0 {
			t.Fatalf("header %d invalid log (%d, %d)", i+1, lOff, lLen)
		}
		if int64(lOff+uint64(lLen)) > st.Size() {
			t.Fatalf("header %d log extends past EOF (%d > %d)", i+1, lOff+uint64(lLen), st.Size())
		}
	}

	// Both region tables at 192 KiB and 256 KiB.
	var batOff, metaOff uint64
	var batLen, metaLen uint32
	for i, off := range []int64{regionTable1Offset, regionTable2Offset} {
		var reg [regionTableSize]byte
		if _, err := f.ReadAt(reg[:], off); err != nil {
			t.Fatalf("read region table %d: %v", i+1, err)
		}
		if string(reg[0:4]) != "regi" {
			t.Fatalf("region table %d sig = %q", i+1, reg[0:4])
		}
		wantCRC := binary.LittleEndian.Uint32(reg[4:8])
		clear(reg[4:8])
		if got := crc32.Checksum(reg[:], crc32c); got != wantCRC {
			t.Fatalf("region table %d crc = %#x, want %#x", i+1, got, wantCRC)
		}
		count := binary.LittleEndian.Uint32(reg[8:12])
		if count != 2 {
			t.Fatalf("region table %d count = %d, want 2", i+1, count)
		}
		for j := range int(count) {
			ent := reg[16+j*32 : 16+(j+1)*32]
			var id [16]byte
			copy(id[:], ent[0:16])
			rOff := binary.LittleEndian.Uint64(ent[16:24])
			rLen := binary.LittleEndian.Uint32(ent[24:28])
			req := binary.LittleEndian.Uint32(ent[28:32])
			if rOff < mib || rOff%mib != 0 || rLen < mib || rLen%mib != 0 || req != 1 {
				t.Fatalf("region %d invalid: off=%d len=%d req=%d", j, rOff, rLen, req)
			}
			if int64(rOff+uint64(rLen)) > st.Size() {
				t.Fatalf("region %d extends past EOF", j)
			}
			switch id {
			case guidRegionBAT:
				batOff, batLen = rOff, rLen
			case guidRegionMeta:
				metaOff, metaLen = rOff, rLen
			default:
				t.Fatalf("unexpected region GUID %x", id)
			}
		}
	}
	if batOff == 0 || metaOff == 0 {
		t.Fatalf("missing BAT or Metadata region")
	}

	// Metadata region.
	meta := make([]byte, metaLen)
	if _, err := f.ReadAt(meta, int64(metaOff)); err != nil {
		t.Fatalf("read metadata: %v", err)
	}
	if string(meta[0:8]) != "metadata" {
		t.Fatalf("metadata sig = %q", meta[0:8])
	}
	entryCount := binary.LittleEndian.Uint16(meta[10:12])
	if entryCount != 5 {
		t.Fatalf("metadata entry count = %d, want 5", entryCount)
	}
	p := &parsedVHDX{batOffset: batOff, batLength: batLen, fileSize: st.Size(), f: f}
	var gotPage83 bool
	for i := range int(entryCount) {
		ent := meta[32+i*32 : 32+(i+1)*32]
		var id [16]byte
		copy(id[:], ent[0:16])
		off := binary.LittleEndian.Uint32(ent[16:20])
		length := binary.LittleEndian.Uint32(ent[20:24])
		flags := binary.LittleEndian.Uint32(ent[24:28])
		if off < metaItemsOffset || uint64(off)+uint64(length) > uint64(metaLen) {
			t.Fatalf("metadata item %d out of bounds: off=%d len=%d", i, off, length)
		}
		item := meta[off : off+length]
		switch id {
		case guidMetaFileParams:
			if flags != metaFlagRequired || length != 8 {
				t.Fatalf("FileParams flags=%#x len=%d", flags, length)
			}
			p.blockSize = binary.LittleEndian.Uint32(item[0:4])
			if binary.LittleEndian.Uint32(item[4:8]) != 0 {
				t.Fatalf("FileParams flags bits != 0")
			}
		case guidMetaDiskSize:
			if flags != metaFlagVirtualDisk|metaFlagRequired || length != 8 {
				t.Fatalf("DiskSize flags=%#x len=%d", flags, length)
			}
			p.virtualSize = binary.LittleEndian.Uint64(item[0:8])
		case guidMetaPage83:
			if flags != metaFlagVirtualDisk|metaFlagRequired || length != 16 || isAllZero(item) {
				t.Fatalf("Page83 invalid: flags=%#x len=%d", flags, length)
			}
			gotPage83 = true
		case guidMetaLogicalSect:
			if flags != metaFlagVirtualDisk|metaFlagRequired || length != 4 {
				t.Fatalf("LogicalSect flags=%#x len=%d", flags, length)
			}
			p.logicalSect = binary.LittleEndian.Uint32(item[0:4])
		case guidMetaPhysicalSect:
			if flags != metaFlagVirtualDisk|metaFlagRequired || length != 4 {
				t.Fatalf("PhysicalSect flags=%#x len=%d", flags, length)
			}
			p.physicalSect = binary.LittleEndian.Uint32(item[0:4])
		default:
			t.Fatalf("unexpected metadata GUID %x", id)
		}
	}
	if !gotPage83 || p.blockSize == 0 || p.virtualSize == 0 || p.logicalSect == 0 || p.physicalSect == 0 {
		t.Fatalf("incomplete metadata: %+v", p)
	}
	p.chunkRatio = (uint64(1) << 23) * uint64(p.logicalSect) / uint64(p.blockSize)
	return p
}

func (p *parsedVHDX) readVirtual(t *testing.T, off, length uint64) []byte {
	t.Helper()
	out := make([]byte, length)
	var pos uint64
	for pos < length {
		b := (off + pos) / uint64(p.blockSize)
		inBlock := (off + pos) % uint64(p.blockSize)
		n := min(length-pos, uint64(p.blockSize)-inBlock)

		batIdx := b + b/p.chunkRatio
		var raw [8]byte
		if _, err := p.f.ReadAt(raw[:], int64(p.batOffset+batIdx*8)); err != nil {
			t.Fatalf("read BAT[%d]: %v", batIdx, err)
		}
		entry := binary.LittleEndian.Uint64(raw[:])
		state := entry & 0x7
		switch state {
		case payloadBlockZero:
			if entry != payloadBlockZero {
				t.Fatalf("BAT[%d] zero entry has non-zero upper bits: %#x", batIdx, entry)
			}
		case payloadBlockFullyPresent:
			if entry&0xFFFF8 != 0 {
				t.Fatalf("BAT[%d] reserved bits non-zero: %#x", batIdx, entry)
			}
			fileOff := entry &^ (mib - 1)
			if int64(fileOff+uint64(p.blockSize)) > p.fileSize {
				t.Fatalf("BAT[%d] block [%d, %d) past EOF %d", batIdx, fileOff, fileOff+uint64(p.blockSize), p.fileSize)
			}
			if _, err := p.f.ReadAt(out[pos:pos+n], int64(fileOff+inBlock)); err != nil {
				t.Fatalf("read payload block %d: %v", b, err)
			}
		default:
			t.Fatalf("unexpected BAT[%d] state %d", batIdx, state)
		}
		pos += n
	}
	return out
}

func TestWriterRoundTripAndConcurrency(t *testing.T) {
	const diskSize = 6*mib + 512 // non-block-aligned virtual size (3 full blocks + 512 B)
	path := filepath.Join(t.TempDir(), "disk.vhdx")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w, err := Create(f, diskSize, 512)
	if err != nil {
		t.Fatal(err)
	}

	want := make([]byte, diskSize)
	writeBoth := func(off int64, data []byte) {
		copy(want[off:], data)
		if n, err := w.WriteAt(data, off); err != nil || n != len(data) {
			t.Fatalf("WriteAt(%d, %d): n=%d err=%v", off, len(data), n, err)
		}
	}

	// Write crossing the block 0/1 boundary (2 MiB).
	cross := bytes.Repeat([]byte{0xAB, 0xCD, 0xEF, 0x12}, 2048)
	writeBoth(2*mib-4096, cross)

	// All-zero write to block 2 must NOT allocate block 2.
	writeBoth(4*mib+512, make([]byte, 4096))

	// Write at the very last 512 bytes (block 3).
	tail := bytes.Repeat([]byte{0x5A}, 512)
	writeBoth(diskSize-512, tail)

	// Overwrite part of allocated block 0 with zeros.
	writeBoth(2*mib-1024, make([]byte, 512))

	// Concurrent writes into blocks 0 and 1.
	var wg sync.WaitGroup
	for i := range 8 {
		off := int64(i * 4096)
		buf := bytes.Repeat([]byte{byte(0x10 + i)}, 4096)
		copy(want[off:], buf)
		wg.Go(func() {
			if _, err := w.WriteAt(buf, off); err != nil {
				t.Errorf("concurrent WriteAt(%d): %v", off, err)
			}
		})
	}
	wg.Wait()

	// ReadAt before Close must match want (including unwritten tail of block 3 and unallocated block 2).
	gotBefore := make([]byte, diskSize)
	if n, err := w.ReadAt(gotBefore, 0); err != nil || n != diskSize {
		t.Fatalf("ReadAt before Close: n=%d err=%v", n, err)
	}
	if !bytes.Equal(gotBefore, want) {
		t.Fatal("ReadAt before Close mismatch")
	}
	// ReadAt past EOF returns io.EOF with partial bytes.
	var past [1024]byte
	if n, err := w.ReadAt(past[:], diskSize-512); !errors.Is(err, io.EOF) || n != 512 || !bytes.Equal(past[:512], tail) {
		t.Fatalf("ReadAt past EOF: n=%d err=%v", n, err)
	}

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	p := verifyAndOpen(t, path)
	if p.virtualSize != diskSize || p.logicalSect != 512 || p.physicalSect != 512 {
		t.Fatalf("parsed metadata mismatch: %+v", p)
	}
	// Only 3 of 4 payload blocks (0, 1, 3) should be allocated: 4 MiB fixed regions + 6 MiB payload = 10 MiB.
	if wantFileSize := int64(4*mib + 3*blockSize); p.fileSize != wantFileSize {
		t.Fatalf("file size = %d, want %d (block 2 should remain unallocated)", p.fileSize, wantFileSize)
	}
	gotAfter := p.readVirtual(t, 0, diskSize)
	if !bytes.Equal(gotAfter, want) {
		t.Fatal("decoded VHDX content mismatch")
	}
}

func TestWriterChunkRatioBoundaryAnd4K(t *testing.T) {
	// With 512-byte sectors and 2 MiB blocks, chunkRatio = 2048 blocks = 4 GiB.
	// Writing one sector past 4 GiB verifies interleaved SB BAT indexing while
	// allocating only a single 2 MiB payload block on disk.
	const diskSize = 4<<30 + 4*mib
	path := filepath.Join(t.TempDir(), "big.vhdx")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w, err := Create(f, diskSize, 512)
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte("past-first-chunk-boundary")
	const writeOff = 4<<30 + 4096
	if _, err := w.WriteAt(marker, writeOff); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	p := verifyAndOpen(t, path)
	if p.chunkRatio != 2048 {
		t.Fatalf("chunkRatio = %d, want 2048", p.chunkRatio)
	}
	// Only 1 payload block allocated -> file size = 4 MiB + 2 MiB = 6 MiB.
	if p.fileSize != 6*mib {
		t.Fatalf("fileSize = %d, want %d", p.fileSize, 6*mib)
	}
	if got := p.readVirtual(t, writeOff, uint64(len(marker))); !bytes.Equal(got, marker) {
		t.Fatalf("got %q, want %q", got, marker)
	}
	if got := p.readVirtual(t, 0, 4096); !isAllZero(got) {
		t.Fatal("expected unallocated block 0 to read as zeros")
	}
	// Interleaved sector-bitmap slot at index chunkRatio must remain 0 (SB_BLOCK_NOT_PRESENT).
	var sbRaw [8]byte
	if _, err := p.f.ReadAt(sbRaw[:], int64(p.batOffset+p.chunkRatio*8)); err != nil {
		t.Fatalf("read SB BAT entry: %v", err)
	}
	if v := binary.LittleEndian.Uint64(sbRaw[:]); v != 0 {
		t.Fatalf("SB BAT[%d] = %#x, want 0", p.chunkRatio, v)
	}

	// 4096-byte logical sector size with zero allocated blocks.
	path4k := filepath.Join(t.TempDir(), "empty4k.vhdx")
	f4k, err := os.Create(path4k)
	if err != nil {
		t.Fatal(err)
	}
	w4k, err := Create(f4k, 16*mib, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if err := w4k.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f4k.Close(); err != nil {
		t.Fatal(err)
	}
	p4k := verifyAndOpen(t, path4k)
	if p4k.logicalSect != 4096 || p4k.physicalSect != 4096 || p4k.fileSize != 4*mib {
		t.Fatalf("4K empty VHDX unexpected: %+v", p4k)
	}
}

func TestWriterValidation(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "bad.vhdx"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	for _, tc := range []struct {
		size   int64
		sector int64
	}{
		{0, 512},
		{-512, 512},
		{1000, 512},
		{2048, 4096},
		{4096, 1024},
		{maxVirtualSize + 512, 512},
	} {
		if _, err := Create(f, tc.size, tc.sector); err == nil {
			t.Errorf("Create(%d, %d): expected error", tc.size, tc.sector)
		}
	}

	w, err := Create(f, 4096, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteAt([]byte{1}, -1); err == nil {
		t.Error("expected error on negative WriteAt")
	}
	if _, err := w.WriteAt([]byte{1, 2}, 4095); err == nil {
		t.Error("expected error on out-of-bounds WriteAt")
	}
	if _, err := w.WriteAt([]byte{1, 2}, math.MaxInt64); err == nil {
		t.Error("expected error on overflowing WriteAt offset")
	}
}
