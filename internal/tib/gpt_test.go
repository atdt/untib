package tib

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atdt/untib/internal/guid"
)

func decodeTestVHDX(t *testing.T, path string) (img []byte, sectorSize int64) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var sig [8]byte
	if _, err := f.ReadAt(sig[:], 0); err != nil || string(sig[:]) != "vhdxfile" {
		t.Fatalf("%s: signature = %q, err = %v", path, sig[:], err)
	}

	// Read VirtualDiskSize and LogicalSectorSize from metadata at 2 MiB.
	const metaOff = 2 << 20
	var metaHdr [32]byte
	if _, err := f.ReadAt(metaHdr[:], metaOff); err != nil {
		t.Fatal(err)
	}
	if string(metaHdr[:8]) != "metadata" {
		t.Fatalf("%s: metadata signature = %q", path, metaHdr[:8])
	}
	count := int(binary.LittleEndian.Uint16(metaHdr[10:12]))
	var virtSize int64
	guidDiskSize := guid.Make(0x2fa54224, 0xcd1b, 0x4876, [8]byte{0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4, 0xb8})
	guidLogicalSect := guid.Make(0x8141bf1d, 0xa96f, 0x4709, [8]byte{0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab, 0x5f})
	for i := range count {
		var ent [32]byte
		if _, err := f.ReadAt(ent[:], metaOff+32+int64(i)*32); err != nil {
			t.Fatal(err)
		}
		var id [16]byte
		copy(id[:], ent[:16])
		off := int64(binary.LittleEndian.Uint32(ent[16:20]))
		switch id {
		case guidDiskSize:
			var b [8]byte
			if _, err := f.ReadAt(b[:], metaOff+off); err != nil {
				t.Fatal(err)
			}
			virtSize = int64(binary.LittleEndian.Uint64(b[:]))
		case guidLogicalSect:
			var b [4]byte
			if _, err := f.ReadAt(b[:], metaOff+off); err != nil {
				t.Fatal(err)
			}
			sectorSize = int64(binary.LittleEndian.Uint32(b[:]))
		}
	}
	if virtSize <= 0 || (sectorSize != 512 && sectorSize != 4096) {
		t.Fatalf("%s: invalid metadata virtSize=%d sectorSize=%d", path, virtSize, sectorSize)
	}

	const blockSize = 2 << 20
	chunkRatio := (uint64(1) << 23) * uint64(sectorSize) / blockSize
	img = make([]byte, virtSize)
	for b := uint64(0); int64(b*blockSize) < virtSize; b++ {
		entryIdx := b + b/chunkRatio
		var raw [8]byte
		if _, err := f.ReadAt(raw[:], (3<<20)+int64(entryIdx)*8); err != nil {
			t.Fatalf("read BAT[%d]: %v", entryIdx, err)
		}
		entry := binary.LittleEndian.Uint64(raw[:])
		switch entry & 0x7 {
		case 2: // PAYLOAD_BLOCK_ZERO
		case 6: // PAYLOAD_BLOCK_FULLY_PRESENT
			fileOff := int64(entry &^ ((1 << 20) - 1))
			lo := int64(b * blockSize)
			hi := min(lo+blockSize, virtSize)
			if _, err := f.ReadAt(img[lo:hi], fileOff); err != nil {
				t.Fatalf("read payload block %d: %v", b, err)
			}
		default:
			t.Fatalf("unexpected BAT[%d] entry %#x", entryIdx, entry)
		}
	}
	return img, sectorSize
}

func assertValidGPTImage(t *testing.T, img []byte, sectorSize int64, wantParts []diskLayer) {
	t.Helper()
	diskSize := int64(len(img))
	totalSectors := uint64(diskSize / sectorSize)
	tableSectors := uint64(gptTableBytes / sectorSize)
	firstUsable := 2 + tableSectors
	backupLBA := totalSectors - 1
	backupTable := backupLBA - tableSectors
	lastUsable := backupTable - 1

	// Protective MBR.
	mbr := img[:512]
	if mbr[0x1be] != 0 || mbr[0x1bf] != 0 || mbr[0x1c0] != 2 || mbr[0x1c1] != 0 ||
		mbr[0x1c2] != 0xee || mbr[0x1c3] != 0xff || mbr[0x1c4] != 0xff || mbr[0x1c5] != 0xff ||
		binary.LittleEndian.Uint32(mbr[0x1c6:0x1ca]) != 1 ||
		binary.LittleEndian.Uint32(mbr[0x1ca:0x1ce]) != uint32(min(totalSectors-1, math.MaxUint32)) ||
		mbr[0x1fe] != 0x55 || mbr[0x1ff] != 0xaa {
		t.Fatalf("invalid protective MBR: %x", mbr[0x1be:])
	}

	// Primary and backup GPT headers.
	checkHeader := func(raw []byte, cur, bak, tab uint64) gptHeader {
		var h gptHeader
		_, _ = binary.Decode(raw[:92], binary.LittleEndian, &h)
		chk := bytes.Clone(raw[:92])
		clear(chk[16:20])
		if string(h.Signature[:]) != "EFI PART" || h.Revision != 0x00010000 || h.Length != 92 ||
			crc32.ChecksumIEEE(chk) != h.CRC || h.Current != cur || h.Backup != bak ||
			h.First != firstUsable || h.Last != lastUsable || h.Table != tab ||
			h.Count != gptEntryCount || h.Stride != gptEntrySize {
			t.Fatalf("invalid GPT header (cur=%d): %+v", cur, h)
		}
		return h
	}
	pri := checkHeader(img[sectorSize:2*sectorSize], 1, backupLBA, 2)
	bak := checkHeader(img[int64(backupLBA)*sectorSize:], backupLBA, 1, backupTable)
	if pri.DiskGUID != bak.DiskGUID || pri.TableCRC != bak.TableCRC {
		t.Fatalf("primary/backup mismatch: pri=%+v bak=%+v", pri, bak)
	}
	if pri.DiskGUID[7]&0xf0 != 0x40 || pri.DiskGUID[8]&0xc0 != 0x80 {
		t.Fatalf("DiskGUID is not RFC 4122 v4: %x", pri.DiskGUID)
	}

	priEntries := img[2*sectorSize : 2*sectorSize+gptTableBytes]
	bakEntries := img[int64(backupTable)*sectorSize : int64(backupTable)*sectorSize+gptTableBytes]
	if !bytes.Equal(priEntries, bakEntries) || crc32.ChecksumIEEE(priEntries) != pri.TableCRC {
		t.Fatal("partition entry array mismatch or bad CRC")
	}

	seen := map[[16]byte]bool{pri.DiskGUID: true}
	for i, wp := range wantParts {
		ent := priEntries[i*gptEntrySize : (i+1)*gptEntrySize]
		wantType := gptPartitionTypeGUID(wp.desc.FSType)
		if !bytes.Equal(ent[0:16], wantType[:]) {
			t.Fatalf("entry %d type GUID = %x, want %x", i, ent[0:16], wantType)
		}
		var pg [16]byte
		copy(pg[:], ent[16:32])
		if seen[pg] || pg[7]&0xf0 != 0x40 || pg[8]&0xc0 != 0x80 {
			t.Fatalf("entry %d invalid or duplicate UniquePartitionGUID: %x", i, pg)
		}
		seen[pg] = true
		wantStart := uint64(wp.offset / sectorSize)
		wantEnd := wantStart + uint64(wp.size/sectorSize) - 1
		if gotStart := binary.LittleEndian.Uint64(ent[32:40]); gotStart != wantStart {
			t.Fatalf("entry %d StartingLBA = %d, want %d", i, gotStart, wantStart)
		}
		if gotEnd := binary.LittleEndian.Uint64(ent[40:48]); gotEnd != wantEnd {
			t.Fatalf("entry %d EndingLBA = %d, want %d", i, gotEnd, wantEnd)
		}
		if binary.LittleEndian.Uint64(ent[48:56]) != 0 || !isAllZero(ent[56:128]) {
			t.Fatalf("entry %d expected zero attributes and name", i)
		}
	}
	if !isAllZero(priEntries[len(wantParts)*gptEntrySize:]) {
		t.Fatal("unused GPT entries are non-zero")
	}
}

func TestGPTPartitionTypeGUID(t *testing.T) {
	for _, tc := range []struct {
		fsType string
		want   [16]byte
	}{
		{"NTFS", guidBasicData},
		{"FAT12/16", guidBasicData},
		{"FAT32", guidBasicData},
		{"exFAT", guidBasicData},
		{"ReFS", guidBasicData},
		{"BitLocker", guidBasicData},
		{"unrecognized", guidBasicData},
		{"", guidBasicData},
		{"ext2", guidLinuxData},
		{"ext3", guidLinuxData},
		{"ext4", guidLinuxData},
		{"XFS", guidLinuxData},
		{"Linux swap", guidLinuxSwap},
		{"LVM PV", guidLinuxLVM},
		{"HFS+", guidAppleHFS},
		{"HFSX", guidAppleHFS},
		{"APFS", guidAppleAPFS},
	} {
		if got := gptPartitionTypeGUID(tc.fsType); got != tc.want {
			t.Errorf("gptPartitionTypeGUID(%q) = %x, want %x", tc.fsType, got, tc.want)
		}
	}
}

func TestWrapInGPT(t *testing.T) {
	for _, sectorSize := range []int64{0, 512, 4096} {
		t.Run(fmt.Sprintf("sector size %d", sectorSize), func(t *testing.T) {
			data := bytes.Repeat([]byte{0xa5}, 3<<20)
			desc := DiskDescriptor{Kind: "partition", Partition: 1, FSType: "ext4"}
			layout, err := wrapInGPT(diskLayout{
				desc: desc, size: 3 << 20, sectorSize: sectorSize,
				layers: []diskLayer{{desc: desc, size: 3 << 20, src: bytesLayer(data)}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if want := cmp.Or(sectorSize, 512); layout.sectorSize != want || layout.size != 5<<20 {
				t.Fatalf("sector size %d, disk size %d; want %d, %d", layout.sectorSize, layout.size, want, 5<<20)
			}
			img, warns := serveAndRebuild(t, layout)
			if len(warns) != 0 {
				t.Fatalf("unexpected warnings %q", warns)
			}
			assertValidGPTImage(t, img, layout.sectorSize, layout.layers[1:])
			if !bytes.Equal(img[wrappedPartOffset:wrappedPartOffset+len(data)], data) {
				t.Fatal("partition bytes differ")
			}
		})
	}
}

func TestWrapInGPTInvalid(t *testing.T) {
	for _, tc := range []struct {
		name             string
		size, sectorSize int64
		wantErr          string
	}{
		{"sector size", 1 << 20, 1024, "unsupported sector size"},
		{"zero size", 0, 512, "invalid size"},
		{"negative size", -512, 512, "invalid size"},
		{"unaligned size", 1000, 512, "invalid size"},
		{"overflow", math.MaxInt64 - 511, 512, "invalid size"},
		{"missing layer", 1 << 20, 512, "expected one partition layer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := wrapInGPT(diskLayout{size: tc.size, sectorSize: tc.sectorSize})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestRebuildWrappedPartitionVHDX(t *testing.T) {
	for _, tc := range []struct {
		file      string
		partition int
		wantFS    string
	}{
		{"fat16-partition-no-compression.tib", 0, "FAT12/16"},
		{"tibx-exfat-partition.tibx", 1, "exFAT"},
		{"windows-exfat-partition.tib", 1, "exFAT"},
		{"windows-gpt-disk.tib", 1, "NTFS"},
		{"windows-gpt-disk.tib", 2, "ext4"},
	} {
		name := tc.file
		if tc.partition > 0 {
			name = fmt.Sprintf("%s/part%d", tc.file, tc.partition)
		}
		t.Run(name, func(t *testing.T) {
			arch := openArchive(t, filepath.Join(fixturesDir(t), tc.file))
			var warns []string
			ds := openDiskSlice(t, arch, SnapshotOptions{Warn: func(s string) { warns = append(warns, s) }})

			dir := t.TempDir()
			rawPath := filepath.Join(dir, "part.img")
			vhdxPath := filepath.Join(dir, "part.vhdx")
			if _, err := ds.Rebuild(t.Context(), RebuildOptions{Output: rawPath, Partition: tc.partition, Jobs: 2}); err != nil {
				t.Fatalf("rebuild raw: %v", err)
			}
			sum, err := ds.Rebuild(t.Context(), RebuildOptions{Output: vhdxPath, Partition: tc.partition, Jobs: 2})
			if err != nil {
				t.Fatalf("rebuild vhdx: %v", err)
			}
			if sum.Problems != 0 || len(warns) != 0 {
				t.Fatalf("problems=%d warns=%q", sum.Problems, warns)
			}

			raw, err := os.ReadFile(rawPath)
			if err != nil {
				t.Fatal(err)
			}
			img, sectorSize := decodeTestVHDX(t, vhdxPath)
			if int64(len(img)) != sum.Size {
				t.Fatalf("VHDX virtual size = %d, summary = %d", len(img), sum.Size)
			}
			assertValidGPTImage(t, img, sectorSize, []diskLayer{{
				desc:   DiskDescriptor{Kind: "partition", Partition: 1, FSType: tc.wantFS},
				offset: wrappedPartOffset,
				size:   int64(len(raw)),
			}})
			if !bytes.Equal(img[wrappedPartOffset:wrappedPartOffset+int64(len(raw))], raw) {
				t.Fatal("wrapped partition bytes differ from raw .img rebuild")
			}
		})
	}
}

func TestRebuildWrappedPartitionVHDXDamaged(t *testing.T) {
	damaged := damageFirstChunk(t, "fat16-partition-no-compression.tib", 0, func(chunk []byte) {
		chunk[len(chunk)/2] ^= 0xff
	})
	var warns []string
	ds := openDiskSlice(t, openArchive(t, damaged), SnapshotOptions{
		Warn: func(s string) { warns = append(warns, s) },
	})
	vhdxPath := filepath.Join(t.TempDir(), "damaged.vhdx")
	sum, err := ds.Rebuild(t.Context(), RebuildOptions{Output: vhdxPath, Jobs: 1})
	if err != nil {
		t.Fatalf("Rebuild damaged vhdx: %v", err)
	}
	if sum.Problems == 0 || len(warns) != sum.Problems {
		t.Fatalf("problems=%d warns=%q", sum.Problems, warns)
	}
	if !strings.Contains(warns[0], "partition 1, bytes 0-") {
		t.Fatalf("expected partition-relative damage warning, got %q", warns)
	}
	img, sectorSize := decodeTestVHDX(t, vhdxPath)
	// Even with damaged partition data, the synthetic GPT wrapper is valid.
	partSize := ds.Partitions()[0].Size
	assertValidGPTImage(t, img, sectorSize, []diskLayer{{
		desc:   DiskDescriptor{Kind: "partition", Partition: 1, FSType: "FAT12/16"},
		offset: wrappedPartOffset,
		size:   partSize,
	}})
}
