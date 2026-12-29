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

func openTestVHDX(t *testing.T, path string) (readAt func(off, length int64) []byte, virtSize, sectorSize int64) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })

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
	readAt = func(off, length int64) []byte {
		t.Helper()
		out := make([]byte, length)
		for pos := int64(0); pos < length; {
			b := uint64((off + pos) / blockSize)
			inBlock := (off + pos) % blockSize
			take := min(length-pos, blockSize-inBlock)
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
				if _, err := f.ReadAt(out[pos:pos+take], fileOff+inBlock); err != nil {
					t.Fatalf("read payload block %d: %v", b, err)
				}
			default:
				t.Fatalf("unexpected BAT[%d] entry %#x", entryIdx, entry)
			}
			pos += take
		}
		return out
	}
	return readAt, virtSize, sectorSize
}

func decodeTestVHDX(t *testing.T, path string) (img []byte, sectorSize int64) {
	t.Helper()
	readAt, virtSize, sectorSize := openTestVHDX(t, path)
	return readAt(0, virtSize), sectorSize
}

func assertValidGPTStructures(t *testing.T, readAt func(off, length int64) []byte, diskSize, sectorSize int64, wantParts []diskLayer) {
	t.Helper()
	totalSectors := uint64(diskSize / sectorSize)
	tableSectors := uint64(gptTableBytes / sectorSize)
	firstUsable := 2 + tableSectors
	backupLBA := totalSectors - 1
	backupTable := backupLBA - tableSectors
	lastUsable := backupTable - 1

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
	pri := checkHeader(readAt(sectorSize, sectorSize), 1, backupLBA, 2)
	bak := checkHeader(readAt(int64(backupLBA)*sectorSize, sectorSize), backupLBA, 1, backupTable)
	if pri.DiskGUID != bak.DiskGUID || pri.TableCRC != bak.TableCRC {
		t.Fatalf("primary/backup mismatch: pri=%+v bak=%+v", pri, bak)
	}
	if pri.DiskGUID[7]&0xf0 != 0x40 || pri.DiskGUID[8]&0xc0 != 0x80 {
		t.Fatalf("DiskGUID is not RFC 4122 v4: %x", pri.DiskGUID)
	}

	priEntries := readAt(2*sectorSize, gptTableBytes)
	bakEntries := readAt(int64(backupTable)*sectorSize, gptTableBytes)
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

func assertValidGPTImage(t *testing.T, img []byte, sectorSize int64, wantParts []diskLayer) {
	t.Helper()
	diskSize := int64(len(img))
	totalSectors := uint64(diskSize / sectorSize)

	// Protective MBR.
	mbr := img[:512]
	if mbr[0x1be] != 0 || mbr[0x1bf] != 0 || mbr[0x1c0] != 2 || mbr[0x1c1] != 0 ||
		mbr[0x1c2] != 0xee || mbr[0x1c3] != 0xff || mbr[0x1c4] != 0xff || mbr[0x1c5] != 0xff ||
		binary.LittleEndian.Uint32(mbr[0x1c6:0x1ca]) != 1 ||
		binary.LittleEndian.Uint32(mbr[0x1ca:0x1ce]) != uint32(min(totalSectors-1, math.MaxUint32)) ||
		mbr[0x1fe] != 0x55 || mbr[0x1ff] != 0xaa {
		t.Fatalf("invalid protective MBR: %x", mbr[0x1be:])
	}
	assertValidGPTStructures(t, func(off, length int64) []byte {
		return img[off : off+length]
	}, diskSize, sectorSize, wantParts)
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

func TestSynthesizeDiskGPT(t *testing.T) {
	const diskSize = 6 << 20
	const p1Off = 1 << 20
	const p2Off = 3 << 20
	const partSize = 1 << 20
	p1Data := bytes.Repeat([]byte{0x11}, partSize)
	p2Data := bytes.Repeat([]byte{0x22}, partSize)
	p1 := diskLayer{desc: DiskDescriptor{Kind: "partition", Partition: 1, FSType: "NTFS"}, offset: p1Off, size: partSize, src: bytesLayer(p1Data)}
	p2 := diskLayer{desc: DiskDescriptor{Kind: "partition", Partition: 2, FSType: "ext4"}, offset: p2Off, size: partSize, src: bytesLayer(p2Data)}

	rebuild := func(t *testing.T, name string, base diskLayerSource, baseSize int64, parts []diskLayer, ss int64) (string, RebuildSummary, []string) {
		t.Helper()
		var warns []string
		outPath := filepath.Join(t.TempDir(), name)
		layers := append([]diskLayer{{desc: DiskDescriptor{Kind: "disk"}, size: baseSize, src: base}}, parts...)
		layout := diskLayout{desc: DiskDescriptor{Kind: "disk"}, size: diskSize, sectorSize: ss, wantGPT: true, layers: layers}
		sum, err := rebuildDiskLayout(t.Context(), layout, RebuildOptions{Output: outPath, Jobs: 1}, func(s string) {
			warns = append(warns, s)
		})
		if err != nil {
			t.Fatalf("rebuild %s: %v", name, err)
		}
		return outPath, sum, warns
	}

	t.Run("empty sector 0 with two partitions", func(t *testing.T) {
		// Place partition 2 before partition 1 in layers to confirm GPT entries
		// are ordered by partition number.
		vhdxPath, sum, warns := rebuild(t, "two.vhdx", bytesLayer(make([]byte, 512)), 512, []diskLayer{p2, p1}, 512)
		if sum.Problems != 0 || len(warns) != 0 {
			t.Fatalf("sum=%+v warns=%q", sum, warns)
		}
		if !strings.Contains(sum.Note, "no partition table") || !strings.Contains(sum.Note, "wrote a synthetic GPT") {
			t.Fatalf("Note = %q", sum.Note)
		}
		img, ss := decodeTestVHDX(t, vhdxPath)
		assertValidGPTImage(t, img, ss, []diskLayer{p1, p2})
		if !bytes.Equal(img[p1Off:p1Off+partSize], p1Data) || !bytes.Equal(img[p2Off:p2Off+partSize], p2Data) {
			t.Fatal("partition data mismatch")
		}
	})

	t.Run("lone protective MBR preserves boot code and disk signature", func(t *testing.T) {
		mbr := make([]byte, 512)
		for i := range 440 {
			mbr[i] = byte(i%251 + 1)
		}
		binary.LittleEndian.PutUint32(mbr[440:444], 0xdeadbeef)
		copy(mbr[446:], []byte{0, 0, 2, 0, 0xee, 0xfe, 0x3f, 0x3c, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff})
		mbr[510], mbr[511] = 0x55, 0xaa

		part := diskLayer{desc: DiskDescriptor{Kind: "partition", Partition: 1, FSType: "exFAT"}, offset: p1Off, size: partSize, src: bytesLayer(p1Data)}
		vhdxPath, sum, warns := rebuild(t, "bootcode.vhdx", bytesLayer(mbr), 512, []diskLayer{part}, 512)
		if sum.Problems != 0 || len(warns) != 0 || !strings.Contains(sum.Note, "protective MBR") {
			t.Fatalf("sum=%+v warns=%q", sum, warns)
		}
		readAt, virtSize, ss := openTestVHDX(t, vhdxPath)
		if !bytes.Equal(readAt(0, 512), mbr) {
			t.Fatal("sector 0 was modified instead of preserved")
		}
		assertValidGPTStructures(t, readAt, virtSize, ss, []diskLayer{part})
	})

	t.Run("hybrid MBR is skipped and preserved", func(t *testing.T) {
		mbr := make([]byte, 512)
		copy(mbr[446:], []byte{0, 0, 2, 0, 0xee, 0xff, 0xff, 0xff, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff})
		copy(mbr[462:], []byte{0, 0, 0, 0, 0x07, 0xff, 0xff, 0xff, 0, 8, 0, 0, 0, 8, 0, 0})
		mbr[510], mbr[511] = 0x55, 0xaa

		vhdxPath, sum, warns := rebuild(t, "hybrid.vhdx", bytesLayer(mbr), 512, []diskLayer{p1}, 512)
		if sum.Note != "" || len(warns) != 1 || !strings.Contains(warns[0], "hybrid MBR") {
			t.Fatalf("sum=%+v warns=%q", sum, warns)
		}
		readAt, _, _ := openTestVHDX(t, vhdxPath)
		if !bytes.Equal(readAt(0, 512), mbr) || !isAllZero(readAt(512, 512)) {
			t.Fatal("hybrid MBR or LBA 1 was modified")
		}
	})

	t.Run("partition reaching end of disk is skipped", func(t *testing.T) {
		endOff := int64(diskSize - partSize)
		endPart := diskLayer{desc: DiskDescriptor{Kind: "partition", Partition: 1, FSType: "NTFS"}, offset: endOff, size: partSize, src: bytesLayer(p1Data)}
		vhdxPath, sum, warns := rebuild(t, "end.vhdx", bytesLayer(make([]byte, 512)), 512, []diskLayer{endPart}, 512)
		if sum.Note != "" || len(warns) != 1 || !strings.Contains(warns[0], "overlaps the backup GPT area") {
			t.Fatalf("sum=%+v warns=%q", sum, warns)
		}
		readAt, _, _ := openTestVHDX(t, vhdxPath)
		if !bytes.Equal(readAt(endOff, partSize), p1Data) {
			t.Fatal("partition tail was clobbered")
		}
	})

	t.Run("non-empty GPT areas and 4K sector 0 tail are skipped", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			ss       int64
			baseOff  int64
			wantSkip string
		}{
			{"primary GPT area non-empty", 512, 2 * 512, "primary GPT area is not empty"},
			{"backup GPT area non-empty", 512, diskSize - 512, "backup GPT area is not empty"},
			{"4K sector 0 non-empty tail", 4096, 512, "sector 0 is not empty"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				base := make([]byte, diskSize)
				base[tc.baseOff] = 0x42
				vhdxPath, sum, warns := rebuild(t, "nonempty.vhdx", bytesLayer(base), diskSize, []diskLayer{p1}, tc.ss)
				if sum.Note != "" || len(warns) != 1 || !strings.Contains(warns[0], tc.wantSkip) {
					t.Fatalf("sum=%+v warns=%q, want %q", sum, warns, tc.wantSkip)
				}
				readAt, _, _ := openTestVHDX(t, vhdxPath)
				if readAt(tc.baseOff, 1)[0] != 0x42 {
					t.Fatal("stored data was clobbered")
				}
			})
		}
	})

	t.Run("damaged GPT areas are skipped", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			dmgStart int64
			dmgEnd   int64
			wantSkip string
		}{
			{"primary GPT entry array damaged", 2 * 512, 4 * 512, "primary GPT area is damaged"},
			{"backup GPT area damaged", diskSize - 64*1024, diskSize, "backup GPT area is damaged"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				base := damagedLayer{bytesLayer: bytesLayer(make([]byte, diskSize)), start: tc.dmgStart, end: tc.dmgEnd}
				vhdxPath, sum, warns := rebuild(t, "damaged.vhdx", base, diskSize, []diskLayer{p1}, 512)
				if sum.Note != "" || sum.Problems != 1 {
					t.Fatalf("sum=%+v warns=%q", sum, warns)
				}
				if all := strings.Join(warns, "\n"); !strings.Contains(all, tc.wantSkip) {
					t.Fatalf("warns = %q, want %q", warns, tc.wantSkip)
				}
				readAt, _, _ := openTestVHDX(t, vhdxPath)
				if !isAllZero(readAt(512, 512)) {
					t.Fatal("expected LBA 1 to remain zero when GPT area is damaged")
				}
			})
		}
	})

	t.Run("raw img does not synthesize GPT", func(t *testing.T) {
		rawPath, sum, warns := rebuild(t, "raw.img", bytesLayer(make([]byte, 512)), 512, []diskLayer{p1}, 512)
		if sum.Note != "" || len(warns) != 1 || !strings.Contains(warns[0], "no partition table") {
			t.Fatalf("sum=%+v warns=%q", sum, warns)
		}
		raw, err := os.ReadFile(rawPath)
		if err != nil {
			t.Fatal(err)
		}
		if !isAllZero(raw[:1024]) {
			t.Fatal("raw .img should not synthesize MBR or GPT")
		}
	})
}

func TestRebuildWholeDiskSynthesizeVHDX(t *testing.T) {
	for _, file := range []string{"tibx-exfat-partition.tibx", "windows-exfat-partition.tib"} {
		t.Run(file, func(t *testing.T) {
			arch := openArchive(t, filepath.Join(fixturesDir(t), file))
			var warns []string
			ds := openDiskSlice(t, arch, SnapshotOptions{Warn: func(s string) { warns = append(warns, s) }})

			disk, err := ds.OpenDisk(DiskOptions{})
			if err != nil {
				t.Fatal(err)
			}
			origSec0 := make([]byte, 512)
			if _, err := disk.ReadAt(origSec0, 0); err != nil {
				t.Fatal(err)
			}

			dir := t.TempDir()
			partRaw := filepath.Join(dir, "part.img")
			wholeVHDX := filepath.Join(dir, "whole.vhdx")
			if _, err := ds.Rebuild(t.Context(), RebuildOptions{Output: partRaw, Partition: 1, Jobs: 2}); err != nil {
				t.Fatalf("rebuild raw part: %v", err)
			}
			sum, err := ds.Rebuild(t.Context(), RebuildOptions{Output: wholeVHDX, Jobs: 2})
			if err != nil {
				t.Fatalf("rebuild whole vhdx: %v", err)
			}
			if sum.Problems != 0 || len(warns) != 0 {
				t.Fatalf("problems=%d warns=%q", sum.Problems, warns)
			}
			if !strings.Contains(sum.Note, "protective MBR") || !strings.Contains(sum.Note, "wrote a synthetic GPT") {
				t.Fatalf("Note = %q", sum.Note)
			}

			readAt, virtSize, ss := openTestVHDX(t, wholeVHDX)
			if virtSize != sum.Size || virtSize != disk.Size() {
				t.Fatalf("virtSize=%d sum=%d disk=%d", virtSize, sum.Size, disk.Size())
			}
			// Sector 0 (including Windows boot code and disk signature) must be preserved byte-for-byte.
			if !bytes.Equal(readAt(0, 512), origSec0) {
				t.Fatal("sector 0 was modified")
			}

			partDesc := ds.Partitions()[0]
			partOff := int64(partDesc.FirstSector) * ss
			assertValidGPTStructures(t, readAt, virtSize, ss, []diskLayer{{
				desc:   partDesc,
				offset: partOff,
				size:   partDesc.Size,
			}})
			wantPart, err := os.ReadFile(partRaw)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(readAt(partOff, int64(len(wantPart))), wantPart) {
				t.Fatal("partition bytes in whole-disk VHDX differ from raw partition rebuild")
			}
		})
	}
}

func TestRebuildAbsentPartitionsNote(t *testing.T) {
	const note = absentPartitionNote
	for _, tc := range []struct {
		file, out string
		partition int
		want      string
	}{
		{"windows-ntfs-partition.tib", "a.vhdx", 0, note},
		{"tibx-fat16-partition.tibx", "a.vhdx", 0, note},
		{"tibx-fat16-partition.tibx", "a.vhdx", 1, ""},
		{"tibx-fat16-partition.tibx", "a.img", 0, ""},
		{"whole-disk.tib", "a.vhdx", 0, ""},
		{"windows-gpt-disk.tib", "a.vhdx", 0, ""},
	} {
		t.Run(fmt.Sprintf("%s %s %d", tc.file, tc.out, tc.partition), func(t *testing.T) {
			ds := openDiskSlice(t, openArchive(t, filepath.Join(fixturesDir(t), tc.file)), SnapshotOptions{})
			sum, err := ds.Rebuild(t.Context(), RebuildOptions{Output: filepath.Join(t.TempDir(), tc.out), Partition: tc.partition, Jobs: 2})
			if err != nil {
				t.Fatal(err)
			}
			if sum.Note != tc.want {
				t.Fatalf("Note = %q, want %q", sum.Note, tc.want)
			}
		})
	}
}
