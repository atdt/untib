package tib

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"slices"

	"github.com/atdt/untib/internal/guid"
)

const (
	maxGPTTableBytes  = 16 << 20
	gptEntryCount     = 128
	gptEntrySize      = 128
	gptTableBytes     = gptEntryCount * gptEntrySize
	wrappedPartOffset = 1 << 20
)

var (
	guidBasicData = guid.Make(0xebd0a0a2, 0xb9e5, 0x4433, [8]byte{0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7})
	guidLinuxData = guid.Make(0x0fc63daf, 0x8483, 0x4772, [8]byte{0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4})
	guidLinuxSwap = guid.Make(0x0657fd6d, 0xa4ab, 0x43c4, [8]byte{0x84, 0xe5, 0x09, 0x33, 0xc8, 0x4b, 0x4f, 0x4f})
	guidLinuxLVM  = guid.Make(0xe6d6d379, 0xf507, 0x44c2, [8]byte{0xa2, 0x3c, 0x23, 0x8f, 0x2a, 0x3d, 0xf9, 0x28})
	guidAppleHFS  = guid.Make(0x48465300, 0x0000, 0x11aa, [8]byte{0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec, 0xac})
	guidAppleAPFS = guid.Make(0x7c3457ef, 0x0000, 0x11aa, [8]byte{0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec, 0xac})
)

func gptPartitionTypeGUID(fsType string) [16]byte {
	switch fsType {
	case "ext2", "ext3", "ext4", "XFS", "JFS", "ReiserFS", "Reiser4", "GFS2":
		return guidLinuxData
	case "Linux swap":
		return guidLinuxSwap
	case "LVM PV":
		return guidLinuxLVM
	case "HFS+", "HFSX":
		return guidAppleHFS
	case "APFS":
		return guidAppleAPFS
	default:
		return guidBasicData
	}
}

type readWriterAt interface {
	io.ReaderAt
	io.WriterAt
}

type gptHeader struct {
	Signature [8]byte
	Revision  uint32
	Length    uint32
	CRC       uint32
	Reserved  uint32
	Current   uint64
	Backup    uint64
	First     uint64
	Last      uint64
	DiskGUID  [16]byte
	Table     uint64
	Count     uint32
	Stride    uint32
	TableCRC  uint32
}

func backupGPT(r io.ReaderAt, sectorSize, size int64, warn WarnFunc) (int64, []byte, error) {
	if sectorSize < 512 || sectorSize > 65536 || size < 3*sectorSize {
		return 0, nil, nil
	}
	raw := make([]byte, sectorSize)
	if err := readFullAt(r, raw, sectorSize); err != nil {
		return 0, nil, err
	}
	if !bytes.HasPrefix(raw, []byte("EFI PART")) {
		return 0, nil, nil
	}
	lastSector := make([]byte, sectorSize)
	if err := readFullAt(r, lastSector, size-sectorSize); err != nil {
		return 0, nil, err
	}
	if !isAllZero(lastSector) {
		return 0, nil, nil
	}

	var h gptHeader
	_, _ = binary.Decode(raw[:92], binary.LittleEndian, &h)

	tableSize := uint64(h.Count) * uint64(h.Stride)
	sectors := (tableSize + uint64(sectorSize) - 1) / uint64(sectorSize)
	if h.Backup < sectors {
		warnf(warn, "cannot reconstruct secondary GPT from primary header")
		return 0, nil, nil
	}
	backupTable := h.Backup - sectors

	clear(raw[16:20])
	valid := h.Length >= 92 && int64(h.Length) <= sectorSize &&
		crc32.ChecksumIEEE(raw[:h.Length]) == h.CRC &&
		h.Current == 1 &&
		uint64(size)%uint64(sectorSize) == 0 &&
		h.Backup == uint64(size)/uint64(sectorSize)-1 &&
		h.Table >= 2 &&
		h.Table <= h.First && sectors <= h.First-h.Table &&
		h.First <= h.Last && h.Last < backupTable &&
		h.Stride >= 128 &&
		tableSize > 0 && tableSize <= maxGPTTableBytes
	if !valid {
		warnf(warn, "cannot reconstruct secondary GPT from primary header")
		return 0, nil, nil
	}

	// Never replace data present in the archive.
	offset := int64(backupTable) * sectorSize
	backupArea := make([]byte, size-offset)
	if err := readFullAt(r, backupArea, offset); err != nil {
		return 0, nil, err
	}
	if !isAllZero(backupArea) {
		return 0, nil, nil
	}
	entries := make([]byte, tableSize)
	if err := readFullAt(r, entries, int64(h.Table)*sectorSize); err != nil {
		return 0, nil, err
	}
	if crc32.ChecksumIEEE(entries) != h.TableCRC {
		warnf(warn, "cannot reconstruct secondary GPT: invalid partition array")
		return 0, nil, nil
	}

	h.Current, h.Backup = h.Backup, h.Current
	h.Table = backupTable
	h.CRC = 0
	_, _ = binary.Encode(raw[:92], binary.LittleEndian, h)
	binary.LittleEndian.PutUint32(raw[16:20], crc32.ChecksumIEEE(raw[:h.Length]))

	copy(backupArea, entries)
	copy(backupArea[int64(h.Current)*sectorSize-offset:], raw[:h.Length])
	return offset, backupArea, nil
}

// restoreBackupGPT writes the reconstructed secondary GPT patch to rw when
// applicable.
func restoreBackupGPT(rw readWriterAt, sectorSize, size int64, warn WarnFunc) error {
	off, patch, err := backupGPT(rw, sectorSize, size, warn)
	if err != nil || len(patch) == 0 {
		return err
	}
	_, err = rw.WriteAt(patch, off)
	return err
}

func checkPartitionTable(r io.ReaderAt, layout diskLayout) error {
	if !layout.wantGPT || layout.sectorSize < 512 || layout.sectorSize > 65536 {
		return nil
	}
	hasPart := slices.ContainsFunc(layout.layers, func(l diskLayer) bool {
		return l.desc.Kind == "partition" && l.desc.Partition > 0
	})
	if !hasPart {
		return nil
	}
	head := make([]byte, 2*layout.sectorSize)
	if err := readFullAt(r, head, 0); err != nil {
		return nil
	}
	mbr, next := head[:512], head[layout.sectorSize:]
	if isAllZero(mbr) {
		return errors.New("the archive has no partition table for this disk")
	}
	if mbr[510] != 0x55 || mbr[511] != 0xaa || bytes.HasPrefix(next, []byte("EFI PART")) {
		return nil
	}
	for i := range 4 {
		if mbr[446+16*i+4] == 0xee {
			return errors.New("the archive has a protective MBR but no GPT header for this disk")
		}
	}
	return nil
}

func protectiveMBR(ss int64, lastLBA uint64) []byte {
	mbr := make([]byte, ss)
	copy(mbr[446:], []byte{0, 0, 2, 0, 0xee, 0xff, 0xff, 0xff, 1, 0, 0, 0})
	binary.LittleEndian.PutUint32(mbr[458:], uint32(min(lastLBA, math.MaxUint32)))
	mbr[510], mbr[511] = 0x55, 0xaa
	return mbr
}

func buildPrimaryGPT(parts []diskLayer, ss int64, lastLBA uint64) []byte {
	le := binary.LittleEndian
	tableSectors := uint64(gptTableBytes / ss)
	buf := make([]byte, ss+gptTableBytes)
	header, entries := buf[:ss], buf[ss:]
	for i, p := range parts {
		ent := entries[i*gptEntrySize : (i+1)*gptEntrySize]
		typeGUID, partGUID := gptPartitionTypeGUID(p.desc.FSType), guid.Random()
		copy(ent, typeGUID[:])
		copy(ent[16:], partGUID[:])
		le.PutUint64(ent[32:], uint64(p.offset/ss))
		le.PutUint64(ent[40:], uint64((p.offset+p.size)/ss)-1)
	}
	h := gptHeader{
		Signature: [8]byte([]byte("EFI PART")),
		Revision:  0x00010000,
		Length:    92,
		Current:   1,
		Backup:    lastLBA,
		First:     2 + tableSectors,
		Last:      lastLBA - tableSectors - 1,
		DiskGUID:  guid.Random(),
		Table:     2,
		Count:     gptEntryCount,
		Stride:    gptEntrySize,
		TableCRC:  crc32.ChecksumIEEE(entries),
	}
	_, _ = binary.Encode(header[:92], le, h)
	le.PutUint32(header[16:], crc32.ChecksumIEEE(header[:92]))
	return buf
}

// wrapInGPT returns a whole-disk layout that places a single-partition layout
// at 1 MiB behind a protective MBR and primary GPT. As for any disk layout with
// wantGPT, the secondary GPT is derived from the primary.
func wrapInGPT(part diskLayout) (diskLayout, error) {
	ss := cmp.Or(part.sectorSize, 512)
	if ss != 512 && ss != 4096 {
		return diskLayout{}, fmt.Errorf("cannot wrap partition in a GPT: unsupported sector size %d", ss)
	}
	const align = 1 << 20
	if part.size <= 0 || part.size%ss != 0 || part.size > math.MaxInt64-3*align {
		return diskLayout{}, fmt.Errorf("cannot wrap partition in a GPT: invalid size %d for %d-byte sectors", part.size, ss)
	}
	if len(part.layers) != 1 || part.layers[0].offset != 0 || part.layers[0].size != part.size {
		return diskLayout{}, errors.New("cannot wrap partition in a GPT: expected one partition layer matching image size")
	}
	tableSectors := gptTableBytes / ss
	diskSize := (wrappedPartOffset + part.size + (tableSectors+1)*ss + align - 1) &^ (align - 1)
	lastLBA := uint64(diskSize/ss) - 1

	p := part.layers[0]
	p.offset = wrappedPartOffset
	head := append(protectiveMBR(ss, lastLBA), buildPrimaryGPT([]diskLayer{p}, ss, lastLBA)...)
	layers := []diskLayer{
		{desc: DiskDescriptor{Kind: "disk"}, size: int64(len(head)), src: bytesLayer(head)},
		p,
	}
	return diskLayout{
		desc:       DiskDescriptor{Kind: "disk"},
		size:       diskSize,
		sectorSize: ss,
		layers:     layers,
		wantGPT:    true,
	}, nil
}

func overlapsAny(ranges []byteRange, start, end int64) bool {
	for _, r := range ranges {
		if r.start < end && r.end > start {
			return true
		}
	}
	return false
}

func handleMissingPartitionTable(rw readWriterAt, layout diskLayout, isVHDX bool, diskDamaged []byteRange, warn WarnFunc) (string, error) {
	reason := checkPartitionTable(rw, layout)
	if reason == nil {
		return "", nil
	}
	if !isVHDX {
		warnf(warn, "%v; use -partition to read partitions separately", reason)
		return "", nil
	}
	wrote, skip, err := synthesizeDiskGPT(rw, layout, diskDamaged)
	if err != nil {
		return "", err
	}
	if wrote {
		return fmt.Sprintf("%v; wrote a synthetic GPT", reason), nil
	}
	warnf(warn, "%v; cannot synthesize GPT (%s); use -partition to read partitions separately", reason, skip)
	return "", nil
}

// synthesizeDiskGPT writes a primary GPT (and a protective MBR if sector 0 is
// empty) in-place on a whole-disk image whose partition table is missing. A
// lone protective MBR in sector 0 is preserved untouched; a hybrid MBR or any
// damaged or non-empty GPT area causes synthesis to be skipped with a reason.
// The caller writes the secondary GPT via restoreBackupGPT.
func synthesizeDiskGPT(rw readWriterAt, layout diskLayout, diskDamaged []byteRange) (wrote bool, skipReason string, err error) {
	ss := layout.sectorSize
	tableSectors := uint64(gptTableBytes / ss)
	totalSectors := uint64(layout.size / ss)
	if totalSectors <= 2+2*tableSectors+1 {
		return false, "disk is too small for GPT", nil
	}
	firstUsable := 2 + tableSectors
	lastLBA := totalSectors - 1
	backupTable := lastLBA - tableSectors
	lastUsable := backupTable - 1

	var parts []diskLayer
	for _, l := range layout.layers {
		if l.desc.Kind == "partition" && l.desc.Partition > 0 {
			parts = append(parts, l)
		}
	}
	slices.SortFunc(parts, func(a, b diskLayer) int {
		return cmp.Compare(a.desc.Partition, b.desc.Partition)
	})
	if len(parts) > gptEntryCount {
		return false, fmt.Sprintf("too many partitions (%d)", len(parts)), nil
	}
	for _, p := range parts {
		if p.offset < 0 || p.size <= 0 || p.offset%ss != 0 || p.size%ss != 0 {
			return false, fmt.Sprintf("partition %d is not sector-aligned", p.desc.Partition), nil
		}
		startLBA := uint64(p.offset / ss)
		endLBA := startLBA + uint64(p.size/ss) - 1
		if startLBA < firstUsable {
			return false, fmt.Sprintf("partition %d overlaps the primary GPT area", p.desc.Partition), nil
		}
		if endLBA > lastUsable {
			return false, fmt.Sprintf("partition %d overlaps the backup GPT area", p.desc.Partition), nil
		}
	}

	if overlapsAny(diskDamaged, 0, int64(firstUsable)*ss) {
		return false, "primary GPT area is damaged", nil
	}
	backupOff := int64(backupTable) * ss
	if overlapsAny(diskDamaged, backupOff, layout.size) {
		return false, "backup GPT area is damaged", nil
	}

	sec0 := make([]byte, ss)
	if err := readFullAt(rw, sec0, 0); err != nil {
		return false, "", err
	}
	zeroMBR := isAllZero(sec0)
	if !zeroMBR {
		if sec0[510] != 0x55 || sec0[511] != 0xaa {
			return false, "sector 0 is not empty", nil
		}
		eeCount, otherCount := 0, 0
		for i := range 4 {
			ent := sec0[446+16*i : 446+16*(i+1)]
			if isAllZero(ent) {
				continue
			}
			if ent[4] == 0xee {
				eeCount++
			} else {
				otherCount++
			}
		}
		if otherCount > 0 {
			return false, "hybrid MBR", nil
		}
		if eeCount != 1 {
			return false, "unrecognized MBR", nil
		}
	}

	if ok, err := readsAsZeros(rw, ss, ss+gptTableBytes); err != nil {
		return false, "", err
	} else if !ok {
		return false, "primary GPT area is not empty", nil
	}
	if ok, err := readsAsZeros(rw, backupOff, layout.size-backupOff); err != nil {
		return false, "", err
	} else if !ok {
		return false, "backup GPT area is not empty", nil
	}

	if zeroMBR {
		if _, err := rw.WriteAt(protectiveMBR(ss, lastLBA), 0); err != nil {
			return false, "", err
		}
	}
	if _, err := rw.WriteAt(buildPrimaryGPT(parts, ss, lastLBA), ss); err != nil {
		return false, "", err
	}
	return true, "", nil
}

const absentPartitionNote = "this backup does not include all of the disk's partitions. If Windows offers to format one, click Cancel."

// hasAbsentPartition reports whether the MBR lists a primary partition that
// has no layer.
func hasAbsentPartition(r io.ReaderAt, layout diskLayout) bool {
	mbr := make([]byte, 512)
	if err := readFullAt(r, mbr, 0); err != nil || mbr[510] != 0x55 || mbr[511] != 0xaa {
		return false
	}
	for e := range slices.Chunk(mbr[446:510], 16) {
		switch e[4] {
		case 0, 0x05, 0x0f, 0x85, 0xee: // empty, extended, or protective
			continue
		}
		start := int64(binary.LittleEndian.Uint32(e[8:])) * cmp.Or(layout.sectorSize, 512)
		if !slices.ContainsFunc(layout.layers, func(l diskLayer) bool {
			return l.desc.Kind == "partition" && l.offset == start
		}) {
			return true
		}
	}
	return false
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
