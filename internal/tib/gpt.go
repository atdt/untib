package tib

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"slices"
)

const maxGPTTableBytes = 16 << 20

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

// warnMissingPartitionTable warns when a whole-disk image contains partitions
// but sector 0 is empty, or a protective MBR has no GPT header after it.
func warnMissingPartitionTable(r io.ReaderAt, layout diskLayout, warn WarnFunc) {
	if err := checkPartitionTable(r, layout); err != nil {
		warnf(warn, "%v; use -partition to read partitions separately", err)
	}
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
