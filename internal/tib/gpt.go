package tib

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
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

// restoreBackupGPT reconstructs the secondary GPT at the end of an image when
// Acronis saved only the primary GPT and left the secondary area zeroed.
func restoreBackupGPT(rw readWriterAt, sectorSize, size int64, warn WarnFunc) error {
	if sectorSize < 512 || sectorSize > 65536 || size < 3*sectorSize {
		return nil
	}
	raw, err := readAtSlice(rw, sectorSize, int(sectorSize))
	if err != nil {
		return err
	}
	if len(raw) < 92 || !bytes.HasPrefix(raw, []byte("EFI PART")) {
		return nil
	}
	lastSector, err := readAtSlice(rw, size-sectorSize, int(sectorSize))
	if err != nil {
		return err
	}
	if !isAllZero(lastSector) {
		return nil
	}

	var h gptHeader
	if _, err := binary.Decode(raw[:92], binary.LittleEndian, &h); err != nil {
		return err
	}

	tableSize := uint64(h.Count) * uint64(h.Stride)
	sectors := (tableSize + uint64(sectorSize) - 1) / uint64(sectorSize)
	if h.Backup < sectors {
		warnf(warn, "cannot reconstruct secondary GPT from primary header")
		return nil
	}
	backupTable := h.Backup - sectors

	clear(raw[16:20])
	valid := h.Length >= 92 && int64(h.Length) <= sectorSize &&
		crc32.ChecksumIEEE(raw[:h.Length]) == h.CRC &&
		h.Current == 1 &&
		(h.Backup+1)*uint64(sectorSize) == uint64(size) &&
		h.Table >= 2 &&
		h.Table+sectors <= h.First && h.First <= h.Last && h.Last < backupTable &&
		h.Stride >= 128 &&
		tableSize > 0 && tableSize <= maxGPTTableBytes
	if !valid {
		warnf(warn, "cannot reconstruct secondary GPT from primary header")
		return nil
	}

	// Never replace data present in the archive.
	offset := int64(backupTable) * sectorSize
	backupArea, err := readAtSlice(rw, offset, int(size-offset))
	if err != nil {
		return err
	}
	if !isAllZero(backupArea) {
		return nil
	}
	entries, err := readAtSlice(rw, int64(h.Table)*sectorSize, int(tableSize))
	if err != nil {
		return err
	}
	if uint64(len(entries)) != tableSize || crc32.ChecksumIEEE(entries) != h.TableCRC {
		warnf(warn, "cannot reconstruct secondary GPT: invalid partition array")
		return nil
	}

	h.Current, h.Backup = h.Backup, h.Current
	h.Table = backupTable
	h.CRC = 0
	if _, err := binary.Encode(raw[:92], binary.LittleEndian, h); err != nil {
		return err
	}
	binary.LittleEndian.PutUint32(raw[16:20], crc32.ChecksumIEEE(raw[:h.Length]))

	if _, err := rw.WriteAt(entries, offset); err != nil {
		return err
	}
	_, err = rw.WriteAt(raw[:h.Length], int64(h.Current)*sectorSize)
	return err
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
