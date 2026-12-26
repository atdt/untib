package tib

import (
	"encoding/binary"
	"io"
	"math/bits"
)

const fatCopyBytes = 1 << 20

// fatMirror is an all-zero FAT copy at dst whose contents are read from the
// first FAT at src.
type fatMirror struct {
	src, dst, size int64
}

// parseFATGeometry returns the byte offset of the first FAT, the byte length
// of one FAT, and the number of mirrored copies. ok is false if boot is not a
// FAT boot sector, the FATs exceed volSize, or FAT32 mirroring is disabled.
func parseFATGeometry(boot []byte, volSize int64) (first, size int64, copies int, ok bool) {
	le := binary.LittleEndian
	sector := int64(le.Uint16(boot[11:]))
	clusterSectors := boot[13]
	reserved := int64(le.Uint16(boot[14:]))
	copies = int(boot[16])
	rootEntries := le.Uint16(boot[17:])
	total := int64(le.Uint16(boot[19:]))
	if total == 0 {
		total = int64(le.Uint32(boot[32:]))
	}
	media := boot[21]
	fatSectors := int64(le.Uint16(boot[22:]))
	if fatSectors == 0 {
		fatSectors = int64(le.Uint32(boot[36:]))
		if rootEntries != 0 || le.Uint16(boot[40:])&0x80 != 0 {
			return 0, 0, 0, false
		}
	} else if rootEntries == 0 {
		return 0, 0, 0, false
	}
	ok = boot[510] == 0x55 && boot[511] == 0xaa &&
		(boot[0] == 0xeb || boot[0] == 0xe9) &&
		sector >= 512 && sector <= 4096 && bits.OnesCount64(uint64(sector)) == 1 &&
		bits.OnesCount8(clusterSectors) == 1 &&
		reserved > 0 && copies > 0 && fatSectors > 0 &&
		(media == 0xf0 || media >= 0xf8) &&
		reserved+int64(copies)*fatSectors < total &&
		total <= volSize/sector
	return reserved * sector, fatSectors * sector, copies, ok
}

// findFATMirrors returns the FAT copies to fill from the first FAT for each
// FAT volume that starts at a layer boundary. A copy with any nonzero byte is
// left alone. A read error skips that volume, so the rest stays readable.
func findFATMirrors(r io.ReaderAt, layers []diskLayer, warn WarnFunc) []fatMirror {
	var out []fatMirror
	for _, l := range layers {
		found, err := volumeFATMirrors(r, l)
		if err != nil {
			if l.mayBe("FAT") {
				warnf(warn, "cannot check FAT copies of %s: %v", l.name(), err)
			}
			continue
		}
		out = append(out, found...)
	}
	return out
}

func volumeFATMirrors(r io.ReaderAt, l diskLayer) ([]fatMirror, error) {
	boot := make([]byte, 512)
	if l.size < int64(len(boot)) {
		return nil, nil
	}
	if err := readFullAt(r, boot, l.offset); err != nil {
		return nil, err
	}
	first, size, copies, ok := parseFATGeometry(boot, l.size)
	if !ok || copies < 2 {
		return nil, nil
	}
	src := l.offset + first
	// The first FAT entry repeats the media byte from the boot sector.
	var entry [2]byte
	if err := readFullAt(r, entry[:], src); err != nil {
		return nil, err
	}
	if entry[0] != boot[21] || entry[1] != 0xff {
		return nil, nil
	}
	var out []fatMirror
	for i := 1; i < copies; i++ {
		dst := src + int64(i)*size
		zero, err := readsAsZeros(r, dst, size)
		if err != nil {
			return nil, err
		}
		if zero {
			out = append(out, fatMirror{src: src, dst: dst, size: size})
		}
	}
	return out, nil
}

func readsAsZeros(r io.ReaderAt, off, size int64) (bool, error) {
	buf := make([]byte, min(size, fatCopyBytes))
	for pos := int64(0); pos < size; pos += int64(len(buf)) {
		b := buf[:min(int64(len(buf)), size-pos)]
		if err := readFullAt(r, b, off+pos); err != nil {
			return false, err
		}
		if !isAllZero(b) {
			return false, nil
		}
	}
	return true, nil
}

// copyFATMirrors copies the first FAT over each omitted copy. It warns if it
// cannot read the first FAT.
func copyFATMirrors(r io.ReaderAt, w io.WriterAt, mirrors []fatMirror, warn WarnFunc) error {
	for _, m := range mirrors {
		buf := make([]byte, min(m.size, fatCopyBytes))
		for pos := int64(0); pos < m.size; pos += int64(len(buf)) {
			b := buf[:min(int64(len(buf)), m.size-pos)]
			if err := readFullAt(r, b, m.src+pos); err != nil {
				warnf(warn, "cannot restore FAT copy at offset %d: %v", m.dst, err)
				break
			}
			if isAllZero(b) {
				continue
			}
			if _, err := w.WriteAt(b, m.dst+pos); err != nil {
				return err
			}
		}
	}
	return nil
}
