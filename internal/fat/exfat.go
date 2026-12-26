package fat

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"unicode/utf16"
)

const (
	exFATMagic      = "EXFAT   "
	maxExFATDirSize = 256 << 20
	unitsPerName    = 15

	// Entry types. Entries without bit 7 are not in use, and those with bit 6
	// belong to an entry before them.
	typeInUse     = 0x80
	typeSecondary = 0x40
	typeBenign    = 0x20
	typeBitmap    = 0x81
	typeUpcase    = 0x82
	typeLabel     = 0x83
	typeFile      = 0x85
	typeStream    = 0xc0
	typeName      = 0xc1

	streamAllocated  = 0x01
	streamContiguous = 0x02
)

func isExFAT(boot []byte) bool {
	return string(boot[3:11]) == exFATMagic
}

func (v *FS) parseExFATBoot(b []byte) error {
	sectorShift, clusterShift, copies := b[108], b[109], int64(b[110])
	if b[510] != 0x55 || b[511] != 0xaa || sectorShift < 9 || sectorShift > 12 || clusterShift > 25-sectorShift ||
		copies < 1 || copies > 2 {
		return errors.New("invalid exFAT geometry")
	}
	sector := int64(1) << sectorShift
	if err := v.checkBootSum(sector); err != nil {
		return err
	}
	if major, minor := b[105], b[104]; major != 1 {
		return fmt.Errorf("unsupported exFAT revision %d.%02d", major, minor)
	}
	v.exFAT = true
	v.entryBits = 32
	v.endOfChain = 0xffffffff
	v.clusterSize = sector << clusterShift
	v.tableSize = int64(le.Uint32(b[84:])) * sector
	// Bit 0 of the flags means that the second FAT is the current one.
	active := int64(b[106] & 1)
	v.table = int64(le.Uint32(b[80:]))*sector + active*v.tableSize
	v.data = int64(le.Uint32(b[88:])) * sector
	v.clusters = min(int64(le.Uint32(b[92:])), v.tableSize/4-firstCluster)
	v.rootCluster = le.Uint32(b[96:])
	if active >= copies || v.clusters <= 0 || v.table < 12*sector || v.data < v.table+v.tableSize {
		return errors.New("invalid exFAT geometry")
	}
	return nil
}

// checkBootSum checks the first 11 sectors against the checksum that fills the
// one after them.
func (v *FS) checkBootSum(sector int64) error {
	b := make([]byte, 12*sector)
	if err := readFull(v.r, b, 0); err != nil {
		return fmt.Errorf("boot region: %w", err)
	}
	if le.Uint32(b[11*sector:]) != bootSum(b[:11*sector]) {
		return errors.New("exFAT boot region is damaged: wrong checksum")
	}
	return nil
}

func bootSum(b []byte) uint32 {
	var sum uint32
	for i, c := range b {
		// These bytes change while the volume is in use.
		if i != 106 && i != 107 && i != 112 {
			sum = sum>>1 | sum<<31
			sum += uint32(c)
		}
	}
	return sum
}

// contiguous returns the single extent and cluster count for a stream
// that does not use the FAT.
func (v *FS) contiguous(cluster uint32, size int64) ([]extent, int64, error) {
	count := (size + v.clusterSize - 1) / v.clusterSize
	if !v.valid(cluster) || count > v.clusters-(int64(cluster)-firstCluster) {
		return nil, 0, fmt.Errorf("%d clusters from %d are outside the volume", count, cluster)
	}
	return []extent{{cluster: int64(cluster), count: count}}, count, nil
}

// parseSets parses the entry sets of an exFAT directory. It leaves out damaged
// sets and returns an error for the first.
func (v *FS) parseSets(b []byte) ([]dirEntry, error) {
	var entries []dirEntry
	var firstErr error
	fail := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}
	for len(b) >= slotSize && b[0] != 0 {
		used := slotSize
		switch t := b[0]; {
		case t&typeInUse == 0, t == typeBitmap, t == typeUpcase, t == typeLabel:
		case t == typeFile:
			e, n, err := v.parseSet(b)
			if err != nil {
				fail(err)
				break
			}
			entries = append(entries, e)
			used = n
		case t&typeSecondary != 0:
			fail(errors.New("directory has a part of an entry without its start"))
		case t&typeBenign != 0:
			// Its secondary entries follow, as many as the second byte says.
			n := slotSize * (1 + int(b[1]))
			if n > len(b) || setSum(b[:n]) != le.Uint16(b[2:]) {
				fail(fmt.Errorf("directory has a damaged entry of type %#x", t))
				break
			}
			used = n
		default:
			fail(fmt.Errorf("directory has an entry of unknown type %#x", t))
		}
		b = b[used:]
	}
	return entries, firstErr
}

// parseSet parses the file entry at the start of b and the entries that belong
// to it, and returns their length.
func (v *FS) parseSet(b []byte) (dirEntry, int, error) {
	damaged := errors.New("directory has a damaged entry")
	n := slotSize * (1 + int(b[1]))
	if n < 3*slotSize || n > len(b) {
		return dirEntry{}, 0, damaged
	}
	b = b[:n]
	stream := b[slotSize : 2*slotSize]
	length := int(stream[3])
	nameSlots := (length + unitsPerName - 1) / unitsPerName
	if stream[0] != typeStream || length == 0 || n < slotSize*(2+nameSlots) {
		return dirEntry{}, 0, damaged
	}
	units := make([]uint16, 0, nameSlots*unitsPerName)
	for slot := range nameSlots {
		s := b[slotSize*(2+slot):][:slotSize]
		if s[0] != typeName {
			return dirEntry{}, 0, damaged
		}
		for ; len(s) > 2; s = s[2:] {
			units = append(units, le.Uint16(s[2:]))
		}
	}
	name := string(utf16.Decode(units[:length]))

	if setSum(b) != le.Uint16(b[2:]) {
		return dirEntry{}, 0, fmt.Errorf("the entry of %q is damaged: wrong checksum", name)
	}
	if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "/\x00") {
		return dirEntry{}, 0, fmt.Errorf("invalid file name %q", name)
	}
	for rest := b[slotSize*(2+nameSlots):]; len(rest) > 0; rest = rest[slotSize:] {
		if t := rest[0]; t&typeInUse != 0 && t&typeBenign == 0 {
			return dirEntry{}, 0, fmt.Errorf("the entry of %q has a part of unknown type %#x", name, t)
		}
	}
	e := dirEntry{
		name:       name,
		cluster:    le.Uint32(stream[20:]),
		size:       int64(le.Uint64(stream[24:])),
		written:    int64(le.Uint64(stream[8:])),
		contiguous: stream[1]&streamContiguous != 0,
		isDir:      le.Uint16(b[4:])&attrDirectory != 0,
		clock:      le.Uint16(b[12:]),
		date:       le.Uint16(b[14:]),
		hundredths: b[21],
		zone:       b[23],
	}
	if e.size < 0 || e.size > v.clusters*v.clusterSize || e.written < 0 || e.written > e.size ||
		e.size > 0 && stream[1]&streamAllocated == 0 {
		return dirEntry{}, 0, fmt.Errorf("the entry of %q has an invalid size", name)
	}
	return e, n, nil
}

// setSum returns the checksum of an entry set, which is stored in bytes 2 and 3.
func setSum(b []byte) uint16 {
	var sum uint16
	for i, c := range b {
		if i != 2 && i != 3 {
			sum = sum>>1 | sum<<15
			sum += uint16(c)
		}
	}
	return sum
}
