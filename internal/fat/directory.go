package fat

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"unicode/utf16"
)

const (
	attrVolumeLabel = 0x08
	attrDirectory   = 0x10
	attrLongName    = 0x0f

	lowercaseBase      = 0x08
	lowercaseExtension = 0x10

	dotName    = ".          "
	dotDotName = "..         "

	unitsPerSlot = 13
	maxNameSlots = 20
)

// codePage437 has the characters 0x80 to 0xff.
var codePage437 = []rune("ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐" +
	"└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u00a0")

type directory struct {
	entries []dirEntry // sorted by name
	// err is why entries is incomplete or ambiguous, if it is.
	err error
}

type dirEntry struct {
	name string
	// The first cluster of the contents, and of the directory that holds the
	// entry, or 0 if that is the root.
	cluster, parent uint32
	size            int64
	written         int64 // bytes of size that are not implied zeros
	contiguous      bool  // exFAT only: the clusters do not use the FAT
	isDir           bool
	date, clock     uint16
	// exFAT only: hundredths of a second to add to clock, and the time zone.
	hundredths, zone byte
}

// rootEntry stands for the root directory, which no other directory lists.
var rootEntry = dirEntry{name: ".", isDir: true}

func (d *directory) lookup(name string) (dirEntry, error) {
	i, ok := slices.BinarySearchFunc(d.entries, name, func(e dirEntry, name string) int {
		return strings.Compare(e.name, name)
	})
	switch {
	case !ok && d.err != nil:
		return dirEntry{}, d.err
	case !ok:
		return dirEntry{}, fs.ErrNotExist
	case i+1 < len(d.entries) && d.entries[i+1].name == name:
		return dirEntry{}, duplicateError(name)
	}
	return d.entries[i], nil
}

func duplicateError(name string) error {
	return fmt.Errorf("directory has several entries named %q", name)
}

// readDirectory returns the directory that e names. It keeps recent
// directories, because opening a path reads each directory on it.
func (v *FS) readDirectory(e dirEntry) (*directory, error) {
	v.mu.Lock()
	d := v.dirs[e]
	v.mu.Unlock()
	if d != nil {
		return d, nil
	}

	b, err := v.directorySlots(e)
	if err != nil && len(b) == 0 {
		return nil, err
	}
	if e != rootEntry && !v.exFAT {
		isDir, dotsErr := v.checkDots(e, b)
		if !isDir {
			return nil, dotsErr
		}
		b, err = b[2*slotSize:], errors.Join(dotsErr, err)
	}
	d = &directory{}
	if v.exFAT {
		d.entries, d.err = v.parseSets(b)
	} else {
		d.entries, d.err = v.parseSlots(b, e.cluster)
	}
	d.err = errors.Join(err, d.err)
	slices.SortStableFunc(d.entries, func(a, b dirEntry) int { return cmp.Compare(a.name, b.name) })
	for i := 1; i < len(d.entries); i++ {
		if name := d.entries[i].name; name == d.entries[i-1].name {
			d.err = errors.Join(d.err, duplicateError(name))
			break
		}
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	const maxCached = 64
	if len(v.dirs) >= maxCached {
		clear(v.dirs)
	}
	v.dirs[e] = d
	return d, nil
}

// directorySlots returns the contents of a directory. If its cluster chain is
// damaged or part of it cannot be read, it returns the part before that and an
// error.
func (v *FS) directorySlots(e dirEntry) ([]byte, error) {
	if e == rootEntry && v.entryBits != 32 {
		return readPart(v.r, make([]byte, v.rootSize), v.root)
	}
	limit := int64(maxDirSize)
	if v.exFAT {
		limit = maxExFATDirSize
	}
	if e.size > limit {
		return nil, errors.New("directory is too large")
	}
	if v.exFAT && e != rootEntry && e.size == 0 {
		return nil, nil
	}
	extents, count, chainErr := v.extents(e, limit/v.clusterSize)
	if count == 0 {
		return nil, chainErr
	}
	if count > limit/v.clusterSize {
		return nil, errors.New("directory is too large")
	}
	size, sizeErr := e.directorySize(count * v.clusterSize)
	f := &file{v: v, size: size, written: size, extents: extents}
	b, err := readPart(f, make([]byte, size), 0)
	return b, errors.Join(cmp.Or(chainErr, sizeErr), err)
}

// directorySize returns the number of bytes safe to read from a directory.
func (e dirEntry) directorySize(allocated int64) (int64, error) {
	// Only exFAT records the size of a directory, and not that of the root.
	if e.size == 0 {
		return allocated, nil
	}
	if allocated != e.size {
		err := fmt.Errorf("directory has a size of %d bytes, but its clusters hold %d", e.size, allocated)
		return min(allocated, e.written), err
	}
	if e.written != e.size {
		return e.written, fmt.Errorf("only %d of the directory's %d bytes are written", e.written, e.size)
	}
	return e.size, nil
}

// checkDots checks the entries for a directory itself and its parent, which
// start every directory but the root. It reports whether b holds a directory at
// all, and returns an error if the entries are not the ones that e should have.
func (v *FS) checkDots(e dirEntry, b []byte) (isDir bool, err error) {
	if len(b) < 2*slotSize {
		return false, errors.New("not a directory")
	}
	dot, dotDot := string(b[:11]) == dotName, string(b[slotSize:slotSize+11]) == dotDotName
	if !dot && !dotDot {
		return false, errors.New("not a directory")
	}
	self, parent := v.slotCluster(b), v.slotCluster(b[slotSize:])
	if parent == v.rootCluster {
		parent = 0
	}
	if !dot || !dotDot || self != e.cluster || parent != e.parent {
		return true, errors.New("directory is damaged or belongs to another path")
	}
	return true, nil
}

func (v *FS) slotCluster(b []byte) uint32 {
	cluster := uint32(le.Uint16(b[26:]))
	if v.entryBits == 32 {
		cluster |= uint32(le.Uint16(b[20:])) << 16
	}
	return cluster
}

func (v *FS) parseSlots(b []byte, dir uint32) ([]dirEntry, error) {
	var entries []dirEntry
	var firstErr error
	var long longName
	for ; len(b) >= slotSize && b[0] != 0; b = b[slotSize:] {
		slot := b[:slotSize]
		attributes := slot[11]
		if slot[0] == 0xe5 {
			long = longName{}
			continue
		}
		if attributes&0x3f == attrLongName {
			long.add(slot)
			continue
		}
		name, ok := long.name(slot)
		long = longName{}
		if short := string(slot[:11]); attributes&attrVolumeLabel != 0 || short == dotName || short == dotDotName {
			continue
		}
		if !ok {
			name = shortName(slot)
		}
		if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "/\x00") {
			if firstErr == nil {
				firstErr = fmt.Errorf("invalid file name %q", name)
			}
			continue
		}
		e := dirEntry{
			name:    name,
			cluster: v.slotCluster(slot),
			parent:  dir,
			isDir:   attributes&attrDirectory != 0,
			date:    le.Uint16(slot[24:]),
			clock:   le.Uint16(slot[22:]),
		}
		if !e.isDir {
			e.size = int64(le.Uint32(slot[28:]))
			e.written = e.size
		}
		entries = append(entries, e)
	}
	return entries, firstErr
}

// longName collects the slots of a long name, which precede the slot of the
// file, last part first.
type longName struct {
	units    []uint16
	missing  int // slots
	checksum byte
}

func (l *longName) add(slot []byte) {
	n := int(slot[0] &^ 0x40)
	if slot[0]&0x40 != 0 && n >= 1 && n <= maxNameSlots {
		*l = longName{units: make([]uint16, n*unitsPerSlot), missing: n, checksum: slot[13]}
	}
	if n == 0 || n != l.missing || slot[13] != l.checksum {
		*l = longName{}
		return
	}
	l.missing--
	at := l.missing * unitsPerSlot
	for _, field := range [][]byte{slot[1:11], slot[14:26], slot[28:32]} {
		for ; len(field) > 0; field = field[2:] {
			l.units[at] = le.Uint16(field)
			at++
		}
	}
}

// name returns the long name if it is complete and belongs to the file in
// slot. A stale long name can precede the slot of another file.
func (l *longName) name(slot []byte) (string, bool) {
	var sum byte
	for _, c := range slot[:11] {
		sum = sum>>1 | sum<<7
		sum += c
	}
	if l.units == nil || l.missing > 0 || l.checksum != sum {
		return "", false
	}
	units := l.units
	if end := slices.Index(units, 0); end >= 0 {
		units = units[:end]
	}
	return string(utf16.Decode(units)), true
}

// shortName returns the 8.3 name of a slot. The volume does not record the
// code page of such names, so this assumes 437.
func shortName(slot []byte) string {
	base, extension := slices.Clone(slot[:8]), slot[8:11]
	if base[0] == 0x05 {
		base[0] = 0xe5
	}
	name := decodeShort(base, slot[12]&lowercaseBase != 0)
	if ext := decodeShort(extension, slot[12]&lowercaseExtension != 0); ext != "" {
		name += "." + ext
	}
	return name
}

func decodeShort(b []byte, lower bool) string {
	var s strings.Builder
	for _, c := range b {
		if c < 0x80 {
			s.WriteByte(c)
		} else {
			s.WriteRune(codePage437[c-0x80])
		}
	}
	name := strings.TrimRight(s.String(), " ")
	if lower {
		name = strings.ToLower(name)
	}
	return name
}
