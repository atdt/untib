package ext

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
)

const (
	inlineDotDotSize = 4
	maxDirSize       = 256 << 20
)

// dirFileTypes maps ext4_dir_entry_2.file_type values (1..7) to fs.FileMode.
var dirFileTypes = [...]fs.FileMode{
	1: 0,
	2: fs.ModeDir,
	3: fs.ModeDevice | fs.ModeCharDevice,
	4: fs.ModeDevice,
	5: fs.ModeNamedPipe,
	6: fs.ModeSocket,
	7: fs.ModeSymlink,
}

type directory struct {
	entries []dirEntry // sorted by name
	// err is why entries is incomplete or ambiguous, if it is.
	err error
}

type dirEntry struct {
	name string
	ino  uint32
	typ  fs.FileMode // file type bits only
}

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

func (v *FS) readDirectory(ino uint32) (*directory, error) {
	v.mu.Lock()
	d := v.dirs[ino]
	v.mu.Unlock()
	if d != nil {
		return d, nil
	}

	in, err := v.readInode(ino)
	if err != nil {
		return nil, err
	}
	if !in.isDir() {
		return nil, errors.New("not a directory")
	}
	if in.isEncrypted() {
		return nil, fmt.Errorf("directory is encrypted: %w", errors.ErrUnsupported)
	}

	d = &directory{}
	if in.hasInlineData() {
		d.entries, d.err = v.readInlineDir(in)
	} else {
		d.entries, d.err = v.readBlockDir(in)
	}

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
	v.dirs[ino] = d
	return d, nil
}

func (v *FS) readInlineDir(in inode) ([]dirEntry, error) {
	buf, err := in.inlineData()
	if err != nil {
		return nil, err
	}
	if len(buf) < inlineDotDotSize {
		return nil, errors.New("truncated inline directory")
	}
	return v.parseDirBlock(buf[inlineDotDotSize:], in.ino, false)
}

func (v *FS) readBlockDir(in inode) ([]dirEntry, error) {
	if in.size > maxDirSize {
		return nil, errors.New("directory is too large")
	}
	m, err := v.newBlockMapper(in)
	if err != nil {
		return nil, err
	}
	var entries []dirEntry
	var firstErr error
	if in.size%v.blockSize != 0 {
		firstErr = fmt.Errorf("directory size %d is not a multiple of block size %d", in.size, v.blockSize)
	}
	blocks := uint64(in.size / v.blockSize)
	buf := make([]byte, v.blockSize)
	for lblk := range blocks {
		span, err := m.lookup(lblk)
		if err != nil {
			firstErr = cmp.Or(firstErr, err)
			continue
		}
		if span.phys == 0 {
			// Skip sparse holes, matching the Linux ext4 directory reader.
			continue
		}
		pblk := span.phys + (lblk - span.start)
		if err := v.readBlock(buf, pblk); err != nil {
			firstErr = cmp.Or(firstErr, err)
			continue
		}
		blkEntries, blkErr := v.parseDirBlock(buf, in.ino, lblk == 0)
		entries = append(entries, blkEntries...)
		firstErr = cmp.Or(firstErr, blkErr)
	}
	return entries, firstErr
}

func recLenFromDisk(dlen uint16, blockSize int) int {
	if blockSize < 65536 {
		return int(dlen)
	}
	if dlen == 0xffff || dlen == 0 {
		return blockSize
	}
	return int(dlen&0xfffc) | int(dlen&3)<<16
}

func (v *FS) parseDirBlock(b []byte, dirIno uint32, checkDot bool) ([]dirEntry, error) {
	var entries []dirEntry
	var firstErr error

	for off := 0; off < len(b); {
		if off+8 > len(b) {
			firstErr = cmp.Or(firstErr, errors.New("truncated directory entry"))
			break
		}
		recLen := recLenFromDisk(le.Uint16(b[off+4:]), len(b))
		if recLen < 8 || recLen%4 != 0 || off+recLen > len(b) {
			firstErr = cmp.Or(firstErr, fmt.Errorf("invalid directory entry length %d at offset %d", recLen, off))
			break
		}
		e, err := v.parseDirEntry(b[off:off+recLen], dirIno, checkDot)
		off += recLen
		if err != nil {
			firstErr = cmp.Or(firstErr, err)
		} else if e.ino != 0 {
			entries = append(entries, e)
		}
	}
	return entries, firstErr
}

// parseDirEntry decodes one framed directory record. Unused, "." and ".."
// records return a zero dirEntry and a nil error.
func (v *FS) parseDirEntry(raw []byte, dirIno uint32, checkDot bool) (dirEntry, error) {
	ino := le.Uint32(raw[0:])
	if ino == 0 {
		return dirEntry{}, nil
	}

	var nameLen int
	var fileType uint8
	if v.incompat&incompatFiletype != 0 {
		nameLen = int(raw[6])
		fileType = raw[7]
	} else {
		nameLen = int(le.Uint16(raw[6:]))
	}
	if nameLen == 0 || 8+nameLen > len(raw) {
		return dirEntry{}, fmt.Errorf("invalid directory entry name length %d", nameLen)
	}
	name := string(raw[8 : 8+nameLen])
	if name == "." {
		if checkDot && ino != dirIno {
			return dirEntry{}, errors.New("directory '.' entry points to another inode")
		}
		return dirEntry{}, nil
	}
	if name == ".." {
		return dirEntry{}, nil
	}
	if ino > v.inodesCount {
		return dirEntry{}, fmt.Errorf("directory entry %q references invalid inode %d", name, ino)
	}
	if !fs.ValidPath(name) || strings.ContainsAny(name, "/\x00") {
		return dirEntry{}, fmt.Errorf("invalid file name %q", name)
	}

	var typ fs.FileMode
	if fileType != 0 {
		if int(fileType) >= len(dirFileTypes) {
			return dirEntry{}, fmt.Errorf("directory entry %q has unknown file type %d", name, fileType)
		}
		typ = dirFileTypes[fileType]
	} else {
		child, err := v.readInode(ino)
		if err != nil {
			return dirEntry{}, err
		}
		typ = child.fsMode().Type()
	}
	return dirEntry{name: name, ino: ino, typ: typ}, nil
}
