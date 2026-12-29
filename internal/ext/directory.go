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
	name    string
	ino     uint32
	typ     fs.FileMode // file type bits only
	hasType bool        // whether typ came from a non-zero dirent file_type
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
	for lblk := uint64(0); lblk < blocks; lblk++ {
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
		ino := le.Uint32(b[off:])
		recLen := recLenFromDisk(le.Uint16(b[off+4:]), len(b))
		if recLen < 8 || recLen%4 != 0 || off+recLen > len(b) {
			firstErr = cmp.Or(firstErr, fmt.Errorf("invalid directory entry length %d at offset %d", recLen, off))
			break
		}
		raw := b[off : off+recLen]
		off += recLen

		if ino == 0 {
			continue
		}

		var nameLen int
		var fileType uint8
		if v.incompat&incompatFiletype != 0 {
			nameLen = int(raw[6])
			fileType = raw[7]
		} else {
			nameLen = int(le.Uint16(raw[6:]))
		}
		if nameLen == 0 || 8+nameLen > recLen {
			firstErr = cmp.Or(firstErr, fmt.Errorf("invalid directory entry name length %d", nameLen))
			continue
		}
		name := string(raw[8 : 8+nameLen])
		if name == "." {
			if checkDot && ino != dirIno {
				firstErr = cmp.Or(firstErr, errors.New("directory '.' entry points to another inode"))
			}
			continue
		}
		if name == ".." {
			continue
		}
		if ino > v.inodesCount {
			firstErr = cmp.Or(firstErr, fmt.Errorf("directory entry %q references invalid inode %d", name, ino))
			continue
		}
		if !fs.ValidPath(name) || strings.ContainsAny(name, "/\x00") {
			firstErr = cmp.Or(firstErr, fmt.Errorf("invalid file name %q", name))
			continue
		}

		var typ fs.FileMode
		hasType := false
		if fileType != 0 {
			if int(fileType) >= len(dirFileTypes) {
				firstErr = cmp.Or(firstErr, fmt.Errorf("directory entry %q has unknown file type %d", name, fileType))
				continue
			}
			typ, hasType = dirFileTypes[fileType], true
		} else {
			child, err := v.readInode(ino)
			if err != nil {
				firstErr = cmp.Or(firstErr, err)
				continue
			}
			typ = child.fsMode().Type()
		}
		entries = append(entries, dirEntry{
			name:    name,
			ino:     ino,
			typ:     typ,
			hasType: hasType,
		})
	}
	return entries, firstErr
}
