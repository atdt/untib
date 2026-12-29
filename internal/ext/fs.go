package ext

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"
)

const maxSymlinkSize = 64 << 10

var (
	_ fs.ReadDirFS  = (*FS)(nil)
	_ fs.ReadLinkFS = (*FS)(nil)
)

// Open opens the named file or directory. Names are case-sensitive. Symbolic
// links and special files are not followed and cannot be opened.
func (v *FS) Open(name string) (fs.File, error) {
	f, err := v.open(name)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return f, nil
}

func (v *FS) open(name string) (fs.File, error) {
	base, in, err := v.lookupInode(name)
	if err != nil {
		return nil, err
	}
	info := newFileInfo(base, in)
	if in.isDir() {
		d, err := v.readDirectory(in.ino)
		if err != nil {
			return nil, err
		}
		return &openDir{v: v, in: in, info: info, name: name, dir: d}, nil
	}
	if in.isLink() {
		return nil, errors.New("is a link")
	}
	if !in.isReg() {
		return nil, errors.New("is a special file")
	}
	if in.isEncrypted() {
		return nil, fmt.Errorf("file is encrypted: %w", errors.ErrUnsupported)
	}
	r, err := v.openData(in)
	if err != nil {
		return nil, err
	}
	return &openFile{SectionReader: io.NewSectionReader(r, 0, in.size), v: v, in: in, info: info}, nil
}

func (v *FS) lookupInode(name string) (string, inode, error) {
	e, err := v.lookup(name)
	if err != nil {
		return "", inode{}, err
	}
	in, err := v.readEntry(e)
	return e.name, in, err
}

func (v *FS) readEntry(e dirEntry) (inode, error) {
	in, err := v.readInode(e.ino)
	if err != nil {
		return inode{}, err
	}
	if e.hasType && in.fsMode().Type() != e.typ {
		return inode{}, errors.New("file and directory entry disagree on file type")
	}
	return in, nil
}

func (v *FS) lookup(name string) (dirEntry, error) {
	if !fs.ValidPath(name) {
		return dirEntry{}, fs.ErrInvalid
	}
	e := dirEntry{name: ".", ino: rootInode, typ: fs.ModeDir, hasType: true}
	if name == "." {
		return e, nil
	}
	path := []uint32{rootInode}
	for part := range strings.SplitSeq(name, "/") {
		if e.typ != fs.ModeDir {
			return dirEntry{}, fs.ErrNotExist
		}
		d, err := v.readDirectory(e.ino)
		if err != nil {
			return dirEntry{}, err
		}
		if e, err = d.lookup(part); err != nil {
			return dirEntry{}, err
		}
		if e.typ == fs.ModeDir {
			if slices.Contains(path, e.ino) {
				return dirEntry{}, errors.New("directory contains itself")
			}
			path = append(path, e.ino)
		}
	}
	return e, nil
}

// ReadDir returns the entries of the named directory, sorted by name. If part
// of the directory is damaged, it returns the other entries and an error.
func (v *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := v.readDir(name)
	if err != nil {
		err = &fs.PathError{Op: "readdir", Path: name, Err: err}
	}
	return entries, err
}

func (v *FS) readDir(name string) ([]fs.DirEntry, error) {
	e, err := v.lookup(name)
	if err != nil {
		return nil, err
	}
	if e.typ != fs.ModeDir {
		return nil, errors.New("not a directory")
	}
	d, err := v.readDirectory(e.ino)
	if err != nil {
		return nil, err
	}
	return v.dirEntries(d.entries), d.err
}

func (v *FS) dirEntries(entries []dirEntry) []fs.DirEntry {
	out := make([]fs.DirEntry, len(entries))
	for i, e := range entries {
		out[i] = fsDirEntry{v: v, e: e}
	}
	return out
}

// Lstat describes the named file, directory, link, or special file.
func (v *FS) Lstat(name string) (fs.FileInfo, error) {
	base, in, err := v.lookupInode(name)
	if err != nil {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: err}
	}
	return newFileInfo(base, in), nil
}

// ReadLink returns the target of a symbolic link.
func (v *FS) ReadLink(name string) (string, error) {
	target, err := v.readLink(name)
	if err != nil {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: err}
	}
	return target, nil
}

func (v *FS) readLink(name string) (string, error) {
	_, in, err := v.lookupInode(name)
	if err != nil {
		return "", err
	}
	if !in.isLink() {
		return "", fs.ErrInvalid
	}
	if in.isEncrypted() {
		return "", fmt.Errorf("symbolic link is encrypted: %w", errors.ErrUnsupported)
	}
	if in.size > maxSymlinkSize {
		return "", fmt.Errorf("symbolic link target is too large (%d bytes)", in.size)
	}
	if v.isFastSymlink(in) {
		return string(in.rawBlock[:in.size]), nil
	}
	r, err := v.openData(in)
	if err != nil {
		return "", err
	}
	buf := make([]byte, in.size)
	if err := readFull(r, buf, 0); err != nil {
		return "", err
	}
	return string(buf), nil
}

type fileInfo struct {
	name    string
	size    int64
	mode    fs.FileMode
	modTime time.Time
}

func newFileInfo(name string, in inode) *fileInfo {
	var size int64
	if in.isReg() {
		size = in.size
	}
	return &fileInfo{
		name:    name,
		size:    size,
		mode:    in.fsMode(),
		modTime: in.mtime,
	}
}

func (i *fileInfo) Name() string       { return i.name }
func (i *fileInfo) Size() int64        { return i.size }
func (i *fileInfo) Mode() fs.FileMode  { return i.mode }
func (i *fileInfo) ModTime() time.Time { return i.modTime }
func (i *fileInfo) IsDir() bool        { return i.mode.IsDir() }
func (i *fileInfo) Sys() any           { return nil }

type fsDirEntry struct {
	v *FS
	e dirEntry
}

func (d fsDirEntry) Name() string      { return d.e.name }
func (d fsDirEntry) IsDir() bool       { return d.e.typ.IsDir() }
func (d fsDirEntry) Type() fs.FileMode { return d.e.typ }

func (d fsDirEntry) Info() (fs.FileInfo, error) {
	in, err := d.v.readEntry(d.e)
	if err != nil {
		return nil, err
	}
	return newFileInfo(d.e.name, in), nil
}

type openFile struct {
	*io.SectionReader
	v    *FS
	in   inode
	info *fileInfo
}

// Xattrs returns the names of the file's extended attributes.
func (f *openFile) Xattrs() ([]string, error) { return f.v.xattrNames(f.in) }

func (f *openFile) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *openFile) Close() error               { return nil }

type openDir struct {
	v    *FS
	in   inode
	info *fileInfo
	name string
	dir  *directory
	next int
}

// Xattrs returns the names of the directory's extended attributes.
func (d *openDir) Xattrs() ([]string, error) { return d.v.xattrNames(d.in) }

func (d *openDir) Stat() (fs.FileInfo, error) { return d.info, nil }
func (d *openDir) Close() error               { return nil }

func (d *openDir) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: d.name, Err: errors.New("is a directory")}
}

func (d *openDir) ReadDir(n int) ([]fs.DirEntry, error) {
	entries := d.dir.entries[d.next:]
	if n > 0 && n < len(entries) {
		d.next += n
		return d.v.dirEntries(entries[:n]), nil
	}
	d.next += len(entries)
	rest := d.v.dirEntries(entries)
	if d.dir.err != nil {
		return rest, &fs.PathError{Op: "readdir", Path: d.name, Err: d.dir.err}
	}
	if n > 0 && len(rest) == 0 {
		return nil, io.EOF
	}
	return rest, nil
}
