package ntfs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"
)

const (
	attributeReparsePoint = 0x400
	attributeOffline      = 0x1000
	attributeRecall       = 0x400000 // recall on data access

	tagMountPoint uint32 = 0xa0000003
	tagSymlink    uint32 = 0xa000000c
	tagDedup      uint32 = 0x80000013
	tagWOF        uint32 = 0x80000017
	tagCloud      uint32 = 0x9000001a
	tagCloudMask  uint32 = 0x0000f000 // varies between cloud tags

	maxReparseSize = 16 << 10
)

var (
	_ fs.ReadDirFS  = (*FS)(nil)
	_ fs.ReadLinkFS = (*FS)(nil)
)

func isLink(tag uint32) bool { return tag == tagSymlink || tag == tagMountPoint }

// Open opens the named file. Names are case-sensitive. Symbolic links and
// junctions are not followed, and cannot be opened.
func (v *FS) Open(name string) (fs.File, error) {
	f, err := v.open(name)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return f, nil
}

func (v *FS) open(name string) (fs.File, error) {
	e, err := v.lookup(name)
	if err != nil {
		return nil, err
	}
	rec, err := v.readEntry(e)
	if err != nil {
		return nil, err
	}
	info, err := v.newFileInfo(e, rec)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		d, err := v.readDirectory(e)
		if err != nil {
			return nil, err
		}
		return &openDir{v: v, info: info, name: name, dir: d, streams: namedStreams(rec)}, nil
	}
	r, err := v.openData(e, rec)
	if err != nil {
		return nil, err
	}
	return &openFile{SectionReader: io.NewSectionReader(r, 0, info.size), info: info, streams: namedStreams(rec)}, nil
}

// namedStreams returns the names of the alternate data streams in rec, without
// the one that holds the contents of a file compressed by CompactOS.
func namedStreams(rec record) []string {
	var names []string
	for _, a := range rec.attrs {
		if a.typ == attrData && a.name != "" && a.name != wofStreamName && !slices.Contains(names, a.name) {
			names = append(names, a.name)
		}
	}
	return names
}

func (v *FS) openData(e indexEntry, rec record) (io.ReaderAt, error) {
	if isLink(e.reparseTag) {
		return nil, errors.New("is a link")
	}
	data := matching(rec.attrs, attrData, "")
	if len(data) == 0 && e.size > 0 {
		return nil, errors.New("data stream is missing")
	}
	s := &stream{}
	if len(data) > 0 {
		var err error
		if s, err = v.openStream(data); err != nil {
			return nil, err
		}
	}
	point, err := v.reparsePoint(rec)
	if err != nil {
		return nil, err
	}
	attributes := le.Uint32(rec.standardInfo()[32:])
	var tag uint32
	if point != nil {
		tag = le.Uint32(point)
	} else if attributes&attributeReparsePoint != 0 {
		return nil, errors.New("reparse point is missing")
	}
	if tag == tagWOF {
		if len(data) == 0 {
			return nil, errors.New("data stream is missing")
		}
		return v.openWOF(rec, point, s.size)
	}
	if storedElsewhere(tag, attributes, s) {
		return nil, fmt.Errorf("contents are stored elsewhere (reparse tag 0x%08x): %w", tag, errors.ErrUnsupported)
	}
	return s, nil
}

// reparsePoint returns the value of the file's reparse point, which starts
// with an 8-byte header, or nil if it has none.
func (v *FS) reparsePoint(rec record) ([]byte, error) {
	point := matching(rec.attrs, attrReparsePoint, "")
	if len(point) == 0 {
		return nil, nil
	}
	b, err := v.readAll(point, maxReparseSize)
	if err != nil {
		return nil, fmt.Errorf("reparse point: %w", err)
	}
	if len(b) < 8 {
		return nil, errors.New("reparse point is truncated")
	}
	return b, nil
}

// storedElsewhere reports whether a file keeps some of its contents outside
// its unnamed stream s, as deduplicated and cloud files do. The stream then has
// holes in their place. An empty stream also counts if the file has a reparse
// point, except in a cloud file, which may simply be empty. tag is the file's
// reparse tag, or 0 if it has none.
func storedElsewhere(tag, attributes uint32, s *stream) bool {
	switch tag {
	case 0:
		return attributes&attributeRecall != 0
	case tagDedup:
		return true
	}
	if s.size == 0 && tag&^tagCloudMask != tagCloud {
		return true
	}
	return attributes&(attributeRecall|attributeOffline) != 0 || s.hasHoles()
}

func (v *FS) lookup(name string) (indexEntry, error) {
	if !fs.ValidPath(name) {
		return indexEntry{}, fs.ErrInvalid
	}
	e := rootEntry
	if name == "." {
		return e, nil
	}
	for part := range strings.SplitSeq(name, "/") {
		if !e.isDir || isLink(e.reparseTag) {
			return indexEntry{}, fs.ErrNotExist
		}
		d, err := v.readDirectory(e)
		if err != nil {
			return indexEntry{}, err
		}
		if e, err = d.lookup(part); err != nil {
			return indexEntry{}, err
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
	if !e.isDir || isLink(e.reparseTag) {
		return nil, errors.New("not a directory")
	}
	d, err := v.readDirectory(e)
	if err != nil {
		return nil, err
	}
	return v.dirEntries(d.entries), d.err
}

func (v *FS) dirEntries(entries []indexEntry) []fs.DirEntry {
	out := make([]fs.DirEntry, len(entries))
	for i, e := range entries {
		out[i] = dirEntry{v: v, e: e}
	}
	return out
}

// Lstat describes the named file or link.
func (v *FS) Lstat(name string) (fs.FileInfo, error) {
	e, err := v.lookup(name)
	if err != nil {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: err}
	}
	info, err := v.stat(e)
	if err != nil {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: err}
	}
	return info, nil
}

// ReadLink returns the target of a symbolic link or junction as Windows shows
// it, such as `..\file` or `C:\dir`.
func (v *FS) ReadLink(name string) (string, error) {
	target, err := v.readLink(name)
	if err != nil {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: err}
	}
	return target, nil
}

func (v *FS) readLink(name string) (string, error) {
	e, err := v.lookup(name)
	if err != nil {
		return "", err
	}
	if !isLink(e.reparseTag) {
		return "", fs.ErrInvalid
	}
	rec, err := v.readEntry(e)
	if err != nil {
		return "", err
	}
	b, err := v.readAll(matching(rec.attrs, attrReparsePoint, ""), maxReparseSize)
	if err != nil {
		return "", fmt.Errorf("reparse point: %w", err)
	}
	return parseLink(b)
}

func parseLink(b []byte) (string, error) {
	errInvalid := errors.New("invalid link reparse point")
	if len(b) < 16 || !isLink(le.Uint32(b)) {
		return "", errInvalid
	}
	names := int64(16)
	if le.Uint32(b) == tagSymlink {
		names = 20
	}
	at := func(field int) (string, bool) {
		raw, ok := slice(b, names+int64(le.Uint16(b[field:])), int64(le.Uint16(b[field+2:])))
		return decodeUTF16(raw), ok
	}
	substitute, ok1 := at(8)
	display, ok2 := at(12)
	if !ok1 || !ok2 {
		return "", errInvalid
	}
	if display == "" {
		display = strings.TrimPrefix(substitute, `\??\`)
	}
	return display, nil
}

type fileInfo struct {
	name    string
	size    int64
	mode    fs.FileMode
	modTime time.Time
}

func (v *FS) stat(e indexEntry) (*fileInfo, error) {
	rec, err := v.readEntry(e)
	if err != nil {
		return nil, err
	}
	return v.newFileInfo(e, rec)
}

func (v *FS) newFileInfo(e indexEntry, rec record) (*fileInfo, error) {
	std := rec.standardInfo()
	if std == nil {
		return nil, errors.New("file has no valid standard information")
	}
	if isDir := rec.flags&recordIsDir != 0; isDir != e.isDir {
		return nil, errors.New("file and directory entry disagree on file type")
	}
	info := &fileInfo{name: e.name, mode: e.mode(), modTime: fileTime(le.Uint64(std[8:]))}
	if info.mode.IsRegular() {
		if data := matching(rec.attrs, attrData, ""); len(data) > 0 {
			info.size = max(data[0].size, int64(len(data[0].value)))
		}
	}
	return info, nil
}

// standardInfo returns the value of the standard information attribute, or
// nil if it is missing or too short.
func (r record) standardInfo() []byte {
	std := matching(r.attrs, attrStandardInfo, "")
	if len(std) != 1 || len(std[0].value) < 36 {
		return nil
	}
	return std[0].value
}

func (e indexEntry) mode() fs.FileMode {
	switch {
	case isLink(e.reparseTag):
		return fs.ModeSymlink | 0o777
	case e.isDir:
		return fs.ModeDir | 0o555
	}
	return 0o444
}

// fileTime converts a count of 100 ns intervals since 1601.
func fileTime(t uint64) time.Time {
	const perSecond, unixEpoch = 10_000_000, 11_644_473_600
	return time.Unix(int64(t/perSecond)-unixEpoch, int64(t%perSecond)*100).UTC()
}

func (i *fileInfo) Name() string       { return i.name }
func (i *fileInfo) Size() int64        { return i.size }
func (i *fileInfo) Mode() fs.FileMode  { return i.mode }
func (i *fileInfo) ModTime() time.Time { return i.modTime }
func (i *fileInfo) IsDir() bool        { return i.mode.IsDir() }
func (i *fileInfo) Sys() any           { return nil }

type dirEntry struct {
	v *FS
	e indexEntry
}

func (d dirEntry) Name() string               { return d.e.name }
func (d dirEntry) IsDir() bool                { return d.Type().IsDir() }
func (d dirEntry) Type() fs.FileMode          { return d.e.mode().Type() }
func (d dirEntry) Info() (fs.FileInfo, error) { return d.v.stat(d.e) }

type openFile struct {
	*io.SectionReader
	info    *fileInfo
	streams []string
}

// NamedStreams returns the names of the file's alternate data streams.
func (f *openFile) NamedStreams() []string { return f.streams }

func (f *openFile) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *openFile) Close() error               { return nil }

type openDir struct {
	v    *FS
	info *fileInfo
	name string
	dir  *directory
	next int

	streams []string
}

// NamedStreams returns the names of the directory's alternate data streams.
func (d *openDir) NamedStreams() []string { return d.streams }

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
