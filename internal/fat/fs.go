package fat

import (
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"
)

var _ fs.ReadDirFS = (*FS)(nil)

// Open opens the named file. Names are case-sensitive.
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
	if e.isDir {
		d, err := v.readDirectory(e)
		if err != nil {
			return nil, err
		}
		return &openDir{name: name, entry: e, dir: d}, nil
	}
	f, err := v.openFile(e)
	if err != nil {
		return nil, err
	}
	return &openFile{SectionReader: io.NewSectionReader(f, 0, e.size), entry: e}, nil
}

func (v *FS) lookup(name string) (dirEntry, error) {
	if !fs.ValidPath(name) {
		return dirEntry{}, fs.ErrInvalid
	}
	e := rootEntry
	if name == "." {
		return e, nil
	}
	path := []uint32{v.rootCluster}
	for part := range strings.SplitSeq(name, "/") {
		if !e.isDir {
			return dirEntry{}, fs.ErrNotExist
		}
		d, err := v.readDirectory(e)
		if err != nil {
			return dirEntry{}, err
		}
		if e, err = d.lookup(part); err != nil {
			return dirEntry{}, err
		}
		if e.isDir {
			// A damaged entry can lead back up, which would make a walk endless.
			if slices.Contains(path, e.cluster) {
				return dirEntry{}, errors.New("directory contains itself")
			}
			path = append(path, e.cluster)
		}
	}
	return e, nil
}

// ReadDir returns the entries of the named directory, sorted by name. If part
// of the directory is damaged, it returns the other entries and an error.
func (v *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	e, err := v.lookup(name)
	if err == nil && !e.isDir {
		err = errors.New("not a directory")
	}
	var d *directory
	if err == nil {
		d, err = v.readDirectory(e)
	}
	if err != nil {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: err}
	}
	return (&openDir{name: name, dir: d}).ReadDir(-1)
}

func (e dirEntry) Name() string               { return e.name }
func (e dirEntry) Size() int64                { return e.size }
func (e dirEntry) IsDir() bool                { return e.isDir }
func (e dirEntry) Type() fs.FileMode          { return e.Mode().Type() }
func (e dirEntry) Info() (fs.FileInfo, error) { return e, nil }
func (e dirEntry) Sys() any                   { return nil }

func (e dirEntry) Mode() fs.FileMode {
	if e.isDir {
		return fs.ModeDir | 0o555
	}
	return 0o444
}

// ModTime returns the time stored for the file. Unless the volume records the
// time zone, which only exFAT can, it is local time as if it were UTC. It is
// zero if none is stored.
func (e dirEntry) ModTime() time.Time {
	if e.date == 0 {
		return time.Time{}
	}
	d, c := int(e.date), int(e.clock)
	t := time.Date(1980+d>>9, time.Month(max(d>>5&0xf, 1)), max(d&0x1f, 1), c>>11, c>>5&0x3f, c&0x1f*2, 0, time.UTC)
	t = t.Add(time.Duration(e.hundredths) * 10 * time.Millisecond)
	if e.zone&0x80 != 0 {
		// The other bits are the signed offset from UTC in quarter hours.
		t = t.Add(-time.Duration(int8(e.zone<<1)>>1) * 15 * time.Minute)
	}
	return t
}

// ModTimeNoZone reports whether ModTime has no recorded time zone.
func (e dirEntry) ModTimeNoZone() bool {
	return e.date != 0 && e.zone&0x80 == 0
}

type openFile struct {
	*io.SectionReader
	entry dirEntry
}

func (f *openFile) Stat() (fs.FileInfo, error) { return f.entry, nil }
func (f *openFile) Close() error               { return nil }

type openDir struct {
	name  string
	entry dirEntry
	dir   *directory
	next  int
}

func (d *openDir) Stat() (fs.FileInfo, error) { return d.entry, nil }
func (d *openDir) Close() error               { return nil }

func (d *openDir) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: d.name, Err: errors.New("is a directory")}
}

func (d *openDir) ReadDir(n int) ([]fs.DirEntry, error) {
	entries := d.dir.entries[d.next:]
	more := n > 0 && n < len(entries)
	if more {
		entries = entries[:n]
	}
	d.next += len(entries)
	out := make([]fs.DirEntry, len(entries))
	for i, e := range entries {
		out[i] = e
	}
	switch {
	case more:
		return out, nil
	case d.dir.err != nil:
		return out, &fs.PathError{Op: "readdir", Path: d.name, Err: d.dir.err}
	case n > 0 && len(out) == 0:
		return nil, io.EOF
	}
	return out, nil
}
