package ntfs

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
)

const (
	indexName = "$I30"

	entryHasChild = 0x1
	entryIsLast   = 0x2
	nodeHasChild  = 0x1

	namespaceDOS = 2

	fileNameDirectory = 0x10000000

	maxIndexDepth = 32
)

type directory struct {
	entries []indexEntry // sorted by name
	// err is why entries is incomplete or ambiguous, if it is.
	err error
}

type indexEntry struct {
	name string
	ref  uint64
	// The record number of the directory that holds the entry.
	parent uint64
	isDir  bool
	size   int64
	// The reparse tag, or 0 if the file has no reparse point.
	reparseTag uint32
}

// rootEntry stands for the root directory, which no other directory lists.
var rootEntry = indexEntry{name: ".", ref: rootRecord, isDir: true}

func (d *directory) lookup(name string) (indexEntry, error) {
	i, ok := slices.BinarySearchFunc(d.entries, name, func(e indexEntry, name string) int {
		return strings.Compare(e.name, name)
	})
	switch {
	case !ok && d.err != nil:
		return indexEntry{}, d.err
	case !ok:
		return indexEntry{}, fs.ErrNotExist
	case i+1 < len(d.entries) && d.entries[i+1].name == name:
		return indexEntry{}, duplicateError(name)
	}
	return d.entries[i], nil
}

func duplicateError(name string) error {
	return fmt.Errorf("directory has several entries named %q", name)
}

// readEntry returns the record of the file that e names. The record must name
// e's directory in turn. A directory has one parent, so damage cannot make a
// path that never ends.
func (v *FS) readEntry(e indexEntry) (record, error) {
	rec, err := v.readFile(e.ref)
	if err != nil || e == rootEntry {
		return rec, err
	}
	found := false
	for _, a := range matching(rec.attrs, attrFileName, "") {
		parent, name, err := parseFileName(a.value)
		if err != nil {
			return record{}, err
		}
		if parent == e.parent && name == e.name {
			found = true
		} else if parent != e.parent && e.isDir {
			return record{}, errors.New("directory has several parents")
		}
	}
	if !found {
		return record{}, fmt.Errorf("file record %d does not have the name in its directory entry", e.ref&refMask)
	}
	return rec, nil
}

func parseFileName(b []byte) (parent uint64, name string, err error) {
	if len(b) >= 66 {
		if raw, ok := slice(b, 66, 2*int64(b[64])); ok {
			return le.Uint64(b) & refMask, decodeUTF16(raw), nil
		}
	}
	return 0, "", errors.New("file name is out of bounds")
}

// readDirectory returns the directory that e names. It keeps recent
// directories, because opening a path reads each directory on it.
func (v *FS) readDirectory(e indexEntry) (*directory, error) {
	v.mu.Lock()
	d := v.dirs[e]
	v.mu.Unlock()
	if d != nil {
		return d, nil
	}

	rec, err := v.readEntry(e)
	if err != nil {
		return nil, err
	}
	d = &directory{}
	d.entries, d.err = v.readIndex(rec, e.ref&refMask)
	slices.SortStableFunc(d.entries, func(a, b indexEntry) int { return cmp.Compare(a.name, b.name) })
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

// indexWalker visits the B-tree that lists a directory. Index blocks can hold
// stale entries, so only blocks reachable from the root count.
type indexWalker struct {
	blocks    *stream
	blockSize int64
	vcnSize   int64
	seen      map[int64]bool

	dir     uint64
	entries []indexEntry
	// References from entries with DOS names. Each file with one also has an
	// entry for its long name.
	dosRefs map[uint64]bool
}

func (v *FS) readIndex(rec record, dir uint64) ([]indexEntry, error) {
	roots := matching(rec.attrs, attrIndexRoot, indexName)
	if len(roots) != 1 || !roots[0].resident || len(roots[0].value) < 32 {
		return nil, errors.New("directory has no valid index root")
	}
	root := roots[0].value
	w := &indexWalker{
		blockSize: int64(le.Uint32(root[8:])),
		vcnSize:   v.clusterSize,
		seen:      make(map[int64]bool),
		dir:       dir,
		dosRefs:   make(map[uint64]bool),
	}
	if !isPowerOfTwo(w.blockSize) || w.blockSize < fixupBlock || w.blockSize > maxRecordSize {
		return nil, fmt.Errorf("invalid index block size %d", w.blockSize)
	}
	if w.blockSize < v.clusterSize {
		// Blocks smaller than a cluster are numbered by 512-byte sector.
		w.vcnSize = 512
	}
	if blocks := matching(rec.attrs, attrIndexAllocation, indexName); len(blocks) > 0 {
		var err error
		if w.blocks, err = v.openStream(blocks); err != nil {
			return nil, fmt.Errorf("directory index: %w", err)
		}
	}
	err := w.node(root[16:], 0)
	for _, e := range w.entries {
		delete(w.dosRefs, e.ref)
	}
	if err == nil && len(w.dosRefs) > 0 {
		err = errors.New("directory has a DOS name with no long name")
	}
	return w.entries, err
}

// node visits the entries of the node whose header starts b. It continues
// past a damaged child, so one bad block does not hide the rest.
func (w *indexWalker) node(b []byte, depth int) error {
	first, used := int64(le.Uint32(b)), int64(le.Uint32(b[4:]))
	hasChildren := b[12]&nodeHasChild != 0
	entries, ok := slice(b, first, used-first)
	if !ok {
		return errors.New("directory index node is out of bounds")
	}
	var firstErr error
	for {
		if len(entries) < 16 {
			return errors.Join(firstErr, errors.New("directory index node has no last entry"))
		}
		n, keyLen, flags := int(le.Uint16(entries[8:])), int64(le.Uint16(entries[10:])), le.Uint16(entries[12:])
		if n < 16 || n > len(entries) {
			return errors.Join(firstErr, fmt.Errorf("invalid directory entry length %d", n))
		}
		e := entries[:n]
		entries = entries[n:]
		if hasChild := flags&entryHasChild != 0; hasChild != hasChildren && firstErr == nil {
			firstErr = errors.New("directory entry and its node disagree on children")
		}
		if flags&entryHasChild != 0 {
			if n < 24 {
				return errors.Join(firstErr, errors.New("directory entry has no room for its child"))
			}
			if err := w.child(int64(le.Uint64(e[n-8:])), depth+1); firstErr == nil {
				firstErr = err
			}
		}
		if flags&entryIsLast != 0 {
			if len(entries) > 0 {
				return errors.Join(firstErr, errors.New("directory index node has data after its last entry"))
			}
			return firstErr
		}
		key, ok := slice(e, 16, keyLen)
		if !ok || len(key) < 66 {
			return errors.Join(firstErr, errors.New("directory entry name is out of bounds"))
		}
		if err := w.entry(le.Uint64(e), key); firstErr == nil {
			firstErr = err
		}
	}
}

func (w *indexWalker) child(vcn int64, depth int) error {
	if w.blocks == nil || depth > maxIndexDepth || w.seen[vcn] || vcn < 0 || vcn >= w.blocks.size/w.vcnSize {
		return fmt.Errorf("invalid directory index block %d", vcn)
	}
	w.seen[vcn] = true
	b := make([]byte, w.blockSize)
	if err := readFull(w.blocks, b, vcn*w.vcnSize); err != nil {
		return fmt.Errorf("directory index block %d: %w", vcn, err)
	}
	if string(b[:4]) != "INDX" || int64(le.Uint64(b[16:])) != vcn {
		return fmt.Errorf("directory index block %d has an invalid header", vcn)
	}
	if err := applyFixups(b); err != nil {
		return fmt.Errorf("directory index block %d: %w", vcn, err)
	}
	return w.node(b[24:], depth)
}

func (w *indexWalker) entry(ref uint64, key []byte) error {
	parent, name, err := parseFileName(key)
	if err != nil {
		return err
	}
	if parent != w.dir {
		return fmt.Errorf("directory entry %q belongs to another directory", name)
	}
	if w.dir == rootRecord && ref&refMask < firstUserRecord {
		return nil
	}
	if key[65] == namespaceDOS {
		w.dosRefs[ref] = true
		return nil
	}
	e := indexEntry{name: name, ref: ref, parent: w.dir, size: int64(le.Uint64(key[48:]))}
	if !fs.ValidPath(e.name) || e.name == "." || strings.ContainsAny(e.name, "/\x00") {
		return fmt.Errorf("invalid file name %q", e.name)
	}
	attributes := le.Uint32(key[56:])
	e.isDir = attributes&fileNameDirectory != 0
	if attributes&attributeReparsePoint != 0 {
		e.reparseTag = le.Uint32(key[60:])
	}
	w.entries = append(w.entries, e)
	return nil
}
