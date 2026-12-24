// Package fat reads files and directories from a FAT12, FAT16, FAT32 or exFAT
// volume.
package fat

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
)

const (
	firstCluster = 2
	slotSize     = 32
	maxDirSize   = 65536 * slotSize
)

var le = binary.LittleEndian

// ErrNotFAT means that a volume does not start with a FAT or exFAT boot sector.
var ErrNotFAT = errors.New("not a FAT or exFAT boot sector")

// FS is a read-only FAT volume. It is safe for concurrent use if its
// underlying reader is.
type FS struct {
	r           io.ReaderAt
	exFAT       bool
	entryBits   int64 // 12, 16 or 32
	table       int64 // offset of the FAT in use
	tableSize   int64
	copy        int64 // offset of a second FAT that should match it, or 0
	data        int64 // offset of the first cluster
	clusterSize int64
	clusters    int64

	// The root directory is a chain of clusters in FAT32 and exFAT, and
	// otherwise a fixed area before the first cluster.
	rootCluster    uint32
	root, rootSize int64

	mu   sync.Mutex
	dirs map[dirEntry]*directory
}

// Open reads the boot sector of the volume that starts at offset 0 of r.
func Open(r io.ReaderAt) (*FS, error) {
	boot := make([]byte, 512)
	if err := readFull(r, boot, 0); err != nil {
		return nil, fmt.Errorf("fat: boot sector: %w", err)
	}
	v := &FS{r: r, dirs: make(map[dirEntry]*directory)}
	parse := v.parseBoot
	if isExFAT(boot) {
		parse = v.parseExFATBoot
	}
	if err := parse(boot); err != nil {
		return nil, fmt.Errorf("fat: %w", err)
	}
	if v.copy != 0 {
		// Disk images can omit the second FAT, which then reads as zeros.
		omitted, err := v.isZero(v.copy, v.tableSize)
		if err != nil {
			return nil, fmt.Errorf("fat: second file allocation table: %w", err)
		}
		if omitted {
			v.copy = 0
		}
	}
	return v, nil
}

// isZero stops at the first block that is not zero, which in a FAT is the
// first one unless the FAT is damaged.
func (v *FS) isZero(off, size int64) (bool, error) {
	buf := make([]byte, 64<<10)
	for size > 0 {
		b := buf[:min(size, int64(len(buf)))]
		if err := readFull(v.r, b, off); err != nil {
			return false, err
		}
		if slices.ContainsFunc(b, func(c byte) bool { return c != 0 }) {
			return false, nil
		}
		off += int64(len(b))
		size -= int64(len(b))
	}
	return true, nil
}

func (v *FS) parseBoot(b []byte) error {
	media := b[21]
	reserved, copies := int64(le.Uint16(b[14:])), int64(b[16])
	// An NTFS boot sector looks similar but has no reserved sectors.
	if b[510] != 0x55 || b[511] != 0xaa || b[0] != 0xeb && b[0] != 0xe9 || media != 0xf0 && media < 0xf8 || reserved == 0 {
		return ErrNotFAT
	}
	sector, perCluster := int64(le.Uint16(b[11:])), int64(b[13])
	rootEntries := int64(le.Uint16(b[17:]))
	total := int64(le.Uint16(b[19:]))
	if total == 0 {
		total = int64(le.Uint32(b[32:]))
	}
	tableSectors, active, mirrored := int64(le.Uint16(b[22:])), int64(0), copies > 1
	isFAT32 := tableSectors == 0
	if isFAT32 {
		tableSectors = int64(le.Uint32(b[36:]))
		v.rootCluster = le.Uint32(b[44:])
		// Bit 7 means that only the FAT numbered in the low bits is current.
		if flags := le.Uint16(b[40:]); flags&0x80 != 0 {
			active, mirrored = int64(flags&0xf), false
		}
	}
	if sector < 512 || sector > 4096 || sector&(sector-1) != 0 || perCluster == 0 || perCluster&(perCluster-1) != 0 ||
		tableSectors == 0 || active >= copies || isFAT32 != (rootEntries == 0) {
		return errors.New("invalid FAT geometry")
	}

	v.clusterSize = sector * perCluster
	v.tableSize = tableSectors * sector
	v.table = reserved*sector + active*v.tableSize
	if mirrored {
		v.copy = v.table + v.tableSize
	}
	v.root = (reserved + copies*tableSectors) * sector
	v.rootSize = rootEntries * slotSize
	dataSector := reserved + copies*tableSectors + (v.rootSize+sector-1)/sector
	v.data = dataSector * sector
	v.clusters = (total - dataSector) / perCluster
	switch {
	case total <= dataSector || v.clusters == 0:
		return errors.New("FAT volume has no clusters")
	case isFAT32:
		v.entryBits = 32
	case v.clusters < 4085:
		v.entryBits = 12
	default:
		v.entryBits = 16
	}
	v.clusters = min(v.clusters, v.tableSize*8/v.entryBits-firstCluster)
	return nil
}

func (v *FS) valid(cluster uint32) bool {
	return cluster >= firstCluster && int64(cluster)-firstCluster < v.clusters
}

// extent maps count clusters of a file, starting at index, to clusters of the
// volume starting at cluster.
type extent struct {
	index, cluster, count int64
}

func (v *FS) extents(e dirEntry, limit int64) ([]extent, int64, error) {
	if e.contiguous {
		return v.contiguous(e.cluster, e.size)
	}
	if e == rootEntry {
		e.cluster = v.rootCluster
	}
	return v.chain(e.cluster, limit)
}

// chain returns the number of clusters in the chain that starts at cluster,
// and the extents of the first limit of them. It follows the chain to its end
// even past limit, because a loop has none. If the chain loops, leads to an
// invalid cluster, or differs between the two FATs, it returns the part before
// that and an error.
func (v *FS) chain(cluster uint32, limit int64) (extents []extent, count int64, err error) {
	t, second := table{v: v, base: v.table}, table{v: v, base: v.copy}
	// Brent's algorithm: a loop leads back to mark once mark is in the loop and
	// the distance to the next mark is at least the loop's length.
	mark, nextMark := uint32(0), int64(0)
	for ; ; count++ {
		if !v.valid(cluster) {
			return extents, count, fmt.Errorf("cluster chain leads to invalid cluster %d", cluster)
		}
		if cluster == mark {
			extents, count = beforeRepeat(extents)
			return extents, count, errors.New("cluster chain loops")
		}
		if count == nextMark {
			mark, nextMark = cluster, 2*count+1
		}
		if n := len(extents); count >= limit {
			// Only the length matters now.
		} else if n > 0 && extents[n-1].cluster+extents[n-1].count == int64(cluster) {
			extents[n-1].count++
		} else {
			extents = append(extents, extent{index: count, cluster: int64(cluster), count: 1})
		}
		next, err := t.next(cluster)
		if err != nil {
			return nil, 0, err
		}
		if v.copy != 0 {
			other, err := second.next(cluster)
			if err != nil {
				return nil, 0, err
			}
			if min(next, v.endOfChain()) != min(other, v.endOfChain()) {
				return extents, count + 1, fmt.Errorf("the two file allocation tables differ at cluster %d", cluster)
			}
		}
		if next >= v.endOfChain() {
			return extents, count + 1, nil
		}
		cluster = next
	}
}

// beforeRepeat returns the extents before the first cluster that occurs twice,
// and the number of clusters in them.
func beforeRepeat(extents []extent) ([]extent, int64) {
	seen := make(map[int64]bool)
	for i := range extents {
		e := &extents[i]
		for n := range e.count {
			if seen[e.cluster+n] {
				e.count = n
				return extents[:i+1], e.index + n
			}
			seen[e.cluster+n] = true
		}
	}
	return extents, int64(len(seen))
}

// endOfChain returns the lowest FAT entry that marks the last cluster.
func (v *FS) endOfChain() uint32 {
	if v.exFAT {
		return 0xffffffff
	}
	return map[int64]uint32{12: 0xff8, 16: 0xfff8, 32: 0xffffff8}[v.entryBits]
}

// table reads the entries of the FAT at base through a buffer.
type table struct {
	v     *FS
	base  int64
	start int64
	buf   []byte
}

func (t *table) next(cluster uint32) (uint32, error) {
	const bufSize = 16 << 10
	bits := t.v.entryBits
	off, width := int64(cluster)*bits/8, (bits+7)/8
	if off < t.start || off+width > t.start+int64(len(t.buf)) {
		t.start = off &^ (bufSize/4 - 1)
		t.buf = slices.Grow(t.buf[:0], bufSize)[:min(bufSize, t.v.tableSize-t.start)]
		if err := readFull(t.v.r, t.buf, t.base+t.start); err != nil {
			t.buf = nil
			return 0, fmt.Errorf("file allocation table: %w", err)
		}
	}
	b := t.buf[off-t.start:]
	switch bits {
	case 12:
		return uint32(le.Uint16(b)) >> (cluster % 2 * 4) & 0xfff, nil
	case 16:
		return uint32(le.Uint16(b)), nil
	}
	if t.v.exFAT {
		return le.Uint32(b), nil
	}
	return le.Uint32(b) & 0xfffffff, nil
}

// file reads the contents of clusters.
type file struct {
	v       *FS
	size    int64
	written int64 // the rest reads as zeros
	extents []extent
}

func (v *FS) openFile(e dirEntry) (*file, error) {
	want := (e.size + v.clusterSize - 1) / v.clusterSize
	if want == 0 {
		return &file{v: v}, nil
	}
	extents, count, err := v.extents(e, want)
	if err != nil {
		return nil, err
	}
	if count < want {
		return nil, fmt.Errorf("cluster chain holds %d clusters of %d", count, want)
	}
	return &file{v: v, size: e.size, written: e.written, extents: extents}, nil
}

func (f *file) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("fat: negative read offset")
	}
	if off >= f.size {
		return 0, io.EOF
	}
	var eof error
	if int64(len(p)) > f.size-off {
		p, eof = p[:f.size-off], io.EOF
	}
	total := len(p)
	if written := max(f.written-off, 0); written < int64(total) {
		clear(p[written:])
		p = p[:written]
	}
	size := f.v.clusterSize
	i, _ := slices.BinarySearchFunc(f.extents, off/size, func(e extent, index int64) int {
		if e.index+e.count <= index {
			return -1
		}
		return 1
	})
	done := 0
	for ; done < len(p); i++ {
		e := f.extents[i]
		skip := off + int64(done) - e.index*size
		part := p[done:min(int64(len(p)), int64(done)+e.count*size-skip)]
		if err := readFull(f.v.r, part, f.v.data+(e.cluster-firstCluster)*size+skip); err != nil {
			return done, err
		}
		done += len(part)
	}
	return total, eof
}

func readFull(r io.ReaderAt, p []byte, off int64) error {
	_, err := readPart(r, p, off)
	return err
}

// readPart returns the part of p that it filled, and an error if that is not
// all of it.
func readPart(r io.ReaderAt, p []byte, off int64) ([]byte, error) {
	n, err := r.ReadAt(p, off)
	if n == len(p) {
		return p, nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return p[:n], err
}
