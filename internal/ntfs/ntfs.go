// Package ntfs reads files and directories from an NTFS volume.
package ntfs

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
)

const (
	mftRecord  = 0
	rootRecord = 5
	// Records below this hold the volume's own metadata.
	firstUserRecord = 16

	recordInUse = 0x1
	recordIsDir = 0x2

	// Update sequence arrays protect 512-byte blocks whatever the sector size.
	fixupBlock = 512

	maxClusterSize       = 2 << 20
	maxRecordSize        = 64 << 10
	maxAttributeListSize = 256 << 10
)

var le = binary.LittleEndian

// ErrNotNTFS means that a volume does not start with an NTFS boot sector.
var ErrNotNTFS = errors.New("not an NTFS boot sector")

// FS is a read-only NTFS volume. It is safe for concurrent use if its
// underlying reader is.
type FS struct {
	r           io.ReaderAt
	clusterSize int64
	clusters    int64
	recordSize  int64
	mft         *stream

	mu   sync.Mutex
	dirs map[indexEntry]*directory
}

// Open reads the boot sector and master file table of the volume that starts
// at offset 0 of r.
func Open(r io.ReaderAt) (*FS, error) {
	boot := make([]byte, 512)
	if err := readFull(r, boot, 0); err != nil {
		return nil, fmt.Errorf("ntfs: boot sector: %w", err)
	}
	v := &FS{r: r, dirs: make(map[indexEntry]*directory)}
	mftCluster, err := v.parseBoot(boot)
	if err != nil {
		return nil, fmt.Errorf("ntfs: %w", err)
	}
	if err := v.openMFT(mftCluster); err != nil {
		return nil, fmt.Errorf("ntfs: master file table: %w", err)
	}
	return v, nil
}

func (v *FS) parseBoot(b []byte) (mftCluster int64, err error) {
	if string(b[3:11]) != "NTFS    " || b[510] != 0x55 || b[511] != 0xaa {
		return 0, ErrNotNTFS
	}
	sector := int64(le.Uint16(b[11:]))
	perCluster := int64(b[13])
	if perCluster > 0x80 {
		// Larger counts are stored as a negated exponent.
		perCluster = 1 << min(0x100-perCluster, 32)
	}
	if !isPowerOfTwo(sector) || sector < 256 || sector > 4096 || !isPowerOfTwo(perCluster) ||
		sector*perCluster > maxClusterSize {
		return 0, fmt.Errorf("invalid geometry: %d-byte sectors, %d per cluster", sector, perCluster)
	}
	v.clusterSize = sector * perCluster
	v.clusters = int64(le.Uint64(b[0x28:]) / uint64(perCluster))

	if n := int8(b[0x40]); n > 0 {
		v.recordSize = int64(n) * v.clusterSize
	} else {
		v.recordSize = 1 << min(-int(n), 32)
	}
	if !isPowerOfTwo(v.recordSize) || v.recordSize < fixupBlock || v.recordSize > maxRecordSize {
		return 0, fmt.Errorf("invalid file record size %d", v.recordSize)
	}

	c := le.Uint64(b[0x30:])
	if v.clusters <= 0 || v.clusters > (1<<62)/v.clusterSize || c >= uint64(v.clusters) {
		return 0, fmt.Errorf("invalid geometry: %d clusters, file table at %d", v.clusters, c)
	}
	return int64(c), nil
}

// openMFT maps the file table, whose own records say where the rest of it is.
// Each extension record lies in the part mapped by the records before it.
func (v *FS) openMFT(cluster int64) error {
	b := make([]byte, v.recordSize)
	if err := readFull(v.r, b, cluster*v.clusterSize); err != nil {
		return err
	}
	rec, err := parseRecord(b)
	if err != nil {
		return err
	}
	data := matching(rec.attrs, attrData, "")
	if v.mft, err = v.newStream(data); err != nil {
		return err
	}
	list := matching(rec.attrs, attrList, "")
	if len(list) == 0 {
		return nil
	}
	entries, err := v.readAttributeList(list)
	if err != nil {
		return err
	}
	entries = slices.DeleteFunc(entries, func(e listEntry) bool {
		return e.typ != attrData || e.name != "" || e.ref&refMask == mftRecord
	})
	base := uint64(rec.seq)<<48 | mftRecord
	slices.SortFunc(entries, func(a, b listEntry) int { return cmp.Compare(a.lowVCN, b.lowVCN) })
	for _, e := range entries {
		ext, err := v.extensionRecord(e.ref, base)
		if err != nil {
			return err
		}
		data = append(data, slices.DeleteFunc(matching(ext.attrs, attrData, ""), func(a attr) bool {
			return a.lowVCN != e.lowVCN
		})...)
		if v.mft, err = v.newStream(data); err != nil {
			return err
		}
	}
	return nil
}

// File references hold a record number in the low 48 bits and the record's
// sequence number, which changes when the record is reused, in the high 16.
const refMask = 1<<48 - 1

type record struct {
	seq, flags uint16
	base       uint64
	attrs      []attr
}

func parseRecord(b []byte) (record, error) {
	if string(b[:4]) != "FILE" {
		return record{}, fmt.Errorf("invalid file record signature %q", b[:4])
	}
	if err := applyFixups(b); err != nil {
		return record{}, err
	}
	first, used := int(le.Uint16(b[0x14:])), int64(le.Uint32(b[0x18:]))
	if used > int64(len(b)) || int64(first) > used {
		return record{}, fmt.Errorf("invalid file record bounds %d..%d", first, used)
	}
	attrs, err := parseAttributes(b[first:used])
	return record{
		seq:   le.Uint16(b[0x10:]),
		flags: le.Uint16(b[0x16:]),
		base:  le.Uint64(b[0x20:]),
		attrs: attrs,
	}, err
}

func (v *FS) readRecord(ref uint64) (record, error) {
	n := ref & refMask
	if n >= uint64(v.mft.size/v.recordSize) {
		return record{}, fmt.Errorf("file record %d is outside the file table", n)
	}
	b := make([]byte, v.recordSize)
	if err := readFull(v.mft, b, int64(n)*v.recordSize); err != nil {
		return record{}, fmt.Errorf("file record %d: %w", n, err)
	}
	rec, err := parseRecord(b)
	if err != nil {
		return record{}, fmt.Errorf("file record %d: %w", n, err)
	}
	if seq := uint16(ref >> 48); rec.flags&recordInUse == 0 || seq != 0 && seq != rec.seq {
		return record{}, fmt.Errorf("file record %d no longer holds the referenced file", n)
	}
	return rec, nil
}

// extensionRecord returns the record at ref, which must extend the one at
// base. Another file can have taken over a record that a stale list names.
func (v *FS) extensionRecord(ref, base uint64) (record, error) {
	rec, err := v.readRecord(ref)
	if err == nil && rec.base != base {
		err = fmt.Errorf("file record %d does not extend record %d", ref&refMask, base&refMask)
	}
	return rec, err
}

// readFile returns a file's record with the attributes of its extension
// records added.
func (v *FS) readFile(ref uint64) (record, error) {
	rec, err := v.readRecord(ref)
	if err != nil {
		return record{}, err
	}
	n := ref & refMask
	if rec.base != 0 {
		return record{}, fmt.Errorf("file record %d is an extension record", n)
	}
	list := matching(rec.attrs, attrList, "")
	if len(list) == 0 {
		return rec, nil
	}
	entries, err := v.readAttributeList(list)
	if err != nil {
		return record{}, fmt.Errorf("file record %d: attribute list: %w", n, err)
	}
	seen := map[uint64]bool{n: true}
	for _, e := range entries {
		if seen[e.ref&refMask] {
			continue
		}
		seen[e.ref&refMask] = true
		ext, err := v.extensionRecord(e.ref, uint64(rec.seq)<<48|n)
		if err != nil {
			return record{}, err
		}
		rec.attrs = append(rec.attrs, ext.attrs...)
	}
	for _, e := range entries {
		if !slices.ContainsFunc(rec.attrs, func(a attr) bool {
			return a.typ == e.typ && a.name == e.name && a.lowVCN == e.lowVCN
		}) {
			return record{}, fmt.Errorf("file record %d: listed attribute 0x%x is missing", n, e.typ)
		}
	}
	return rec, nil
}

// applyFixups restores the last two bytes of each block of a file or index
// record from its update sequence array.
func applyFixups(b []byte) error {
	off, count := int(le.Uint16(b[4:])), int(le.Uint16(b[6:]))
	if count != len(b)/fixupBlock+1 || off+2*count > len(b) {
		return fmt.Errorf("invalid update sequence array: %d entries at %d", count, off)
	}
	usa := slices.Clone(b[off : off+2*count])
	for i := 1; i < count; i++ {
		end := b[i*fixupBlock-2 : i*fixupBlock]
		if end[0] != usa[0] || end[1] != usa[1] {
			return errors.New("update sequence mismatch: record is torn or damaged")
		}
		copy(end, usa[2*i:])
	}
	return nil
}

func readFull(r io.ReaderAt, p []byte, off int64) error {
	n, err := r.ReadAt(p, off)
	if n == len(p) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

func isPowerOfTwo(n int64) bool { return n > 0 && n&(n-1) == 0 }
