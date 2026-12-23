package ntfs

import (
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sync"
)

const (
	hole = -1

	maxCompressionUnit = 1 << 20
)

// run maps count clusters of a stream, starting at vcn, to clusters of the
// volume starting at lcn, or to zeros if lcn is hole.
type run struct {
	vcn, lcn, count int64
}

// stream reads the contents of an attribute.
type stream struct {
	v                     *FS
	size, initializedSize int64
	resident              []byte
	runs                  []run
	// Clusters per compression unit, or 0 if the stream is not compressed.
	unit  int64
	cache unitCache
}

// unitCache keeps the most recently decoded unit of a compressed stream, so
// that small sequential reads do not decode it repeatedly.
type unitCache struct {
	mu    sync.Mutex
	valid bool
	unit  int64
	buf   []byte
}

// read fills p from offset off of a stream compressed in units of size bytes.
func (c *unitCache) read(p []byte, off, size int64, decode func(dst []byte, unit int64) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(p) > 0 {
		if u := off / size; !c.valid || u != c.unit {
			if c.buf == nil {
				c.buf = make([]byte, size)
			}
			c.valid = false
			if err := decode(c.buf, u); err != nil {
				return err
			}
			c.valid, c.unit = true, u
		}
		n := copy(p, c.buf[off%size:])
		p = p[n:]
		off += int64(n)
	}
	return nil
}

// newStream joins the attributes of one stream, which must be in file order.
func (v *FS) newStream(attrs []attr) (*stream, error) {
	if len(attrs) == 0 {
		return nil, errors.New("attribute not found")
	}
	first := attrs[0]
	if first.flags&flagEncrypted != 0 {
		return nil, fmt.Errorf("encrypted: %w", errors.ErrUnsupported)
	}
	if first.resident {
		n := int64(len(first.value))
		return &stream{v: v, size: n, initializedSize: n, resident: first.value}, nil
	}
	s := &stream{v: v, size: first.size, initializedSize: first.initializedSize}
	switch first.flags & flagCompressionMask {
	case 0:
	case flagLZNT1:
		if first.unitShift == 0 || first.unitShift > 16 || v.clusterSize<<first.unitShift > maxCompressionUnit {
			return nil, fmt.Errorf("invalid compression unit of 2^%d clusters", first.unitShift)
		}
		s.unit = 1 << first.unitShift
	default:
		return nil, fmt.Errorf("compression method %d: %w", first.flags&flagCompressionMask, errors.ErrUnsupported)
	}
	for _, a := range attrs {
		if a.resident || a.lowVCN != s.mapped() {
			return nil, fmt.Errorf("run list starts at cluster %d, want %d", a.lowVCN, s.mapped())
		}
		if err := s.addRuns(a); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// openStream is newStream for a stream whose attributes are all present.
func (v *FS) openStream(attrs []attr) (*stream, error) {
	s, err := v.newStream(attrs)
	if err == nil && s.resident == nil && s.size > s.mapped()*v.clusterSize {
		return nil, fmt.Errorf("stream of %d bytes has a run list for %d", s.size, s.mapped()*v.clusterSize)
	}
	return s, err
}

// mapped returns the number of clusters the run list covers.
func (s *stream) mapped() int64 {
	if len(s.runs) == 0 {
		return 0
	}
	last := s.runs[len(s.runs)-1]
	return last.vcn + last.count
}

func (s *stream) addRuns(a attr) error {
	vcn, lcn := a.lowVCN, int64(0)
	b := a.runList
	for len(b) > 0 && b[0] != 0 {
		countLen, lcnLen := int(b[0]&0xf), int(b[0]>>4)
		if countLen == 0 || countLen > 8 || lcnLen > 8 || 1+countLen+lcnLen > len(b) {
			return errors.New("invalid run list")
		}
		count := signed(b[1 : 1+countLen])
		if count <= 0 || count > math.MaxInt64/s.v.clusterSize-vcn {
			return fmt.Errorf("invalid run of %d clusters", count)
		}
		r := run{vcn: vcn, lcn: hole, count: count}
		if lcnLen > 0 {
			lcn += signed(b[1+countLen : 1+countLen+lcnLen])
			if lcn < 0 || lcn > s.v.clusters || count > s.v.clusters-lcn {
				return fmt.Errorf("run of %d clusters at %d is outside the volume", count, lcn)
			}
			r.lcn = lcn
		}
		s.runs = append(s.runs, r)
		vcn += count
		b = b[1+countLen+lcnLen:]
	}
	if vcn != a.highVCN+1 {
		return fmt.Errorf("run list ends at cluster %d, want %d", vcn, a.highVCN+1)
	}
	return nil
}

func signed(b []byte) int64 {
	n := int64(int8(b[len(b)-1]))
	for i := len(b) - 2; i >= 0; i-- {
		n = n<<8 | int64(b[i])
	}
	return n
}

// hasHoles reports whether part of the stream is not stored. The hole that
// ends a compressed unit is not one.
func (s *stream) hasHoles() bool {
	unit := max(s.unit, 1)
	return slices.ContainsFunc(s.runs, func(r run) bool {
		firstWhole := (r.vcn + unit - 1) / unit * unit
		return r.lcn == hole && firstWhole+unit <= r.vcn+r.count
	})
}

func (s *stream) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("ntfs: negative read offset")
	}
	if off >= s.size {
		return 0, io.EOF
	}
	var eof error
	if int64(len(p)) > s.size-off {
		p, eof = p[:s.size-off], io.EOF
	}
	if s.resident != nil {
		return copy(p, s.resident[off:]), eof
	}

	stored := p[:max(0, min(int64(len(p)), s.initializedSize-off))]
	var err error
	if s.unit > 0 {
		err = s.cache.read(stored, off, s.unit*s.v.clusterSize, s.readUnit)
	} else {
		err = s.readRuns(stored, off)
	}
	if err != nil {
		return 0, err
	}
	clear(p[len(stored):])
	return len(p), eof
}

// runAt returns the index of the run that covers vcn, or len(s.runs).
func (s *stream) runAt(vcn int64) int {
	i, _ := slices.BinarySearchFunc(s.runs, vcn, func(r run, vcn int64) int {
		if r.vcn+r.count <= vcn {
			return -1
		}
		return 1
	})
	return i
}

func (s *stream) readRuns(p []byte, off int64) error {
	size := s.v.clusterSize
	i := s.runAt(off / size)
	for ; len(p) > 0; i++ {
		if i == len(s.runs) {
			return errors.New("run list ends before the data does")
		}
		r := s.runs[i]
		skip := off - r.vcn*size
		part := p[:min(int64(len(p)), r.count*size-skip)]
		if r.lcn == hole {
			clear(part)
		} else if err := readFull(s.v.r, part, r.lcn*size+skip); err != nil {
			return err
		}
		p = p[len(part):]
		off += int64(len(part))
	}
	return nil
}

// readUnit decodes one compression unit. A unit with no holes is stored
// uncompressed, and one that is all holes is zeros. Otherwise its clusters up
// to the first hole hold LZNT1 data.
func (s *stream) readUnit(dst []byte, unit int64) error {
	vcn := unit * s.unit
	if vcn >= s.mapped() {
		return errors.New("run list ends before the data does")
	}
	stored := s.storedClusters(vcn, vcn+s.unit)
	switch stored {
	case 0:
		clear(dst)
		return nil
	case s.unit:
		return s.readRuns(dst, vcn*s.v.clusterSize)
	}
	src := make([]byte, stored*s.v.clusterSize)
	if err := s.readRuns(src, vcn*s.v.clusterSize); err != nil {
		return err
	}
	return decodeLZNT1(dst, src)
}

// storedClusters returns how many clusters from vcn precede the first hole or
// end.
func (s *stream) storedClusters(vcn, end int64) int64 {
	next := vcn
	for _, r := range s.runs[s.runAt(vcn):] {
		if r.lcn == hole || next >= end {
			break
		}
		next = r.vcn + r.count
	}
	return min(next, end) - vcn
}
