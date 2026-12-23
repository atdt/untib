package ntfs

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"slices"
	"unicode/utf16"
)

const (
	attrStandardInfo    uint32 = 0x10
	attrList            uint32 = 0x20
	attrFileName        uint32 = 0x30
	attrData            uint32 = 0x80
	attrIndexRoot       uint32 = 0x90
	attrIndexAllocation uint32 = 0xa0
	attrReparsePoint    uint32 = 0xc0
	attrEnd             uint32 = 0xffffffff

	flagCompressionMask uint16 = 0x00ff
	flagLZNT1           uint16 = 0x0001
	flagEncrypted       uint16 = 0x4000
)

// attr is one attribute record. A stream whose run list does not fit in one
// record is split into several with the same type and name.
type attr struct {
	typ   uint32
	name  string
	flags uint16

	resident bool
	value    []byte

	lowVCN, highVCN int64
	runList         []byte
	// Set only where lowVCN is 0.
	unitShift             uint16
	size, initializedSize int64
}

func parseAttributes(b []byte) ([]attr, error) {
	var out []attr
	for len(b) >= 4 {
		typ := le.Uint32(b)
		if typ == attrEnd {
			return out, nil
		}
		if len(b) < 24 {
			break
		}
		n := int64(le.Uint32(b[4:]))
		if n < 24 || n > int64(len(b)) {
			return nil, fmt.Errorf("attribute 0x%x has invalid length %d", typ, n)
		}
		a, err := parseAttribute(b[:n])
		if err != nil {
			return nil, fmt.Errorf("attribute 0x%x: %w", typ, err)
		}
		out = append(out, a)
		b = b[n:]
	}
	return nil, errors.New("attributes have no end marker")
}

func parseAttribute(b []byte) (attr, error) {
	a := attr{typ: le.Uint32(b), resident: b[8] == 0, flags: le.Uint16(b[12:])}
	name, ok := slice(b, int64(le.Uint16(b[10:])), 2*int64(b[9]))
	if !ok {
		return attr{}, errors.New("name is out of bounds")
	}
	a.name = decodeUTF16(name)
	if a.resident {
		off := int64(le.Uint16(b[20:]))
		a.value, ok = slice(b, off, int64(le.Uint32(b[16:])))
		if !ok || off < 24 {
			return attr{}, errors.New("value is out of bounds")
		}
		return a, nil
	}

	if len(b) < 64 {
		return attr{}, errors.New("non-resident header is truncated")
	}
	a.lowVCN, a.highVCN = int64(le.Uint64(b[16:])), int64(le.Uint64(b[24:]))
	off := int64(le.Uint16(b[32:]))
	if a.runList, ok = slice(b, off, int64(len(b))-off); !ok {
		return attr{}, errors.New("run list is out of bounds")
	}
	if a.lowVCN == 0 {
		a.unitShift = le.Uint16(b[34:])
		a.size, a.initializedSize = int64(le.Uint64(b[48:])), int64(le.Uint64(b[56:]))
		if a.size < 0 || a.size > math.MaxInt64/2 || a.initializedSize < 0 || a.initializedSize > a.size {
			return attr{}, fmt.Errorf("invalid size %d, initialized %d", a.size, a.initializedSize)
		}
	}
	return a, nil
}

// matching returns the attributes of one stream in file order.
func matching(attrs []attr, typ uint32, name string) []attr {
	var out []attr
	for _, a := range attrs {
		if a.typ == typ && a.name == name {
			out = append(out, a)
		}
	}
	slices.SortStableFunc(out, func(a, b attr) int { return cmp.Compare(a.lowVCN, b.lowVCN) })
	return out
}

type listEntry struct {
	typ    uint32
	name   string
	lowVCN int64
	ref    uint64
}

func (v *FS) readAttributeList(list []attr) ([]listEntry, error) {
	b, err := v.readAll(list, maxAttributeListSize)
	if err != nil {
		return nil, err
	}
	var out []listEntry
	for len(b) >= 26 {
		n := int(le.Uint16(b[4:]))
		if n < 26 || n > len(b) {
			return nil, fmt.Errorf("invalid entry length %d", n)
		}
		name, ok := slice(b[:n], int64(b[7]), 2*int64(b[6]))
		if !ok {
			return nil, errors.New("entry name is out of bounds")
		}
		out = append(out, listEntry{
			typ:    le.Uint32(b),
			name:   decodeUTF16(name),
			lowVCN: int64(le.Uint64(b[8:])),
			ref:    le.Uint64(b[16:]),
		})
		b = b[n:]
	}
	return out, nil
}

func (v *FS) readAll(attrs []attr, limit int64) ([]byte, error) {
	s, err := v.openStream(attrs)
	if err != nil {
		return nil, err
	}
	if s.size > limit {
		return nil, fmt.Errorf("size %d exceeds limit %d", s.size, limit)
	}
	b := make([]byte, s.size)
	return b, readFull(s, b, 0)
}

func slice(b []byte, off, n int64) ([]byte, bool) {
	if off < 0 || n < 0 || off > int64(len(b)) || n > int64(len(b))-off {
		return nil, false
	}
	return b[off : off+n], true
}

func decodeUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}
