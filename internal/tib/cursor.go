// Package tib reads Acronis True Image .tib archives.
package tib

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

// cursor reads little-endian fields from a byte slice with a sticky error.
type cursor struct {
	data []byte
	pos  int
	err  error
}

func newCursor(data []byte) cursor {
	return cursor{data: data}
}

func newCursorAt(data []byte, pos int) cursor {
	if pos < 0 || pos > len(data) {
		return cursor{
			data: data,
			pos:  pos,
			err:  fmt.Errorf("cursor position %d out of range [0, %d]", pos, len(data)),
		}
	}
	return cursor{data: data, pos: pos}
}

func (c *cursor) remaining() int {
	if c.err != nil || c.pos >= len(c.data) {
		return 0
	}
	return len(c.data) - c.pos
}

func (c *cursor) peek(ahead int) cursor {
	if c.err != nil {
		return cursor{err: c.err}
	}
	if ahead < 0 || ahead > len(c.data)-c.pos {
		return cursor{
			err: fmt.Errorf("peek %d bytes past end of data at %d", ahead, c.pos),
		}
	}
	return cursor{data: c.data, pos: c.pos + ahead}
}

func (c *cursor) take(n int) []byte {
	if c.err != nil {
		return nil
	}
	if n < 0 || n > len(c.data)-c.pos {
		c.err = fmt.Errorf("read of %d bytes past end of data at %d", n, c.pos)
		return nil
	}
	b := c.data[c.pos : c.pos+n]
	c.pos += n
	return b
}

func (c *cursor) skip(n int) {
	c.take(n)
}

func (c *cursor) u8() uint8 {
	b := c.take(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (c *cursor) u16() uint16 {
	b := c.take(2)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint16(b)
}

func (c *cursor) u24() uint32 {
	b := c.take(3)
	if b == nil {
		return 0
	}
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16
}

func (c *cursor) u32() uint32 {
	b := c.take(4)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(b)
}

func (c *cursor) u64() uint64 {
	b := c.take(8)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint64(b)
}

// u64Low48 reads a 64-bit integer and masks off the upper 16 bits, which some
// on-disk Acronis fields use for flags or noise.
func (c *cursor) u64Low48() uint64 {
	return c.u64() & 0xFFFFFFFFFFFF
}

func (c *cursor) utf16(units int) string {
	if c.err != nil {
		return ""
	}
	if units < 0 || units > (len(c.data)-c.pos)/2 {
		c.err = fmt.Errorf("read of %d UTF-16 units past end of data at %d", units, c.pos)
		return ""
	}
	raw := c.take(units * 2)
	return decodeUTF16LE(raw)
}

func (c *cursor) utf16U32() string {
	n := c.u32()
	if c.err != nil {
		return ""
	}
	if uint64(n) > uint64((len(c.data)-c.pos)/2) {
		c.err = fmt.Errorf("read of %d UTF-16 units past end of data at %d", n, c.pos)
		return ""
	}
	return c.utf16(int(n))
}

func decodeUTF16LE(raw []byte) string {
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	return string(utf16.Decode(units))
}

// decodeUTF16LELabel decodes a UTF-16LE volume label, padding an odd trailing
// byte with zero and truncating at the first NUL.
func decodeUTF16LELabel(raw []byte) string {
	if len(raw)%2 == 1 {
		padded := make([]byte, len(raw)+1)
		copy(padded, raw)
		raw = padded
	}
	s := decodeUTF16LE(raw)
	if i := strings.IndexByte(s, 0); i >= 0 {
		return s[:i]
	}
	return s
}
