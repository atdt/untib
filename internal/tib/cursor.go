package tib

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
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
	return decodeUTF16LE(c.take(units * 2))
}

func (c *cursor) utf16U32() string {
	return c.utf16(int(c.u32()))
}

func (c *cursor) skipUTF16U32() {
	units := c.u32()
	if c.err != nil {
		return
	}
	if uint64(units) > uint64((len(c.data)-c.pos)/2) {
		c.err = fmt.Errorf("read of %d UTF-16 units past end of data at %d", units, c.pos)
		return
	}
	c.pos += int(units) * 2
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
	before, _, _ := strings.Cut(decodeUTF16LE(raw), "\x00")
	return before
}

var bufReaderPool = sync.Pool{
	New: func() any { return bufio.NewReaderSize(nil, 64<<10) },
}

// streamReader reads little-endian fields from an io.Reader with a sticky error.
type streamReader struct {
	br     *bufio.Reader
	buf    [8]byte
	raw    []byte
	u16Buf []uint16
	err    error
}

func newStreamReader(r io.Reader) (*streamReader, func()) {
	br := bufReaderPool.Get().(*bufio.Reader)
	br.Reset(r)
	release := func() {
		br.Reset(nil)
		bufReaderPool.Put(br)
	}
	return &streamReader{br: br}, release
}

func (s *streamReader) readFull(dst []byte) bool {
	if s.err != nil {
		return false
	}
	if _, err := io.ReadFull(s.br, dst); err != nil {
		s.err = err
		return false
	}
	return true
}

func (s *streamReader) u8() uint8 {
	if !s.readFull(s.buf[:1]) {
		return 0
	}
	return s.buf[0]
}

func (s *streamReader) u16() uint16 {
	if !s.readFull(s.buf[:2]) {
		return 0
	}
	return binary.LittleEndian.Uint16(s.buf[:2])
}

func (s *streamReader) u32() uint32 {
	if !s.readFull(s.buf[:4]) {
		return 0
	}
	return binary.LittleEndian.Uint32(s.buf[:4])
}

func (s *streamReader) u64() uint64 {
	if !s.readFull(s.buf[:8]) {
		return 0
	}
	return binary.LittleEndian.Uint64(s.buf[:8])
}

func (s *streamReader) skip(n int) {
	if s.err != nil || n == 0 {
		return
	}
	if _, err := s.br.Discard(n); err != nil {
		s.err = err
	}
}

func (s *streamReader) takeScratch(n int) []byte {
	if s.err != nil || n == 0 {
		return nil
	}
	if cap(s.raw) < n {
		s.raw = make([]byte, n)
	} else {
		s.raw = s.raw[:n]
	}
	if !s.readFull(s.raw) {
		return nil
	}
	return s.raw
}

func (s *streamReader) utf16U32(maxUnits uint32) string {
	units := s.u32()
	if s.err != nil || units == 0 {
		return ""
	}
	if units > maxUnits {
		s.err = fmt.Errorf("UTF-16 string length %d exceeds limit %d", units, maxUnits)
		return ""
	}
	raw := s.takeScratch(int(units) * 2)
	if raw == nil {
		return ""
	}
	if cap(s.u16Buf) < int(units) {
		s.u16Buf = make([]uint16, units)
	} else {
		s.u16Buf = s.u16Buf[:units]
	}
	for i := range s.u16Buf {
		s.u16Buf[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	return string(utf16.Decode(s.u16Buf))
}

func (s *streamReader) skipUTF16U32(maxUnits uint32) {
	units := s.u32()
	if s.err != nil {
		return
	}
	if units > maxUnits {
		s.err = fmt.Errorf("UTF-16 string length %d exceeds limit %d", units, maxUnits)
		return
	}
	s.skip(int(units) * 2)
}

func (s *streamReader) expectEOF() error {
	if s.err != nil {
		return s.err
	}
	if _, err := s.br.ReadByte(); err == nil {
		s.err = errors.New("trailing bytes")
		return s.err
	} else if !errors.Is(err, io.EOF) {
		s.err = err
		return err
	}
	return nil
}
