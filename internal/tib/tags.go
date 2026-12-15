package tib

import (
	"encoding/binary"
	"fmt"
)

func readTags(buf []byte) (map[uint16][]byte, error) {
	c := newCursor(buf)
	out := make(map[uint16][]byte)
	for c.remaining() > 0 {
		tag := c.u16()
		length := int(c.u8())
		if length&0x80 != 0 {
			length = (length&0x7F)<<8 | int(c.u8())
		}
		val := c.take(length)
		if c.err != nil {
			return nil, c.err
		}
		out[tag] = val
	}
	return out, nil
}

func decodeUintLE(b []byte) (uint64, error) {
	if len(b) > 8 {
		for _, v := range b[8:] {
			if v != 0 {
				return 0, fmt.Errorf("integer value overflows uint64 (%d bytes)", len(b))
			}
		}
		b = b[:8]
	}
	var buf [8]byte
	copy(buf[:], b)
	return binary.LittleEndian.Uint64(buf[:]), nil
}

func tagUint(tags map[uint16][]byte, tag uint16) (uint64, bool, error) {
	raw, ok := tags[tag]
	if !ok {
		return 0, false, nil
	}
	v, err := decodeUintLE(raw)
	if err != nil {
		return 0, true, fmt.Errorf("tag 0x%x: %w", tag, err)
	}
	return v, true, nil
}

// forEachTaggedRecord decodes a sequence of u16-length-prefixed tagged
// records, where each length includes the two-byte prefix itself.
func forEachTaggedRecord(data []byte, fn func(tags map[uint16][]byte) error) error {
	c := newCursor(data)
	for c.remaining() > 0 {
		size := int(c.u16())
		if c.err != nil {
			return c.err
		}
		if size < 2 {
			return fmt.Errorf("record size %d", size)
		}
		raw := c.take(size - 2)
		if c.err != nil {
			return c.err
		}
		tags, err := readTags(raw)
		if err != nil {
			return err
		}
		if err := fn(tags); err != nil {
			return err
		}
	}
	return nil
}
