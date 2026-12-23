package tib

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// decodeLZ4Block decompresses a raw LZ4 block and appends the output to dst.
// Back-copy matches may reference bytes already in dst (for streaming LZ4
// blocks with a sliding dictionary). wantTotal is the expected len(dst) after
// appending this block.
func decodeLZ4Block(dst, src []byte, wantTotal int) ([]byte, error) {
	if wantTotal < len(dst) {
		return nil, errors.New("lz4: target length precedes output buffer")
	}
	if len(src) == 0 {
		if len(dst) != wantTotal {
			return nil, fmt.Errorf("lz4: empty block produced %d bytes, want %d", len(dst), wantTotal)
		}
		return dst, nil
	}

	pos := 0
	for pos < len(src) {
		token := src[pos]
		pos++

		litLen := int(token >> 4)
		if litLen == 15 {
			for {
				if pos >= len(src) {
					return nil, errors.New("lz4: truncated literal length")
				}
				b := src[pos]
				pos++
				litLen += int(b)
				if litLen > wantTotal-len(dst) {
					return nil, errors.New("lz4: literal length exceeds output limit")
				}
				if b != 255 {
					break
				}
			}
		}
		if litLen > len(src)-pos {
			return nil, errors.New("lz4: truncated literals")
		}
		if litLen > wantTotal-len(dst) {
			return nil, errors.New("lz4: literals exceed output limit")
		}
		dst = append(dst, src[pos:pos+litLen]...)
		pos += litLen

		if pos == len(src) {
			break
		}
		if len(src)-pos < 2 {
			return nil, errors.New("lz4: truncated match offset")
		}
		offset := int(binary.LittleEndian.Uint16(src[pos : pos+2]))
		pos += 2
		if offset == 0 || offset > len(dst) {
			return nil, fmt.Errorf("lz4: invalid match offset %d (output len %d)", offset, len(dst))
		}

		matchLen := int(token&0x0f) + 4
		if token&0x0f == 15 {
			for {
				if pos >= len(src) {
					return nil, errors.New("lz4: truncated match length")
				}
				b := src[pos]
				pos++
				matchLen += int(b)
				if matchLen > wantTotal-len(dst) {
					return nil, errors.New("lz4: match length exceeds output limit")
				}
				if b != 255 {
					break
				}
			}
		}
		if matchLen > wantTotal-len(dst) {
			return nil, errors.New("lz4: match exceeds output limit")
		}

		start := len(dst)
		dst = slices.Grow(dst, matchLen)[:start+matchLen]
		if offset >= matchLen {
			copy(dst[start:], dst[start-offset:start-offset+matchLen])
		} else {
			for i := range matchLen {
				dst[start+i] = dst[start+i-offset]
			}
		}
	}

	if len(dst) != wantTotal {
		return nil, fmt.Errorf("lz4: decoded %d bytes, want %d", len(dst), wantTotal)
	}
	return dst, nil
}

// decodeStreamingLZ4 decompresses a sequence of big-endian length-framed LZ4
// blocks with a shared sliding dictionary into totalLen bytes.
func decodeStreamingLZ4(src []byte, totalLen int) ([]byte, error) {
	if totalLen < 0 || int64(totalLen) > defaultMaxRecordSize {
		return nil, fmt.Errorf("lz4: uncompressed length %d exceeds limit", totalLen)
	}
	out := make([]byte, 0, totalLen)
	pos := 0
	for pos < len(src) {
		if len(src)-pos < 8 {
			return nil, errors.New("lz4: truncated streaming block header")
		}
		compLen := binary.BigEndian.Uint32(src[pos : pos+4])
		uncompLen := binary.BigEndian.Uint32(src[pos+4 : pos+8])
		pos += 8
		if uint64(compLen) > uint64(len(src)-pos) {
			return nil, fmt.Errorf("lz4: block length %d exceeds remaining %d bytes", compLen, len(src)-pos)
		}
		if uint64(len(out))+uint64(uncompLen) > uint64(totalLen) {
			return nil, fmt.Errorf("lz4: block output exceeds declared %d bytes", totalLen)
		}
		var err error
		out, err = decodeLZ4Block(out, src[pos:pos+int(compLen)], len(out)+int(uncompLen))
		if err != nil {
			return nil, err
		}
		pos += int(compLen)
	}
	if len(out) != totalLen {
		return nil, fmt.Errorf("lz4: streaming payload decoded %d bytes, want %d", len(out), totalLen)
	}
	return out, nil
}
