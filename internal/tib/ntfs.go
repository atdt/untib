package tib

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	ntfsData          uint32 = 1
	ntfsAlternateData uint32 = 4
	ntfsSparseBlock   uint32 = 9
	ntfsSparseFlag    uint32 = 0x8

	win32StreamHeaderSize = 20
)

type dataRun struct {
	offset int64
	data   []byte
}

type ntfsStreams struct {
	runs       []dataRun
	size       int64
	hasDefault bool
	named      [][]byte
}

type win32StreamHeader struct {
	id       uint32
	attrs    uint32
	size     uint64
	nameSize uint32
}

func decodeWin32StreamHeader(b []byte) (win32StreamHeader, bool) {
	if len(b) < win32StreamHeaderSize {
		return win32StreamHeader{}, false
	}
	return win32StreamHeader{
		id:       binary.LittleEndian.Uint32(b[0:4]),
		attrs:    binary.LittleEndian.Uint32(b[4:8]),
		size:     binary.LittleEndian.Uint64(b[8:16]),
		nameSize: binary.LittleEndian.Uint32(b[16:20]),
	}, true
}

func readWin32StreamHeader(c *cursor) (win32StreamHeader, error) {
	raw := c.take(win32StreamHeaderSize)
	if c.err != nil {
		return win32StreamHeader{}, io.ErrUnexpectedEOF
	}
	hdr, _ := decodeWin32StreamHeader(raw)
	return hdr, nil
}

func parseNTFSStreams(data []byte) (ntfsStreams, error) {
	var out ntfsStreams
	c := newCursor(data)
	for c.remaining() > 0 {
		hdr, err := readWin32StreamHeader(&c)
		if err != nil || uint64(hdr.nameSize) > uint64(c.remaining()) {
			return ntfsStreams{}, io.ErrUnexpectedEOF
		}
		name := c.take(int(hdr.nameSize))
		if c.err != nil {
			return ntfsStreams{}, c.err
		}
		if (hdr.id == ntfsData || hdr.id == ntfsAlternateData) && (hdr.attrs&ntfsSparseFlag != 0) {
			if len(name) > 0 {
				out.named = append(out.named, name)
			}
			var sparseRuns []dataRun
			var endSize int64
			for c.remaining() > 0 {
				p := c.peek(0)
				if p.u32() != ntfsSparseBlock || p.err != nil {
					break
				}
				shdr, err := readWin32StreamHeader(&c)
				if err != nil || uint64(shdr.nameSize) > uint64(c.remaining()) {
					return ntfsStreams{}, io.ErrUnexpectedEOF
				}
				c.skip(int(shdr.nameSize)) // stream name
				if shdr.size > uint64(c.remaining()) {
					return ntfsStreams{}, io.ErrUnexpectedEOF
				}
				body := c.take(int(shdr.size))
				if c.err != nil {
					return ntfsStreams{}, c.err
				}
				if shdr.size < 8 {
					break
				}
				rawOff := binary.LittleEndian.Uint64(body[:8])
				chunk := body[8:]
				end, ok := checkedAddInt64(rawOff, uint64(len(chunk)))
				if !ok {
					return ntfsStreams{}, errors.New("NTFS sparse run offset overflows int64")
				}
				off := int64(rawOff)
				if len(chunk) > 0 {
					sparseRuns = append(sparseRuns, dataRun{offset: off, data: chunk})
				}
				endSize = max(endSize, end)
				if len(chunk) == 0 {
					break
				}
			}
			if hdr.id == ntfsData && len(name) == 0 {
				out.runs = sparseRuns
				out.size = endSize
				out.hasDefault = true
			}
			continue
		}
		if hdr.size > uint64(c.remaining()) {
			return ntfsStreams{}, io.ErrUnexpectedEOF
		}
		payload := c.take(int(hdr.size))
		if c.err != nil {
			return ntfsStreams{}, c.err
		}
		if hdr.id == ntfsData && len(name) == 0 {
			if len(payload) > 0 {
				out.runs = []dataRun{{offset: 0, data: payload}}
			} else {
				out.runs = nil
			}
			out.size = int64(hdr.size)
			out.hasDefault = true
		} else if len(name) > 0 {
			out.named = append(out.named, name)
		}
	}
	return out, nil
}
