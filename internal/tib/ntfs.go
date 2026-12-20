package tib

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
)

const (
	ntfsData          uint32 = 1
	ntfsAlternateData uint32 = 4
	ntfsSparseBlock   uint32 = 9
	ntfsSparseFlag    uint32 = 0x8

	win32StreamHeaderSize = 20
	maxNTFSStreamNameSize = 64 << 10
	maxNTFSNamedBytes     = 1 << 20
)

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

type ntfsDecodeState uint8

const (
	ntfsStateHeader ntfsDecodeState = iota
	ntfsStateName
	ntfsStatePayload
	ntfsStateSparseOffset
)

// ntfsStreamDecoder streams a WIN32_STREAM_ID sequence (attribute 2), writing
// default unnamed $DATA content directly to dst (when non-nil) without
// buffering payloads in memory. The zero value validates streams without
// writing data, retaining names, or capping the default stream size.
type ntfsStreamDecoder struct {
	dst          *os.File
	collectNamed bool
	limitDefault bool
	maxDefault   int64

	state     ntfsDecodeState
	hdrBuf    [win32StreamHeaderSize]byte
	hdrHave   int
	hdr       win32StreamHeader
	nameBuf   []byte
	offBuf    [8]byte
	offHave   int
	remaining uint64
	writeOff  int64
	writing   bool

	inSparse        bool
	sparseIsDefault bool
	sparseEndSize   int64
	sparseEndAfter  bool

	size       int64
	writtenEnd int64
	hasDefault bool
	named      [][]byte
	namedBytes int
}

func (d *ntfsStreamDecoder) recordName() error {
	if !d.collectNamed || len(d.nameBuf) == 0 {
		return nil
	}
	if d.namedBytes+len(d.nameBuf) > maxNTFSNamedBytes {
		return fmt.Errorf("NTFS alternate stream names exceed %d-byte limit", maxNTFSNamedBytes)
	}
	d.namedBytes += len(d.nameBuf)
	d.named = append(d.named, bytes.Clone(d.nameBuf))
	return nil
}

func (d *ntfsStreamDecoder) resetDefaultDst() error {
	if !d.hasDefault || d.dst == nil {
		return nil
	}
	if err := d.dst.Truncate(0); err != nil {
		return err
	}
	d.writtenEnd = 0
	return nil
}

func (d *ntfsStreamDecoder) finishSparse() {
	if d.sparseIsDefault {
		d.size = d.sparseEndSize
		d.hasDefault = true
	}
	d.inSparse = false
	d.sparseIsDefault = false
	d.sparseEndSize = 0
}

func (d *ntfsStreamDecoder) afterName() error {
	if d.inSparse {
		d.startSparseBlock()
		return nil
	}
	return d.startTopStream()
}

func (d *ntfsStreamDecoder) startTopStream() error {
	isDefault := d.hdr.id == ntfsData && d.hdr.nameSize == 0
	if (d.hdr.id == ntfsData || d.hdr.id == ntfsAlternateData) && (d.hdr.attrs&ntfsSparseFlag != 0) {
		if err := d.recordName(); err != nil {
			return err
		}
		if isDefault {
			if err := d.resetDefaultDst(); err != nil {
				return err
			}
		}
		d.inSparse = true
		d.sparseIsDefault = isDefault
		d.sparseEndSize = 0
		d.state = ntfsStateHeader
		return nil
	}

	if isDefault {
		if d.hdr.size > math.MaxInt64 {
			return errors.New("NTFS stream size overflows int64")
		}
		if d.limitDefault && d.hdr.size > uint64(d.maxDefault) {
			return fmt.Errorf("Windows stream data exceeds listed size (%d bytes)", d.maxDefault)
		}
		if err := d.resetDefaultDst(); err != nil {
			return err
		}
		d.size = int64(d.hdr.size)
		d.hasDefault = true
		d.writing = d.dst != nil
		d.writeOff = 0
	} else {
		if err := d.recordName(); err != nil {
			return err
		}
		d.writing = false
	}

	if d.hdr.size == 0 {
		d.writing = false
		d.state = ntfsStateHeader
	} else {
		d.remaining = d.hdr.size
		d.sparseEndAfter = false
		d.state = ntfsStatePayload
	}
	return nil
}

func (d *ntfsStreamDecoder) startSparseBlock() {
	if d.hdr.size < 8 {
		if d.hdr.size == 0 {
			d.finishSparse()
			d.state = ntfsStateHeader
			return
		}
		d.writing = false
		d.remaining = d.hdr.size
		d.sparseEndAfter = true
		d.state = ntfsStatePayload
		return
	}
	d.offHave = 0
	d.state = ntfsStateSparseOffset
}

func (d *ntfsStreamDecoder) Write(p []byte) (int, error) {
	origLen := len(p)
	for len(p) > 0 {
		switch d.state {
		case ntfsStateHeader:
			take := min(len(p), win32StreamHeaderSize-d.hdrHave)
			copy(d.hdrBuf[d.hdrHave:], p[:take])
			d.hdrHave += take
			p = p[take:]
			if d.hdrHave < win32StreamHeaderSize {
				continue
			}
			d.hdr, _ = decodeWin32StreamHeader(d.hdrBuf[:])
			d.hdrHave = 0
			if d.hdr.nameSize > maxNTFSStreamNameSize {
				return origLen - len(p), fmt.Errorf("NTFS stream name length %d exceeds limit", d.hdr.nameSize)
			}
			if d.inSparse && d.hdr.id != ntfsSparseBlock {
				d.finishSparse()
			}
			if d.hdr.nameSize > 0 {
				d.remaining = uint64(d.hdr.nameSize)
				if !d.inSparse && d.collectNamed {
					d.nameBuf = d.nameBuf[:0]
				}
				d.state = ntfsStateName
				continue
			}
			d.nameBuf = nil
			if err := d.afterName(); err != nil {
				return origLen - len(p), err
			}

		case ntfsStateName:
			take := int(min(uint64(len(p)), d.remaining))
			if !d.inSparse && d.collectNamed {
				d.nameBuf = append(d.nameBuf, p[:take]...)
			}
			p = p[take:]
			d.remaining -= uint64(take)
			if d.remaining == 0 {
				if err := d.afterName(); err != nil {
					return origLen - len(p), err
				}
			}

		case ntfsStateSparseOffset:
			take := min(len(p), len(d.offBuf)-d.offHave)
			copy(d.offBuf[d.offHave:], p[:take])
			d.offHave += take
			p = p[take:]
			if d.offHave < len(d.offBuf) {
				continue
			}
			d.offHave = 0
			rawOff := binary.LittleEndian.Uint64(d.offBuf[:])
			chunkLen := d.hdr.size - 8
			end, ok := checkedAddInt64(rawOff, chunkLen)
			if !ok {
				return origLen - len(p), errors.New("NTFS sparse run offset overflows int64")
			}
			if d.sparseIsDefault && d.limitDefault && end > d.maxDefault {
				return origLen - len(p), fmt.Errorf("Windows stream data exceeds listed size (%d bytes)", d.maxDefault)
			}
			d.sparseEndSize = max(d.sparseEndSize, end)
			if chunkLen == 0 {
				d.finishSparse()
				d.state = ntfsStateHeader
			} else {
				d.writeOff = int64(rawOff)
				d.writing = d.sparseIsDefault && d.dst != nil
				d.remaining = chunkLen
				d.sparseEndAfter = false
				d.state = ntfsStatePayload
			}

		case ntfsStatePayload:
			take := int(min(uint64(len(p)), d.remaining))
			if d.writing {
				nw, err := d.dst.WriteAt(p[:take], d.writeOff)
				d.writeOff += int64(nw)
				d.writtenEnd = max(d.writtenEnd, d.writeOff)
				if err != nil {
					return origLen - len(p) + nw, err
				}
			}
			p = p[take:]
			d.remaining -= uint64(take)
			if d.remaining == 0 {
				d.writing = false
				if d.sparseEndAfter {
					d.sparseEndAfter = false
					d.finishSparse()
				}
				d.state = ntfsStateHeader
			}
		}
	}
	return origLen, nil
}

func (d *ntfsStreamDecoder) finalize() error {
	if d.state != ntfsStateHeader || d.hdrHave != 0 {
		return io.ErrUnexpectedEOF
	}
	if d.inSparse {
		d.finishSparse()
	}
	return nil
}
