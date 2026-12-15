package tib

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
)

const (
	nonstopRecordHeaderSize = 32
	nonstopAttrsPayloadSize = 28
	nonstopSetSizePayload   = 8

	nonstopOpAttrs    uint32 = 1
	nonstopOpSetSize  uint32 = 2
	nonstopOpSecurity uint32 = 3
	nonstopOpEA       uint32 = 4
	nonstopOpWrite    uint32 = 5
)

type nonstopRecord struct {
	dstOffset  int64
	dataOffset int64
	length     int64
	op         uint32
	streamName string // empty for default unnamed stream; ":"+name for ADS
}

type nonstopTarget interface {
	io.WriterAt
	Truncate(size int64) error
}

func parseNonstopIndex(raw []byte) ([]nonstopRecord, error) {
	c := newCursor(raw)
	var records []nonstopRecord
	for c.remaining() > 0 {
		if c.remaining() < nonstopRecordHeaderSize {
			return nil, fmt.Errorf("continuous update index truncated (%d trailing bytes)", c.remaining())
		}
		rawDst := c.u64()
		rawData := c.u64()
		rawLen := c.u64()
		op := c.u32()
		nameChars := c.u32()

		if op < nonstopOpAttrs || op > nonstopOpWrite {
			return nil, fmt.Errorf("continuous update record %d: unsupported operation %d", len(records), op)
		}
		if rawDst > math.MaxInt64 || rawData > math.MaxInt64 || rawLen > math.MaxInt64 {
			return nil, fmt.Errorf("continuous update record %d: offset or length overflows int64", len(records))
		}
		if _, ok := checkedAddInt64(rawData, rawLen); !ok {
			return nil, fmt.Errorf("continuous update record %d: payload range overflows int64", len(records))
		}
		if op == nonstopOpWrite {
			if _, ok := checkedAddInt64(rawDst, rawLen); !ok {
				return nil, fmt.Errorf("continuous update record %d: write range overflows int64", len(records))
			}
		}

		nameBytes := uint64(nameChars) * 2
		if nameBytes > uint64(c.remaining()) {
			return nil, fmt.Errorf("continuous update record %d: stream name (%d bytes) exceeds remaining %d bytes", len(records), nameBytes, c.remaining())
		}
		var streamName string
		if nameChars > 0 {
			streamName = ":" + decodeUTF16LE(c.take(int(nameBytes)))
		}

		switch op {
		case nonstopOpAttrs:
			if rawLen != nonstopAttrsPayloadSize {
				return nil, fmt.Errorf("continuous update record %d: op 1 payload length %d, want %d", len(records), rawLen, nonstopAttrsPayloadSize)
			}
		case nonstopOpSetSize:
			if rawLen != nonstopSetSizePayload {
				return nil, fmt.Errorf("continuous update record %d: op 2 payload length %d, want %d", len(records), rawLen, nonstopSetSizePayload)
			}
		}

		records = append(records, nonstopRecord{
			dstOffset:  int64(rawDst),
			dataOffset: int64(rawData),
			length:     int64(rawLen),
			op:         op,
			streamName: streamName,
		})
	}
	return records, nil
}

func attrTotalLength(attr *nonresAttr) (int64, error) {
	var total int64
	for _, p := range attr.parts {
		next, ok := checkedAddInt64(uint64(total), uint64(p.length))
		if !ok {
			return 0, fmt.Errorf("attribute %d length overflows int64", attr.id)
		}
		total = next
	}
	return total, nil
}

func validateNonstopRanges(records []nonstopRecord, dataLen int64) (monotonic bool, err error) {
	monotonic = true
	var prevEnd int64
	for i, rec := range records {
		end := rec.dataOffset + rec.length
		if end > dataLen {
			return false, fmt.Errorf("continuous update record %d: payload [%d, %d) exceeds 0x70 attribute length %d", i, rec.dataOffset, end, dataLen)
		}
		if rec.dataOffset < prevEnd {
			monotonic = false
		}
		if end > prevEnd {
			prevEnd = end
		}
	}
	return monotonic, nil
}

type nonstopApplier struct {
	dst           nonstopTarget
	size          int64
	diskSize      int64
	seenNamed     map[string]struct{}
	onNamedStream func(name string)
}

func (a *nonstopApplier) reportNamed(name string) {
	if name == "" || a.onNamedStream == nil {
		return
	}
	if a.seenNamed == nil {
		a.seenNamed = make(map[string]struct{})
	}
	if _, ok := a.seenNamed[name]; ok {
		return
	}
	a.seenNamed[name] = struct{}{}
	a.onNamedStream(name)
}

func (a *nonstopApplier) applySetSize(rec nonstopRecord, payload []byte) error {
	newSizeU64 := binary.LittleEndian.Uint64(payload[:nonstopSetSizePayload])
	if newSizeU64 > math.MaxInt64 {
		return fmt.Errorf("continuous update size %d overflows int64", newSizeU64)
	}
	if rec.streamName != "" {
		a.reportNamed(rec.streamName)
		return nil
	}
	newSize := int64(newSizeU64)
	if a.dst != nil && newSize < a.diskSize {
		if err := a.dst.Truncate(newSize); err != nil {
			return err
		}
		a.diskSize = newSize
	}
	a.size = newSize
	return nil
}

func (a *nonstopApplier) applyWriteChunk(rec nonstopRecord, off int64, chunk []byte) error {
	if rec.streamName != "" {
		a.reportNamed(rec.streamName)
		return nil
	}
	if len(chunk) == 0 {
		return nil
	}
	end := off + int64(len(chunk))
	if a.dst != nil {
		if _, err := a.dst.WriteAt(chunk, off); err != nil {
			return err
		}
		if end > a.diskSize {
			a.diskSize = end
		}
	}
	if end > a.size {
		a.size = end
	}
	return nil
}

func (a *nonstopApplier) applyRecord(rec nonstopRecord, payload []byte) error {
	switch rec.op {
	case nonstopOpAttrs, nonstopOpSecurity, nonstopOpEA:
		a.reportNamed(rec.streamName)
		return nil
	case nonstopOpSetSize:
		return a.applySetSize(rec, payload)
	case nonstopOpWrite:
		return a.applyWriteChunk(rec, rec.dstOffset, payload)
	default:
		return fmt.Errorf("continuous update: unsupported operation %d", rec.op)
	}
}

type nonstopStreamWriter struct {
	applier  *nonstopApplier
	records  []nonstopRecord
	pos      int64
	recIdx   int
	recDone  int64
	smallBuf [nonstopAttrsPayloadSize]byte
}

func (w *nonstopStreamWriter) advanceZeroLength() {
	for w.recIdx < len(w.records) && w.records[w.recIdx].length == 0 {
		w.applier.reportNamed(w.records[w.recIdx].streamName)
		w.recIdx++
	}
}

func (w *nonstopStreamWriter) Write(p []byte) (int, error) {
	origLen := len(p)
	for len(p) > 0 {
		w.advanceZeroLength()
		if w.recIdx >= len(w.records) {
			w.pos += int64(len(p))
			return origLen, nil
		}
		rec := w.records[w.recIdx]
		if w.pos < rec.dataOffset {
			skip := min(int64(len(p)), rec.dataOffset-w.pos)
			p = p[skip:]
			w.pos += skip
			continue
		}
		need := rec.length - w.recDone
		take := min(int64(len(p)), need)
		chunk := p[:take]
		switch rec.op {
		case nonstopOpAttrs:
			copy(w.smallBuf[w.recDone:], chunk)
			if w.recDone+take == rec.length {
				w.applier.reportNamed(rec.streamName)
			}
		case nonstopOpSetSize:
			copy(w.smallBuf[w.recDone:], chunk)
			if w.recDone+take == rec.length {
				if err := w.applier.applySetSize(rec, w.smallBuf[:nonstopSetSizePayload]); err != nil {
					return 0, err
				}
			}
		case nonstopOpSecurity, nonstopOpEA:
			if w.recDone == 0 {
				w.applier.reportNamed(rec.streamName)
			}
		case nonstopOpWrite:
			if err := w.applier.applyWriteChunk(rec, rec.dstOffset+w.recDone, chunk); err != nil {
				return 0, err
			}
		}
		p = p[take:]
		w.pos += take
		w.recDone += take
		if w.recDone == rec.length {
			w.recIdx++
			w.recDone = 0
		}
	}
	return origLen, nil
}

func (w *nonstopStreamWriter) finalize() error {
	w.advanceZeroLength()
	if w.recIdx != len(w.records) {
		return fmt.Errorf("continuous update stream ended at record %d of %d", w.recIdx, len(w.records))
	}
	return nil
}

func replayNonstopBytes(records []nonstopRecord, data []byte, applier *nonstopApplier) error {
	if _, err := validateNonstopRanges(records, int64(len(data))); err != nil {
		return err
	}
	for _, rec := range records {
		if err := applier.applyRecord(rec, data[rec.dataOffset:rec.dataOffset+rec.length]); err != nil {
			return err
		}
	}
	return nil
}
