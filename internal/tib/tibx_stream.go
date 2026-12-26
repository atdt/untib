package tib

import (
	"cmp"
	"container/heap"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
)

type tibxRawExtent struct {
	start    int64
	end      int64
	sliceID  uint32
	writeSeq uint64
	segID    uint64
	segBase  int64
}

type tibxExtentRun struct {
	start     int64
	length    int64
	segID     uint64
	segOffset int64
}

type tibxExtentHeap []tibxRawExtent

func (h tibxExtentHeap) Len() int { return len(h) }
func (h tibxExtentHeap) Less(i, j int) bool {
	if h[i].sliceID != h[j].sliceID {
		return h[i].sliceID > h[j].sliceID
	}
	return h[i].writeSeq > h[j].writeSeq
}
func (h tibxExtentHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *tibxExtentHeap) Push(x any)   { *h = append(*h, x.(tibxRawExtent)) }
func (h *tibxExtentHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

// resolveTibxExtents resolves overlapping extents into sorted, non-overlapping
// non-hole runs using (sliceID, writeSeq) priority (higher wins).
func resolveTibxExtents(extents []tibxRawExtent) []tibxExtentRun {
	if len(extents) == 0 {
		return nil
	}
	slices.SortFunc(extents, func(a, b tibxRawExtent) int {
		return cmp.Or(
			cmp.Compare(a.start, b.start),
			cmp.Compare(b.sliceID, a.sliceID),
			cmp.Compare(b.writeSeq, a.writeSeq),
		)
	})

	var runs []tibxExtentRun
	var h tibxExtentHeap
	idx := 0
	var pos int64

	for idx < len(extents) || len(h) > 0 {
		if len(h) == 0 {
			pos = extents[idx].start
		}
		for idx < len(extents) && extents[idx].start <= pos {
			heap.Push(&h, extents[idx])
			idx++
		}
		for len(h) > 0 && h[0].end <= pos {
			heap.Pop(&h)
		}
		if len(h) == 0 {
			continue
		}
		win := h[0]
		nextEnd := win.end
		if idx < len(extents) && extents[idx].start < nextEnd {
			nextEnd = extents[idx].start
		}
		if nextEnd > pos && win.segID != 0 {
			run := tibxExtentRun{
				start:     pos,
				length:    nextEnd - pos,
				segID:     win.segID,
				segOffset: win.segBase + (pos - win.start),
			}
			if n := len(runs); n > 0 {
				prev := &runs[n-1]
				if prev.start+prev.length == run.start &&
					prev.segID == run.segID &&
					prev.segOffset+prev.length == run.segOffset {
					prev.length += run.length
				} else {
					runs = append(runs, run)
				}
			} else {
				runs = append(runs, run)
			}
		}
		pos = nextEnd
	}
	return runs
}

type tibxExtentKey struct {
	streamOffset uint64
	sliceID      uint32
	writeSeq     uint64
}

type tibxStreamDesc struct {
	ID     uint8
	_      byte
	ItemID uint64
	Size   uint64
}

func (st *tibxStore) openStream(sd tibxStreamDesc, sliceID uint32) (*tibxStream, error) {
	if sd.Size > math.MaxInt64 {
		return nil, fmt.Errorf("stream %d size %d overflows int64", sd.ItemID, sd.Size)
	}
	size := int64(sd.Size)
	if size == 0 {
		return &tibxStream{store: st, size: size}, nil
	}

	var prefix [8]byte
	binary.BigEndian.PutUint64(prefix[:], sd.ItemID)

	seen := make(map[tibxExtentKey]struct{})
	var rawExtents []tibxRawExtent

	for kv, err := range st.extentTree.lookupPrefix(prefix[:]) {
		if err != nil {
			return nil, err
		}
		if len(kv.key) < 31 {
			return nil, fmt.Errorf("extent map key length %d, want 31", len(kv.key))
		}
		extSlice := binary.BigEndian.Uint32(kv.key[19:23])
		if extSlice > sliceID {
			continue
		}
		streamOff := binary.BigEndian.Uint64(kv.key[8:16])
		writeSeq := binary.BigEndian.Uint64(kv.key[23:31])
		ek := tibxExtentKey{streamOffset: streamOff, sliceID: extSlice, writeSeq: writeSeq}
		if _, dup := seen[ek]; dup {
			continue
		}
		seen[ek] = struct{}{}
		if !kv.live {
			continue
		}
		if len(kv.val) < 10 {
			return nil, fmt.Errorf("extent map value length %d, want 10", len(kv.val))
		}
		extLen := uint64(kv.key[16])<<16 | uint64(kv.key[17])<<8 | uint64(kv.key[18])
		if extLen == 0 || streamOff >= sd.Size {
			continue
		}
		clampedEnd := sd.Size
		if streamOff+extLen > streamOff && streamOff+extLen < clampedEnd {
			clampedEnd = streamOff + extLen
		}
		segID := binary.BigEndian.Uint64(kv.val[0:8])
		segOff16 := binary.BigEndian.Uint16(kv.val[8:10])
		var segBase int64
		if segOff16 != 0xffff {
			segBase = int64(segOff16) * 16
		}
		rawExtents = append(rawExtents, tibxRawExtent{
			start:    int64(streamOff),
			end:      int64(clampedEnd),
			sliceID:  extSlice,
			writeSeq: writeSeq,
			segID:    segID,
			segBase:  segBase,
		})
	}

	return &tibxStream{
		store: st,
		size:  size,
		runs:  resolveTibxExtents(rawExtents),
	}, nil
}

// tibxStream provides random-access reads, sparse file extraction, and
// diskLayerSource operations over one resolved .tibx item stream.
type tibxStream struct {
	store *tibxStore
	size  int64
	runs  []tibxExtentRun
}

func (s *tibxStream) Size() int64 { return s.size }

func (r tibxExtentRun) sliceFrom(seg []byte) ([]byte, error) {
	if r.segOffset < 0 || r.length < 0 || r.segOffset > int64(len(seg)) || r.length > int64(len(seg))-r.segOffset {
		return nil, fmt.Errorf("extent [%d+%d) out of range for %d-byte segment %d", r.segOffset, r.length, len(seg), r.segID)
	}
	return seg[r.segOffset : r.segOffset+r.length], nil
}

func (s *tibxStream) runData(r tibxExtentRun) ([]byte, error) {
	seg, err := s.store.readSegment(r.segID)
	if err != nil {
		return nil, err
	}
	return r.sliceFrom(seg)
}

func (s *tibxStream) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("tib: negative read offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off >= s.size {
		return 0, io.EOF
	}
	n := len(p)
	var eofErr error
	if int64(n) > s.size-off {
		n = int(s.size - off)
		eofErr = io.EOF
	}
	dst := p[:n]
	clear(dst)

	reqLo, reqHi := off, off+int64(n)
	i, _ := slices.BinarySearchFunc(s.runs, reqLo, func(r tibxExtentRun, want int64) int {
		if r.start+r.length <= want {
			return -1
		}
		return 1
	})
	for _, r := range s.runs[i:] {
		if r.start >= reqHi {
			break
		}
		data, err := s.runData(r)
		if err != nil {
			return 0, err
		}
		lo := max(reqLo, r.start)
		hi := min(reqHi, r.start+r.length)
		copy(dst[lo-off:hi-off], data[lo-r.start:hi-r.start])
	}
	return n, eofErr
}

func (s *tibxStream) readAll(limit int64) ([]byte, error) {
	if s.size > limit {
		return nil, fmt.Errorf("stream size %d exceeds %d-byte limit", s.size, limit)
	}
	if s.size == 0 {
		return nil, nil
	}
	buf := make([]byte, s.size)
	if err := readFullAt(s, buf, 0); err != nil {
		return nil, err
	}
	return buf, nil
}

func (s *tibxStream) writeToFile(ctx context.Context, f *os.File) error {
	for _, r := range s.runs {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := s.runData(r)
		if err != nil {
			return sourceError{err}
		}
		if _, err := f.WriteAt(data, r.start); err != nil {
			return err
		}
	}
	return f.Truncate(s.size)
}

// readInto implements diskLayerSource. Bytes beyond s.size within dst are zeroed.
func (s *tibxStream) readInto(dst []byte, layOff int64) error {
	clear(dst)
	if layOff >= s.size {
		return nil
	}
	_, err := s.ReadAt(dst, layOff)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

type tibxSegWork struct {
	segID uint64
	runs  []tibxExtentRun
	bytes int64
}

func (s *tibxStream) segWorkUnits() []tibxSegWork {
	if len(s.runs) == 0 {
		return nil
	}
	bySeg := make(map[uint64]int)
	var work []tibxSegWork
	for _, r := range s.runs {
		idx, ok := bySeg[r.segID]
		if !ok {
			idx = len(work)
			bySeg[r.segID] = idx
			work = append(work, tibxSegWork{segID: r.segID})
		}
		work[idx].runs = append(work[idx].runs, r)
		work[idx].bytes += r.length
	}
	return work
}

func (s *tibxStream) rebuildStats() (int, int64) {
	work := s.segWorkUnits()
	var totalBytes int64
	for _, w := range work {
		totalBytes += w.bytes
	}
	return len(work), totalBytes
}

func writeZeroRange(w io.WriterAt, outOffset, start, end int64) error {
	var zeros [32 << 10]byte
	for pos := start; pos < end; {
		n := min(int64(len(zeros)), end-pos)
		if _, err := w.WriteAt(zeros[:n], outOffset+pos); err != nil {
			return err
		}
		pos += n
	}
	return nil
}

func (s *tibxStream) writeTo(ctx context.Context, dst layerWriteTarget, jobs int, progress *rebuildProgress, damaged damageFunc) error {
	if !dst.skipZero {
		// Base disk layer wrote into this partition's area: explicitly zero any
		// gaps (holes or tail beyond s.size) not covered by s.runs.
		var cur int64
		for _, r := range s.runs {
			if r.start >= dst.size {
				break
			}
			if r.start > cur {
				if err := writeZeroRange(dst.w, dst.outOffset, cur, r.start); err != nil {
					return err
				}
			}
			cur = min(r.start+r.length, dst.size)
		}
		if cur < dst.size {
			if err := writeZeroRange(dst.w, dst.outOffset, cur, dst.size); err != nil {
				return err
			}
		}
	}

	work := s.segWorkUnits()
	if len(work) == 0 {
		return nil
	}
	return parallelDo(ctx, len(work), jobs, func(i int) error {
		w := work[i]
		seg, segErr := s.store.readSegment(w.segID)
		for _, r := range w.runs {
			if r.start >= dst.size {
				continue
			}
			n := min(r.length, dst.size-r.start)
			data, err := r.sliceFrom(seg)
			if err := cmp.Or(segErr, err); err != nil {
				damaged(r.start, r.start+n, err)
				if !dst.skipZero {
					if err := writeZeroRange(dst.w, dst.outOffset, r.start, r.start+n); err != nil {
						return err
					}
				}
				continue
			}
			if err := writeSparse(dst, r.start, data[:n], tibxPageSize); err != nil {
				return err
			}
		}
		progress.record(int(w.bytes))
		return nil
	})
}
