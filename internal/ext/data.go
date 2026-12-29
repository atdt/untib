package ext

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
)

const (
	extentMagic      = 0xf30a
	extentHeaderSize = 12
	extentEntrySize  = 12
	extentInitMaxLen = 32768
	maxExtentDepth   = 32

	directBlocks = 12
)

// blockSpan describes a contiguous mapping for logical blocks [start, start+count).
// phys == 0 means a sparse hole or an unwritten extent (reads as zeros).
type blockSpan struct {
	start uint64 // logical block
	count uint64 // blocks
	phys  uint64 // physical block, or 0 for zero-filled
}

type blockMapper struct {
	v  *FS
	in inode

	mu         sync.Mutex
	cachedSpan blockSpan // last resolved extent span (count == 0 if empty)
	indBuf     [3]cachedIndBlock
}

type cachedIndBlock struct {
	blk  uint64
	data []byte
}

func (v *FS) newBlockMapper(in inode) (*blockMapper, error) {
	if in.hasExtents() {
		if _, _, err := parseExtentHeader(in.rawBlock[:], 4, -1); err != nil {
			return nil, fmt.Errorf("inode %d: %w", in.ino, err)
		}
	}
	return &blockMapper{v: v, in: in}, nil
}

func (v *FS) openData(in inode) (io.ReaderAt, error) {
	if in.hasInlineData() {
		buf, err := in.inlineData()
		if err != nil {
			return nil, err
		}
		if in.size > int64(len(buf)) {
			return nil, fmt.Errorf("inode %d: inline size %d exceeds %d bytes", in.ino, in.size, len(buf))
		}
		return bytes.NewReader(buf[:in.size]), nil
	}
	return v.newBlockMapper(in)
}

func (m *blockMapper) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("ext: negative read offset")
	}
	if off >= m.in.size {
		return 0, io.EOF
	}
	var eof error
	if int64(len(p)) > m.in.size-off {
		p, eof = p[:m.in.size-off], io.EOF
	}
	bs := m.v.blockSize
	done := 0
	for done < len(p) {
		pos := off + int64(done)
		lblk := uint64(pos / bs)
		inBlk := pos % bs

		span, err := m.lookup(lblk)
		if err != nil {
			return done, err
		}
		availBlocks := span.count - (lblk - span.start)
		availBytes := int64(len(p) - done)
		needBlocks := uint64((availBytes-1+inBlk)/bs) + 1
		if availBlocks < needBlocks {
			availBytes = int64(availBlocks)*bs - inBlk
		}
		part := p[done : done+int(availBytes)]
		if span.phys == 0 {
			clear(part)
		} else {
			pblk := span.phys + (lblk - span.start)
			if err := readFull(m.v.r, part, int64(pblk)*bs+inBlk); err != nil {
				return done, err
			}
		}
		done += len(part)
	}
	return done, eof
}

func (m *blockMapper) lookup(lblk uint64) (blockSpan, error) {
	if m.in.hasExtents() {
		m.mu.Lock()
		c := m.cachedSpan
		m.mu.Unlock()
		if c.count > 0 && lblk >= c.start && lblk < c.start+c.count {
			return c, nil
		}
		span, err := m.lookupExtent(lblk)
		if err != nil {
			return blockSpan{}, fmt.Errorf("inode %d: %w", m.in.ino, err)
		}
		m.mu.Lock()
		m.cachedSpan = span
		m.mu.Unlock()
		return span, nil
	}
	pblk, err := m.lookupIndirect(lblk)
	if err != nil {
		return blockSpan{}, fmt.Errorf("inode %d: %w", m.in.ino, err)
	}
	return blockSpan{start: lblk, count: 1, phys: pblk}, nil
}

func parseExtentHeader(b []byte, maxEntries int, wantDepth int) (entries, depth int, err error) {
	if len(b) < extentHeaderSize {
		return 0, 0, errors.New("truncated extent header")
	}
	if le.Uint16(b[0:]) != extentMagic {
		return 0, 0, fmt.Errorf("invalid extent magic 0x%04x", le.Uint16(b[0:]))
	}
	entries = int(le.Uint16(b[2:]))
	ehMax := int(le.Uint16(b[4:]))
	depth = int(le.Uint16(b[6:]))
	if wantDepth >= 0 && depth != wantDepth {
		return 0, 0, fmt.Errorf("unexpected extent depth %d, want %d", depth, wantDepth)
	}
	if depth > maxExtentDepth {
		return 0, 0, fmt.Errorf("extent depth %d exceeds limit", depth)
	}
	if ehMax == 0 || ehMax > maxEntries || entries > ehMax {
		return 0, 0, fmt.Errorf("invalid extent counts %d/%d (limit %d)", entries, ehMax, maxEntries)
	}
	if depth > 0 && entries == 0 {
		return 0, 0, errors.New("empty internal extent node")
	}
	return entries, depth, nil
}

func (m *blockMapper) lookupExtent(lblk uint64) (blockSpan, error) {
	if lblk > math.MaxUint32 {
		return blockSpan{start: lblk, count: 1, phys: 0}, nil
	}
	target := uint32(lblk)
	node := m.in.rawBlock[:]
	maxEntries := 4
	wantDepth := -1
	var parentFirst uint32
	isRoot := true
	var nextBound uint64 = math.MaxUint32 + 1

	for {
		entries, depth, err := parseExtentHeader(node, maxEntries, wantDepth)
		if err != nil {
			return blockSpan{}, err
		}
		if entries == 0 {
			return blockSpan{start: lblk, count: nextBound - lblk, phys: 0}, nil
		}
		if depth == 0 {
			return m.findLeafExtent(node, entries, isRoot, parentFirst, target, nextBound)
		}

		// Validate index entries and pick the last one with ei_block <= target.
		chosen := -1
		var chosenBlock uint32
		var chosenLeaf uint64
		var prev uint64
		for i := range entries {
			e := node[extentHeaderSize+i*extentEntrySize:]
			eiBlock := le.Uint32(e[0:])
			if i == 0 && !isRoot && eiBlock != parentFirst {
				return blockSpan{}, errors.New("extent index block mismatch")
			}
			if i > 0 && uint64(eiBlock) < prev {
				return blockSpan{}, errors.New("unsorted extent index")
			}
			prev = uint64(eiBlock) + 1
			leaf := uint64(le.Uint32(e[4:])) | uint64(le.Uint16(e[8:]))<<32
			if !m.v.validDataBlock(leaf, 1) {
				return blockSpan{}, fmt.Errorf("extent index block %d is outside the volume", leaf)
			}
			if eiBlock <= target {
				chosen, chosenBlock, chosenLeaf = i, eiBlock, leaf
			}
		}
		if chosen < 0 {
			first := uint64(le.Uint32(node[extentHeaderSize:]))
			return blockSpan{start: lblk, count: first - lblk, phys: 0}, nil
		}
		if chosen+1 < entries {
			nextIdx := uint64(le.Uint32(node[extentHeaderSize+(chosen+1)*extentEntrySize:]))
			nextBound = min(nextBound, nextIdx)
		}
		parentFirst = chosenBlock

		buf := make([]byte, m.v.blockSize)
		if err := m.v.readBlock(buf, chosenLeaf); err != nil {
			return blockSpan{}, fmt.Errorf("extent block %d: %w", chosenLeaf, err)
		}
		node = buf
		maxEntries = int((m.v.blockSize - extentHeaderSize) / extentEntrySize)
		wantDepth = depth - 1
		isRoot = false
	}
}

func (m *blockMapper) findLeafExtent(node []byte, entries int, isRoot bool, parentFirst, target uint32, nextBound uint64) (blockSpan, error) {
	var prevEnd uint64
	holeEnd := nextBound
	var found *blockSpan

	for i := range entries {
		e := node[extentHeaderSize+i*extentEntrySize:]
		eeBlock := uint64(le.Uint32(e[0:]))
		rawLen := le.Uint16(e[4:])
		unwritten := rawLen > extentInitMaxLen
		actualLen := uint64(rawLen)
		if unwritten {
			actualLen -= extentInitMaxLen
		}
		if actualLen == 0 || eeBlock+actualLen > math.MaxUint32+1 {
			return blockSpan{}, fmt.Errorf("invalid extent length %d at logical block %d", rawLen, eeBlock)
		}
		if i == 0 && !isRoot && uint32(eeBlock) != parentFirst {
			return blockSpan{}, errors.New("extent leaf block mismatch")
		}
		if eeBlock < prevEnd {
			return blockSpan{}, fmt.Errorf("overlapping extents at logical block %d", eeBlock)
		}
		pblk := uint64(le.Uint32(e[8:])) | uint64(le.Uint16(e[6:]))<<32
		if !m.v.validDataBlock(pblk, actualLen) {
			return blockSpan{}, fmt.Errorf("extent physical range %d+%d is outside the volume", pblk, actualLen)
		}
		prevEnd = eeBlock + actualLen

		if uint64(target) >= eeBlock && uint64(target) < prevEnd {
			phys := pblk
			if unwritten {
				phys = 0
			}
			found = &blockSpan{start: eeBlock, count: actualLen, phys: phys}
		} else if found == nil && eeBlock > uint64(target) {
			holeEnd = min(holeEnd, eeBlock)
		}
	}
	if found != nil {
		return *found, nil
	}
	return blockSpan{start: uint64(target), count: holeEnd - uint64(target), phys: 0}, nil
}

func (m *blockMapper) lookupIndirect(lblk uint64) (uint64, error) {
	rawBlk := func(i uint64) uint64 { return uint64(le.Uint32(m.in.rawBlock[i*4:])) }
	if lblk < directBlocks {
		return m.walkIndirect(rawBlk(lblk))
	}
	ptrs := uint64(m.v.blockSize / 4)
	rem := lblk - directBlocks
	if rem < ptrs {
		return m.walkIndirect(rawBlk(directBlocks), rem)
	}
	rem -= ptrs
	if rem < ptrs*ptrs {
		return m.walkIndirect(rawBlk(directBlocks+1), rem/ptrs, rem%ptrs)
	}
	rem -= ptrs * ptrs
	if rem < ptrs*ptrs*ptrs {
		return m.walkIndirect(rawBlk(directBlocks+2), rem/(ptrs*ptrs), (rem/ptrs)%ptrs, rem%ptrs)
	}
	return 0, fmt.Errorf("logical block %d exceeds indirect limit", lblk)
}

func (m *blockMapper) walkIndirect(blk uint64, indices ...uint64) (uint64, error) {
	for level, idx := range indices {
		if blk == 0 {
			return 0, nil
		}
		if !m.v.validDataBlock(blk, 1) {
			return 0, fmt.Errorf("indirect block %d is outside the volume", blk)
		}
		buf, err := m.readIndirectBlock(level, blk)
		if err != nil {
			return 0, err
		}
		blk = uint64(le.Uint32(buf[idx*4:]))
	}
	if blk != 0 && !m.v.validDataBlock(blk, 1) {
		return 0, fmt.Errorf("data block %d is outside the volume", blk)
	}
	return blk, nil
}

func (m *blockMapper) readIndirectBlock(level int, blk uint64) ([]byte, error) {
	m.mu.Lock()
	if c := m.indBuf[level]; c.blk == blk && c.data != nil {
		data := c.data
		m.mu.Unlock()
		return data, nil
	}
	m.mu.Unlock()

	buf := make([]byte, m.v.blockSize)
	if err := m.v.readBlock(buf, blk); err != nil {
		return nil, fmt.Errorf("indirect block %d: %w", blk, err)
	}
	m.mu.Lock()
	m.indBuf[level] = cachedIndBlock{blk: blk, data: buf}
	m.mu.Unlock()
	return buf, nil
}
