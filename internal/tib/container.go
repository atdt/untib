package tib

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"math"
	"math/bits"
	"os"
	"slices"
	"sort"
	"sync"
)

const (
	containerMinTreeRootSize = 32
	containerMinRootHeader   = 0x30
	containerFirstDataBlock  = 3
	maxAllocTreeDepth        = 16
	maxAllocNodeCacheBytes   = 8 << 20 // 8 MiB
	allocExtentBytes         = 24
	allocNodeCacheOverhead   = 64
)

type containerVolume struct {
	path          string
	r             sizedReaderAt
	closer        io.Closer
	size          int64
	sequence      uint32
	headerInvalid bool
}

type containerRoot struct {
	slot         int // 1 or 2
	sequence     uint32
	treeOffset   uint32
	treeSize     uint32
	logicalSize  int64
	tree0Level   uint8
	tree0Extents []allocExtent
}

// allocExtent is one decoded (L, P, N) entry in an allocation tree node.
type allocExtent struct {
	logical  uint64
	physical uint64
	count    uint64
}

// container implements sizedReaderAt over the logical data stream of a
// container-based .tib archive (one or more physical volumes).
type container struct {
	archiveID    [8]byte
	blockSize    uint32
	volumeBlocks uint32
	volumes      []containerVolume
	root         containerRoot

	nodeMu         sync.Mutex
	nodeCache      map[uint64][]allocExtent
	nodeOrder      []uint64
	nodeCacheBytes int64
}

func openContainer(path string) (*container, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	h, err := readVolumeHeader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	if !isContainerVariant(h.variant) {
		f.Close()
		return nil, fmt.Errorf("%s: not a container volume (variant %d)", path, h.variant)
	}

	if h.volumeBlocks == 0 {
		if h.sequence != 1 {
			f.Close()
			return nil, fmt.Errorf("%s: single-volume container has sequence %d, expected 1", path, h.sequence)
		}
		vols := []containerVolume{{
			path:          path,
			r:             io.NewSectionReader(f, 0, info.Size()),
			closer:        f,
			size:          info.Size(),
			sequence:      h.sequence,
			headerInvalid: h.hasChecksum && !h.checksumValid,
		}}
		c, err := newContainer(h.archiveID, h.blockSize, h.volumeBlocks, vols)
		if err != nil {
			f.Close()
			return nil, err
		}
		return c, nil
	}

	f.Close()

	type candidate struct {
		path          string
		size          int64
		sequence      uint32
		headerInvalid bool
	}
	bySeq := make(map[uint32]candidate)
	err = forEachSibling(path, func(full string, vf *os.File, fileSize int64) error {
		vh, err := readVolumeHeader(vf)
		if err != nil || !isContainerVariant(vh.variant) || vh.archiveID != h.archiveID {
			return nil
		}
		if vh.blockSize != h.blockSize {
			return fmt.Errorf("%s: block size %d disagrees with %s (%d)", full, vh.blockSize, path, h.blockSize)
		}
		if vh.volumeBlocks != h.volumeBlocks {
			return fmt.Errorf("%s: volume capacity %d disagrees with %s (%d)", full, vh.volumeBlocks, path, h.volumeBlocks)
		}
		if prev, dup := bySeq[vh.sequence]; dup {
			return fmt.Errorf("%s and %s share container volume sequence %d", full, prev.path, vh.sequence)
		}
		bySeq[vh.sequence] = candidate{
			path:          full,
			size:          fileSize,
			sequence:      vh.sequence,
			headerInvalid: vh.hasChecksum && !vh.checksumValid,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	found := make([]candidate, 0, len(bySeq))
	for _, cand := range bySeq {
		found = append(found, cand)
	}
	slices.SortFunc(found, func(a, b candidate) int {
		return cmp.Compare(a.sequence, b.sequence)
	})
	if len(found) == 0 || found[0].sequence != 1 {
		return nil, fmt.Errorf("%s: container volume 1 is missing", path)
	}
	for i, cand := range found {
		wantSeq := uint32(i + 1)
		if cand.sequence != wantSeq {
			return nil, fmt.Errorf("%s: container volume %d is missing", path, wantSeq)
		}
	}

	vols := make([]containerVolume, 0, len(found))
	closeAll := func() {
		for _, v := range vols {
			if v.closer != nil {
				_ = v.closer.Close()
			}
		}
	}
	for _, cand := range found {
		vf, err := os.Open(cand.path)
		if err != nil {
			closeAll()
			return nil, err
		}
		vols = append(vols, containerVolume{
			path:          cand.path,
			r:             io.NewSectionReader(vf, 0, cand.size),
			closer:        vf,
			size:          cand.size,
			sequence:      cand.sequence,
			headerInvalid: cand.headerInvalid,
		})
	}
	c, err := newContainer(h.archiveID, h.blockSize, h.volumeBlocks, vols)
	if err != nil {
		closeAll()
		return nil, err
	}
	return c, nil
}

func newContainer(archiveID [8]byte, blockSize, volumeBlocks uint32, vols []containerVolume) (*container, error) {
	c := &container{
		archiveID:    archiveID,
		blockSize:    blockSize,
		volumeBlocks: volumeBlocks,
		volumes:      vols,
		nodeCache:    make(map[uint64][]allocExtent),
	}
	root, err := c.selectRoot()
	if err != nil {
		return nil, err
	}
	c.root = root
	return c, nil
}

func (c *container) Close() error {
	var errs []error
	for i := range c.volumes {
		if c.volumes[i].closer != nil {
			if err := c.volumes[i].closer.Close(); err != nil {
				errs = append(errs, err)
			}
			c.volumes[i].closer = nil
		}
	}
	return errors.Join(errs...)
}

func (c *container) Size() int64 {
	return c.root.logicalSize
}

func (c *container) readPhysicalBlock(phys uint64, dst []byte) error {
	if phys == 0 {
		return errors.New("physical block 0 is reserved for volume header")
	}
	var volIdx, volBlock uint64
	if c.volumeBlocks == 0 {
		volIdx = 0
		volBlock = phys
	} else {
		perVol := uint64(c.volumeBlocks - 1)
		volIdx = (phys - 1) / perVol
		volBlock = (phys-1)%perVol + 1
	}
	if volIdx >= uint64(len(c.volumes)) {
		return fmt.Errorf("physical block %d requires container volume %d (only %d present)", phys, volIdx+1, len(c.volumes))
	}
	off, ok := checkedMulInt64(volBlock, uint64(c.blockSize))
	if !ok {
		return fmt.Errorf("physical block %d offset overflows", phys)
	}
	if err := readFullAt(c.volumes[volIdx].r, dst, off); err != nil {
		return fmt.Errorf("physical block %d (volume %d, offset 0x%x): %w", phys, volIdx+1, off, err)
	}
	return nil
}

func (c *container) selectRoot() (containerRoot, error) {
	blk := make([]byte, c.blockSize)
	var roots []containerRoot
	var errs []error
	for _, slot := range []int{1, 2} {
		if err := c.readPhysicalBlock(uint64(slot), blk); err != nil {
			errs = append(errs, fmt.Errorf("root slot %d: %w", slot, err))
			continue
		}
		r, err := parseContainerRoot(blk, slot)
		if err != nil {
			errs = append(errs, fmt.Errorf("root slot %d: %w", slot, err))
			continue
		}
		roots = append(roots, r)
	}
	if len(roots) == 0 {
		return containerRoot{}, fmt.Errorf("no valid container root: %w", errors.Join(errs...))
	}
	best := roots[0]
	for _, r := range roots[1:] {
		if r.sequence > best.sequence {
			best = r
		}
	}
	return best, nil
}

func parseContainerRoot(blk []byte, slot int) (containerRoot, error) {
	B := uint32(len(blk))
	if B < containerMinRootHeader {
		return containerRoot{}, fmt.Errorf("block size %d too small for root", B)
	}
	wantCheck := binary.LittleEndian.Uint32(blk[0:4])
	if adler32.Checksum(blk[4:]) != wantCheck {
		return containerRoot{}, errors.New("root Adler-32 mismatch")
	}
	seq := binary.LittleEndian.Uint32(blk[0x04:0x08])
	if seq == 0 {
		return containerRoot{}, errors.New("root sequence number is zero")
	}
	H := binary.LittleEndian.Uint32(blk[0x10:0x14])
	T := binary.LittleEndian.Uint32(blk[0x14:0x18])
	if H < containerMinRootHeader || H > B {
		return containerRoot{}, fmt.Errorf("root tree offset 0x%x outside [0x%x, 0x%x]", H, containerMinRootHeader, B)
	}
	if T < containerMinTreeRootSize || uint64(T)*3 > uint64(B-H) {
		return containerRoot{}, fmt.Errorf("root tree size %d invalid for block size %d and header %d", T, B, H)
	}

	rawLogicalSize := binary.LittleEndian.Uint64(blk[0x20:0x28])
	if rawLogicalSize > math.MaxInt64 {
		return containerRoot{}, fmt.Errorf("logical stream length %d overflows int64", rawLogicalSize)
	}

	tree0 := blk[H : H+T]
	level := tree0[0]
	if level > maxAllocTreeDepth {
		return containerRoot{}, fmt.Errorf("allocation tree level %d exceeds maximum %d", level, maxAllocTreeDepth)
	}
	extents, err := decodeAllocNode(tree0[1:])
	if err != nil {
		return containerRoot{}, fmt.Errorf("allocation tree root: %w", err)
	}

	return containerRoot{
		slot:         slot,
		sequence:     seq,
		treeOffset:   H,
		treeSize:     T,
		logicalSize:  int64(rawLogicalSize),
		tree0Level:   level,
		tree0Extents: extents,
	}, nil
}

type bitReader struct {
	data   []byte
	bitPos int
	total  int
}

func newBitReader(data []byte) bitReader {
	return bitReader{data: data, total: len(data) * 8}
}

func (b *bitReader) remaining() int {
	return b.total - b.bitPos
}

func (b *bitReader) read(width int) (uint64, bool) {
	if width == 0 {
		return 0, true
	}
	if width < 0 || width > 64 || width > b.total-b.bitPos {
		return 0, false
	}
	var out uint64
	var shift uint
	rem := width
	for rem > 0 {
		byteIdx := b.bitPos >> 3
		bitOff := b.bitPos & 7
		take := min(rem, 8-bitOff)
		mask := byte((1 << uint(take)) - 1)
		v := (b.data[byteIdx] >> uint(bitOff)) & mask
		out |= uint64(v) << shift
		b.bitPos += take
		shift += uint(take)
		rem -= take
	}
	return out, true
}

func decodeAllocNode(data []byte) ([]allocExtent, error) {
	br := newBitReader(data)
	a64, ok := br.read(6)
	if !ok {
		return nil, errors.New("allocation node truncated at width a")
	}
	if a64 == 0 {
		return nil, nil
	}
	g64, ok1 := br.read(6)
	s64, ok2 := br.read(1)
	d64, ok3 := br.read(6)
	w64, ok4 := br.read(6)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return nil, errors.New("allocation node truncated in header")
	}
	a, g, s, d, w := int(a64), int(g64), s64 == 1, int(d64), int(w64)
	if s && d == 0 {
		return nil, errors.New("allocation node has signed flag with zero delta width")
	}

	l, ok1 := br.read(a)
	p, ok2 := br.read(a)
	r0, ok3 := br.read(w)
	if !ok1 || !ok2 || !ok3 {
		return nil, errors.New("allocation node truncated in first extent")
	}
	n := r0 + 1
	if _, c := bits.Add64(l, n, 0); c != 0 {
		return nil, errors.New("allocation extent logical range overflows")
	}
	if _, c := bits.Add64(p, n, 0); c != 0 {
		return nil, errors.New("allocation extent physical range overflows")
	}
	extents := []allocExtent{{logical: l, physical: p, count: n}}
	if d == 0 {
		return extents, nil
	}

	entryBits := g + d + w
	signBit := uint64(1) << uint(d-1)
	modulus := uint64(1) << uint(d)

	for br.remaining() >= entryBits {
		gap, ok1 := br.read(g)
		delta, ok2 := br.read(d)
		if !ok1 || !ok2 {
			return nil, errors.New("allocation node truncated in entry")
		}
		if delta == 0 {
			break
		}
		r, ok3 := br.read(w)
		if !ok3 {
			return nil, errors.New("allocation node truncated in count")
		}

		nextL, c1 := bits.Add64(l, n, 0)
		nextL, c2 := bits.Add64(nextL, gap, 0)
		if c1 != 0 || c2 != 0 {
			return nil, errors.New("allocation extent logical block overflows")
		}
		nextN := r + 1
		if _, c := bits.Add64(nextL, nextN, 0); c != 0 {
			return nil, errors.New("allocation extent logical range overflows")
		}

		var nextP uint64
		if s && delta >= signBit {
			back := modulus - delta
			sub, c := bits.Add64(back, r, 0)
			if c != 0 || sub > p {
				return nil, errors.New("allocation extent physical block underflows")
			}
			nextP = p - sub
		} else {
			t, c1 := bits.Add64(p, n, 0)
			var c2 uint64
			nextP, c2 = bits.Add64(t, delta-1, 0)
			if c1 != 0 || c2 != 0 {
				return nil, errors.New("allocation extent physical block overflows")
			}
		}
		if _, c := bits.Add64(nextP, nextN, 0); c != 0 {
			return nil, errors.New("allocation extent physical range overflows")
		}

		l, p, n = nextL, nextP, nextN
		extents = append(extents, allocExtent{logical: l, physical: p, count: n})
	}
	return extents, nil
}

func (c *container) loadAllocNode(phys uint64) ([]allocExtent, error) {
	if phys < containerFirstDataBlock {
		return nil, fmt.Errorf("allocation tree node references reserved block %d", phys)
	}
	c.nodeMu.Lock()
	if cached, ok := c.nodeCache[phys]; ok {
		c.nodeMu.Unlock()
		return cached, nil
	}
	c.nodeMu.Unlock()

	blk := make([]byte, c.blockSize)
	if err := c.readPhysicalBlock(phys, blk); err != nil {
		return nil, err
	}
	extents, err := decodeAllocNode(blk)
	if err != nil {
		return nil, fmt.Errorf("allocation tree node at block %d: %w", phys, err)
	}

	extents = slices.Clip(extents)
	c.cacheAllocNode(phys, extents)
	return extents, nil
}

func (c *container) cacheAllocNode(phys uint64, extents []allocExtent) {
	entryBytes := int64(len(extents))*allocExtentBytes + allocNodeCacheOverhead
	if entryBytes > maxAllocNodeCacheBytes {
		return
	}
	c.nodeMu.Lock()
	defer c.nodeMu.Unlock()
	if _, exists := c.nodeCache[phys]; exists {
		return
	}
	for len(c.nodeOrder) > 0 && c.nodeCacheBytes+entryBytes > maxAllocNodeCacheBytes {
		evict := c.nodeOrder[0]
		c.nodeOrder = c.nodeOrder[1:]
		old, ok := c.nodeCache[evict]
		if !ok {
			continue
		}
		c.nodeCacheBytes -= int64(len(old))*allocExtentBytes + allocNodeCacheOverhead
		delete(c.nodeCache, evict)
	}
	c.nodeCache[phys] = extents
	c.nodeOrder = append(c.nodeOrder, phys)
	c.nodeCacheBytes += entryBytes
}

// lookupRun maps logical block blk to either a contiguous run of physical
// blocks (mapped == true) or a contiguous hole (mapped == false).
func (c *container) lookupRun(blk uint64) (phys, count uint64, mapped bool, err error) {
	upper := (uint64(c.root.logicalSize) + uint64(c.blockSize) - 1) / uint64(c.blockSize)
	if blk >= upper {
		return 0, 0, false, nil
	}

	level := c.root.tree0Level
	extents := c.root.tree0Extents

	for {
		idx := sort.Search(len(extents), func(i int) bool {
			return extents[i].logical > blk
		}) - 1
		if idx < 0 {
			nextL := upper
			if len(extents) > 0 && extents[0].logical < nextL {
				nextL = extents[0].logical
			}
			return 0, nextL - blk, false, nil
		}
		if idx+1 < len(extents) && extents[idx+1].logical < upper {
			upper = extents[idx+1].logical
		}
		if level > 0 {
			child, err := c.loadAllocNode(extents[idx].physical)
			if err != nil {
				return 0, 0, false, err
			}
			extents = child
			level--
			continue
		}

		e := extents[idx]
		end := upper
		if e.count < upper-e.logical {
			end = e.logical + e.count
		}
		if blk < end {
			if e.physical < containerFirstDataBlock {
				return 0, 0, false, fmt.Errorf("logical block %d maps to reserved physical block %d", blk, e.physical)
			}
			return e.physical + (blk - e.logical), end - blk, true, nil
		}
		return 0, upper - blk, false, nil
	}
}

func (c *container) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative read offset %d", off)
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off >= c.root.logicalSize {
		return 0, io.EOF
	}
	want := int(min(int64(len(p)), c.root.logicalSize-off))
	bs := int(c.blockSize)
	var scratch []byte
	done := 0
	for done < want {
		pos := off + int64(done)
		blk := uint64(pos) / uint64(bs)
		blkOff := int(uint64(pos) % uint64(bs))

		phys, runBlocks, mapped, err := c.lookupRun(blk)
		if err != nil {
			return done, err
		}
		if !mapped {
			zeroBytes := want - done
			if avail, ok := checkedMulInt64(runBlocks, uint64(bs)); ok && avail-int64(blkOff) < int64(zeroBytes) {
				zeroBytes = int(avail - int64(blkOff))
			}
			clear(p[done : done+zeroBytes])
			done += zeroBytes
			continue
		}

		for runBlocks > 0 && done < want {
			take := min(want-done, bs-blkOff)
			if blkOff == 0 && take == bs {
				if err := c.readPhysicalBlock(phys, p[done:done+bs]); err != nil {
					return done, err
				}
			} else {
				if scratch == nil {
					scratch = make([]byte, bs)
				}
				if err := c.readPhysicalBlock(phys, scratch); err != nil {
					return done, err
				}
				copy(p[done:done+take], scratch[blkOff:blkOff+take])
			}
			done += take
			phys++
			runBlocks--
			blkOff = 0
		}
	}
	if done < len(p) {
		return done, io.EOF
	}
	return done, nil
}
