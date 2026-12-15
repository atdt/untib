package tib

import (
	"crypto/md5"
	"fmt"
	"hash"
)

const (
	// Hash payload markers.
	hashPayloadMagic    byte = 0x20
	hashBlockSizesEach  byte = 0x40
	hashBlockSizeSingle byte = 0x80
	hashBlockSizeTail   byte = 0xc0
)

type partHashSpec struct {
	part    attrPart
	sizes   []uint32
	digests [][16]byte
}

type attrHashSpec struct {
	attrID uint32
	parts  []partHashSpec
}

type blockMD5Verifier struct {
	sizes     []uint32
	digests   [][16]byte
	blockIdx  int
	blockDone uint32
	h         hash.Hash
}

func newBlockMD5Verifier(sizes []uint32, digests [][16]byte) *blockMD5Verifier {
	return &blockMD5Verifier{
		sizes:   sizes,
		digests: digests,
		h:       md5.New(),
	}
}

func (v *blockMD5Verifier) Write(p []byte) (int, error) {
	origLen := len(p)
	for len(p) > 0 && v.blockIdx < len(v.sizes) {
		need := v.sizes[v.blockIdx] - v.blockDone
		if need == 0 {
			if err := v.finishBlock(); err != nil {
				return 0, err
			}
			continue
		}
		take := int(min(uint64(len(p)), uint64(need)))
		_, _ = v.h.Write(p[:take])
		p = p[take:]
		v.blockDone += uint32(take)
		if v.blockDone == v.sizes[v.blockIdx] {
			if err := v.finishBlock(); err != nil {
				return 0, err
			}
		}
	}
	return origLen, nil
}

func (v *blockMD5Verifier) finishBlock() error {
	var sum [16]byte
	v.h.Sum(sum[:0])
	v.h.Reset()
	if sum != v.digests[v.blockIdx] {
		return fmt.Errorf("MD5 mismatch on block %d (got %x, want %x)", v.blockIdx, sum, v.digests[v.blockIdx])
	}
	v.blockIdx++
	v.blockDone = 0
	return nil
}

func (v *blockMD5Verifier) finalize() error {
	for v.blockIdx < len(v.sizes) && v.sizes[v.blockIdx] == 0 {
		if err := v.finishBlock(); err != nil {
			return err
		}
	}
	if v.blockIdx != len(v.sizes) {
		return fmt.Errorf("hash verification ended on block %d of %d", v.blockIdx, len(v.sizes))
	}
	return nil
}

func parseItemHashes(us *unitStream, itemID uint64, ref itemHashRef, unitSeen map[uint64]struct{}) ([]attrHashSpec, error) {
	if !ref.valid {
		return nil, nil
	}
	if ref.storedSpan == 0 {
		return nil, fmt.Errorf("item %d: hash locator has zero stored span", itemID)
	}
	spanEnd, ok := checkedAddInt64(ref.unitOffset, uint64(ref.storedSpan))
	if !ok || spanEnd > us.r.Size() {
		return nil, fmt.Errorf("item %d: hash span 0x%x+0x%x exceeds stream", itemID, ref.unitOffset, ref.storedSpan)
	}
	unitOff := int64(ref.unitOffset)
	unit, err := us.readUnit(unitOff)
	if err != nil {
		return nil, fmt.Errorf("item %d hash unit: %w", itemID, err)
	}
	if unit.nextOff != spanEnd {
		return nil, fmt.Errorf("item %d: hash unit ends at 0x%x, expected span end 0x%x", itemID, unit.nextOff, spanEnd)
	}
	if unitSeen != nil {
		unitSeen[ref.unitOffset] = struct{}{}
	}
	payload, err := us.readSubstreamAt(unitOff, ref.inUnitOffset)
	if err != nil {
		return nil, fmt.Errorf("item %d hash substream: %w", itemID, err)
	}

	c := newCursor(payload)
	magic := c.u8()
	if c.err != nil {
		return nil, fmt.Errorf("item %d hash payload: %w", itemID, c.err)
	}
	if magic != hashPayloadMagic {
		return nil, fmt.Errorf("item %d: unexpected hash payload marker 0x%02x", itemID, magic)
	}
	gotID := c.u64()
	if gotID != itemID {
		return nil, fmt.Errorf("hash payload item ID %d does not match item %d", gotID, itemID)
	}
	attrCount := c.u32()
	if c.err != nil {
		return nil, fmt.Errorf("item %d hash header: %w", itemID, c.err)
	}
	if uint64(attrCount) > uint64(c.remaining())/8 {
		return nil, fmt.Errorf("item %d: hash attribute count %d exceeds remaining bytes", itemID, attrCount)
	}

	out := make([]attrHashSpec, 0, attrCount)
	for range attrCount {
		attrID := c.u32()
		partCount := c.u32()
		if c.err != nil {
			return nil, fmt.Errorf("item %d hash attr: %w", itemID, c.err)
		}
		if uint64(partCount) > uint64(c.remaining())/(attrPartSize+5) {
			return nil, fmt.Errorf("item %d attr %d: hash part count %d exceeds remaining bytes", itemID, attrID, partCount)
		}
		parts := make([]partHashSpec, 0, partCount)
		for pi := range partCount {
			part := readAttrPart(&c)
			enc := c.u8()
			blockCount := c.u32()
			if c.err != nil {
				return nil, fmt.Errorf("item %d attr %d part %d hash: %w", itemID, attrID, pi, c.err)
			}
			if uint64(blockCount) > uint64(c.remaining())/16 {
				return nil, fmt.Errorf("item %d attr %d part %d: block count %d exceeds remaining bytes", itemID, attrID, pi, blockCount)
			}

			sizes := make([]uint32, blockCount)
			switch enc {
			case hashBlockSizesEach:
				for bi := range blockCount {
					sizes[bi] = c.u32()
				}
			case hashBlockSizeSingle:
				sz := c.u32()
				for bi := range blockCount {
					sizes[bi] = sz
				}
			case hashBlockSizeTail:
				if blockCount == 0 {
					return nil, fmt.Errorf("item %d attr %d part %d: encoding 0xc0 with zero blocks", itemID, attrID, pi)
				}
				normal := c.u32()
				last := c.u32()
				for bi := range blockCount - 1 {
					sizes[bi] = normal
				}
				sizes[blockCount-1] = last
			default:
				return nil, fmt.Errorf("item %d attr %d part %d: unknown block size encoding 0x%02x", itemID, attrID, pi, enc)
			}
			if c.err != nil {
				return nil, fmt.Errorf("item %d attr %d part %d block sizes: %w", itemID, attrID, pi, c.err)
			}

			var totalHashed uint64
			for _, sz := range sizes {
				totalHashed += uint64(sz)
			}
			if totalHashed > uint64(part.length) {
				return nil, fmt.Errorf("item %d attr %d part %d: hashed bytes %d exceed part length %d", itemID, attrID, pi, totalHashed, part.length)
			}

			digests := make([][16]byte, blockCount)
			for bi := range blockCount {
				raw := c.take(16)
				if c.err != nil {
					return nil, fmt.Errorf("item %d attr %d part %d digest %d: %w", itemID, attrID, pi, bi, c.err)
				}
				copy(digests[bi][:], raw)
			}
			parts = append(parts, partHashSpec{part: part, sizes: sizes, digests: digests})
		}
		out = append(out, attrHashSpec{attrID: attrID, parts: parts})
	}
	if c.remaining() != 0 {
		return nil, fmt.Errorf("item %d: %d trailing bytes in hash payload", itemID, c.remaining())
	}
	return out, nil
}

// loadBoundHashes parses node's hash payload (if present) and binds every hash
// descriptor to the corresponding actual nonresident attribute part on node.
func loadBoundHashes(us *unitStream, node *itemNode, unitSeen map[uint64]struct{}) (map[uint32][]partHashSpec, error) {
	if !node.hashRef.valid {
		return nil, nil
	}
	specs, err := parseItemHashes(us, node.id, node.hashRef, unitSeen)
	if err != nil {
		return nil, err
	}
	bound := make(map[uint32][]partHashSpec, len(specs))
	for _, spec := range specs {
		actual := findNonresAttr(node, spec.attrID)
		if actual == nil {
			return nil, fmt.Errorf("item %d: hash payload references absent attribute %d", node.id, spec.attrID)
		}
		if len(spec.parts) > len(actual.parts) {
			return nil, fmt.Errorf("item %d attr %d: hash payload has %d parts, attribute has %d", node.id, spec.attrID, len(spec.parts), len(actual.parts))
		}
		for pi, hp := range spec.parts {
			ap := actual.parts[pi]
			if hp.part.unitOffset != ap.unitOffset ||
				hp.part.inUnitOffset != ap.inUnitOffset ||
				hp.part.length > ap.length ||
				hp.part.storedSpan > ap.storedSpan {
				return nil, fmt.Errorf("item %d attr %d part %d: hash descriptor (0x%x+%d len %d span %d) disagrees with attribute part (0x%x+%d len %d span %d)",
					node.id, spec.attrID, pi,
					hp.part.unitOffset, hp.part.inUnitOffset, hp.part.length, hp.part.storedSpan,
					ap.unitOffset, ap.inUnitOffset, ap.length, ap.storedSpan)
			}
		}
		bound[spec.attrID] = spec.parts
	}
	return bound, nil
}
