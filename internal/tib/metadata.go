package tib

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

const (
	// Metadata session command tags.
	metaTagSessionHeader uint16 = 0x0001
	metaTagSessionEnd    uint16 = 0x0008
	metaTagSessionIncA   uint16 = 0x000a
	metaTagSessionAbort  uint16 = 0x000b
	metaTagSessionIncC   uint16 = 0x000c
	metaTagMarker0E      uint16 = 0x000e
	metaTagSubtree       uint16 = 0x0040
	metaTagSessionUUID   uint16 = 0x0042
	metaTagInvalidated   uint16 = 0x0048
	metaTagPartLimits    uint16 = 0x004a
	metaTagLinks         uint16 = 0x0050
	metaTagByteCounts    uint16 = 0x0060
	metaTagUnitIndex     uint16 = 0x0070
	metaTagDedupStore    uint16 = 0x0080
	metaTagMaxDataEnd    uint16 = 0x0090

	resAttrDedupBit  uint32 = 0x00800000
	hashOffsetAbsent uint32 = 0xffffffff
	maxCatalogDepth         = 512

	// Link types (metadata tag 0x50).
	linkTypePriorVersion uint16 = 1
)

var errUnterminatedSession = errors.New("unterminated metadata session at end of stream")

type dataUnitIndexEntry struct {
	offset      uint64
	headerWord  uint32
	unpackedLen uint32
}

type attrPart struct {
	unitOffset   uint64
	inUnitOffset uint32
	length       uint32
	storedSpan   uint32
}

type nonresAttr struct {
	id    uint32
	parts []attrPart
}

type residentAttr struct {
	id       uint32
	value    []byte
	dedupKey bool
}

type itemHashRef struct {
	valid        bool
	unitOffset   uint64
	inUnitOffset uint32
	storedSpan   uint32
}

type itemAttrKey struct {
	itemID  uint64
	attrIdx uint32
}

type parsedLinkRecord struct {
	linkType uint16
	forward  [][2]uint64
}

type subtreeNode struct {
	id        uint64
	unchanged bool
	res       []residentAttr
	nonres    []nonresAttr
	hashRef   itemHashRef
	children  []*subtreeNode
}

type parsedSubtree struct {
	rootID   uint64
	path     []*subtreeNode
	children []*subtreeNode
}

type metaSession struct {
	started     bool
	subtrees    []parsedSubtree
	links       []parsedLinkRecord
	unitIndex   []dataUnitIndexEntry
	invalidated []uint64
	partLimits  map[itemAttrKey]uint32
}

func readMetaBlob(c *cursor) ([]byte, error) {
	n := c.u32()
	if c.err != nil {
		return nil, c.err
	}
	if uint64(n) > uint64(c.remaining()) {
		return nil, fmt.Errorf("blob length %d exceeds %d remaining bytes", n, c.remaining())
	}
	b := c.take(int(n))
	return b, c.err
}

func parseMetadataSessions(scan metadataScan) ([]metaSession, bool, error) {
	unitOffsets := make(map[uint64]struct{}, len(scan.units))
	for _, u := range scan.units {
		unitOffsets[uint64(u.unitOffset)] = struct{}{}
	}

	c := newCursor(scan.data)
	var sessions []metaSession
	var cur metaSession

	for c.remaining() > 0 {
		tag := c.u16()
		if c.err != nil {
			return nil, false, fmt.Errorf("metadata command: %w", c.err)
		}

		if tag >= 0x40 {
			blob, err := readMetaBlob(&c)
			if err != nil {
				return nil, false, fmt.Errorf("metadata tag 0x%04x: %w", tag, err)
			}
			cur.started = true
			switch tag {
			case metaTagSessionUUID:
				if len(blob) != 16 {
					return nil, false, fmt.Errorf("session UUID tag 0x42 has length %d, want 16", len(blob))
				}
			case metaTagUnitIndex:
				entries, err := parseUnitIndexBlob(blob)
				if err != nil {
					return nil, false, fmt.Errorf("unit index tag 0x70: %w", err)
				}
				cur.unitIndex = append(cur.unitIndex, entries...)
			case metaTagSubtree:
				st, err := parseSubtreeBlob(blob)
				if err != nil {
					return nil, false, fmt.Errorf("subtree tag 0x40: %w", err)
				}
				cur.subtrees = append(cur.subtrees, st)
			case metaTagLinks:
				lr, err := parseLinksBlob(blob, unitOffsets)
				if err != nil {
					return nil, false, fmt.Errorf("links tag 0x50: %w", err)
				}
				cur.links = append(cur.links, lr)
			case metaTagByteCounts:
				if len(blob) != 16 {
					return nil, false, fmt.Errorf("byte counts tag 0x60 has length %d, want 16", len(blob))
				}
			case metaTagDedupStore:
				bc := newCursor(blob)
				if _, err := readMetaBlob(&bc); err != nil {
					return nil, false, fmt.Errorf("dedup store tag 0x80: %w", err)
				}
			case metaTagMaxDataEnd:
				if len(blob) != 8 {
					return nil, false, fmt.Errorf("max data end tag 0x90 has length %d, want 8", len(blob))
				}
			case metaTagInvalidated:
				if len(blob)%8 != 0 {
					return nil, false, fmt.Errorf("invalidated items tag 0x48 length %d is not a multiple of 8", len(blob))
				}
				for off := 0; off < len(blob); off += 8 {
					cur.invalidated = append(cur.invalidated, binary.LittleEndian.Uint64(blob[off:]))
				}
			case metaTagPartLimits:
				if err := parsePartLimitsBlob(blob, &cur); err != nil {
					return nil, false, fmt.Errorf("part limits tag 0x4a: %w", err)
				}
			}
			continue
		}

		switch tag {
		case metaTagSessionHeader:
			cur.started = true
			c.skip(14) // version (2) + timestamp (8) + tzBias (2) + flag (2)
			if c.err != nil {
				return nil, false, fmt.Errorf("session header tag 0x01: %w", c.err)
			}
		case metaTagMarker0E:
			cur.started = true
		case metaTagSessionEnd, metaTagSessionIncA, metaTagSessionIncC:
			_ = c.u64() // lastItemID
			if c.err != nil {
				return nil, false, fmt.Errorf("session end tag 0x%04x: %w", tag, c.err)
			}
			sessions = append(sessions, cur)
			cur = metaSession{}
		case metaTagSessionAbort:
			cur = metaSession{}
		default:
			return nil, false, fmt.Errorf("unknown metadata command tag 0x%04x", tag)
		}
	}

	return sessions, cur.started, nil
}

func parseUnitIndexBlob(blob []byte) ([]dataUnitIndexEntry, error) {
	c := newCursor(blob)
	firstOff := c.u64()
	lastOff := c.u64()
	if c.err != nil {
		return nil, c.err
	}
	entriesRaw, err := readMetaBlob(&c)
	if err != nil {
		return nil, err
	}
	if c.remaining() != 0 {
		return nil, fmt.Errorf("%d trailing bytes in unit index", c.remaining())
	}
	if len(entriesRaw)%16 != 0 {
		return nil, fmt.Errorf("unit index entries length %d is not a multiple of 16", len(entriesRaw))
	}
	count := len(entriesRaw) / 16
	out := make([]dataUnitIndexEntry, count)
	for i := range count {
		off := i * 16
		e := dataUnitIndexEntry{
			offset:      binary.LittleEndian.Uint64(entriesRaw[off : off+8]),
			headerWord:  binary.LittleEndian.Uint32(entriesRaw[off+8 : off+12]),
			unpackedLen: binary.LittleEndian.Uint32(entriesRaw[off+12 : off+16]),
		}
		if e.offset < firstOff || e.offset > lastOff {
			return nil, fmt.Errorf("unit index entry offset 0x%x outside [0x%x, 0x%x]", e.offset, firstOff, lastOff)
		}
		out[i] = e
	}
	return out, nil
}

func parsePartLimitsBlob(blob []byte, sess *metaSession) error {
	c := newCursor(blob)
	for c.remaining() > 0 {
		itemID := c.u64()
		count := c.u32()
		if c.err != nil {
			return c.err
		}
		if uint64(count) > uint64(c.remaining())/8 {
			return fmt.Errorf("part limit count %d exceeds remaining bytes", count)
		}
		if sess.partLimits == nil {
			sess.partLimits = make(map[itemAttrKey]uint32)
		}
		for range count {
			attrIdx := c.u32()
			limit := c.u32()
			if c.err != nil {
				return c.err
			}
			key := itemAttrKey{itemID: itemID, attrIdx: attrIdx}
			if prev, ok := sess.partLimits[key]; !ok || limit < prev {
				sess.partLimits[key] = limit
			}
		}
	}
	return nil
}

func compareLinkPair(a, b [2]uint64) int {
	if a[0] != b[0] {
		if a[0] < b[0] {
			return -1
		}
		return 1
	}
	if a[1] < b[1] {
		return -1
	}
	if a[1] > b[1] {
		return 1
	}
	return 0
}

func parseLinksBlob(blob []byte, unitOffsets map[uint64]struct{}) (parsedLinkRecord, error) {
	c := newCursor(blob)
	linkType := c.u16()
	if c.err != nil {
		return parsedLinkRecord{}, c.err
	}
	fwdRaw, err := readMetaBlob(&c)
	if err != nil {
		return parsedLinkRecord{}, fmt.Errorf("forward links: %w", err)
	}
	revRaw, err := readMetaBlob(&c)
	if err != nil {
		return parsedLinkRecord{}, fmt.Errorf("reverse links: %w", err)
	}
	posRaw, err := readMetaBlob(&c)
	if err != nil {
		return parsedLinkRecord{}, fmt.Errorf("item positions: %w", err)
	}
	if len(fwdRaw)%16 != 0 || len(revRaw)%16 != 0 {
		return parsedLinkRecord{}, errors.New("link table length is not a multiple of 16")
	}
	if len(posRaw)%20 != 0 {
		return parsedLinkRecord{}, fmt.Errorf("item positions length %d is not a multiple of 20", len(posRaw))
	}
	localRaw := c.data[c.pos:]
	if len(localRaw)%12 != 0 {
		return parsedLinkRecord{}, fmt.Errorf("local positions length %d is not a multiple of 12", len(localRaw))
	}

	forward := make([][2]uint64, len(fwdRaw)/16)
	reverse := make([][2]uint64, len(revRaw)/16)
	for i := range forward {
		off := i * 16
		forward[i] = [2]uint64{
			binary.LittleEndian.Uint64(fwdRaw[off : off+8]),
			binary.LittleEndian.Uint64(fwdRaw[off+8 : off+16]),
		}
	}
	for i := range reverse {
		off := i * 16
		reverse[i] = [2]uint64{
			binary.LittleEndian.Uint64(revRaw[off : off+8]),
			binary.LittleEndian.Uint64(revRaw[off+8 : off+16]),
		}
	}
	if err := validateForwardReverseLinks(forward, reverse); err != nil {
		return parsedLinkRecord{}, err
	}
	if len(unitOffsets) > 0 {
		for off := 0; off < len(posRaw); off += 20 {
			unitOff := binary.LittleEndian.Uint64(posRaw[off+8 : off+16])
			if _, ok := unitOffsets[unitOff]; !ok {
				return parsedLinkRecord{}, fmt.Errorf("item position references unknown metadata unit 0x%x", unitOff)
			}
		}
	}
	return parsedLinkRecord{
		linkType: linkType,
		forward:  forward,
	}, nil
}

func validateForwardReverseLinks(forward, reverse [][2]uint64) error {
	if len(forward) != len(reverse) {
		return fmt.Errorf("forward link count %d differs from reverse link count %d", len(forward), len(reverse))
	}
	if len(forward) == 0 {
		return nil
	}
	fwd := slices.Clone(forward)
	inv := make([][2]uint64, len(reverse))
	for i, p := range reverse {
		inv[i] = [2]uint64{p[1], p[0]}
	}
	slices.SortFunc(fwd, compareLinkPair)
	slices.SortFunc(inv, compareLinkPair)
	for i := range fwd {
		if fwd[i] != inv[i] {
			return fmt.Errorf("forward/reverse link mismatch: forward (%d -> %d) vs reverse (%d -> %d)",
				fwd[i][0], fwd[i][1], inv[i][0], inv[i][1])
		}
	}
	return nil
}

func parseSubtreeBlob(blob []byte) (parsedSubtree, error) {
	c := newCursor(blob)
	rootID := c.u64()
	if c.err != nil {
		return parsedSubtree{}, c.err
	}
	pathRaw, err := readMetaBlob(&c)
	if err != nil {
		return parsedSubtree{}, fmt.Errorf("subtree path: %w", err)
	}
	pc := newCursor(pathRaw)
	var path []*subtreeNode
	for pc.remaining() > 0 {
		id := pc.u64()
		if pc.err != nil {
			return parsedSubtree{}, fmt.Errorf("subtree path item ID: %w", pc.err)
		}
		itemBlob, err := readMetaBlob(&pc)
		if err != nil {
			return parsedSubtree{}, fmt.Errorf("subtree path item %d: %w", id, err)
		}
		n, err := parseItemBlob(id, itemBlob, false, 0)
		if err != nil {
			return parsedSubtree{}, fmt.Errorf("subtree path item %d: %w", id, err)
		}
		path = append(path, n)
	}

	var children []*subtreeNode
	if c.remaining() > 0 {
		children, err = parseChildrenSection(&c, 0)
		if err != nil {
			return parsedSubtree{}, err
		}
		if c.remaining() != 0 {
			return parsedSubtree{}, fmt.Errorf("%d trailing bytes in subtree", c.remaining())
		}
	}
	return parsedSubtree{
		rootID:   rootID,
		path:     path,
		children: children,
	}, nil
}

func parseChildrenSection(c *cursor, depth int) ([]*subtreeNode, error) {
	if depth > maxCatalogDepth {
		return nil, fmt.Errorf("item tree depth exceeds %d", maxCatalogDepth)
	}
	idsRaw, err := readMetaBlob(c)
	if err != nil {
		return nil, fmt.Errorf("child IDs: %w", err)
	}
	if len(idsRaw)%8 != 0 {
		return nil, fmt.Errorf("child ID blob length %d is not a multiple of 8", len(idsRaw))
	}
	count := len(idsRaw) / 8
	children := make([]*subtreeNode, count)
	for i := range count {
		id := binary.LittleEndian.Uint64(idsRaw[i*8 : i*8+8])
		itemBlob, err := readMetaBlob(c)
		if err != nil {
			return nil, fmt.Errorf("child %d: %w", id, err)
		}
		node, err := parseItemBlob(id, itemBlob, true, depth+1)
		if err != nil {
			return nil, fmt.Errorf("child %d: %w", id, err)
		}
		children[i] = node
	}
	return children, nil
}

func parseItemBlob(id uint64, blob []byte, allowChildren bool, depth int) (*subtreeNode, error) {
	if len(blob) == 0 {
		return &subtreeNode{id: id, unchanged: true}, nil
	}
	c := newCursor(blob)

	resCount := c.u32()
	if c.err != nil {
		return nil, c.err
	}
	if uint64(resCount) > uint64(c.remaining())/6 {
		return nil, fmt.Errorf("resident attribute count %d exceeds remaining bytes", resCount)
	}
	res := make([]residentAttr, resCount)
	for i := range resCount {
		rawID := c.u32()
		valLen := c.u16()
		val := c.take(int(valLen))
		if c.err != nil {
			return nil, fmt.Errorf("resident attr %d: %w", i, c.err)
		}
		dedup := false
		attrID := rawID
		if rawID&resAttrDedupBit != 0 && valLen == 16 {
			attrID = rawID &^ resAttrDedupBit
			dedup = true
		}
		res[i] = residentAttr{
			id:       attrID,
			value:    bytes.Clone(val),
			dedupKey: dedup,
		}
	}

	nonresRaw, err := readMetaBlob(&c)
	if err != nil {
		return nil, fmt.Errorf("nonresident attributes: %w", err)
	}
	nonres, err := parseNonresAttrsBlob(nonresRaw)
	if err != nil {
		return nil, fmt.Errorf("nonresident attributes: %w", err)
	}

	hashInUnit := c.u32()
	if c.err != nil {
		return nil, fmt.Errorf("hash offset: %w", c.err)
	}
	var hashRef itemHashRef
	if hashInUnit != hashOffsetAbsent {
		unitOff := c.u64()
		span := c.u32()
		if c.err != nil {
			return nil, fmt.Errorf("hash locator: %w", c.err)
		}
		hashRef = itemHashRef{
			valid:        true,
			unitOffset:   unitOff,
			inUnitOffset: hashInUnit,
			storedSpan:   span,
		}
	}

	var children []*subtreeNode
	if allowChildren && c.remaining() > 0 {
		children, err = parseChildrenSection(&c, depth)
		if err != nil {
			return nil, err
		}
	}
	if c.remaining() != 0 {
		return nil, fmt.Errorf("%d trailing bytes in item %d", c.remaining(), id)
	}

	return &subtreeNode{
		id:       id,
		res:      res,
		nonres:   nonres,
		hashRef:  hashRef,
		children: children,
	}, nil
}

const attrPartSize = 20

func readAttrPart(c *cursor) attrPart {
	return attrPart{
		unitOffset:   c.u64(),
		inUnitOffset: c.u32(),
		length:       c.u32(),
		storedSpan:   c.u32(),
	}
}

func parseNonresAttrsBlob(blob []byte) ([]nonresAttr, error) {
	c := newCursor(blob)
	var out []nonresAttr
	for c.remaining() > 0 {
		id := c.u32()
		if c.err != nil {
			return nil, c.err
		}
		partsRaw, err := readMetaBlob(&c)
		if err != nil {
			return nil, fmt.Errorf("attr %d parts: %w", id, err)
		}
		kpRaw, err := readMetaBlob(&c)
		if err != nil {
			return nil, fmt.Errorf("attr %d key points: %w", id, err)
		}
		if len(partsRaw)%attrPartSize != 0 {
			return nil, fmt.Errorf("attr %d parts length %d is not a multiple of %d", id, len(partsRaw), attrPartSize)
		}
		if len(kpRaw)%20 != 0 {
			return nil, fmt.Errorf("attr %d key points length %d is not a multiple of 20", id, len(kpRaw))
		}
		parts := make([]attrPart, len(partsRaw)/attrPartSize)
		pc := newCursor(partsRaw)
		for i := range parts {
			parts[i] = readAttrPart(&pc)
		}
		out = append(out, nonresAttr{id: id, parts: parts})
	}
	return out, nil
}
