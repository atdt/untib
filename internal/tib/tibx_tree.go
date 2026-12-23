package tib

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"math"
	"slices"
	"sync"
)

const (
	tibxSuperblockMinSize = 0x178
	tibxMaxLevels         = 10
	tibxEmptyLevelRoot    = ^uint64(0)
	tibxNodeHeaderSize    = 0x34
	tibxMaxTreeDepth      = 32
)

type rawTibxLevelDesc struct {
	RootOffset uint64
	_          [24]byte
}

type rawTibxSuperblock struct {
	Magic           [4]byte
	_               byte
	ActiveCount     uint8
	_               [10]byte
	FixedKeyLen     uint32
	FixedValLen     uint32
	Levels          [tibxMaxLevels]rawTibxLevelDesc
	InlineEnc       uint8
	_               byte
	InlineCount     uint16
	InlineStoredLen uint32
	InlineUncompLen uint32
	_               [20]byte
}

type rawTibxNodeHeader struct {
	Magic      [4]byte
	_          byte
	Enc        uint8
	EntryCount uint16
	UncompLen  uint32
	StoredLen  uint32
}

type tibxKV struct {
	key  []byte
	val  []byte
	live bool
}

type tibxDirEntry struct {
	sepKey   []byte
	childOff uint64
}

type tibxNode struct {
	isDir       bool
	entries     []tibxKV
	dirEntries  []tibxDirEntry
	approxBytes int64
}

type tibxTree struct {
	store       *tibxStore
	activeCount uint8
	fixedKeyLen uint32
	fixedValLen uint32
	levelRoots  [tibxMaxLevels]uint64

	inlineEnc       uint8
	inlineCount     uint16
	inlineUncompLen uint32
	inlineRaw       []byte

	inlineMu      sync.Mutex
	inlineDecoded bool
	inlineEntries []tibxKV
}

func parseTibxSuperblock(st *tibxStore, raw []byte) (*tibxTree, error) {
	if len(raw) < tibxSuperblockMinSize {
		return nil, fmt.Errorf("L-SB superblock is truncated (%d bytes)", len(raw))
	}
	var sb rawTibxSuperblock
	if _, err := binary.Decode(raw, binary.BigEndian, &sb); err != nil {
		return nil, err
	}
	if string(sb.Magic[:]) != "L-SB" {
		return nil, fmt.Errorf("invalid superblock magic %q", sb.Magic)
	}
	if sb.ActiveCount > tibxMaxLevels {
		return nil, fmt.Errorf("L-SB active level count %d exceeds %d", sb.ActiveCount, tibxMaxLevels)
	}
	t := &tibxTree{
		store:           st,
		activeCount:     sb.ActiveCount,
		fixedKeyLen:     sb.FixedKeyLen,
		fixedValLen:     sb.FixedValLen,
		inlineEnc:       sb.InlineEnc,
		inlineCount:     sb.InlineCount,
		inlineUncompLen: sb.InlineUncompLen,
	}
	for i := range tibxMaxLevels {
		t.levelRoots[i] = sb.Levels[i].RootOffset
	}
	if t.inlineCount > 0 {
		if uint64(tibxSuperblockMinSize)+uint64(sb.InlineStoredLen) > uint64(len(raw)) {
			return nil, fmt.Errorf("L-SB inline payload (%d bytes) exceeds superblock (%d bytes)", sb.InlineStoredLen, len(raw))
		}
		t.inlineRaw = raw[tibxSuperblockMinSize : tibxSuperblockMinSize+sb.InlineStoredLen]
	}
	return t, nil
}

func (t *tibxTree) decodePayload(enc byte, stored []byte, uncompLen uint32) ([]byte, error) {
	if int64(uncompLen) > defaultMaxRecordSize {
		return nil, fmt.Errorf("LSM payload uncompressed length %d exceeds limit", uncompLen)
	}
	data := stored
	if enc&0x80 != 0 {
		key, err := t.store.getKey(1)
		if err != nil {
			return nil, err
		}
		// A tree can decode its inline payload more than once, so keep stored intact.
		data, err = decryptTibxPayload(t.store.header.EncryptionAlg, key, bytes.Clone(stored))
		if err != nil {
			return nil, err
		}
	}
	switch enc & 0x7f {
	case 0:
		if uint64(len(data)) != uint64(uncompLen) {
			return nil, fmt.Errorf("uncompressed LSM payload length %d != declared %d", len(data), uncompLen)
		}
		return data, nil
	case 1:
		return decodeStreamingLZ4(data, int(uncompLen))
	default:
		return nil, fmt.Errorf("unsupported LSM payload compression %d", enc&0x7f)
	}
}

func readUvarint(data []byte, pos int) (uint64, int, error) {
	v, n := binary.Uvarint(data[pos:])
	if n == 0 {
		return 0, pos, errors.New("truncated ULEB128 varint")
	}
	if n < 0 {
		return 0, pos, errors.New("ULEB128 varint overflow")
	}
	return v, pos + n, nil
}

func decodeTibxLeafStream(data []byte, entryCount int, fixedKeyLen, fixedValLen uint32) ([]tibxKV, error) {
	out := make([]tibxKV, 0, entryCount)
	pos := 0
	for len(out) < entryCount {
		if len(data)-pos < 4 {
			return nil, fmt.Errorf("truncated deletion bitmap at entry %d/%d", len(out), entryCount)
		}
		word := binary.BigEndian.Uint32(data[pos : pos+4])
		pos += 4
		batch := int(word >> 24)
		if batch < 1 || batch > 24 || len(out)+batch > entryCount {
			return nil, fmt.Errorf("invalid deletion bitmap batch size %d at entry %d/%d", batch, len(out), entryCount)
		}
		for j := range batch {
			live := (word>>uint(j))&1 != 0
			var key, val []byte
			if fixedKeyLen > 0 {
				if uint64(fixedKeyLen) > uint64(len(data)-pos) {
					return nil, errors.New("truncated fixed key in LEAF stream")
				}
				key = data[pos : pos+int(fixedKeyLen)]
				pos += int(fixedKeyLen)
				if live {
					if uint64(fixedValLen) > uint64(len(data)-pos) {
						return nil, errors.New("truncated fixed value in LEAF stream")
					}
					val = data[pos : pos+int(fixedValLen)]
					pos += int(fixedValLen)
				}
			} else {
				var kLen, vLen uint64
				var err error
				if kLen, pos, err = readUvarint(data, pos); err != nil {
					return nil, err
				}
				if vLen, pos, err = readUvarint(data, pos); err != nil {
					return nil, err
				}
				if kLen > uint64(len(data)-pos) {
					return nil, errors.New("truncated variable key in LEAF stream")
				}
				key = data[pos : pos+int(kLen)]
				pos += int(kLen)
				if vLen > uint64(len(data)-pos) {
					return nil, errors.New("truncated variable value in LEAF stream")
				}
				if live {
					val = data[pos : pos+int(vLen)]
				}
				pos += int(vLen)
			}
			out = append(out, tibxKV{key: key, val: val, live: live})
		}
	}
	return out, nil
}

func decodeTibxDirStream(data []byte, entryCount int, fixedKeyLen uint32) ([]tibxDirEntry, error) {
	out := make([]tibxDirEntry, 0, entryCount)
	pos := 0
	for range entryCount {
		var key []byte
		if fixedKeyLen > 0 {
			if uint64(fixedKeyLen)+8 > uint64(len(data)-pos) {
				return nil, errors.New("truncated fixed entry in LDIR stream")
			}
			key = data[pos : pos+int(fixedKeyLen)]
			pos += int(fixedKeyLen)
		} else {
			var kLen, vLen uint64
			var err error
			if kLen, pos, err = readUvarint(data, pos); err != nil {
				return nil, err
			}
			if vLen, pos, err = readUvarint(data, pos); err != nil {
				return nil, err
			}
			if vLen != 8 {
				return nil, fmt.Errorf("LDIR entry has value length %d, want 8", vLen)
			}
			rem := uint64(len(data) - pos)
			if rem < 8 || kLen > rem-8 {
				return nil, errors.New("truncated variable entry in LDIR stream")
			}
			key = data[pos : pos+int(kLen)]
			pos += int(kLen)
		}
		childOff := binary.BigEndian.Uint64(data[pos : pos+8])
		pos += 8
		out = append(out, tibxDirEntry{sepKey: key, childOff: childOff})
	}
	return out, nil
}

func (t *tibxTree) inlineKV() ([]tibxKV, error) {
	if t.inlineCount == 0 {
		return nil, nil
	}
	t.inlineMu.Lock()
	defer t.inlineMu.Unlock()
	if t.inlineDecoded {
		return t.inlineEntries, nil
	}
	plain, err := t.decodePayload(t.inlineEnc, t.inlineRaw, t.inlineUncompLen)
	if err != nil {
		return nil, err
	}
	entries, err := decodeTibxLeafStream(plain, int(t.inlineCount), t.fixedKeyLen, t.fixedValLen)
	if err != nil {
		return nil, err
	}
	t.inlineEntries = entries
	t.inlineDecoded = true
	return entries, nil
}

func (t *tibxTree) readNode(globalOff uint64) (*tibxNode, error) {
	if cached, ok := t.store.nodeCache.get(globalOff); ok {
		return cached, nil
	}
	if globalOff%tibxPageSize != 0 || globalOff > math.MaxInt64 {
		return nil, fmt.Errorf("invalid LSM node offset 0x%x", globalOff)
	}
	var firstPage [tibxPageSize]byte
	if err := readFullAt(t.store.ranges, firstPage[:], int64(globalOff)); err != nil {
		return nil, fmt.Errorf("reading LSM node at 0x%x: %w", globalOff, err)
	}
	if !validTibxPage(firstPage[:]) {
		return nil, fmt.Errorf("invalid page CRC-32C at LSM node 0x%x", globalOff)
	}
	pageType := firstPage[1]
	if pageType != tibxPageLEAF && pageType != tibxPageLDIR {
		return nil, fmt.Errorf("unexpected page type 0x%02x at LSM node 0x%x", pageType, globalOff)
	}

	hdrBytes := firstPage[tibxPageHdrSize:]
	var hdr rawTibxNodeHeader
	if _, err := binary.Decode(hdrBytes, binary.BigEndian, &hdr); err != nil {
		return nil, err
	}
	magic := string(hdr.Magic[:])
	if (pageType == tibxPageLEAF && magic != "LEAF") || (pageType == tibxPageLDIR && magic != "LDIR") {
		return nil, fmt.Errorf("LSM node magic %q does not match page type 0x%02x at 0x%x", magic, pageType, globalOff)
	}

	totalPayload := uint64(tibxNodeHeaderSize) + uint64(hdr.StoredLen)
	if totalPayload > uint64(defaultMaxRecordSize) {
		return nil, fmt.Errorf("LSM node at 0x%x exceeds size limit (%d bytes)", globalOff, totalPayload)
	}
	pageCount := int((totalPayload + tibxPagePayload - 1) / tibxPagePayload)

	var assembled []byte
	if pageCount == 1 {
		assembled = hdrBytes
	} else {
		rest, err := readTibxPages(t.store.ranges, globalOff+tibxPageSize, pageCount-1, pageType, nil)
		if err != nil {
			return nil, err
		}
		assembled = make([]byte, 0, tibxPagePayload+len(rest))
		assembled = append(assembled, hdrBytes...)
		assembled = append(assembled, rest...)
	}

	plain, err := t.decodePayload(hdr.Enc, assembled[tibxNodeHeaderSize:tibxNodeHeaderSize+hdr.StoredLen], hdr.UncompLen)
	if err != nil {
		return nil, fmt.Errorf("LSM node at 0x%x: %w", globalOff, err)
	}

	entryCount := int(hdr.EntryCount)
	node := &tibxNode{
		isDir:       pageType == tibxPageLDIR,
		approxBytes: int64(len(plain)) + int64(entryCount)*48 + 128,
	}
	if node.isDir {
		node.dirEntries, err = decodeTibxDirStream(plain, entryCount, t.fixedKeyLen)
	} else {
		node.entries, err = decodeTibxLeafStream(plain, entryCount, t.fixedKeyLen, t.fixedValLen)
	}
	if err != nil {
		return nil, fmt.Errorf("LSM node at 0x%x: %w", globalOff, err)
	}
	t.store.nodeCache.put(globalOff, node)
	return node, nil
}

// scanAll returns all live entries in the tree across the inline set and all
// active on-disk levels, merging duplicates by exact raw key bytes with newer
// levels winning and tombstones suppressing older levels.
func (t *tibxTree) scanAll() ([]tibxKV, error) {
	seen := make(map[string]struct{})
	var live []tibxKV
	for kv, err := range t.lookupPrefix(nil) {
		if err != nil {
			return nil, err
		}
		k := string(kv.key)
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		if kv.live {
			live = append(live, kv)
		}
	}
	return live, nil
}

// get looks up an exact key in a tree whose comparator is unsigned byte order
// (bytes.Compare), such as the segment index or slice table.
func (t *tibxTree) get(wantKey []byte) ([]byte, bool, error) {
	for kv, err := range t.lookupPrefix(wantKey) {
		if err != nil {
			return nil, false, err
		}
		if bytes.Equal(kv.key, wantKey) {
			if !kv.live {
				return nil, false, nil
			}
			return kv.val, true, nil
		}
	}
	return nil, false, nil
}

// lookupPrefix yields every matching entry (live and tombstone, in
// newest-to-oldest level order) whose key starts with prefix. An empty prefix
// yields all entries in the tree without relying on the key comparator; a
// non-empty prefix requires the tree's primary sort key to be an ascending
// unsigned prefix of length len(prefix).
func (t *tibxTree) lookupPrefix(prefix []byte) iter.Seq2[tibxKV, error] {
	return func(yield func(tibxKV, error) bool) {
		pLen := len(prefix)
		prefixSlice := func(k []byte) []byte {
			if len(k) > pLen {
				return k[:pLen]
			}
			return k
		}
		yieldLeaf := func(entries []tibxKV) bool {
			idx := 0
			if pLen > 0 {
				idx, _ = slices.BinarySearchFunc(entries, prefix, func(e tibxKV, p []byte) int {
					return bytes.Compare(prefixSlice(e.key), p)
				})
			}
			for _, e := range entries[idx:] {
				if pLen > 0 && (len(e.key) < pLen || !bytes.Equal(e.key[:pLen], prefix)) {
					break
				}
				if !yield(e, nil) {
					return false
				}
			}
			return true
		}

		inline, err := t.inlineKV()
		if err != nil {
			yield(tibxKV{}, err)
			return
		}
		if !yieldLeaf(inline) {
			return
		}

		var walk func(off uint64, depth int) bool
		walk = func(off uint64, depth int) bool {
			if depth > tibxMaxTreeDepth {
				yield(tibxKV{}, errors.New("LSM tree depth exceeds limit"))
				return false
			}
			node, err := t.readNode(off)
			if err != nil {
				yield(tibxKV{}, err)
				return false
			}
			if !node.isDir {
				return yieldLeaf(node.entries)
			}
			lo := 0
			if pLen > 0 {
				lo, _ = slices.BinarySearchFunc(node.dirEntries, prefix, func(d tibxDirEntry, p []byte) int {
					return bytes.Compare(prefixSlice(d.sepKey), p)
				})
			}
			for k := lo; k < len(node.dirEntries); k++ {
				if pLen > 0 && k > lo && bytes.Compare(prefixSlice(node.dirEntries[k-1].sepKey), prefix) > 0 {
					break
				}
				if !walk(node.dirEntries[k].childOff, depth+1) {
					return false
				}
			}
			return true
		}

		for i := range int(t.activeCount) {
			root := t.levelRoots[i]
			if root == tibxEmptyLevelRoot {
				continue
			}
			if !walk(root, 0) {
				return
			}
		}
	}
}
