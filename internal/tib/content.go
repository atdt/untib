package tib

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
)

// streamAndVerifyAttr streams all parts of attr to w while verifying any bound
// MD5 block digests and recording every traversed unit in unitSeen.
func streamAndVerifyAttr(us *unitStream, itemID uint64, attr *nonresAttr, partHashes []partHashSpec, w io.Writer, unitSeen map[uint64]struct{}) (uint64, error) {
	var total uint64
	for pi, p := range attr.parts {
		dst := w
		var verifier *blockMD5Verifier
		if pi < len(partHashes) {
			verifier = newBlockMD5Verifier(partHashes[pi].sizes, partHashes[pi].digests)
			if dst == nil || dst == io.Discard {
				dst = verifier
			} else {
				dst = io.MultiWriter(dst, verifier)
			}
		} else if dst == nil {
			dst = io.Discard
		}
		if err := us.copyDataPartTracked(dst, int64(p.unitOffset), p.inUnitOffset, p.length, p.storedSpan, unitSeen); err != nil {
			return total, fmt.Errorf("item %d attr %d part %d: %w", itemID, attr.id, pi, err)
		}
		if verifier != nil {
			if err := verifier.finalize(); err != nil {
				return total, fmt.Errorf("item %d attr %d part %d: %w", itemID, attr.id, pi, err)
			}
		}
		total += uint64(p.length)
	}
	return total, nil
}

func readAndVerifyAttrBytes(us *unitStream, itemID uint64, attr *nonresAttr, partHashes []partHashSpec, unitSeen map[uint64]struct{}) ([]byte, error) {
	if attr == nil || len(attr.parts) == 0 {
		return nil, nil
	}
	var total uint64
	for _, p := range attr.parts {
		total += uint64(p.length)
		if total > uint64(defaultMaxRecordSize) {
			return nil, fmt.Errorf("attribute %d exceeds %d-byte limit", attr.id, defaultMaxRecordSize)
		}
	}
	var buf bytes.Buffer
	buf.Grow(min(int(total), 64<<10))
	if _, err := streamAndVerifyAttr(us, itemID, attr, partHashes, &buf, unitSeen); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// contentReader owns container file-content resolution, hash binding,
// attribute streaming, and verification against a data unit stream.
type contentReader struct {
	us            *unitStream
	unitSeen      map[uint64]struct{}
	verifiedNodes map[uint64]bool
}

func newContentReader(us *unitStream) *contentReader {
	return &contentReader{us: us}
}

func newContentVerifier(us *unitStream) *contentReader {
	return &contentReader{
		us:            us,
		unitSeen:      make(map[uint64]struct{}),
		verifiedNodes: make(map[uint64]bool),
	}
}

type resolvedFileContent struct {
	srcNode      *itemNode
	dataAttr     *nonresAttr
	winAttr      *nonresAttr
	nonstopData  *nonresAttr
	nonstopIndex *nonresAttr
}

func lookupFileContentAttrs(n *itemNode) resolvedFileContent {
	return resolvedFileContent{
		srcNode:      n,
		dataAttr:     findNonresAttr(n, nonresAttrFileData),
		winAttr:      findNonresAttr(n, nonresAttrWinData),
		nonstopData:  findNonresAttr(n, nonresAttrNonstopData),
		nonstopIndex: findNonresAttr(n, nonresAttrNonstopIndex),
	}
}

func (fc resolvedFileContent) hasAny() bool {
	return fc.dataAttr != nil || fc.winAttr != nil || fc.nonstopData != nil || fc.nonstopIndex != nil
}

func (fc resolvedFileContent) consumes(attr *nonresAttr) bool {
	if attr == nil {
		return false
	}
	switch attr.id {
	case nonresAttrFileData:
		return fc.dataAttr != nil
	case nonresAttrWinData:
		return fc.dataAttr == nil && fc.winAttr != nil
	case nonresAttrNonstopData:
		return fc.nonstopData != nil
	case nonresAttrNonstopIndex:
		return fc.nonstopIndex != nil
	default:
		return false
	}
}

func resolveFileContent(sl *containerSlice, e resolvedEntry) resolvedFileContent {
	fc := lookupFileContentAttrs(e.node)
	if !fc.hasAny() && e.hasHardID {
		if peer, ok := sl.hardSources[e.hardLinkID]; ok {
			fc = lookupFileContentAttrs(peer)
		}
	}
	return fc
}

func (r *contentReader) replayNonstopAttrs(itemID uint64, dataAttr, indexAttr *nonresAttr, hashes map[uint32][]partHashSpec, applier *nonstopApplier) error {
	rawIdx, err := readAndVerifyAttrBytes(r.us, itemID, indexAttr, hashes[nonresAttrNonstopIndex], r.unitSeen)
	if err != nil {
		return fmt.Errorf("continuous update index: %w", err)
	}
	records, err := parseNonstopIndex(rawIdx)
	if err != nil {
		return err
	}
	dataLen, err := attrTotalLength(dataAttr)
	if err != nil {
		return err
	}
	monotonic, err := validateNonstopRanges(records, dataLen)
	if err != nil {
		return err
	}
	if monotonic {
		sw := &nonstopStreamWriter{
			applier: applier,
			records: records,
		}
		if _, err := streamAndVerifyAttr(r.us, itemID, dataAttr, hashes[nonresAttrNonstopData], sw, r.unitSeen); err != nil {
			return err
		}
		return sw.finalize()
	}
	rawData, err := readAndVerifyAttrBytes(r.us, itemID, dataAttr, hashes[nonresAttrNonstopData], r.unitSeen)
	if err != nil {
		return fmt.Errorf("continuous update data: %w", err)
	}
	return replayNonstopBytes(records, rawData, applier)
}

func (r *contentReader) streamFileContent(fc resolvedFileContent, e resolvedEntry, hashes map[uint32][]partHashSpec, dst *os.File, onNamedStream func(name string)) error {
	hasNonstop := fc.nonstopData != nil || fc.nonstopIndex != nil
	if hasNonstop && (fc.nonstopData == nil || fc.nonstopIndex == nil) {
		return fmt.Errorf("item %d: incomplete continuous update attributes (have 0x70=%t, 0x71=%t)", fc.srcNode.id, fc.nonstopData != nil, fc.nonstopIndex != nil)
	}

	var (
		baseSize  int64
		diskSize  int64
		seenNamed map[string]struct{}
	)

	if fc.dataAttr != nil {
		var w io.Writer = io.Discard
		if dst != nil {
			w = dst
		}
		written, err := streamAndVerifyAttr(r.us, fc.srcNode.id, fc.dataAttr, hashes[nonresAttrFileData], w, r.unitSeen)
		if err != nil {
			return err
		}
		if !hasNonstop {
			if written != e.info.size {
				return fmt.Errorf("file data is %d bytes, expected %d", written, e.info.size)
			}
			return nil
		}
		if written > math.MaxInt64 {
			return fmt.Errorf("file data size %d overflows int64", written)
		}
		baseSize = int64(written)
		if dst != nil {
			diskSize = baseSize
		}
	} else if fc.winAttr != nil {
		raw, err := readAndVerifyAttrBytes(r.us, fc.srcNode.id, fc.winAttr, hashes[nonresAttrWinData], r.unitSeen)
		if err != nil {
			return err
		}
		ns, err := parseNTFSStreams(raw)
		if err != nil {
			return err
		}
		if onNamedStream != nil && len(ns.named) > 0 {
			seenNamed = make(map[string]struct{}, len(ns.named))
			for _, named := range ns.named {
				name := decodeUTF16LE(named)
				if _, dup := seenNamed[name]; !dup {
					seenNamed[name] = struct{}{}
					onNamedStream(name)
				}
			}
		}
		if !hasNonstop {
			if ns.hasDefault && uint64(ns.size) != e.info.size {
				return fmt.Errorf("Windows stream data is %d bytes, expected %d", ns.size, e.info.size)
			}
			if !ns.hasDefault && e.info.size > 0 {
				return fmt.Errorf("Windows stream missing default data (%d bytes expected)", e.info.size)
			}
			if dst != nil {
				if ns.size > 0 {
					if err := dst.Truncate(ns.size); err != nil {
						return err
					}
				}
				for _, run := range ns.runs {
					if _, err := dst.WriteAt(run.data, run.offset); err != nil {
						return err
					}
				}
			}
			return nil
		}
		if ns.hasDefault {
			baseSize = ns.size
			if dst != nil {
				for _, run := range ns.runs {
					if _, err := dst.WriteAt(run.data, run.offset); err != nil {
						return err
					}
					if end := run.offset + int64(len(run.data)); end > diskSize {
						diskSize = end
					}
				}
			}
		}
	} else if !hasNonstop {
		if e.info.size > 0 {
			return fmt.Errorf("missing file data (%d bytes expected)", e.info.size)
		}
		return nil
	}

	var target nonstopTarget
	if dst != nil {
		target = dst
	}
	applier := &nonstopApplier{
		dst:           target,
		size:          baseSize,
		diskSize:      diskSize,
		seenNamed:     seenNamed,
		onNamedStream: onNamedStream,
	}
	if err := r.replayNonstopAttrs(fc.srcNode.id, fc.nonstopData, fc.nonstopIndex, hashes, applier); err != nil {
		return err
	}
	if uint64(applier.size) != e.info.size {
		return fmt.Errorf("file data is %d bytes after continuous replay, expected %d", applier.size, e.info.size)
	}
	if dst != nil && applier.diskSize != applier.size {
		if err := dst.Truncate(applier.size); err != nil {
			return err
		}
	}
	return nil
}

// extractFile resolves, hash-verifies, size-checks, and writes one regular
// file's contents to dst.
func (r *contentReader) extractFile(sl *containerSlice, e resolvedEntry, dst *os.File, onNamedStream func(name string)) error {
	fc := resolveFileContent(sl, e)
	hashes, err := loadBoundHashes(r.us, fc.srcNode, r.unitSeen)
	if err != nil {
		return err
	}
	return r.streamFileContent(fc, e, hashes, dst, onNamedStream)
}

// xattrNames streams a node's extended-attribute payload and returns the
// attribute names without buffering attribute values.
func (r *contentReader) xattrNames(node *itemNode) ([]string, error) {
	xattrAttr := findNonresAttr(node, nonresAttrXattr)
	if xattrAttr == nil {
		return nil, nil
	}
	var dec xattrDecoder
	for _, p := range xattrAttr.parts {
		if err := r.us.copyDataPart(&dec, int64(p.unitOffset), p.inUnitOffset, p.length, p.storedSpan); err != nil {
			return nil, err
		}
	}
	if err := dec.finalize(); err != nil {
		return nil, err
	}
	names := make([]string, len(dec.entries))
	for i, entry := range dec.entries {
		names[i] = entry.name
	}
	return names, nil
}

// verifyNode verifies all nonresident attributes and bound MD5 hashes on node
// at most once per verifier instance.
func (r *contentReader) verifyNode(node *itemNode) (int, error) {
	if r.verifiedNodes == nil {
		r.verifiedNodes = make(map[uint64]bool)
	}
	if r.verifiedNodes[node.id] {
		return 0, nil
	}
	r.verifiedNodes[node.id] = true
	hashes, err := loadBoundHashes(r.us, node, r.unitSeen)
	if err != nil {
		return 0, err
	}
	return r.verifyRemainingAttrs(node, hashes, resolvedFileContent{})
}

// verifyEntry verifies one resolved slice entry: regular file content (size,
// hard-link source, and bound hashes) plus any unverified nonresident
// attributes on e.node.
func (r *contentReader) verifyEntry(sl *containerSlice, e resolvedEntry) (int, error) {
	if r.verifiedNodes == nil {
		r.verifiedNodes = make(map[uint64]bool)
	}

	var (
		consumed   resolvedFileContent
		nodeHashes map[uint32][]partHashSpec
		haveHashes bool
	)
	if e.info.itemType == itemTypeRegular || e.info.itemType == itemTypeRegularAlt {
		fc := resolveFileContent(sl, e)
		hashes, err := loadBoundHashes(r.us, fc.srcNode, r.unitSeen)
		if err != nil {
			return 0, err
		}
		if err := r.streamFileContent(fc, e, hashes, nil, nil); err != nil {
			return 0, err
		}
		if fc.srcNode == e.node {
			consumed = fc
			nodeHashes = hashes
			haveHashes = true
		}
	}

	if r.verifiedNodes[e.node.id] {
		return 0, nil
	}
	r.verifiedNodes[e.node.id] = true
	if !haveHashes {
		var err error
		nodeHashes, err = loadBoundHashes(r.us, e.node, r.unitSeen)
		if err != nil {
			return 0, err
		}
	}
	return r.verifyRemainingAttrs(e.node, nodeHashes, consumed)
}

func (r *contentReader) verifyRemainingAttrs(node *itemNode, hashes map[uint32][]partHashSpec, consumed resolvedFileContent) (partsVerified int, err error) {
	var nonstopData, nonstopIndex *nonresAttr
	for i := range node.nonresAttrs {
		attr := &node.nonresAttrs[i]
		partsVerified += len(attr.parts)
		if consumed.consumes(attr) {
			continue
		}
		if attr.id == nonresAttrNonstopData {
			nonstopData = attr
			continue
		}
		if attr.id == nonresAttrNonstopIndex {
			nonstopIndex = attr
			continue
		}
		partHashes := hashes[attr.id]
		switch attr.id {
		case nonresAttrWinData:
			raw, err := readAndVerifyAttrBytes(r.us, node.id, attr, partHashes, r.unitSeen)
			if err != nil {
				return partsVerified, fmt.Errorf("item %d Windows stream attr: %w", node.id, err)
			}
			if _, err := parseNTFSStreams(raw); err != nil {
				return partsVerified, fmt.Errorf("item %d Windows stream attr: %w", node.id, err)
			}
		case nonresAttrTimes:
			raw, err := readAndVerifyAttrBytes(r.us, node.id, attr, partHashes, r.unitSeen)
			if err != nil {
				return partsVerified, fmt.Errorf("item %d times attr: %w", node.id, err)
			}
			if len(raw) != 16 {
				return partsVerified, fmt.Errorf("item %d times attr is %d bytes, want 16", node.id, len(raw))
			}
		case nonresAttrPOSIX:
			raw, err := readAndVerifyAttrBytes(r.us, node.id, attr, partHashes, r.unitSeen)
			if err != nil {
				return partsVerified, fmt.Errorf("item %d POSIX attr: %w", node.id, err)
			}
			if _, err := decodePOSIXAttr(raw); err != nil {
				return partsVerified, fmt.Errorf("item %d: %w", node.id, err)
			}
		case nonresAttrXattr:
			var dec xattrDecoder
			if _, err := streamAndVerifyAttr(r.us, node.id, attr, partHashes, &dec, r.unitSeen); err != nil {
				return partsVerified, fmt.Errorf("item %d xattr: %w", node.id, err)
			}
			if err := dec.finalize(); err != nil {
				return partsVerified, fmt.Errorf("item %d: %w", node.id, err)
			}
		case nonresAttrFlags:
			raw, err := readAndVerifyAttrBytes(r.us, node.id, attr, partHashes, r.unitSeen)
			if err != nil {
				return partsVerified, fmt.Errorf("item %d flags attr: %w", node.id, err)
			}
			if len(raw) != 4 {
				return partsVerified, fmt.Errorf("item %d flags attr is %d bytes, want 4", node.id, len(raw))
			}
		case nonresAttrACL:
			raw, err := readAndVerifyAttrBytes(r.us, node.id, attr, partHashes, r.unitSeen)
			if err != nil {
				return partsVerified, fmt.Errorf("item %d ACL attr: %w", node.id, err)
			}
			if len(raw) < 8 || uint64(8)+uint64(binary.LittleEndian.Uint32(raw[4:8])) != uint64(len(raw)) {
				return partsVerified, fmt.Errorf("item %d malformed text ACL attr (%d bytes)", node.id, len(raw))
			}
		default:
			if _, err := streamAndVerifyAttr(r.us, node.id, attr, partHashes, io.Discard, r.unitSeen); err != nil {
				return partsVerified, err
			}
		}
	}
	if nonstopData != nil || nonstopIndex != nil {
		if nonstopData == nil || nonstopIndex == nil {
			return partsVerified, fmt.Errorf("item %d: incomplete continuous update attributes (have 0x70=%t, 0x71=%t)", node.id, nonstopData != nil, nonstopIndex != nil)
		}
		if err := r.replayNonstopAttrs(node.id, nonstopData, nonstopIndex, hashes, &nonstopApplier{}); err != nil {
			return partsVerified, fmt.Errorf("item %d: %w", node.id, err)
		}
	}
	return partsVerified, nil
}
