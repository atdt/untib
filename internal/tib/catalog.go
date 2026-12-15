package tib

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

const maxLinkChainDepth = 4096

// itemNode holds the post-construction item data retained by resolved slice
// entries, slice roots, and hard-link sources.
type itemNode struct {
	id          uint64
	nonresAttrs []nonresAttr
	hashRef     itemHashRef
}

// buildNode holds transient item state used while merging metadata sessions
// and resolving snapshots. It is discarded once buildContainerCatalog returns.
type buildNode struct {
	item       *itemNode
	unchanged  bool
	resAttrs   map[uint32]residentAttr
	childOrder []uint64
	childSet   map[uint64]struct{}
}

type resolvedEntry struct {
	node       *itemNode
	info       itemInfoAttr
	components []string
	path       string
	hardLinkID uint64
	hasHardID  bool
	isWindows  bool
}

type containerSlice struct {
	number      int
	id          uint64
	kind        string // "full" or "incremental"
	uuid        []byte
	timestamp   time.Time
	xml         string
	diskParams  *DiskParameters
	rootNode    *itemNode
	entries     []resolvedEntry
	fileCount   int
	dirCount    int
	totalSize   int64
	hardSources map[uint64]*itemNode
}

type containerCatalog struct {
	unitIndex      map[uint64]dataUnitIndexEntry
	hasInvalidated bool
	incomplete     bool
	slices         []*containerSlice
}

type catalogBuilder struct {
	nodes        map[uint64]*buildNode
	priorLink    map[uint64]uint64
	invalidated  map[uint64]bool
	partLimits   map[itemAttrKey]uint32
	resolvedKids map[uint64][]uint64
}

func (b *catalogBuilder) getOrCreate(id uint64) *buildNode {
	n, ok := b.nodes[id]
	if !ok {
		n = &buildNode{
			item:      &itemNode{id: id},
			unchanged: true,
			resAttrs:  make(map[uint32]residentAttr),
			childSet:  make(map[uint64]struct{}),
		}
		b.nodes[id] = n
	}
	return n
}

func (b *catalogBuilder) addChild(parent *buildNode, childID uint64) {
	if _, exists := parent.childSet[childID]; !exists {
		parent.childSet[childID] = struct{}{}
		parent.childOrder = append(parent.childOrder, childID)
	}
}

func (b *catalogBuilder) mergeNode(sn *subtreeNode) {
	n := b.getOrCreate(sn.id)
	if !sn.unchanged {
		n.unchanged = false
		for _, ra := range sn.res {
			n.resAttrs[ra.id] = ra
		}
		if len(sn.nonres) > 0 || len(n.item.nonresAttrs) == 0 {
			n.item.nonresAttrs = sn.nonres
		}
		if sn.hashRef.valid {
			n.item.hashRef = sn.hashRef
		}
	}
	for _, ch := range sn.children {
		b.addChild(n, ch.id)
		b.mergeNode(ch)
	}
}

func buildContainerCatalog(scan metadataScan) (*containerCatalog, error) {
	sessions, incomplete, err := parseMetadataSessions(scan)
	if err != nil {
		return nil, err
	}

	b := &catalogBuilder{
		nodes:        make(map[uint64]*buildNode),
		priorLink:    make(map[uint64]uint64),
		invalidated:  make(map[uint64]bool),
		partLimits:   make(map[itemAttrKey]uint32),
		resolvedKids: make(map[uint64][]uint64),
	}
	cat := &containerCatalog{
		unitIndex:  make(map[uint64]dataUnitIndexEntry),
		incomplete: incomplete,
	}

	for _, sess := range sessions {
		for _, e := range sess.unitIndex {
			cat.unitIndex[e.offset] = e
		}
		for _, inv := range sess.invalidated {
			b.invalidated[inv] = true
		}
		for k, lim := range sess.partLimits {
			if prev, ok := b.partLimits[k]; !ok || lim < prev {
				b.partLimits[k] = lim
			}
		}
		for _, lr := range sess.links {
			if lr.linkType != linkTypePriorVersion {
				continue
			}
			for _, pair := range lr.forward {
				b.priorLink[pair[0]] = pair[1]
			}
		}
		for _, st := range sess.subtrees {
			var parent *buildNode
			for _, pn := range st.path {
				if parent != nil {
					b.addChild(parent, pn.id)
				}
				b.mergeNode(pn)
				parent = b.getOrCreate(pn.id)
			}
			root := b.getOrCreate(st.rootID)
			for _, ch := range st.children {
				b.addChild(root, ch.id)
				b.mergeNode(ch)
			}
		}
	}
	cat.hasInvalidated = len(b.invalidated) > 0

	// Verify every non-invalidated prior-version link points to an existing node.
	for from, to := range b.priorLink {
		if b.invalidated[from] {
			continue
		}
		if _, ok := b.nodes[from]; !ok {
			return nil, fmt.Errorf("prior-version link source item %d does not exist", from)
		}
		if _, ok := b.nodes[to]; !ok {
			return nil, fmt.Errorf("prior-version link from item %d references missing item %d", from, to)
		}
	}

	// Apply tag 0x4a part limits across all items before resolving slices.
	for k, lim := range b.partLimits {
		n, ok := b.nodes[k.itemID]
		if !ok || int(k.attrIdx) >= len(n.item.nonresAttrs) {
			continue
		}
		attr := &n.item.nonresAttrs[k.attrIdx]
		if int(lim) < len(attr.parts) {
			attr.parts = attr.parts[:lim]
		}
	}

	root, ok := b.nodes[0]
	if !ok {
		return cat, nil
	}

	for _, sliceID := range root.childOrder {
		if b.invalidated[sliceID] {
			continue
		}
		sNode, ok := b.nodes[sliceID]
		if !ok {
			continue
		}
		if state, hasState := itemBackupState(sNode); hasState && state == backupStateDeleted {
			continue
		}
		sl, err := b.buildSlice(len(cat.slices)+1, sNode)
		if err != nil {
			return nil, fmt.Errorf("slice %d (item %d): %w", len(cat.slices)+1, sliceID, err)
		}
		cat.slices = append(cat.slices, sl)
	}
	return cat, nil
}

func (b *catalogBuilder) resolveAttr(node *buildNode, attrID uint32) (residentAttr, bool) {
	cur := node
	inheritModified := attrID == resAttrItemInfo || attrID == resAttrSource
	for range maxLinkChainDepth {
		if ra, ok := cur.resAttrs[attrID]; ok {
			return ra, true
		}
		if !cur.unchanged && !inheritModified {
			return residentAttr{}, false
		}
		priorID, ok := b.priorLink[cur.item.id]
		if !ok {
			return residentAttr{}, false
		}
		prior, ok := b.nodes[priorID]
		if !ok {
			return residentAttr{}, false
		}
		cur = prior
	}
	return residentAttr{}, false
}

func (b *catalogBuilder) effectiveNode(node *buildNode) *buildNode {
	cur := node
	for range maxLinkChainDepth {
		if !cur.unchanged {
			return cur
		}
		priorID, ok := b.priorLink[cur.item.id]
		if !ok {
			return cur
		}
		prior, ok := b.nodes[priorID]
		if !ok {
			return cur
		}
		cur = prior
	}
	return cur
}

func (b *catalogBuilder) resolveChildren(nodeID uint64) ([]uint64, error) {
	if cached, ok := b.resolvedKids[nodeID]; ok {
		return cached, nil
	}
	if _, ok := b.nodes[nodeID]; !ok {
		return nil, nil
	}

	// Fast path: no prior link, or prior version is already memoized.
	if priorID, hasPrior := b.priorLink[nodeID]; !hasPrior {
		kids, err := b.applyChildDelta(nodeID, nil)
		if err != nil {
			return nil, err
		}
		b.resolvedKids[nodeID] = kids
		return kids, nil
	} else if base, cached := b.resolvedKids[priorID]; cached {
		kids, err := b.applyChildDelta(nodeID, base)
		if err != nil {
			return nil, err
		}
		b.resolvedKids[nodeID] = kids
		return kids, nil
	}

	// Walk the uncached prior-version chain iteratively, checking for cycles,
	// then replay forward from the oldest uncached ancestor.
	var chain []uint64
	seen := make(map[uint64]bool)
	cur := nodeID
	for {
		if _, ok := b.resolvedKids[cur]; ok {
			break
		}
		if seen[cur] {
			return nil, fmt.Errorf("cycle in item link chain at item %d", cur)
		}
		seen[cur] = true
		chain = append(chain, cur)
		priorID, hasPrior := b.priorLink[cur]
		if !hasPrior {
			break
		}
		if _, exists := b.nodes[priorID]; !exists {
			return nil, fmt.Errorf("item %d links to missing prior version %d", cur, priorID)
		}
		cur = priorID
	}

	for i := len(chain) - 1; i >= 0; i-- {
		id := chain[i]
		var base []uint64
		if priorID, hasPrior := b.priorLink[id]; hasPrior {
			base = b.resolvedKids[priorID]
		}
		kids, err := b.applyChildDelta(id, base)
		if err != nil {
			return nil, err
		}
		b.resolvedKids[id] = kids
	}
	return b.resolvedKids[nodeID], nil
}

func (b *catalogBuilder) applyChildDelta(nodeID uint64, base []uint64) ([]uint64, error) {
	node, ok := b.nodes[nodeID]
	if !ok {
		return nil, nil
	}
	if len(node.childOrder) == 0 {
		return base, nil
	}

	// Clone base before mutating so cached prior versions remain intact.
	result := make([]uint64, len(base), len(base)+len(node.childOrder))
	copy(result, base)

	indexByID := make(map[uint64]int, len(result)+len(node.childOrder))
	for i, id := range result {
		indexByID[id] = i
	}
	var removed map[int]bool

	for _, childID := range node.childOrder {
		if b.invalidated[childID] {
			continue
		}
		chNode, ok := b.nodes[childID]
		if !ok {
			return nil, fmt.Errorf("parent %d references missing child item %d", nodeID, childID)
		}
		priorChildID, hasPriorChild := b.priorLink[childID]
		state, hasState := itemBackupState(chNode)
		if hasState && state == backupStateDeleted {
			if !hasPriorChild {
				return nil, fmt.Errorf("deleted item %d has no prior-version link", childID)
			}
			if pos, ok := indexByID[priorChildID]; ok {
				if removed == nil {
					removed = make(map[int]bool)
				}
				removed[pos] = true
			} else if priorNode, exists := b.nodes[priorChildID]; !exists {
				return nil, fmt.Errorf("deleted item %d references missing prior item %d", childID, priorChildID)
			} else if pState, pHas := itemBackupState(priorNode); !pHas || pState != backupStateDeleted {
				return nil, fmt.Errorf("deleted item %d references prior item %d not present in parent %d", childID, priorChildID, nodeID)
			}
			continue
		}
		if hasPriorChild {
			if pos, ok := indexByID[priorChildID]; ok {
				result[pos] = childID
				delete(indexByID, priorChildID)
				indexByID[childID] = pos
				continue
			}
		}
		if _, exists := indexByID[childID]; !exists {
			indexByID[childID] = len(result)
			result = append(result, childID)
		}
	}

	if len(removed) > 0 {
		compacted := make([]uint64, 0, len(result)-len(removed))
		for i, id := range result {
			if !removed[i] {
				compacted = append(compacted, id)
			}
		}
		result = compacted
	}
	return result, nil
}

func (b *catalogBuilder) buildSlice(number int, sNode *buildNode) (*containerSlice, error) {
	sl := &containerSlice{
		number:      number,
		id:          sNode.item.id,
		kind:        "full",
		rootNode:    sNode.item,
		hardSources: make(map[uint64]*itemNode),
	}
	cur, hasPrior := b.priorLink[sNode.item.id]
	for steps := 0; hasPrior && steps < maxLinkChainDepth; steps++ {
		if cur == sNode.item.id {
			break
		}
		pNode, exists := b.nodes[cur]
		if !exists {
			break
		}
		if !b.invalidated[cur] {
			if state, hasState := itemBackupState(pNode); !hasState || state != backupStateDeleted {
				sl.kind = "incremental"
				break
			}
		}
		cur, hasPrior = b.priorLink[cur]
	}

	if ra, ok := sNode.resAttrs[resAttrBackupTime]; ok && len(ra.value) == 8 {
		sl.timestamp = unixMilliUTC(binary.LittleEndian.Uint64(ra.value))
	}
	if ra, ok := sNode.resAttrs[resAttrSliceInfo]; ok {
		si, err := decodeResidentSliceInfo(ra)
		if err != nil {
			return nil, err
		}
		sl.uuid = si.uuid
		if sl.timestamp.IsZero() {
			sl.timestamp = si.finishTime
		}
	}
	if ra, ok := sNode.resAttrs[resAttrSliceXML]; ok && len(ra.value) > 0 {
		xmlText := decodeUTF16LE(ra.value)
		sl.xml = strings.TrimPrefix(xmlText, "\ufeff")
	}
	if ra, ok := sNode.resAttrs[resAttrDiskParams]; ok && len(ra.value) > 0 {
		dp, err := parseDiskParameters(ra.value)
		if err != nil {
			return nil, err
		}
		if len(sl.uuid) == 16 && len(dp.SliceUUID) == 16 && !bytes.Equal(sl.uuid, dp.SliceUUID) {
			return nil, fmt.Errorf("disk parameters UUID %x disagrees with slice UUID %x", dp.SliceUUID, sl.uuid)
		}
		sl.diskParams = &dp
	}

	topChildren, err := b.resolveChildren(sNode.item.id)
	if err != nil {
		return nil, err
	}

	var walk func(nodeID uint64, prefix []string, isWindows bool, depth int) error
	walk = func(nodeID uint64, prefix []string, isWindows bool, depth int) error {
		if depth > maxCatalogDepth {
			return fmt.Errorf("resolved tree depth exceeds %d", maxCatalogDepth)
		}
		node, ok := b.nodes[nodeID]
		if !ok {
			return nil
		}
		eff := b.effectiveNode(node)
		raInfo, hasInfo := b.resolveAttr(eff, resAttrItemInfo)
		if !hasInfo {
			return nil
		}
		info, err := decodeResidentItemInfo(raInfo)
		if err != nil {
			return fmt.Errorf("item %d: %w", nodeID, err)
		}
		if info.size > math.MaxInt64 {
			return fmt.Errorf("item %d: size %d overflows int64", nodeID, info.size)
		}

		// Source root items define the root of a backed-up volume or path;
		// descend into their children without emitting the source container itself.
		if info.itemType == itemTypeSourceRoot || hasSourceAttr(eff) {
			childPrefix := prefix
			childWin := isWindows
			if raSrc, ok := b.resolveAttr(eff, resAttrSource); ok {
				src, err := decodeResidentSource(raSrc)
				if err != nil {
					return fmt.Errorf("item %d: %w", nodeID, err)
				}
				if src.separator == '\\' {
					childWin = true
				}
				if src.sourceType == sourceTypeFiles && isDrive(src.path) {
					childPrefix = append(slices.Clone(prefix), src.path)
				}
			}
			kids, err := b.resolveChildren(nodeID)
			if err != nil {
				return err
			}
			for _, kid := range kids {
				if err := walk(kid, childPrefix, childWin, depth+1); err != nil {
					return err
				}
			}
			return nil
		}

		comp := info.name
		if len(prefix) == 0 && (comp == "/" || comp == `\`) {
			kids, err := b.resolveChildren(nodeID)
			if err != nil {
				return err
			}
			for _, kid := range kids {
				if err := walk(kid, prefix, isWindows || comp == `\`, depth+1); err != nil {
					return err
				}
			}
			return nil
		}

		components := make([]string, len(prefix)+1)
		copy(components, prefix)
		components[len(prefix)] = comp
		disp := displayPath(components)

		var hardID uint64
		var hasHard bool
		if raHard, ok := b.resolveAttr(eff, resAttrHardLink); ok && len(raHard.value) == 8 {
			hardID = binary.LittleEndian.Uint64(raHard.value)
			hasHard = true
			if lookupFileContentAttrs(eff.item).hasAny() {
				sl.hardSources[hardID] = eff.item
			}
		}

		entry := resolvedEntry{
			node:       eff.item,
			info:       info,
			components: components,
			path:       disp,
			hardLinkID: hardID,
			hasHardID:  hasHard,
			isWindows:  isWindows,
		}
		sl.entries = append(sl.entries, entry)
		if info.itemType == itemTypeDir {
			sl.dirCount++
		} else {
			sl.fileCount++
			if info.itemType == itemTypeRegular || info.itemType == itemTypeRegularAlt {
				if next, ok := checkedAddInt64(uint64(sl.totalSize), info.size); ok {
					sl.totalSize = next
				}
			}
		}

		if info.itemType == itemTypeDir {
			kids, err := b.resolveChildren(nodeID)
			if err != nil {
				return err
			}
			for _, kid := range kids {
				if err := walk(kid, components, isWindows, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}

	for _, topID := range topChildren {
		if err := walk(topID, nil, false, 0); err != nil {
			return nil, err
		}
	}
	return sl, nil
}
