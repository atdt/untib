package tib

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"hash/crc64"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	tibxPageSize    = 4096
	tibxPageHdrSize = 8
	tibxPagePayload = tibxPageSize - tibxPageHdrSize // 4088

	tibxPageMagic byte = 0x41 // 'A'

	tibxPageARCH byte = 0x01
	tibxPageARCI byte = 0x02
	tibxPageLEAF byte = 0x03
	tibxPageLDIR byte = 0x04
	tibxPageSeg  byte = 0xff

	tibxArchFixedSize = 0x400

	tibxScanBufPages = 64 // 256 KiB read chunks when scanning backward for ARCI
)

var (
	crc32cTable     = crc32.MakeTable(crc32.Castagnoli)
	crc64JonesTable = crc64.MakeTable(0x95ac9329ac4bc9b5)
)

// tibxCRC32C computes CRC-32C over a 4096-byte page with bytes 4..7 zeroed.
func tibxCRC32C(page []byte) uint32 {
	var zero [4]byte
	c := crc32.Update(0, crc32cTable, page[:4])
	c = crc32.Update(c, crc32cTable, zero[:])
	return crc32.Update(c, crc32cTable, page[8:])
}

// tibxCRC64Jones computes CRC-64/Jones (init 0, no final XOR) over the first
// 512 bytes of a raw ARCI page with the CRC-32C (4..7) and CRC-64 (0x48..0x4f)
// fields zeroed.
func tibxCRC64Jones(page []byte) uint64 {
	var buf [512]byte
	copy(buf[:], page[:512])
	clear(buf[4:8])
	clear(buf[0x48:0x50])
	return ^crc64.Update(^uint64(0), crc64JonesTable, buf[:])
}

func validTibxPage(page []byte) bool {
	if len(page) != tibxPageSize {
		return false
	}
	if page[0] != tibxPageMagic || page[2] != 0 || page[3] != 0 {
		return false
	}
	want := binary.BigEndian.Uint32(page[4:8])
	return tibxCRC32C(page) == want
}

func isTibxVolume(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var page [tibxPageSize]byte
	if _, err := io.ReadFull(f, page[:]); err != nil {
		return false
	}
	return validTibxPage(page[:])
}

type tibxVolFile struct {
	index      uint32
	path       string
	size       int64
	tailHeader *rawTibxArch
	hasAnyARCI bool
}

func (v tibxVolFile) isTailOf(h *tibxHeader, lastIndex uint32) bool {
	return v.index > lastIndex && v.tailHeader != nil &&
		v.tailHeader.ArchiveUUID == h.ArchiveUUID && h.ArchiveUUID != [16]byte{} &&
		v.tailHeader.CommittedLen > h.CommittedLen
}

func tibxVolumeFilename(baseStem, ext string, index uint32) string {
	if baseStem == "" {
		return fmt.Sprintf("volume %d", index)
	}
	if index == 0 {
		return baseStem + ext
	}
	return fmt.Sprintf("%s-%04d%s", baseStem, index, ext)
}

type tibxVolTableEntry struct {
	Index       uint32
	StartOffset uint64
}

type tibxARCI struct {
	Magic        [4]byte
	_            [8]byte
	HeaderAlloc  uint32
	HeaderOffset uint64
	_            [40]byte
	CRC64        uint64
	VolRelOffset uint64
	VolEntries   [4]tibxVolTableEntry
	ArchiveUUID  [16]byte
}

type rawTibxArch struct {
	Magic            [4]byte
	LogicalSize      uint32
	Version          uint16
	CompressionLevel uint8
	EncryptionAlg    uint8
	_                byte
	SegmentHashAlg   uint8
	_                [18]byte
	ArchiveUUID      [16]byte
	CommittedLen     uint64
	_                [164]byte
	InProgressSlice  uint32
}

type tibxHeader struct {
	rawTibxArch
	items map[int][]byte
}

func splitTibxStem(stem string) (prefix string, idx uint32, ok bool) {
	i := strings.LastIndexByte(stem, '-')
	if i <= 0 || len(stem)-i-1 < 4 {
		return "", 0, false
	}
	n, err := strconv.ParseUint(stem[i+1:], 10, 32)
	if err != nil || n == 0 {
		return "", 0, false
	}
	return stem[:i], uint32(n), true
}

// Use the directory's spelling on case-insensitive filesystems.
func tibxVolumeName(path string, info os.FileInfo, entries []os.DirEntry) string {
	base := filepath.Base(path)
	if slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.Name() == base }) {
		return base
	}
	for _, e := range entries {
		if !strings.EqualFold(e.Name(), base) {
			continue
		}
		fi, err := os.Stat(filepath.Join(filepath.Dir(path), e.Name()))
		if err == nil && os.SameFile(fi, info) {
			return e.Name()
		}
	}
	return base
}

func discoverTibxVolumeSet(entries []os.DirEntry, baseStem, ext string, exact tibxVolFile) []tibxVolFile {
	dir := filepath.Dir(exact.path)
	seen := map[uint32]tibxVolFile{exact.index: exact}
	baseName := baseStem + ext
	for _, de := range entries {
		name := de.Name()
		var idx uint32
		if name != baseName {
			stem, ok := strings.CutSuffix(name, ext)
			if !ok {
				continue
			}
			pfx, n, ok := splitTibxStem(stem)
			if !ok || pfx != baseStem {
				continue
			}
			idx = n
		}
		if _, exists := seen[idx]; exists {
			continue
		}
		full := filepath.Join(dir, name)
		fi, statErr := os.Stat(full)
		if statErr != nil || fi.IsDir() {
			continue
		}
		seen[idx] = tibxVolFile{index: idx, path: full, size: fi.Size()}
	}

	return slices.SortedFunc(maps.Values(seen), func(a, b tibxVolFile) int {
		return cmp.Compare(a.index, b.index)
	})
}

func parseTibxARCI(page []byte, fileOff uint64, checkVolIdx bool, wantVolIdx uint32, wantUUID *[16]byte) (tibxARCI, bool) {
	if page[1] != tibxPageARCI || !validTibxPage(page) {
		return tibxARCI{}, false
	}
	var rec tibxARCI
	if _, err := binary.Decode(page[tibxPageHdrSize:], binary.BigEndian, &rec); err != nil {
		return tibxARCI{}, false
	}
	if string(rec.Magic[:]) != "ARCI" || tibxCRC64Jones(page) != rec.CRC64 || rec.VolRelOffset != fileOff {
		return tibxARCI{}, false
	}
	if checkVolIdx && rec.VolEntries[0].Index != wantVolIdx {
		return tibxARCI{}, false
	}
	if wantUUID != nil && rec.ArchiveUUID != *wantUUID {
		return tibxARCI{}, false
	}
	return rec, true
}

func (v *tibxVolFile) scanForARCI(checkVolIdx bool, wantUUID *[16]byte) (tibxARCI, bool, error) {
	alignedSize := v.size &^ (tibxPageSize - 1)
	if alignedSize < tibxPageSize {
		return tibxARCI{}, false, nil
	}
	f, err := os.Open(v.path)
	if err != nil {
		return tibxARCI{}, false, err
	}
	defer f.Close()

	chunkBytes := int64(tibxScanBufPages * tibxPageSize)
	buf := make([]byte, min(chunkBytes, alignedSize))

	for end := alignedSize; end > 0; {
		start := max(int64(0), end-int64(len(buf)))
		n := int(end - start)
		if err := readFullAt(f, buf[:n], start); err != nil {
			return tibxARCI{}, false, err
		}
		for off := n - tibxPageSize; off >= 0; off -= tibxPageSize {
			page := buf[off : off+tibxPageSize]
			switch page[1] {
			case tibxPageARCI:
				fileOff := uint64(start) + uint64(off)
				if rec, ok := parseTibxARCI(page, fileOff, checkVolIdx, v.index, wantUUID); ok {
					return rec, true, nil
				}
				if (checkVolIdx || wantUUID != nil) && !v.hasAnyARCI {
					if _, ok := parseTibxARCI(page, fileOff, false, 0, nil); ok {
						v.hasAnyARCI = true
					}
				}
			case tibxPageARCH:
				// A split volume can end before its first commit record.
				if v.tailHeader != nil || !validTibxPage(page) {
					continue
				}
				var h rawTibxArch
				if _, err := binary.Decode(page[tibxPageHdrSize:], binary.BigEndian, &h); err == nil && string(h.Magic[:]) == "ARCH" {
					v.tailHeader = &h
				}
			}
		}
		end = start
	}
	return tibxARCI{}, false, nil
}

// readTibxPages reads and checks consecutive pages and returns their joined
// payloads. The result reuses buf's memory when buf is large enough.
func readTibxPages(r io.ReaderAt, globalOffset uint64, pageCount int, wantType byte, buf []byte) ([]byte, error) {
	if pageCount <= 0 {
		return nil, fmt.Errorf("invalid page count %d", pageCount)
	}
	if globalOffset%tibxPageSize != 0 {
		return nil, fmt.Errorf("unaligned page offset 0x%x", globalOffset)
	}
	totalRaw, ok := checkedMulInt64(uint64(pageCount), tibxPageSize)
	if !ok || totalRaw > defaultMaxRecordSize+int64(pageCount)*tibxPageHdrSize {
		return nil, fmt.Errorf("page span (%d pages at 0x%x) exceeds limit", pageCount, globalOffset)
	}
	if globalOffset > math.MaxInt64 {
		return nil, fmt.Errorf("page offset 0x%x overflows int64", globalOffset)
	}
	raw := slices.Grow(buf[:0], int(totalRaw))[:totalRaw]
	if err := readFullAt(r, raw, int64(globalOffset)); err != nil {
		return nil, fmt.Errorf("reading %d pages at 0x%x: %w", pageCount, globalOffset, err)
	}
	out := raw[:0]
	for i := range pageCount {
		page := raw[i*tibxPageSize : (i+1)*tibxPageSize]
		if !validTibxPage(page) {
			return nil, fmt.Errorf("invalid page header or CRC-32C at 0x%x", globalOffset+uint64(i)*tibxPageSize)
		}
		if page[1] != wantType {
			return nil, fmt.Errorf("page at 0x%x has type 0x%02x, want 0x%02x", globalOffset+uint64(i)*tibxPageSize, page[1], wantType)
		}
		out = append(out, page[tibxPageHdrSize:]...)
	}
	return out, nil
}

func parseTibxHeader(data []byte) (*tibxHeader, error) {
	if len(data) < tibxArchFixedSize {
		return nil, fmt.Errorf("ARCH header is truncated (%d bytes)", len(data))
	}
	h := &tibxHeader{items: make(map[int][]byte)}
	if _, err := binary.Decode(data, binary.BigEndian, &h.rawTibxArch); err != nil {
		return nil, err
	}
	if string(h.Magic[:]) != "ARCH" {
		return nil, fmt.Errorf("invalid ARCH magic %q", h.Magic)
	}
	if h.LogicalSize < tibxArchFixedSize || uint64(h.LogicalSize) > uint64(len(data)) {
		return nil, fmt.Errorf("invalid ARCH logical size %d (available %d)", h.LogicalSize, len(data))
	}
	data = data[:h.LogicalSize]

	var rawItems [][]byte
	pos := tibxArchFixedSize
	for pos < len(data) {
		if len(data)-pos < 4 {
			return nil, fmt.Errorf("truncated ARCH item length at 0x%x", pos)
		}
		itemLen := binary.BigEndian.Uint32(data[pos : pos+4])
		pos += 4
		if uint64(itemLen) > uint64(len(data)-pos) {
			return nil, fmt.Errorf("ARCH item %d length %d exceeds header size", len(rawItems), itemLen)
		}
		rawItems = append(rawItems, data[pos:pos+int(itemLen)])
		pos += int(itemLen)
		if pad := (4 - int(itemLen%4)) % 4; pad > 0 && pos < len(data) {
			if pos+pad > len(data) {
				return nil, fmt.Errorf("truncated ARCH item padding at 0x%x", pos)
			}
			pos += pad
		}
	}

	var indexMap []int
	switch {
	case h.Version < 7:
		indexMap = []int{0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 17, 18}
	case h.Version == 7:
		indexMap = []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 17, 18}
	default:
		indexMap = []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18}
	}
	if len(rawItems) < len(indexMap) {
		return nil, fmt.Errorf("ARCH v%d has %d items, expected at least %d", h.Version, len(rawItems), len(indexMap))
	}
	for i, idx := range indexMap {
		h.items[idx] = rawItems[i]
	}
	return h, nil
}

func parseTibxVolumeTable(data []byte) ([]tibxVolTableEntry, error) {
	if len(data) == 0 || len(data)%12 != 0 {
		return nil, fmt.Errorf("invalid volume table length %d", len(data))
	}
	entries := make([]tibxVolTableEntry, len(data)/12)
	if _, err := binary.Decode(data, binary.BigEndian, entries); err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.StartOffset%tibxPageSize != 0 {
			return nil, fmt.Errorf("volume %d start offset 0x%x is not page-aligned", e.Index, e.StartOffset)
		}
	}
	slices.SortFunc(entries, func(a, b tibxVolTableEntry) int {
		return cmp.Or(cmp.Compare(a.StartOffset, b.StartOffset), cmp.Compare(a.Index, b.Index))
	})
	return entries, nil
}

func buildTibxRanges(table []tibxVolTableEntry, byIndex map[uint32]tibxVolFile, baseStem, ext string) (*fileRanges, []tibxVolFile, error) {
	var missing []string
	for _, e := range table {
		if _, ok := byIndex[e.Index]; !ok {
			missing = append(missing, tibxVolumeFilename(baseStem, ext, e.Index))
		}
	}
	if len(missing) > 0 {
		if len(missing) == 1 {
			return nil, nil, fmt.Errorf("this looks like part of a split archive, but %s is missing", missing[0])
		}
		return nil, nil, fmt.Errorf("this looks like part of a split archive, but these volumes are missing: %s", strings.Join(missing, ", "))
	}

	ranges := newFileRanges()
	used := make([]tibxVolFile, 0, len(table))
	for i, e := range table {
		vf := byIndex[e.Index]
		if e.StartOffset > math.MaxInt64 {
			ranges.Close()
			return nil, nil, fmt.Errorf("volume %d start offset 0x%x overflows int64", e.Index, e.StartOffset)
		}
		length := vf.size &^ (tibxPageSize - 1)
		if i+1 < len(table) {
			span := table[i+1].StartOffset - e.StartOffset
			if uint64(length) > span {
				length = int64(span)
			}
		}
		ranges.appendAt(int64(e.StartOffset), vf.path, 0, length)
		used = append(used, vf)
	}
	return ranges, used, nil
}

// collectTibxTailVolumes finds uncommitted continuation volumes after the last
// committed volume in volTable and computes the total trailing byte count.
func collectTibxTailVolumes(hdr *tibxHeader, last tibxVolTableEntry, byIndex map[uint32]tibxVolFile) ([]tibxVolFile, int64, error) {
	var trailing int64
	if hdr.CommittedLen > 0 {
		if end, ok := checkedAddInt64(last.StartOffset, uint64(byIndex[last.Index].size)); ok && uint64(end) > hdr.CommittedLen {
			trailing = end - int64(hdr.CommittedLen)
		}
	}

	seen := make(map[uint32]tibxVolFile)
	for _, v := range byIndex {
		if v.isTailOf(hdr, last.Index) {
			seen[v.index] = v
		}
	}
	if trailing > 0 || hdr.InProgressSlice != 0 {
		for idx := last.Index + 1; ; idx++ {
			v, ok := byIndex[idx]
			if !ok {
				break
			}
			if _, already := seen[idx]; already {
				continue
			}
			if !v.hasAnyARCI && v.tailHeader == nil && v.size >= tibxPageSize && isTibxVolume(v.path) {
				seen[idx] = v
				continue
			}
			break
		}
	}

	tailVols := slices.SortedFunc(maps.Values(seen), func(a, b tibxVolFile) int {
		return cmp.Compare(a.index, b.index)
	})
	for _, v := range tailVols {
		total, ok := checkedAddInt64(uint64(trailing), uint64(v.size))
		if !ok {
			return nil, 0, errors.New("uncommitted byte count overflows int64")
		}
		trailing = total
	}
	return tailVols, trailing, nil
}

// tibxStore owns the opened volume files, parsed ARCH header, LSM tree
// superblocks, encryption keys, and decoded caches for a .tibx archive.
type tibxStore struct {
	ranges         *fileRanges
	volumes        []tibxVolFile
	tailVolumes    []tibxVolFile
	nextVolumeName string
	header         *tibxHeader
	scheme         string
	trailingBytes  int64

	itemTree    *tibxTree
	extentTree  *tibxTree
	segmentTree *tibxTree
	sliceTree   *tibxTree
	keyTree     *tibxTree

	nodeCache *fifoCache[uint64, *tibxNode]
	segCache  *fifoCache[uint64, []byte]

	keyMu sync.RWMutex
	keys  map[uint32][]byte
}

func loadTibxHeader(path string) (*tibxHeader, []tibxVolTableEntry, map[uint32]tibxVolFile, string, string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, nil, "", "", err
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return nil, nil, nil, "", "", err
	}
	base := tibxVolumeName(path, info, entries)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)

	// Inspect the requested file's own commit record (if any) to determine its
	// volume index and archive UUID before grouping sibling volumes.
	exact := tibxVolFile{path: path, size: info.Size()}
	ownARCI, hasOwnARCI, err := exact.scanForARCI(false, nil)
	if err != nil {
		return nil, nil, nil, "", "", err
	}

	type volCandidate struct {
		baseStem  string
		nameStem  string // empty when filename suffix does not match the volume index
		exactIdx  uint32
		wantUUID  *[16]byte
	}
	var candidates []volCandidate
	if hasOwnARCI {
		uid := ownARCI.ArchiveUUID
		ownVolIdx := ownARCI.VolEntries[0].Index
		if ownVolIdx == 0 {
			candidates = append(candidates, volCandidate{baseStem: stem, nameStem: stem, exactIdx: 0, wantUUID: &uid})
		} else if pfx, idx, ok := splitTibxStem(stem); ok && idx == ownVolIdx {
			candidates = append(candidates, volCandidate{baseStem: pfx, nameStem: pfx, exactIdx: idx, wantUUID: &uid})
		} else {
			// Volume index in ARCI does not match the filename suffix; open the file alone.
			candidates = append(candidates, volCandidate{baseStem: stem, exactIdx: ownVolIdx, wantUUID: &uid})
		}
	} else {
		// Requested volume holds no commit record of its own (e.g. an intermediate
		// data-only split volume). Try it as volume 0, then as a split volume.
		candidates = append(candidates, volCandidate{baseStem: stem, nameStem: stem, exactIdx: 0})
		if pfx, idx, ok := splitTibxStem(stem); ok {
			candidates = append(candidates, volCandidate{baseStem: pfx, nameStem: pfx, exactIdx: idx})
		}
	}

	for _, cand := range candidates {
		exact.index = cand.exactIdx
		vols := discoverTibxVolumeSet(entries, cand.baseStem, ext, exact)
		var arci tibxARCI
		foundARCI := false
		for i := len(vols) - 1; i >= 0; i-- {
			rec, ok := ownARCI, hasOwnARCI
			if vols[i].index != exact.index {
				rec, ok, err = vols[i].scanForARCI(true, cand.wantUUID)
				if err != nil {
					return nil, nil, nil, "", "", err
				}
			}
			if ok {
				arci = rec
				foundARCI = true
				break
			}
		}
		if !foundARCI {
			continue
		}

		idxMap := make(map[uint32]tibxVolFile, len(vols))
		for _, v := range vols {
			idxMap[v.index] = v
		}

		// Build a temporary volume map from ARCI's inline volume table entries to read ARCH.
		var tempTable []tibxVolTableEntry
		seenIdx := make(map[uint32]bool)
		for i, e := range arci.VolEntries {
			if seenIdx[e.Index] {
				continue
			}
			if i > 0 {
				if _, ok := idxMap[e.Index]; !ok {
					continue
				}
			}
			seenIdx[e.Index] = true
			tempTable = append(tempTable, e)
		}
		slices.SortFunc(tempTable, func(a, b tibxVolTableEntry) int {
			return cmp.Or(cmp.Compare(a.StartOffset, b.StartOffset), cmp.Compare(a.Index, b.Index))
		})
		tempRanges, _, err := buildTibxRanges(tempTable, idxMap, cand.nameStem, ext)
		if err != nil {
			return nil, nil, nil, "", "", err
		}
		if arci.HeaderAlloc < tibxPageSize || arci.HeaderAlloc%tibxPageSize != 0 {
			tempRanges.Close()
			return nil, nil, nil, "", "", fmt.Errorf("invalid ARCH allocated size %d", arci.HeaderAlloc)
		}
		archRaw, err := readTibxPages(tempRanges, arci.HeaderOffset, int(arci.HeaderAlloc/tibxPageSize), tibxPageARCH, nil)
		tempRanges.Close()
		if err != nil {
			return nil, nil, nil, "", "", fmt.Errorf("reading ARCH header: %w", err)
		}
		parsedHdr, err := parseTibxHeader(archRaw)
		if err != nil {
			return nil, nil, nil, "", "", err
		}
		table, err := parseTibxVolumeTable(parsedHdr.items[18])
		if err != nil {
			return nil, nil, nil, "", "", fmt.Errorf("ARCH volume table: %w", err)
		}
		// A volume without a commit must be in the table or a continuation tail of this archive.
		if !hasOwnARCI && !slices.ContainsFunc(table, func(e tibxVolTableEntry) bool { return e.Index == exact.index }) {
			tails, _, tailErr := collectTibxTailVolumes(parsedHdr, table[len(table)-1], idxMap)
			if tailErr != nil || !slices.ContainsFunc(tails, func(v tibxVolFile) bool { return v.index == exact.index }) {
				continue
			}
		}
		return parsedHdr, table, idxMap, cand.nameStem, ext, nil
	}
	if pfx, idx, ok := splitTibxStem(stem); ok && isTibxVolume(path) {
		return nil, nil, nil, "", "", fmt.Errorf("%s: this looks like part of a split archive, but other volumes (such as %s or %s) are missing",
			base, tibxVolumeFilename(pfx, ext, 0), tibxVolumeFilename(pfx, ext, idx+1))
	}
	return nil, nil, nil, "", "", fmt.Errorf("%s: no valid ARCI commit record found", path)
}

func openTibxStore(path string) (*tibxStore, error) {
	hdr, volTable, byIndex, baseStem, ext, err := loadTibxHeader(path)
	if err != nil {
		return nil, err
	}

	ranges, usedVols, err := buildTibxRanges(volTable, byIndex, baseStem, ext)
	if err != nil {
		return nil, err
	}

	last := volTable[len(volTable)-1]
	tailVols, trailing, err := collectTibxTailVolumes(hdr, last, byIndex)
	if err != nil {
		ranges.Close()
		return nil, err
	}
	var nextName string
	if baseStem != "" {
		nextIdx := last.Index + 1
		if len(tailVols) > 0 {
			nextIdx = tailVols[len(tailVols)-1].index + 1
		}
		nextName = tibxVolumeFilename(baseStem, ext, nextIdx)
	}

	var scheme string
	if meta := hdr.items[9]; len(meta) > 0 {
		first, _, _ := bytes.Cut(meta, []byte{0})
		scheme = string(first)
	}

	st := &tibxStore{
		ranges:         ranges,
		volumes:        usedVols,
		tailVolumes:    tailVols,
		nextVolumeName: nextName,
		header:         hdr,
		scheme:         scheme,
		trailingBytes:  trailing,
		nodeCache: newFIFOCache[uint64](16<<20, func(n *tibxNode) int64 {
			return n.approxBytes
		}),
		segCache: newFIFOCache[uint64](32<<20, func(b []byte) int64 {
			return int64(cap(b)) + 64
		}),
		keys: make(map[uint32][]byte),
	}

	if err := st.loadTrees(); err != nil {
		st.Close()
		return nil, err
	}
	return st, nil
}

func (st *tibxStore) loadTrees() error {
	trees := []struct {
		dst      **tibxTree
		item     int
		name     string
		optional bool
	}{
		{&st.itemTree, 0, "item index", false},
		{&st.extentTree, 1, "extent map", false},
		{&st.segmentTree, 2, "segment index", false},
		{&st.sliceTree, 5, "slice table", false},
		{&st.keyTree, 7, "key store", true},
	}
	for _, tr := range trees {
		raw := st.header.items[tr.item]
		if len(raw) == 0 {
			if tr.optional {
				continue
			}
			return fmt.Errorf("missing %s superblock", tr.name)
		}
		t, err := parseTibxSuperblock(st, raw)
		if err != nil {
			return fmt.Errorf("%s superblock: %w", tr.name, err)
		}
		*tr.dst = t
	}
	return nil
}

func (st *tibxStore) Close() error {
	if st.ranges != nil {
		return st.ranges.Close()
	}
	return nil
}
