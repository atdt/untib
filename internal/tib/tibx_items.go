package tib

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strings"
	"time"
)

const (
	tibxSliceRoleMask  uint8 = 0x03
	tibxSliceRoleFull  uint8 = 0x01
	tibxSliceRoleDelta uint8 = 0x02
	tibxSliceUpperMask uint8 = 0xf0

	tibxSliceKindMask uint8 = 0x0c
	tibxSliceKindInc  uint8 = 0x04
	tibxSliceKindDiff uint8 = 0x08

	tibxSubtypeFIFO      uint8 = 0x01
	tibxSubtypeCharDev   uint8 = 0x02
	tibxSubtypeDir       uint8 = 0x04
	tibxSubtypeBlockDev  uint8 = 0x06
	tibxSubtypeRegular   uint8 = 0x08
	tibxSubtypeSymlink   uint8 = 0x0a
	tibxSubtypeSocket    uint8 = 0x0c
	tibxSubtypeContainer uint8 = 0x10
	tibxSubtypeReparse   uint8 = 0x11

	tibxMetaTagWindows uint16 = 0x0100
	tibxMetaTagLinux   uint16 = 0x0200
	tibxMetaTagMacOS   uint16 = 0x0300
)

type rawTibxSlice struct {
	UUID         [16]byte
	CreateTimeMs uint64
	FinishTimeMs uint64
	_            [16]byte
	LastFullID   uint32
	_            [16]byte
	Flags        uint8
}

type tibxSlice struct {
	number int // 1-based position among visible slices
	id     uint32
	rawTibxSlice
}

func (s tibxSlice) backupType() string {
	switch s.Flags & tibxSliceKindMask {
	case tibxSliceKindInc:
		return "incremental"
	case tibxSliceKindDiff:
		return "differential"
	}
	if s.Flags&tibxSliceRoleMask == tibxSliceRoleFull {
		return "full"
	}
	return ""
}

func (s tibxSlice) timestamp() time.Time {
	if s.FinishTimeMs != 0 {
		return unixMilliUTC(s.FinishTimeMs)
	}
	return unixMilliUTC(s.CreateTimeMs)
}

func loadTibxSlices(st *tibxStore) ([]tibxSlice, error) {
	kvs, err := st.sliceTree.scanAll()
	if err != nil {
		return nil, fmt.Errorf("reading slice table: %w", err)
	}
	var out []tibxSlice
	for _, kv := range kvs {
		if len(kv.key) < 4 {
			return nil, fmt.Errorf("slice table key is %d bytes, want 4", len(kv.key))
		}
		if len(kv.val) < 0x84 {
			return nil, fmt.Errorf("slice table value is %d bytes, want 132", len(kv.val))
		}
		id := binary.BigEndian.Uint32(kv.key[0:4])
		var raw rawTibxSlice
		if _, err := binary.Decode(kv.val, binary.BigEndian, &raw); err != nil {
			return nil, err
		}
		if st.header.InProgressSlice != 0 && id == st.header.InProgressSlice {
			continue
		}
		role := raw.Flags & tibxSliceRoleMask
		if raw.Flags&tibxSliceUpperMask != 0 || (role != tibxSliceRoleFull && role != tibxSliceRoleDelta) {
			continue
		}
		out = append(out, tibxSlice{id: id, rawTibxSlice: raw})
	}
	slices.SortFunc(out, func(a, b tibxSlice) int {
		return cmp.Compare(a.id, b.id)
	})
	for i := range out {
		out[i].number = i + 1
	}
	return out, nil
}

type tibxItemEntry struct {
	sliceID  uint32
	deleted  bool
	subtype  uint8
	rawPath  string
	streams  []tibxStreamDesc
	userMeta []byte
}

func (e *tibxItemEntry) stream(id uint8) (tibxStreamDesc, bool) {
	for _, s := range e.streams {
		if s.ID == id {
			return s, true
		}
	}
	return tibxStreamDesc{}, false
}

func (e *tibxItemEntry) executable() bool {
	if len(e.userMeta) < 50 {
		return false
	}
	switch binary.BigEndian.Uint16(e.userMeta[24:26]) {
	case tibxMetaTagLinux, tibxMetaTagMacOS:
		return ownerExecutable(binary.BigEndian.Uint32(e.userMeta[26:30]))
	}
	return false
}

func loadTibxItems(st *tibxStore) ([]tibxItemEntry, error) {
	kvs, err := st.itemTree.scanAll()
	if err != nil {
		return nil, fmt.Errorf("reading item index: %w", err)
	}
	out := make([]tibxItemEntry, 0, len(kvs))
	for _, kv := range kvs {
		if len(kv.key) < 7 {
			return nil, fmt.Errorf("item index key is %d bytes, want at least 7", len(kv.key))
		}
		entry := tibxItemEntry{
			sliceID: binary.BigEndian.Uint32(kv.key[0:4]),
			deleted: kv.key[4] != 0,
			subtype: kv.key[6],
			rawPath: string(kv.key[7:]),
		}
		if !entry.deleted && len(kv.val) >= 1 {
			streamCount := int(kv.val[0]) + 1
			end := 1 + 18*streamCount
			if end > len(kv.val) {
				return nil, fmt.Errorf("item %q stream table (%d streams) exceeds %d-byte value", entry.rawPath, streamCount, len(kv.val))
			}
			entry.streams = make([]tibxStreamDesc, streamCount)
			if _, err := binary.Decode(kv.val[1:end], binary.BigEndian, entry.streams); err != nil {
				return nil, err
			}
			if end+4 <= len(kv.val) {
				metaLen := binary.BigEndian.Uint32(kv.val[end : end+4])
				off := end + 4
				if uint64(metaLen) <= uint64(len(kv.val)-off) {
					entry.userMeta = kv.val[off : off+int(metaLen)]
				}
			}
		}
		out = append(out, entry)
	}
	return out, nil
}

// resolveTibxSliceItems selects the live item-index entries for slice sl.
func resolveTibxSliceItems(all []tibxItemEntry, sl tibxSlice) []tibxItemEntry {
	chainStart := sl.LastFullID
	if chainStart > sl.id {
		chainStart = 0
	}
	best := make(map[string]tibxItemEntry)
	for _, e := range all {
		if e.sliceID < chainStart || e.sliceID > sl.id {
			continue
		}
		if cur, ok := best[e.rawPath]; !ok || e.sliceID > cur.sliceID {
			best[e.rawPath] = e
		}
	}
	out := make([]tibxItemEntry, 0, len(best))
	for _, p := range slices.Sorted(maps.Keys(best)) {
		if e := best[p]; !e.deleted {
			out = append(out, e)
		}
	}
	return out
}

func isTibxMetaPath(p string) bool {
	return p == "meta" ||
		p == ".meta" || strings.HasPrefix(p, ".meta/") ||
		p == "file/.meta" || strings.HasPrefix(p, "file/.meta/")
}

// decodeTibxComponent decodes %XX hex escapes in a single pass, leaving %
// literal when not followed by two hex digits.
func decodeTibxComponent(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if c, ok := percentByte(s[i:]); ok {
			out = append(out, c)
			i += 3
			continue
		}
		out = append(out, s[i])
		i++
	}
	return string(out)
}

func decodeTibxPathComponents(rawPath string) []string {
	parts := strings.Split(rawPath, "/")
	for i, p := range parts {
		parts[i] = decodeTibxComponent(p)
	}
	return parts
}

func unixNanoUTC(ns uint64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(int64(ns/1_000_000_000), int64(ns%1_000_000_000)).UTC()
}

func tibxItemKindName(subtype uint8) string {
	switch subtype {
	case tibxSubtypeDir:
		return "dir"
	case tibxSubtypeRegular:
		return "file"
	case tibxSubtypeSymlink, tibxSubtypeReparse:
		return "link"
	case tibxSubtypeCharDev, tibxSubtypeBlockDev:
		return "device"
	case tibxSubtypeFIFO:
		return "fifo"
	case tibxSubtypeSocket:
		return "socket"
	default:
		return "file"
	}
}

type tibxFileItem struct {
	entry      tibxItemEntry
	components []string
	path       string
	mtime      time.Time
	size       int64 // stream 0 size for regular files, -1 otherwise
}

func resolveTibxFileItems(items []tibxItemEntry) (files []tibxFileItem, isWindows bool) {
	isMacOS := false
	allUnderRoot := true
	for _, e := range items {
		if isTibxMetaPath(e.rawPath) || e.subtype == tibxSubtypeContainer {
			continue
		}
		comps := decodeTibxPathComponents(e.rawPath)
		var mtime time.Time
		if len(e.userMeta) >= 26 {
			mtime = unixNanoUTC(binary.BigEndian.Uint64(e.userMeta[:8]))
			switch binary.BigEndian.Uint16(e.userMeta[24:26]) {
			case tibxMetaTagWindows:
				isWindows = true
			case tibxMetaTagMacOS:
				isMacOS = true
			}
		}
		if len(comps) > 0 && isDrive(comps[0]) {
			isWindows = true
		}
		if len(comps) < 2 || comps[0] != "root" {
			allUnderRoot = false
		}
		size := int64(-1)
		if e.subtype == tibxSubtypeRegular {
			if s0, ok := e.stream(0); !ok {
				size = 0
			} else if s0.Size <= math.MaxInt64 {
				size = int64(s0.Size)
			}
		}
		files = append(files, tibxFileItem{
			entry:      e,
			components: comps,
			path:       displayPath(comps),
			mtime:      mtime,
			size:       size,
		})
	}
	if isMacOS && allUnderRoot {
		for i := range files {
			files[i].components = files[i].components[1:]
			files[i].path = displayPath(files[i].components)
		}
	}
	slices.SortFunc(files, func(a, b tibxFileItem) int {
		return slices.Compare(a.components, b.components)
	})
	return files, isWindows
}

func tibxStripMacRoot(items []tibxItemEntry) bool {
	isMacOS := false
	hasFiles := false
	for _, e := range items {
		if isTibxMetaPath(e.rawPath) || e.subtype == tibxSubtypeContainer {
			continue
		}
		hasFiles = true
		comps := decodeTibxPathComponents(e.rawPath)
		if len(comps) < 2 || comps[0] != "root" {
			return false
		}
		if len(e.userMeta) >= 26 && binary.BigEndian.Uint16(e.userMeta[24:26]) == tibxMetaTagMacOS {
			isMacOS = true
		}
	}
	return hasFiles && isMacOS
}

type tibxXattr struct {
	name  string
	value []byte
}

func parseTibxXattrs(raw []byte) ([]tibxXattr, error) {
	var out []tibxXattr
	pos := 0
	for pos < len(raw) {
		if len(raw)-pos < 8 {
			return nil, fmt.Errorf("truncated xattr header at offset %d", pos)
		}
		nLen := binary.BigEndian.Uint32(raw[pos : pos+4])
		vLen := binary.BigEndian.Uint32(raw[pos+4 : pos+8])
		pos += 8
		if uint64(nLen)+uint64(vLen) > uint64(len(raw)-pos) {
			return nil, fmt.Errorf("xattr record at offset %d exceeds stream length", pos-8)
		}
		name := string(raw[pos : pos+int(nLen)])
		pos += int(nLen)
		val := raw[pos : pos+int(vLen)]
		pos += int(vLen)
		out = append(out, tibxXattr{name: name, value: val})
	}
	return out, nil
}

func readTibxXattrs(st *tibxStore, sd tibxStreamDesc, sliceID uint32) ([]tibxXattr, error) {
	raw, err := st.readStreamRecord(sd, sliceID)
	if err != nil {
		return nil, err
	}
	return parseTibxXattrs(raw)
}

func feedStreamToNTFS(s *tibxStream, collectNamed bool) ([]string, error) {
	dec := &ntfsStreamDecoder{collectNamed: collectNamed}
	sr := io.NewSectionReader(s, 0, s.Size())
	if _, err := io.Copy(dec, sr); err != nil {
		return nil, err
	}
	if err := dec.finalize(); err != nil {
		return nil, err
	}
	if !collectNamed || len(dec.named) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(dec.named))
	var names []string
	for _, raw := range dec.named {
		name := decodeUTF16LE(raw)
		if _, dup := seen[name]; !dup {
			seen[name] = struct{}{}
			names = append(names, name)
		}
	}
	return names, nil
}
