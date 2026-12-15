package tib

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const (
	// Resident attribute IDs.
	resAttrItemInfo   uint32 = 0x10
	resAttrState      uint32 = 0x11
	resAttrHardLink   uint32 = 0x14
	resAttrSource     uint32 = 0x40
	resAttrBackupTime uint32 = 0x50
	resAttrSliceInfo  uint32 = 0x80
	resAttrSliceXML   uint32 = 0x90
	resAttrDiskParams uint32 = 0xa0

	// Nonresident attribute IDs.
	nonresAttrWinData      uint32 = 2
	nonresAttrFileData     uint32 = 4
	nonresAttrTimes        uint32 = 5
	nonresAttrPOSIX        uint32 = 6
	nonresAttrXattr        uint32 = 7
	nonresAttrFlags        uint32 = 8
	nonresAttrACL          uint32 = 9
	nonresAttrNonstopData  uint32 = 0x70
	nonresAttrNonstopIndex uint32 = 0x71

	// Item type codes (resident attribute 0x10).
	itemTypeRegular    uint32 = 0
	itemTypeBlockDev   uint32 = 1
	itemTypeCharDev    uint32 = 2
	itemTypeFIFO       uint32 = 3
	itemTypeSocket     uint32 = 4
	itemTypeSymlink    uint32 = 5
	itemTypeRegularAlt uint32 = 6
	itemTypeDir        uint32 = 0x80
	itemTypeSourceRoot uint32 = 0x83

	// Source types (resident attribute 0x40).
	sourceTypeVolume uint32 = 0x83
	sourceTypeFiles  uint32 = 0x89

	// Backup states (resident attribute 0x11).
	backupStatePartial  byte = 2
	backupStateBackedUp byte = 3
	backupStateClosed   byte = 4
	backupStateDeleted  byte = 5
)

type itemInfoAttr struct {
	name        string
	displayName string
	itemType    uint32
	size        uint64
	inode       uint64
	mtime       time.Time
	ctime       time.Time
	dosAttrs    uint32
}

type sourceAttr struct {
	path       string
	separator  uint16
	sourceType uint32
}

type sliceInfoAttr struct {
	uuid        []byte
	finishTime  time.Time
	continuous  bool
	version     uint32
	description string
}

type posixAttr struct {
	fileType uint32
	uid      uint32
	gid      uint32
	mode     uint32
	major    uint32
	minor    uint32
	target   string
}

type xattrEntry struct {
	name  string
	value []byte
}

func itemBackupState(n *buildNode) (byte, bool) {
	ra, ok := n.resAttrs[resAttrState]
	if !ok || len(ra.value) == 0 {
		return 0, false
	}
	return ra.value[0], true
}

func hasSourceAttr(n *buildNode) bool {
	_, ok := n.resAttrs[resAttrSource]
	return ok
}

func findNonresAttr(n *itemNode, id uint32) *nonresAttr {
	for i := range n.nonresAttrs {
		if n.nonresAttrs[i].id == id {
			return &n.nonresAttrs[i]
		}
	}
	return nil
}

func itemKindName(itemType uint32) string {
	switch itemType {
	case itemTypeDir:
		return "dir"
	case itemTypeSymlink:
		return "symlink"
	case itemTypeBlockDev, itemTypeCharDev:
		return "device"
	case itemTypeFIFO:
		return "fifo"
	case itemTypeSocket:
		return "socket"
	default:
		return "file"
	}
}

func decodeResidentItemInfo(ra residentAttr) (itemInfoAttr, error) {
	if ra.dedupKey {
		return itemInfoAttr{}, errors.New("deduplicated resident attribute 0x10 is not supported")
	}
	if len(ra.value) < 44 {
		return itemInfoAttr{}, fmt.Errorf("resident attribute 0x10 is %d bytes, want >= 44", len(ra.value))
	}
	c := newCursor(ra.value)
	nameLen := c.u16()
	dispLen := c.u16()
	itemType := c.u32()
	size := c.u64()
	inode := c.u64()
	mtimeMs := c.u64()
	ctimeMs := c.u64()
	dosAttrs := c.u32()
	if nameLen == 0 {
		return itemInfoAttr{}, errors.New("resident attribute 0x10 has empty name")
	}
	name := c.utf16(int(nameLen))
	displayName := name
	if dispLen > 0 {
		displayName = c.utf16(int(dispLen))
	}
	if c.err != nil {
		return itemInfoAttr{}, fmt.Errorf("resident attribute 0x10: %w", c.err)
	}
	return itemInfoAttr{
		name:        name,
		displayName: displayName,
		itemType:    itemType,
		size:        size,
		inode:       inode,
		mtime:       unixMilliUTC(mtimeMs),
		ctime:       unixMilliUTC(ctimeMs),
		dosAttrs:    dosAttrs,
	}, nil
}

func decodeResidentSource(ra residentAttr) (sourceAttr, error) {
	if ra.dedupKey {
		return sourceAttr{}, errors.New("deduplicated resident attribute 0x40 is not supported")
	}
	if len(ra.value) < 8 {
		return sourceAttr{}, fmt.Errorf("resident attribute 0x40 is %d bytes, want >= 8", len(ra.value))
	}
	c := newCursor(ra.value)
	pathLen := c.u16()
	sep := c.u16()
	srcType := c.u32()
	srcPath := c.utf16(int(pathLen))
	if c.err != nil {
		return sourceAttr{}, fmt.Errorf("resident attribute 0x40: %w", c.err)
	}
	return sourceAttr{path: srcPath, separator: sep, sourceType: srcType}, nil
}

func decodeResidentSliceInfo(ra residentAttr) (sliceInfoAttr, error) {
	if ra.dedupKey {
		return sliceInfoAttr{}, errors.New("deduplicated resident attribute 0x80 is not supported")
	}
	if len(ra.value) < 25 {
		return sliceInfoAttr{}, fmt.Errorf("resident attribute 0x80 is %d bytes, want >= 25", len(ra.value))
	}
	c := newCursor(ra.value)
	uuid := bytes.Clone(c.take(16))
	finishMs := c.u64()
	cont := c.u8() != 0
	out := sliceInfoAttr{
		uuid:       uuid,
		finishTime: unixMilliUTC(finishMs),
		continuous: cont,
	}
	if c.remaining() >= 6 {
		ver := c.u32()
		descLen := c.u16()
		desc := c.utf16(int(descLen))
		if c.err != nil {
			return sliceInfoAttr{}, fmt.Errorf("resident attribute 0x80 v2: %w", c.err)
		}
		out.version = ver
		out.description = desc
	}
	return out, nil
}

func decodePOSIXAttr(data []byte) (posixAttr, error) {
	if len(data) < 20 {
		return posixAttr{}, fmt.Errorf("POSIX attribute 6 is %d bytes, want >= 20", len(data))
	}
	c := newCursor(data)
	recSize := c.u32()
	fileType := c.u32()
	uid := c.u32()
	gid := c.u32()
	mode := c.u32()
	if int(recSize) != len(data) {
		return posixAttr{}, fmt.Errorf("POSIX attribute 6 declares size %d, got %d", recSize, len(data))
	}
	out := posixAttr{
		fileType: fileType,
		uid:      uid,
		gid:      gid,
		mode:     mode,
	}
	switch fileType {
	case itemTypeBlockDev, itemTypeCharDev:
		if len(data) != 28 {
			return posixAttr{}, fmt.Errorf("POSIX device attribute 6 is %d bytes, want 28", len(data))
		}
		out.major = c.u32()
		out.minor = c.u32()
	case itemTypeSymlink:
		targetLen := c.u16()
		wantSize := 24 + 2*int(targetLen)
		if len(data) != wantSize {
			return posixAttr{}, fmt.Errorf("POSIX symlink attribute 6 is %d bytes, want %d", len(data), wantSize)
		}
		out.target = c.utf16(int(targetLen))
		term := c.u16()
		if c.err != nil {
			return posixAttr{}, c.err
		}
		if term != 0 {
			return posixAttr{}, fmt.Errorf("POSIX symlink target missing NUL terminator (0x%04x)", term)
		}
	}
	return out, nil
}

func decodeXattrs(data []byte) ([]xattrEntry, error) {
	dec := xattrDecoder{keepValues: true}
	if _, err := dec.Write(data); err != nil {
		return nil, err
	}
	if err := dec.finalize(); err != nil {
		return nil, err
	}
	return dec.entries, nil
}

// xattrDecoder streams an attribute 7 payload, validating framing and
// collecting attribute names. When keepValues is false, attribute values
// (such as resource forks) are validated and discarded without buffering.
type xattrDecoder struct {
	state      uint8 // 0: header(10), 1: name, 2: value
	hdrBuf     [10]byte
	hdrHave    int
	nameBuf    []byte
	valBuf     []byte
	valLen     uint64
	remaining  uint64
	keepValues bool
	entries    []xattrEntry
}

func (d *xattrDecoder) Write(p []byte) (int, error) {
	origLen := len(p)
	for len(p) > 0 {
		switch d.state {
		case 0: // 2-byte nameLen + 8-byte valLen
			take := min(len(p), len(d.hdrBuf)-d.hdrHave)
			copy(d.hdrBuf[d.hdrHave:], p[:take])
			d.hdrHave += take
			p = p[take:]
			if d.hdrHave == len(d.hdrBuf) {
				nameLen := uint64(binary.LittleEndian.Uint16(d.hdrBuf[0:2]))
				if nameLen == 0 {
					return origLen - len(p), errors.New("extended attribute has zero name length")
				}
				d.valLen = binary.LittleEndian.Uint64(d.hdrBuf[2:10])
				d.remaining = nameLen
				d.hdrHave = 0
				d.nameBuf = d.nameBuf[:0]
				d.state = 1
			}
		case 1: // name bytes
			take := int(min(uint64(len(p)), d.remaining))
			d.nameBuf = append(d.nameBuf, p[:take]...)
			p = p[take:]
			d.remaining -= uint64(take)
			if d.remaining == 0 {
				name := string(bytes.TrimSuffix(d.nameBuf, []byte{0}))
				d.entries = append(d.entries, xattrEntry{name: name})
				if d.valLen == 0 {
					d.state = 0
				} else {
					d.remaining = d.valLen
					d.valBuf = d.valBuf[:0]
					d.state = 2
				}
			}
		case 2: // value bytes
			take := int(min(uint64(len(p)), d.remaining))
			if d.keepValues {
				d.valBuf = append(d.valBuf, p[:take]...)
			}
			p = p[take:]
			d.remaining -= uint64(take)
			if d.remaining == 0 {
				if d.keepValues {
					d.entries[len(d.entries)-1].value = bytes.Clone(d.valBuf)
				}
				d.state = 0
			}
		}
	}
	return origLen, nil
}

func (d *xattrDecoder) finalize() error {
	if d.state != 0 || d.hdrHave != 0 {
		return errors.New("truncated extended attribute payload")
	}
	return nil
}
