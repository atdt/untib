package ext

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"math/bits"
	"slices"
	"time"
)

const (
	// POSIX file types in i_mode (S_IFMT).
	modeTypeMask = 0xf000
	modeFIFO     = 0x1000
	modeChar     = 0x2000
	modeDir      = 0x4000
	modeBlock    = 0x6000
	modeReg      = 0x8000
	modeLink     = 0xa000
	modeSock     = 0xc000

	modeSetuid = 0o4000
	modeSetgid = 0o2000
	modeSticky = 0o1000

	// Inode flags (i_flags).
	flagEncrypt    = 0x00000800
	flagHugeFile   = 0x00040000
	flagExtents    = 0x00080000
	flagInlineData = 0x10000000

	// Extended attributes.
	xattrMagic       = 0xea020000
	xattrIndexSystem = 7

	inlineDataMinSize = 60 // len(i_block)
)

var xattrPrefixes = [...]string{
	1:  "user.",
	2:  "system.posix_acl_access",
	3:  "system.posix_acl_default",
	4:  "trusted.",
	5:  "lustre.",
	6:  "security.",
	7:  "system.",
	8:  "system.richacl",
	10: "gnu.",
}

type inode struct {
	ino       uint32
	mode      uint16
	size      int64
	blocks    uint64
	flags     uint32
	fileACL   uint64
	mtime     time.Time
	rawBlock  [60]byte
	xattrBody []byte // raw ibody starting at xattr header, or nil
}

func (in inode) fsMode() fs.FileMode {
	m := fs.FileMode(in.mode & 0o777)
	if in.mode&modeSetuid != 0 {
		m |= fs.ModeSetuid
	}
	if in.mode&modeSetgid != 0 {
		m |= fs.ModeSetgid
	}
	if in.mode&modeSticky != 0 {
		m |= fs.ModeSticky
	}
	switch in.mode & modeTypeMask {
	case modeDir:
		m |= fs.ModeDir
	case modeLink:
		m |= fs.ModeSymlink
	case modeChar:
		m |= fs.ModeDevice | fs.ModeCharDevice
	case modeBlock:
		m |= fs.ModeDevice
	case modeFIFO:
		m |= fs.ModeNamedPipe
	case modeSock:
		m |= fs.ModeSocket
	case modeReg:
	default:
		m |= fs.ModeIrregular
	}
	return m
}

func (in inode) isDir() bool         { return in.mode&modeTypeMask == modeDir }
func (in inode) isReg() bool         { return in.mode&modeTypeMask == modeReg }
func (in inode) isLink() bool        { return in.mode&modeTypeMask == modeLink }
func (in inode) isEncrypted() bool   { return in.flags&flagEncrypt != 0 }
func (in inode) hasExtents() bool    { return in.flags&flagExtents != 0 }
func (in inode) hasInlineData() bool { return in.flags&flagInlineData != 0 }

func (v *FS) readInode(ino uint32) (inode, error) {
	if ino == 0 || ino > v.inodesCount {
		return inode{}, fmt.Errorf("inode %d is out of range", ino)
	}
	group := uint64(ino-1) / v.inodesPerGroup
	index := uint64(ino-1) % v.inodesPerGroup

	gd, err := v.groupDesc(group)
	if err != nil {
		return inode{}, err
	}
	if gd.flags&bgInodeUninit != 0 {
		return inode{}, fmt.Errorf("inode %d belongs to an uninitialized group", ino)
	}
	tableBlocks := v.inodesPerGroup / uint64(v.blockSize/v.inodeSize)
	if !v.validDataBlock(gd.inodeTable, tableBlocks) {
		return inode{}, fmt.Errorf("inode table for group %d is outside the volume", group)
	}

	raw := make([]byte, v.inodeSize)
	off := int64(gd.inodeTable)*v.blockSize + int64(index)*v.inodeSize
	if err := readFull(v.r, raw, off); err != nil {
		return inode{}, fmt.Errorf("inode %d: %w", ino, err)
	}

	mode := le.Uint16(raw[0x00:])
	links := le.Uint16(raw[0x1a:])
	if mode == 0 || links == 0 {
		return inode{}, fmt.Errorf("inode %d is not allocated", ino)
	}
	flags := le.Uint32(raw[0x20:])
	if flags&flagInlineData != 0 && flags&flagExtents != 0 {
		return inode{}, fmt.Errorf("inode %d has both inline data and extents", ino)
	}

	size := uint64(le.Uint32(raw[0x04:]))
	if mode&modeTypeMask == modeReg || (mode&modeTypeMask == modeDir && v.incompat&incompatLargeDir != 0) {
		size |= uint64(le.Uint32(raw[0x6c:])) << 32
	}
	if size > math.MaxInt64 {
		return inode{}, fmt.Errorf("inode %d has invalid size %d", ino, size)
	}

	blocks := uint64(le.Uint32(raw[0x1c:]))
	if v.roCompat&roCompatHugeFile != 0 {
		blocks |= uint64(le.Uint16(raw[0x74:])) << 32
		if flags&flagHugeFile != 0 {
			blocks <<= uint(bits.TrailingZeros64(uint64(v.blockSize)) - 9)
		}
	}

	fileACL := uint64(le.Uint32(raw[0x68:]))
	if v.incompat&incompat64Bit != 0 {
		fileACL |= uint64(le.Uint16(raw[0x76:])) << 32
	}

	var extraSize int64
	if v.inodeSize > goodOldInodeSize {
		extraSize = int64(le.Uint16(raw[0x80:]))
		if goodOldInodeSize+extraSize > v.inodeSize || extraSize%4 != 0 {
			return inode{}, fmt.Errorf("inode %d has invalid extra size %d", ino, extraSize)
		}
	}

	mtime := decodeTime(le.Uint32(raw[0x10:]), raw, v.inodeSize, extraSize)

	var xattrBody []byte
	if extraSize > 0 && goodOldInodeSize+extraSize+8 <= v.inodeSize {
		body := raw[goodOldInodeSize+extraSize:]
		if le.Uint32(body) == xattrMagic {
			xattrBody = body
		}
	}

	in := inode{
		ino:       ino,
		mode:      mode,
		size:      int64(size),
		blocks:    blocks,
		flags:     flags,
		fileACL:   fileACL,
		mtime:     mtime,
		xattrBody: xattrBody,
	}
	copy(in.rawBlock[:], raw[0x28:0x64])
	return in, nil
}

// decodeTime decodes an ext4 timestamp. With extra inode space, the low two
// bits of i_mtime_extra extend the signed 32-bit seconds and the upper 30 bits
// store nanoseconds.
func decodeTime(base uint32, raw []byte, inodeSize, extraSize int64) time.Time {
	sec := int64(int32(base))
	var nsec int64
	if inodeSize > goodOldInodeSize && goodOldInodeSize+extraSize >= 0x8c {
		extra := le.Uint32(raw[0x88:])
		sec += int64(extra&3) << 32
		nsec = int64(extra >> 2)
	}
	return time.Unix(sec, nsec).UTC()
}

type xattrEntry struct {
	nameIndex uint8
	name      string
	valueOffs uint16
	valueInum uint32
	valueSize uint32
}

// parseXattrs parses the entry table in entries, validating value bounds
// against valueBase when valueInum is 0.
func parseXattrs(entries, valueBase []byte) ([]xattrEntry, error) {
	var out []xattrEntry
	for off := 0; off+4 <= len(entries); {
		if le.Uint32(entries[off:]) == 0 {
			return out, nil
		}
		if off+16 > len(entries) {
			return nil, errors.New("truncated extended attribute entry")
		}
		nameLen := int(entries[off])
		step := (16 + nameLen + 3) &^ 3
		if off+step > len(entries) {
			return nil, errors.New("extended attribute name exceeds bounds")
		}
		e := xattrEntry{
			nameIndex: entries[off+1],
			name:      string(entries[off+16 : off+16+nameLen]),
			valueOffs: le.Uint16(entries[off+2:]),
			valueInum: le.Uint32(entries[off+4:]),
			valueSize: le.Uint32(entries[off+8:]),
		}
		if e.valueInum == 0 && e.valueSize > 0 {
			if uint64(e.valueOffs)+uint64(e.valueSize) > uint64(len(valueBase)) {
				return nil, errors.New("extended attribute value exceeds bounds")
			}
		}
		out = append(out, e)
		off += step
	}
	return out, nil
}

// inlineData returns the inline payload stored in in's i_block and its
// system.data extended attribute.
func (in inode) inlineData() ([]byte, error) {
	if in.xattrBody != nil {
		valueBase := in.xattrBody[4:]
		entries, err := parseXattrs(valueBase, valueBase)
		if err != nil {
			return nil, fmt.Errorf("inode %d: inline data: %w", in.ino, err)
		}
		for _, e := range entries {
			if e.nameIndex != xattrIndexSystem || e.name != "data" {
				continue
			}
			if e.valueInum != 0 {
				return nil, fmt.Errorf("inode %d: inline data references an external inode", in.ino)
			}
			buf := make([]byte, inlineDataMinSize+int(e.valueSize))
			copy(buf, in.rawBlock[:])
			if e.valueSize > 0 {
				copy(buf[inlineDataMinSize:], valueBase[e.valueOffs:uint32(e.valueOffs)+e.valueSize])
			}
			return buf, nil
		}
	}
	return nil, fmt.Errorf("inode %d: inline data has no system.data attribute", in.ino)
}

func (v *FS) isFastSymlink(in inode) bool {
	if !in.isLink() || in.hasInlineData() {
		return false
	}
	if v.incompat&incompatEAInode != 0 {
		return in.size > 0 && in.size < inlineDataMinSize
	}
	var eaBlocks uint64
	if in.fileACL != 0 {
		eaBlocks = uint64(v.clusterSize >> 9)
	}
	return in.blocks == eaBlocks && in.size <= inlineDataMinSize
}

func xattrFullName(index uint8, name string) (string, bool) {
	if int(index) >= len(xattrPrefixes) || xattrPrefixes[index] == "" || (index == xattrIndexSystem && name == "data") {
		return "", false
	}
	return xattrPrefixes[index] + name, true
}

func (v *FS) xattrNames(in inode) ([]string, error) {
	var names []string
	add := func(entries []xattrEntry) {
		for _, e := range entries {
			if full, ok := xattrFullName(e.nameIndex, e.name); ok && !slices.Contains(names, full) {
				names = append(names, full)
			}
		}
	}
	if in.xattrBody != nil {
		entries, err := parseXattrs(in.xattrBody[4:], in.xattrBody[4:])
		if err != nil {
			return nil, err
		}
		add(entries)
	}
	if in.fileACL != 0 {
		if !v.validDataBlock(in.fileACL, 1) {
			return nil, fmt.Errorf("extended attribute block %d is outside the volume", in.fileACL)
		}
		blk := make([]byte, v.blockSize)
		if err := v.readBlock(blk, in.fileACL); err != nil {
			return nil, err
		}
		if le.Uint32(blk) != xattrMagic {
			return nil, errors.New("invalid extended attribute block magic")
		}
		if le.Uint32(blk[8:]) != 1 {
			return nil, errors.New("unsupported multi-block extended attribute")
		}
		entries, err := parseXattrs(blk[32:], blk)
		if err != nil {
			return nil, err
		}
		add(entries)
	}
	return names, nil
}
