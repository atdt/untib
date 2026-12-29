// Package ext reads files and directories from an ext2, ext3, or ext4 volume.
package ext

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
)

const (
	superblockOffset = 1024
	superblockSize   = 1024
	extMagic         = 0xef53

	rootInode        = 2
	goodOldRev       = 0
	goodOldInodeSize = 128

	minDescSize      = 32
	minDescSize64Bit = 64
	maxDescSize      = 1024

	// Compatible feature flags (s_feature_compat).
	compatSparseSuper2 = 0x0200

	// Incompatible feature flags (s_feature_incompat).
	incompatCompression = 0x0001
	incompatFiletype    = 0x0002
	incompatRecover     = 0x0004
	incompatJournalDev  = 0x0008
	incompatMetaBG      = 0x0010
	incompatExtents     = 0x0040
	incompat64Bit       = 0x0080
	incompatMMP         = 0x0100
	incompatFlexBG      = 0x0200
	incompatEAInode     = 0x0400
	incompatDirdata     = 0x1000
	incompatCsumSeed    = 0x2000
	incompatLargeDir    = 0x4000
	incompatInlineData  = 0x8000
	incompatEncrypt     = 0x10000
	incompatCasefold    = 0x20000

	incompatSupported = incompatFiletype |
		incompatRecover |
		incompatMetaBG |
		incompatExtents |
		incompat64Bit |
		incompatMMP |
		incompatFlexBG |
		incompatEAInode |
		incompatCsumSeed |
		incompatLargeDir |
		incompatInlineData |
		incompatEncrypt |
		incompatCasefold

	// Read-only compatible feature flags (s_feature_ro_compat).
	roCompatSparseSuper = 0x0001
	roCompatHugeFile    = 0x0008
	roCompatBigalloc    = 0x0200

	// Block group descriptor flags (bg_flags).
	bgInodeUninit = 0x0001
)

var le = binary.LittleEndian

// ErrNotExt means that a volume does not contain an ext2, ext3, or ext4 superblock.
var ErrNotExt = errors.New("not an ext2, ext3, or ext4 superblock")

// FS is a read-only ext2, ext3, or ext4 volume. It is safe for concurrent use
// if its underlying reader is.
type FS struct {
	r              io.ReaderAt
	blockSize      int64
	clusterSize    int64
	blocksCount    uint64
	firstDataBlock uint64
	blocksPerGroup uint64
	inodesPerGroup uint64
	inodesCount    uint32
	inodeSize      int64
	descSize       int64
	descPerBlock   uint64
	groupsCount    uint64
	firstMetaBG    uint64
	backupBGs      [2]uint64
	compat         uint32
	incompat       uint32
	roCompat       uint32

	mu         sync.Mutex
	descBlocks map[uint64][]byte
	dirs       map[uint32]*directory
}

// Open reads the superblock of the ext2, ext3, or ext4 volume that starts at
// offset 0 of r.
func Open(r io.ReaderAt) (*FS, error) {
	sb := make([]byte, superblockSize)
	if err := readFull(r, sb, superblockOffset); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("ext: %w", ErrNotExt)
		}
		return nil, fmt.Errorf("ext: superblock: %w", err)
	}
	v := &FS{
		r:          r,
		descBlocks: make(map[uint64][]byte),
		dirs:       make(map[uint32]*directory),
	}
	if err := v.parseSuperblock(sb); err != nil {
		return nil, fmt.Errorf("ext: %w", err)
	}
	return v, nil
}

// NeedsRecovery reports whether the volume's journal must be replayed. Until
// then, files and directories can be missing, out of date, or wrong. FS doesn't
// replay it.
func (v *FS) NeedsRecovery() bool { return v.incompat&incompatRecover != 0 }

func (v *FS) parseSuperblock(sb []byte) error {
	if le.Uint16(sb[0x38:]) != extMagic {
		return ErrNotExt
	}
	v.compat = le.Uint32(sb[0x5c:])
	v.incompat = le.Uint32(sb[0x60:])
	v.roCompat = le.Uint32(sb[0x64:])

	if v.incompat&incompatJournalDev != 0 {
		return fmt.Errorf("external journal device is not a filesystem: %w", errors.ErrUnsupported)
	}
	if unknown := v.incompat &^ incompatSupported; unknown != 0 {
		return fmt.Errorf("unsupported incompatible features 0x%x: %w", unknown, errors.ErrUnsupported)
	}

	logBlock := le.Uint32(sb[0x18:])
	if logBlock > 6 {
		return fmt.Errorf("invalid block size shift %d", logBlock)
	}
	v.blockSize = int64(1024) << logBlock

	v.clusterSize = v.blockSize
	if v.roCompat&roCompatBigalloc != 0 {
		logCluster := le.Uint32(sb[0x1c:])
		if logCluster < logBlock || logCluster > 20 {
			return fmt.Errorf("invalid cluster size shift %d", logCluster)
		}
		v.clusterSize = int64(1024) << logCluster
	}

	rev := le.Uint32(sb[0x4c:])
	if rev == goodOldRev {
		v.inodeSize = goodOldInodeSize
	} else {
		v.inodeSize = int64(le.Uint16(sb[0x58:]))
		if v.inodeSize < goodOldInodeSize || !isPowerOfTwo(v.inodeSize) || v.inodeSize > v.blockSize {
			return fmt.Errorf("invalid inode size %d", v.inodeSize)
		}
	}

	v.descSize = minDescSize
	if v.incompat&incompat64Bit != 0 {
		v.descSize = int64(le.Uint16(sb[0xfe:]))
		if v.descSize < minDescSize64Bit || v.descSize > min(v.blockSize, maxDescSize) || !isPowerOfTwo(v.descSize) {
			return fmt.Errorf("invalid group descriptor size %d", v.descSize)
		}
	}
	v.descPerBlock = uint64(v.blockSize / v.descSize)

	v.blocksCount = uint64(le.Uint32(sb[0x04:]))
	if v.incompat&incompat64Bit != 0 {
		v.blocksCount |= uint64(le.Uint32(sb[0x150:])) << 32
	}
	v.firstDataBlock = uint64(le.Uint32(sb[0x14:]))
	v.blocksPerGroup = uint64(le.Uint32(sb[0x20:]))
	v.inodesPerGroup = uint64(le.Uint32(sb[0x28:]))
	v.inodesCount = le.Uint32(sb[0x00:])

	if v.blocksCount == 0 || v.blocksCount > uint64(math.MaxInt64/v.blockSize) ||
		v.firstDataBlock >= v.blocksCount ||
		(v.firstDataBlock == 0 && v.blockSize == 1024 && v.clusterSize == 1024) {
		return errors.New("invalid block geometry")
	}
	inodesPerBlock := uint64(v.blockSize / v.inodeSize)
	if v.blocksPerGroup == 0 || v.inodesPerGroup < inodesPerBlock ||
		v.inodesPerGroup > uint64(v.blockSize)*8 || v.inodesPerGroup%8 != 0 ||
		v.inodesPerGroup%inodesPerBlock != 0 {
		return errors.New("invalid group geometry")
	}

	span := v.blocksCount - v.firstDataBlock
	v.groupsCount = (span + v.blocksPerGroup - 1) / v.blocksPerGroup
	if v.groupsCount > math.MaxUint32 ||
		v.groupsCount*v.inodesPerGroup != uint64(v.inodesCount) {
		return errors.New("inconsistent group and inode counts")
	}

	dbCount := (v.groupsCount + v.descPerBlock - 1) / v.descPerBlock
	if v.incompat&incompatMetaBG != 0 {
		v.firstMetaBG = uint64(le.Uint32(sb[0x104:]))
		if v.firstMetaBG > dbCount {
			return fmt.Errorf("first meta block group %d exceeds descriptor block count %d", v.firstMetaBG, dbCount)
		}
	}
	v.backupBGs[0] = uint64(le.Uint32(sb[0x24c:]))
	v.backupBGs[1] = uint64(le.Uint32(sb[0x250:]))
	return nil
}

func (v *FS) bgHasSuper(group uint64) bool {
	if group == 0 {
		return true
	}
	if v.compat&compatSparseSuper2 != 0 {
		return group == v.backupBGs[0] || group == v.backupBGs[1]
	}
	if group <= 1 || v.roCompat&roCompatSparseSuper == 0 {
		return true
	}
	if group&1 == 0 {
		return false
	}
	return isPowerOf(group, 3) || isPowerOf(group, 5) || isPowerOf(group, 7)
}

func isPowerOf(n, base uint64) bool {
	for n >= base {
		if n == base {
			return true
		}
		if n%base != 0 {
			return false
		}
		n /= base
	}
	return false
}

// descriptorBlock returns the filesystem block holding group descriptor block nr.
func (v *FS) descriptorBlock(nr uint64) uint64 {
	logicalSB := uint64(superblockOffset / v.blockSize)
	if v.incompat&incompatMetaBG == 0 || nr < v.firstMetaBG {
		return logicalSB + nr + 1
	}
	bg := v.descPerBlock * nr
	var hasSuper uint64
	if v.bgHasSuper(bg) {
		hasSuper = 1
	}
	if v.blockSize == 1024 && nr == 0 && v.firstDataBlock == 0 {
		hasSuper++
	}
	return hasSuper + bg*v.blocksPerGroup + v.firstDataBlock
}

type groupDesc struct {
	inodeTable uint64
	flags      uint16
}

func (v *FS) groupDesc(group uint64) (groupDesc, error) {
	if group >= v.groupsCount {
		return groupDesc{}, fmt.Errorf("block group %d is out of range", group)
	}
	nr := group / v.descPerBlock
	idx := int64(group % v.descPerBlock)

	v.mu.Lock()
	buf := v.descBlocks[nr]
	v.mu.Unlock()
	if buf == nil {
		blk := v.descriptorBlock(nr)
		if blk >= v.blocksCount {
			return groupDesc{}, fmt.Errorf("group descriptor block %d is outside the volume", blk)
		}
		buf = make([]byte, v.blockSize)
		if err := v.readBlock(buf, blk); err != nil {
			return groupDesc{}, fmt.Errorf("group descriptor block %d: %w", blk, err)
		}
		v.mu.Lock()
		const maxCachedDesc = 64
		if len(v.descBlocks) >= maxCachedDesc {
			clear(v.descBlocks)
		}
		v.descBlocks[nr] = buf
		v.mu.Unlock()
	}

	d := buf[idx*v.descSize : (idx+1)*v.descSize]
	inodeTable := uint64(le.Uint32(d[0x08:]))
	if v.descSize >= minDescSize64Bit {
		inodeTable |= uint64(le.Uint32(d[0x28:])) << 32
	}
	return groupDesc{
		inodeTable: inodeTable,
		flags:      le.Uint16(d[0x12:]),
	}, nil
}

func (v *FS) validDataBlock(blk, count uint64) bool {
	if blk == 0 || count == 0 || blk < v.firstDataBlock {
		return false
	}
	return blk <= v.blocksCount && count <= v.blocksCount-blk
}

func (v *FS) readBlock(p []byte, blk uint64) error {
	if blk >= v.blocksCount {
		return fmt.Errorf("block %d is outside the volume", blk)
	}
	return readFull(v.r, p, int64(blk)*v.blockSize)
}

func readFull(r io.ReaderAt, p []byte, off int64) error {
	n, err := r.ReadAt(p, off)
	if n == len(p) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

func isPowerOfTwo(n int64) bool { return n > 0 && n&(n-1) == 0 }
