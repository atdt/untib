package tib

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	extIncompatMetaBG = 0x10
	extIncompat64Bit  = 0x80
	extInodeUninit    = 0x1
)

// extInodeBitmap is the inode bitmap block of one ext2/3/4 block group.
type extInodeBitmap struct {
	offset    int64
	bits      []byte // without trailing zero bytes
	size      int64  // bitmap length; the rest of the block is 0xff
	blockSize int64
}

func (b extInodeBitmap) block() []byte {
	out := make([]byte, b.blockSize)
	copy(out, b.bits)
	for i := b.size; i < b.blockSize; i++ {
		out[i] = 0xff
	}
	return out
}

// findExtInodeBitmaps returns the inode bitmaps that the archive stores apart
// from the partition data. An error skips that volume, so the rest stays
// readable.
func findExtInodeBitmaps(r io.ReaderAt, layers []diskLayer, warn WarnFunc) []extInodeBitmap {
	var out []extInodeBitmap
	for _, l := range layers {
		if l.inodeBitmap == nil {
			continue
		}
		found, err := volumeInodeBitmaps(r, l)
		if err != nil {
			if l.mayBe("ext") {
				warnf(warn, "cannot restore inode bitmaps of %s: %v", l.name(), err)
			}
			continue
		}
		out = append(out, found...)
	}
	return out
}

func volumeInodeBitmaps(r io.ReaderAt, l diskLayer) ([]extInodeBitmap, error) {
	le := binary.LittleEndian
	sb := make([]byte, 1024)
	if l.size < 2048 {
		return nil, nil
	}
	if err := readFullAt(r, sb, l.offset+1024); err != nil {
		return nil, err
	}
	if le.Uint16(sb[0x38:]) != 0xef53 {
		return nil, nil
	}
	stored, err := l.inodeBitmap()
	if err != nil || len(stored) == 0 {
		return nil, err
	}

	inodes := int64(le.Uint32(sb[0x00:]))
	firstBlock := int64(le.Uint32(sb[0x14:]))
	logBlock := le.Uint32(sb[0x18:])
	perGroup := int64(le.Uint32(sb[0x28:]))
	incompat := le.Uint32(sb[0x60:])
	if incompat&extIncompatMetaBG != 0 {
		return nil, errors.New("meta_bg is not supported")
	}
	descSize := int64(32)
	if incompat&extIncompat64Bit != 0 {
		descSize = int64(le.Uint16(sb[0xfe:]))
	}
	if logBlock > 6 || perGroup == 0 || perGroup%8 != 0 || perGroup/8 > 1024<<logBlock || descSize < 32 {
		return nil, errors.New("invalid ext superblock")
	}
	blockSize := int64(1024) << logBlock
	size := perGroup / 8
	groups := inodes / perGroup
	if int64(len(stored)) > groups*size {
		return nil, fmt.Errorf("stored bitmap is %d bytes, want at most %d", len(stored), groups*size)
	}
	descOffset := (firstBlock + 1) * blockSize
	if groups*descSize > min(l.size-descOffset, defaultMaxRecordSize) {
		return nil, errors.New("group descriptors exceed the volume or size limit")
	}
	descs := make([]byte, groups*descSize)
	if err := readFullAt(r, descs, l.offset+descOffset); err != nil {
		return nil, err
	}

	var out []extInodeBitmap
	for i := range groups {
		groupBits := stored[:min(size, int64(len(stored)))]
		stored = stored[len(groupBits):]
		desc := descs[i*descSize:][:descSize]
		if le.Uint16(desc[0x12:])&extInodeUninit != 0 {
			continue
		}
		block := uint64(le.Uint32(desc[0x04:]))
		if descSize >= 64 {
			block |= uint64(le.Uint32(desc[0x24:])) << 32
		}
		off, ok := checkedMulInt64(block, uint64(blockSize))
		if !ok || off > l.size-blockSize {
			return nil, fmt.Errorf("inode bitmap of group %d lies outside the volume", i)
		}
		out = append(out, extInodeBitmap{offset: l.offset + off, bits: groupBits, size: size, blockSize: blockSize})
	}
	return out, nil
}
