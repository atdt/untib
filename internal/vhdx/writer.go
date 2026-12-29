// Package vhdx writes dynamic Virtual Hard Disk v2 (VHDX) images per [MS-VHDX].
package vhdx

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"sync"
	"unicode/utf16"

	"github.com/atdt/untib/internal/guid"
)

const (
	kib = 1 << 10
	mib = 1 << 20

	blockSize      = 2 * mib
	maxVirtualSize = 64 << 40 // 64 TiB MS-VHDX limit

	fileIDOffset       = 0
	header1Offset      = 64 * kib
	header2Offset      = 128 * kib
	regionTable1Offset = 192 * kib
	regionTable2Offset = 256 * kib

	logOffset  = 1 * mib
	logLength  = 1 * mib
	metaOffset = 2 * mib
	metaLength = 1 * mib
	batOffset  = 3 * mib

	headerSize      = 4 * kib
	regionTableSize = 64 * kib
	metaItemsOffset = 64 * kib

	payloadBlockZero         = 2
	payloadBlockFullyPresent = 6

	metaFlagVirtualDisk = 1 << 1
	metaFlagRequired    = 1 << 2
)

var (
	le     = binary.LittleEndian
	crc32c = crc32.MakeTable(crc32.Castagnoli)

	guidRegionBAT  = guid.Make(0x2dc27766, 0xf623, 0x4200, [8]byte{0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a, 0x08})
	guidRegionMeta = guid.Make(0x8b7ca206, 0x4790, 0x4b9a, [8]byte{0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88, 0x6e})

	guidMetaFileParams   = guid.Make(0xcaa16737, 0xfa36, 0x4d43, [8]byte{0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7, 0x6b})
	guidMetaDiskSize     = guid.Make(0x2fa54224, 0xcd1b, 0x4876, [8]byte{0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4, 0xb8})
	guidMetaPage83       = guid.Make(0xbeca12ab, 0xb2e6, 0x4523, [8]byte{0x93, 0xef, 0xc3, 0x09, 0xe0, 0x00, 0xc7, 0x46})
	guidMetaLogicalSect  = guid.Make(0x8141bf1d, 0xa96f, 0x4709, [8]byte{0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab, 0x5f})
	guidMetaPhysicalSect = guid.Make(0xcda348c7, 0x445d, 0x4471, [8]byte{0x9c, 0xc9, 0xe9, 0x88, 0x52, 0x51, 0xc5, 0x56})
)

// Writer builds a dynamic VHDX image in an empty os.File. ReadAt and WriteAt
// operate on virtual disk offsets and are safe for concurrent use; Close writes
// the VHDX headers, region tables, metadata, and block allocation table.
type Writer struct {
	f             *os.File
	virtualSize   int64
	sectorSize    uint32
	chunkRatio    uint64
	batRegionSize uint32

	mu      sync.RWMutex
	blocks  []int64 // payload block index -> 1 MiB-aligned file offset (0 = unallocated)
	nextOff int64
}

// Create prepares a dynamic VHDX writer over f for a disk of virtualSize bytes
// and sectorSize-byte logical sectors (0 defaults to 512; only 512 and 4096
// are valid per MS-VHDX).
func Create(f *os.File, virtualSize, sectorSize int64) (*Writer, error) {
	if sectorSize == 0 {
		sectorSize = 512
	}
	if sectorSize != 512 && sectorSize != 4096 {
		return nil, fmt.Errorf("vhdx: unsupported sector size %d (must be 512 or 4096)", sectorSize)
	}
	if virtualSize <= 0 || virtualSize > maxVirtualSize {
		return nil, fmt.Errorf("vhdx: virtual size %d out of range (1..%d)", virtualSize, maxVirtualSize)
	}
	if virtualSize%sectorSize != 0 {
		return nil, fmt.Errorf("vhdx: virtual size %d is not a multiple of %d-byte sector size", virtualSize, sectorSize)
	}

	chunkRatio := (uint64(1) << 23) * uint64(sectorSize) / blockSize
	dataBlocks := (uint64(virtualSize) + blockSize - 1) / blockSize
	totalBATEntries := dataBlocks + (dataBlocks+chunkRatio-1)/chunkRatio
	batRegionSize := alignUp(totalBATEntries*8, mib)

	return &Writer{
		f:             f,
		virtualSize:   virtualSize,
		sectorSize:    uint32(sectorSize),
		chunkRatio:    chunkRatio,
		batRegionSize: uint32(batRegionSize),
		blocks:        make([]int64, dataBlocks),
		nextOff:       batOffset + int64(batRegionSize),
	}, nil
}

func alignUp(n, align uint64) uint64 {
	return (n + align - 1) &^ (align - 1)
}

func isAllZero(p []byte) bool {
	for _, b := range p {
		if b != 0 {
			return false
		}
	}
	return true
}

func (w *Writer) blockOffset(idx int) int64 {
	w.mu.RLock()
	off := w.blocks[idx]
	w.mu.RUnlock()
	return off
}

func (w *Writer) allocBlock(idx int) int64 {
	w.mu.Lock()
	off := w.blocks[idx]
	if off == 0 {
		off = w.nextOff
		w.nextOff += blockSize
		w.blocks[idx] = off
	}
	w.mu.Unlock()
	return off
}

// WriteAt writes p at virtual disk offset off, allocating 2 MiB payload blocks
// on demand and skipping all-zero writes to unallocated blocks.
func (w *Writer) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 || off > w.virtualSize || int64(len(p)) > w.virtualSize-off {
		return 0, fmt.Errorf("vhdx: write offset %d len %d out of bounds for %d-byte disk", off, len(p), w.virtualSize)
	}
	written := 0
	for len(p) > 0 {
		idx := int(off / blockSize)
		inBlock := off % blockSize
		chunkLen := min(len(p), int(blockSize-inBlock))
		chunk := p[:chunkLen]

		fileOff := w.blockOffset(idx)
		if fileOff == 0 && !isAllZero(chunk) {
			fileOff = w.allocBlock(idx)
		}
		if fileOff != 0 {
			n, err := w.f.WriteAt(chunk, fileOff+inBlock)
			if err != nil {
				return written + n, err
			}
		}
		written += chunkLen
		off += int64(chunkLen)
		p = p[chunkLen:]
	}
	return written, nil
}

// ReadAt reads len(p) bytes from virtual disk offset off. Unallocated blocks
// and unwritten tails of allocated blocks read as zeros.
func (w *Writer) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("vhdx: negative read offset")
	}
	if off >= w.virtualSize {
		return 0, io.EOF
	}
	var eof error
	if int64(len(p)) > w.virtualSize-off {
		p, eof = p[:w.virtualSize-off], io.EOF
	}
	total := 0
	for len(p) > 0 {
		idx := int(off / blockSize)
		inBlock := off % blockSize
		chunkLen := min(len(p), int(blockSize-inBlock))
		chunk := p[:chunkLen]

		fileOff := w.blockOffset(idx)
		if fileOff == 0 {
			clear(chunk)
		} else {
			n, err := w.f.ReadAt(chunk, fileOff+inBlock)
			if err != nil && !errors.Is(err, io.EOF) {
				return total + n, err
			}
			clear(chunk[n:])
		}
		total += chunkLen
		off += int64(chunkLen)
		p = p[chunkLen:]
	}
	return total, eof
}

// Close finalizes the VHDX file by extending it to the end of the last
// allocated payload block and writing the BAT, metadata, region tables, and
// headers. It must be called after all ReadAt and WriteAt calls have returned;
// it does not close the underlying os.File.
func (w *Writer) Close() error {
	if err := w.f.Truncate(w.nextOff); err != nil {
		return err
	}
	if err := w.writeBAT(); err != nil {
		return err
	}
	if err := w.writeMetadata(); err != nil {
		return err
	}
	return w.writeHeaders()
}

func (w *Writer) writeBAT() error {
	bw := bufio.NewWriterSize(io.NewOffsetWriter(w.f, batOffset), 64*kib)
	var raw, zero [8]byte
	for b, fileOff := range w.blocks {
		entry := uint64(payloadBlockZero)
		if fileOff != 0 {
			entry = uint64(fileOff) | payloadBlockFullyPresent
		}
		le.PutUint64(raw[:], entry)
		if _, err := bw.Write(raw[:]); err != nil {
			return err
		}
		if uint64(b+1)%w.chunkRatio == 0 {
			// Interleaved zero sector-bitmap BAT entry.
			if _, err := bw.Write(zero[:]); err != nil {
				return err
			}
		}
	}
	return bw.Flush()
}

func (w *Writer) writeMetadata() error {
	type metaItem struct {
		id    [16]byte
		flags uint32
		data  []byte
	}
	var fileParams [8]byte
	le.PutUint32(fileParams[0:4], blockSize)

	var diskSize [8]byte
	le.PutUint64(diskSize[0:8], uint64(w.virtualSize))

	page83 := guid.Random()

	var sectSize [4]byte
	le.PutUint32(sectSize[0:4], w.sectorSize)

	const diskRequired = metaFlagVirtualDisk | metaFlagRequired
	items := [...]metaItem{
		{guidMetaFileParams, metaFlagRequired, fileParams[:]},
		{guidMetaDiskSize, diskRequired, diskSize[:]},
		{guidMetaPage83, diskRequired, page83[:]},
		{guidMetaLogicalSect, diskRequired, sectSize[:]},
		{guidMetaPhysicalSect, diskRequired, sectSize[:]},
	}

	var table [32 * (1 + len(items))]byte
	copy(table[0:8], "metadata")
	le.PutUint16(table[10:12], uint16(len(items)))

	var payloads []byte
	for i, it := range items {
		ent := table[32+i*32 : 32+(i+1)*32]
		copy(ent[0:16], it.id[:])
		le.PutUint32(ent[16:20], uint32(metaItemsOffset+len(payloads)))
		le.PutUint32(ent[20:24], uint32(len(it.data)))
		le.PutUint32(ent[24:28], it.flags)
		payloads = append(payloads, it.data...)
	}
	if _, err := w.f.WriteAt(table[:], metaOffset); err != nil {
		return err
	}
	_, err := w.f.WriteAt(payloads, metaOffset+metaItemsOffset)
	return err
}

func (w *Writer) writeHeaders() error {
	var fileID [520]byte
	copy(fileID[0:8], "vhdxfile")
	for i, r := range utf16.Encode([]rune("untib")) {
		le.PutUint16(fileID[8+i*2:10+i*2], r)
	}
	if _, err := w.f.WriteAt(fileID[:], fileIDOffset); err != nil {
		return err
	}

	fileWriteGUID := guid.Random()
	dataWriteGUID := guid.Random()
	writeHeader := func(off int64, seq uint64) error {
		var hdr [headerSize]byte
		copy(hdr[0:4], "head")
		le.PutUint64(hdr[8:16], seq)
		copy(hdr[16:32], fileWriteGUID[:])
		copy(hdr[32:48], dataWriteGUID[:])
		// LogGuid (48..64) and LogVersion (64..66) are zero (empty log).
		le.PutUint16(hdr[66:68], 1) // Version
		le.PutUint32(hdr[68:72], logLength)
		le.PutUint64(hdr[72:80], logOffset)
		le.PutUint32(hdr[4:8], crc32.Checksum(hdr[:], crc32c))
		_, err := w.f.WriteAt(hdr[:], off)
		return err
	}
	if err := writeHeader(header1Offset, 1); err != nil {
		return err
	}
	if err := writeHeader(header2Offset, 2); err != nil {
		return err
	}

	var reg [regionTableSize]byte
	copy(reg[0:4], "regi")
	le.PutUint32(reg[8:12], 2) // EntryCount
	putRegion := func(slot int, id [16]byte, off uint64, length uint32) {
		ent := reg[16+slot*32 : 16+(slot+1)*32]
		copy(ent[0:16], id[:])
		le.PutUint64(ent[16:24], off)
		le.PutUint32(ent[24:28], length)
		le.PutUint32(ent[28:32], 1) // Required
	}
	putRegion(0, guidRegionBAT, batOffset, w.batRegionSize)
	putRegion(1, guidRegionMeta, metaOffset, metaLength)
	le.PutUint32(reg[4:8], crc32.Checksum(reg[:], crc32c))

	if _, err := w.f.WriteAt(reg[:], regionTable1Offset); err != nil {
		return err
	}
	_, err := w.f.WriteAt(reg[:], regionTable2Offset)
	return err
}
