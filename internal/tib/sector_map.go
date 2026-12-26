package tib

import (
	"bytes"
	"cmp"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"math/bits"
	"slices"
	"sync"
	"time"

	"github.com/klauspost/compress/zlib"
)

const (
	tagOffset        uint16 = 0x00
	tagLength        uint16 = 0x01
	tagPerChunk      uint16 = 0x04
	tagSectorOffset  uint16 = 0x05
	tagEntries       uint16 = 0x06
	tagChunkMD5s     uint16 = 0x5D
	tagChunkMD5sLen  uint16 = 0x5E
	tagSliceTime     uint16 = 0x60
	tagPasswordHash  uint16 = 0x62
	tagUncompressed  uint16 = 0x63
	tagIndexed64     uint16 = 0xC7
	tagEncryption    uint16 = 0xC9
	tagInodeBits     uint16 = 0xCC
	tagInodeBitsLen  uint16 = 0xCD
	tagWidePerChunkA uint16 = 0xFA
	tagWidePerChunkB uint16 = 0xF4
)

// Chunk describes one stored chunk inside a ChunkMap.
type Chunk struct {
	Block  uint64
	Offset int64
	Size   int
	md5    []byte // nil disables verification
}

// ChunkMap holds the decoded header and entry table of a disk or partition map.
type ChunkMap struct {
	Tags         map[uint16]uint64
	BlockSize    int
	PerChunk     int
	Chunks       []Chunk
	Indexed      bool
	Uncompressed bool
	ByteOffset   int64
}

// NominalEnd returns the nominal byte offset immediately past the last stored
// chunk (excluding leading ByteOffset padding) for non-indexed maps. The final
// chunk may contain trailing padding past the actual image size. It returns
// false for indexed maps (whose block positions are stored in chunk payloads),
// empty maps, or on integer overflow.
func (m *ChunkMap) NominalEnd() (int64, bool) {
	if m.Indexed || len(m.Chunks) == 0 || m.PerChunk <= 0 || m.BlockSize <= 0 || m.ByteOffset < 0 {
		return 0, false
	}
	last := m.Chunks[len(m.Chunks)-1].Block
	blocks, carry := bits.Add64(last, uint64(m.PerChunk), 0)
	if carry != 0 {
		return 0, false
	}
	span, ok := checkedMulInt64(blocks, uint64(m.BlockSize))
	if !ok {
		return 0, false
	}
	return max(0, span-m.ByteOffset), true
}

// SliceMap describes one disk or partition entry in a slice directory.
type SliceMap struct {
	DiskDescriptor
	MapOffset int64
	MapEnd    int64
	tags      map[uint16][]byte
}

// sectorSlice holds one slice's timestamp and disk/partition maps.
type sectorSlice struct {
	timestamp time.Time
	maps      []SliceMap
}

type sliceBounds struct {
	start int64
	end   int64
}

func parseSliceMap(tags map[uint16][]byte) (SliceMap, bool, error) {
	if isNonDiskRecord(tags) {
		return SliceMap{}, false, nil
	}
	offset, okOff, err := tagUint(tags, tagOffset)
	if err != nil {
		return SliceMap{}, false, err
	}
	length, okLen, err := tagUint(tags, tagLength)
	if err != nil {
		return SliceMap{}, false, err
	}
	if !okOff || !okLen || length == 0 {
		return SliceMap{}, false, nil
	}
	mapEnd, ok := checkedAddInt64(offset, length)
	if !ok {
		return SliceMap{}, false, fmt.Errorf("map range 0x%x+0x%x overflows", offset, length)
	}
	desc, err := decodeDiskDescriptor(tags, "")
	if err != nil {
		return SliceMap{}, false, err
	}
	return SliceMap{
		DiskDescriptor: desc,
		MapOffset:      int64(offset),
		MapEnd:         mapEnd,
		tags:           tags,
	}, true, nil
}

func (m SliceMap) inodeBitmapReader(r io.ReaderAt) func() ([]byte, error) {
	return func() ([]byte, error) {
		return readTaggedRange(r, m.tags, tagInodeBits, tagInodeBitsLen, "inode bitmap")
	}
}

func (m SliceMap) setChunkMD5s(r io.ReaderAt, cm *ChunkMap, warn WarnFunc) error {
	if cm.Indexed {
		return nil
	}
	off, okOff, errOff := tagUint(m.tags, tagChunkMD5s)
	length, okLen, errLen := tagUint(m.tags, tagChunkMD5sLen)
	if err := errors.Join(errOff, errLen); err != nil {
		warnf(warn, "partition %d: not checking chunk MD5s: %v", m.Partition, err)
		return nil
	}
	if !okOff && !okLen {
		return nil
	}
	if okOff != okLen {
		warnf(warn, "partition %d: not checking chunk MD5s: table offset or length is missing", m.Partition)
		return nil
	}
	// A 12-byte map entry has a 16-byte digest, so the MD5 table
	// can exceed defaultMaxRecordSize even when the entry table fits.
	if length != uint64(len(cm.Chunks))*md5.Size {
		warnf(warn, "partition %d: not checking chunk MD5s: table is %d bytes for %d chunks", m.Partition, length, len(cm.Chunks))
		return nil
	}
	if _, ok := checkedAddInt64(off, length); !ok {
		return fmt.Errorf("partition %d: chunk MD5 table range 0x%x+0x%x overflows", m.Partition, off, length)
	}
	sums := make([]byte, length)
	if err := readFullAt(r, sums, int64(off)); err != nil {
		return fmt.Errorf("partition %d: chunk MD5 table at 0x%x: %w", m.Partition, off, err)
	}
	for i := range cm.Chunks {
		cm.Chunks[i].md5 = sums[i*md5.Size:][:md5.Size]
	}
	return nil
}

func parseSliceDirectory(data []byte) ([]sectorSlice, error) {
	var out []sectorSlice
	partNum := 0
	err := forEachTaggedRecord(data, func(tags map[uint16][]byte) error {
		if ts, ok, err := tagUint(tags, tagSliceTime); err != nil {
			return err
		} else if ok {
			var t time.Time
			if ts > 0 {
				t = time.Unix(int64(ts), 0).UTC()
			}
			out = append(out, sectorSlice{timestamp: t})
			partNum = 0
		} else if sm, ok, err := parseSliceMap(tags); err != nil {
			return err
		} else if ok {
			if len(out) == 0 {
				out = append(out, sectorSlice{})
			}
			if sm.Kind == "partition" {
				partNum++
				sm.Partition = partNum
			}
			last := len(out) - 1
			out[last].maps = append(out[last].maps, sm)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("malformed slice directory: %w", err)
	}
	if slices.ContainsFunc(out, func(s sectorSlice) bool { return len(s.maps) > 0 }) {
		return out, nil
	}
	return nil, nil
}

var errAdler32Mismatch = errors.New("Adler-32 mismatch")

// checkAdler32 returns the data before the checksum even if they do not match.
func checkAdler32(stored []byte) ([]byte, error) {
	if len(stored) < 4 {
		return nil, errAdler32Mismatch
	}
	data := stored[:len(stored)-4]
	want := binary.LittleEndian.Uint32(stored[len(stored)-4:])
	if adler32.Checksum(data) != want {
		return data, errAdler32Mismatch
	}
	return data, nil
}

// decodeBuffers holds memory that successive decode calls can reuse. Decoded
// data may share this memory and is valid only until the next call.
type decodeBuffers struct {
	stored []byte
	out    []byte
}

var decodeBufPool = sync.Pool{New: func() any { return new(decodeBuffers) }}

// outBuf returns an empty slice with capacity exactly n, because the zstd
// decoder uses the capacity as its output limit.
func (b *decodeBuffers) outBuf(n int) []byte {
	b.out = slices.Grow(b.out[:0], n)
	return b.out[:0:n]
}

type zlibDecoder struct {
	src bytes.Reader
	zr  io.ReadCloser
}

var zlibDecoderPool = sync.Pool{New: func() any { return new(zlibDecoder) }}

// inflateZlib returns the data it could decode along with any error.
func inflateZlib(raw []byte, maxBytes int64, bufs *decodeBuffers) ([]byte, error) {
	d := zlibDecoderPool.Get().(*zlibDecoder)
	defer zlibDecoderPool.Put(d)
	return d.inflate(raw, maxBytes, bufs)
}

func (d *zlibDecoder) inflate(raw []byte, maxBytes int64, bufs *decodeBuffers) ([]byte, error) {
	d.src.Reset(raw)
	defer d.src.Reset(nil)
	if d.zr == nil {
		zr, err := zlib.NewReader(&d.src)
		if err != nil {
			return nil, err
		}
		d.zr = zr
	} else if err := d.zr.(zlib.Resetter).Reset(&d.src, nil); err != nil {
		return nil, err
	}
	out := bytes.NewBuffer(bufs.out[:0])
	_, readErr := out.ReadFrom(io.LimitReader(d.zr, maxBytes+1))
	bufs.out = out.Bytes()
	closeErr := d.zr.Close()
	if int64(len(bufs.out)) > maxBytes {
		return bufs.out[:maxBytes], fmt.Errorf("%w (%d bytes)", errDecompressedLimit, maxBytes)
	}
	return bufs.out, cmp.Or(readErr, closeErr)
}

// loadChunkMap reads and decodes a chunk map spanning stream offsets [start, end) in r.
func loadChunkMap(r io.ReaderAt, start, end int64) (*ChunkMap, error) {
	if start < 0 || end <= start {
		return nil, fmt.Errorf("invalid chunk map range 0x%x..0x%x", start, end)
	}
	if end-start > defaultMaxRecordSize {
		return nil, fmt.Errorf("chunk map at 0x%x exceeds %d-byte limit", start, defaultMaxRecordSize)
	}
	raw := make([]byte, end-start)
	if err := readFullAt(r, raw, start); err != nil {
		return nil, fmt.Errorf("chunk map at 0x%x: %w", start, err)
	}
	hdrLen := int(raw[0])
	if 1+hdrLen > len(raw) {
		return nil, fmt.Errorf("chunk map header at 0x%x overruns map", start)
	}
	rawTags, err := readTags(raw[1 : 1+hdrLen])
	if err != nil {
		return nil, fmt.Errorf("chunk map at 0x%x: %w", start, err)
	}
	tags := make(map[uint16]uint64, len(rawTags))
	for k, v := range rawTags {
		if val, err := decodeUintLE(v); err == nil {
			tags[k] = val
		}
	}

	sectorSize, okSS, err := tagUint(rawTags, tagSectorSize)
	if err != nil {
		return nil, fmt.Errorf("chunk map at 0x%x: %w", start, err)
	}
	nEntries, okN, err := tagUint(rawTags, tagEntries)
	if err != nil {
		return nil, fmt.Errorf("chunk map at 0x%x: %w", start, err)
	}
	if !okSS || !okN {
		return nil, fmt.Errorf("chunk map at 0x%x is missing required tags", start)
	}
	clusterSectors, hasCluster, err := tagUint(rawTags, tagClusterSectors)
	if err != nil {
		return nil, fmt.Errorf("chunk map at 0x%x: %w", start, err)
	}
	if !hasCluster {
		clusterSectors = 1
	}

	_, hasWideA := rawTags[tagWidePerChunkA]
	_, hasWideB := rawTags[tagWidePerChunkB]
	hasWide := hasWideA || hasWideB
	indexed := !hasCluster && !hasWide
	_, hasIndexed64 := rawTags[tagIndexed64]

	width := 12
	if hasWide || (indexed && hasIndexed64) {
		width = 20
	} else if indexed {
		width = 16
	}

	var perChunk uint64
	for _, t := range []uint16{tagWidePerChunkA, tagWidePerChunkB, tagPerChunk} {
		v, ok, err := tagUint(rawTags, t)
		if err != nil {
			return nil, fmt.Errorf("chunk map at 0x%x: %w", start, err)
		}
		if ok {
			perChunk = v
			break
		}
	}
	if sectorSize == 0 || clusterSectors == 0 || perChunk == 0 ||
		clusterSectors > uint64(defaultMaxRecordSize)/sectorSize {
		return nil, fmt.Errorf("chunk map at 0x%x has invalid geometry", start)
	}
	blockSize := sectorSize * clusterSectors
	stride := blockSize
	if indexed {
		stride += 4
	}
	if perChunk > uint64(defaultMaxRecordSize)/stride {
		return nil, fmt.Errorf("chunk map at 0x%x has invalid geometry", start)
	}
	sectorOffset, _, err := tagUint(rawTags, tagSectorOffset)
	if err != nil {
		return nil, fmt.Errorf("chunk map at 0x%x: %w", start, err)
	}
	byteOffset, ok := checkedMulInt64(sectorOffset, sectorSize)
	if !ok {
		return nil, fmt.Errorf("chunk map at 0x%x has invalid sector offset", start)
	}
	if nEntries > uint64(defaultMaxRecordSize)/uint64(width) {
		return nil, fmt.Errorf("entry table at 0x%x exceeds %d-byte limit", start, defaultMaxRecordSize)
	}
	tableSize := int64(nEntries) * int64(width)

	_, uncompressed := rawTags[tagUncompressed]
	body := raw[1+hdrLen:]
	var table []byte
	if uncompressed {
		want := int(tableSize)
		if len(body) < want+4 {
			return nil, fmt.Errorf("truncated entry table at 0x%x", start)
		}
		table, err = checkAdler32(body[:want+4])
		if err != nil {
			return nil, fmt.Errorf("entry table at 0x%x: %w", start, err)
		}
	} else {
		table, err = inflateZlib(body, tableSize, new(decodeBuffers))
		if err != nil {
			return nil, fmt.Errorf("entry table at 0x%x: %w", start, err)
		}
	}

	chunks, err := decodeEntries(table, int(nEntries), width, int(perChunk), indexed)
	if err != nil {
		return nil, err
	}
	return &ChunkMap{
		Tags:         tags,
		BlockSize:    int(blockSize),
		PerChunk:     int(perChunk),
		Chunks:       chunks,
		Indexed:      indexed,
		Uncompressed: uncompressed,
		ByteOffset:   byteOffset,
	}, nil
}

func decodeEntries(table []byte, n, width, perChunk int, indexed bool) ([]Chunk, error) {
	if len(table) != width*n {
		return nil, fmt.Errorf("entry table is %d bytes, expected %d", len(table), width*n)
	}
	// Entries are stored transposed as width byte planes of length n.
	planeUint := func(lo, hi, i int) uint64 {
		var v uint64
		for p := hi - 1; p >= lo; p-- {
			v = (v << 8) | uint64(table[p*n+i])
		}
		return v
	}

	chunks := make([]Chunk, 0, n)
	var end int64
	var prevKey uint64
	for i := range n {
		v := planeUint(0, 8, i)
		size := int(planeUint(8, 12, i))
		var off int64
		var ok bool
		if v&1 != 0 {
			off = end - int64(v>>1)
			if off < 0 {
				return nil, fmt.Errorf("entry %d: negative offset %d", i, off)
			}
		} else {
			off, ok = checkedAddInt64(uint64(end), v>>1)
			if !ok {
				return nil, fmt.Errorf("entry %d: offset overflow", i)
			}
		}
		end, ok = checkedAddInt64(uint64(off), uint64(size))
		if !ok {
			return nil, fmt.Errorf("entry %d: offset overflow", i)
		}

		var first uint64
		if indexed || width == 20 {
			if size == 0 {
				return nil, fmt.Errorf("entry %d: size 0 in a %d-byte map", i, width)
			}
			storedKey := planeUint(12, width, i)
			if indexed {
				first = storedKey
				if i > 0 && first <= prevKey {
					return nil, fmt.Errorf("entry %d: non-increasing key %d", i, first)
				}
			} else {
				var carry uint64
				if i > 0 {
					first, carry = bits.Add64(prevKey, 1, 0)
					if carry != 0 {
						return nil, fmt.Errorf("entry %d: block key overflow", i)
					}
				}
				first, carry = bits.Add64(first, storedKey, 0)
				if carry != 0 {
					return nil, fmt.Errorf("entry %d: block key overflow", i)
				}
			}
			prevKey = first
		} else if size == 0 {
			continue
		} else {
			first = uint64(i) * uint64(perChunk)
		}
		chunks = append(chunks, Chunk{Block: first, Offset: off, Size: size})
	}
	return chunks, nil
}

// decodeChunkPayload returns the data it could decode along with any error.
func decodeChunkPayload(payload []byte, uncompressed bool, maxBytes int64, bufs *decodeBuffers) ([]byte, error) {
	if !uncompressed {
		return inflateZlib(payload, maxBytes, bufs)
	}
	data, err := checkAdler32(payload)
	if int64(len(data)) > maxBytes {
		return data[:maxBytes], fmt.Errorf("%w (%d bytes)", errDecompressedLimit, maxBytes)
	}
	return data, err
}

// decodeChunk reads and decodes one stored chunk, calling emit for each
// contiguous run of present blocks with its starting block index and block
// bytes. It returns the number of blocks in the chunk. The bytes passed to emit
// may share memory with bufs.
func decodeChunk(r io.ReaderAt, c Chunk, m *ChunkMap, bufs *decodeBuffers, emit func(absBlock uint64, data []byte) error) (int, error) {
	bitmap, data, err := unpackChunk(r, c, m, bufs)
	if err != nil {
		return 0, fmt.Errorf("chunk at 0x%x: %w", c.Offset, err)
	}
	if emit != nil {
		err = emitBlocks(c, m, bitmap, data, emit)
	}
	stride := m.BlockSize
	if m.Indexed {
		stride += 4
	}
	return len(data) / stride, err
}

// unpackChunk returns a chunk's presence bitmap (nil in an indexed map) and
// uncompressed data. If the chunk is damaged, it returns an error with
// whatever it could decode.
func unpackChunk(r io.ReaderAt, c Chunk, m *ChunkMap, bufs *decodeBuffers) (bitmap, data []byte, err error) {
	if c.Size < 0 || int64(c.Size) > defaultMaxRecordSize {
		return nil, nil, fmt.Errorf("invalid stored size %d", c.Size)
	}
	raw := slices.Grow(bufs.stored[:0], c.Size)[:c.Size]
	bufs.stored = raw
	if err := readFullAt(r, raw, c.Offset); err != nil {
		return nil, nil, err
	}
	if m.Indexed {
		stride := 4 + m.BlockSize
		data, err := decodeChunkPayload(raw, m.Uncompressed, int64(m.PerChunk)*int64(stride), bufs)
		if err == nil && len(data)%stride != 0 {
			err = fmt.Errorf("%d bytes of %d-byte indexed blocks", len(data), stride)
		}
		return nil, data, err
	}

	nb := (m.PerChunk + 7) / 8
	if len(raw) < nb {
		return nil, nil, fmt.Errorf("smaller than its %d-byte bitmap", nb)
	}
	bitmap = raw[:nb]
	present := 0
	for b := range m.PerChunk {
		if bitmap[b/8]&(1<<uint(b%8)) != 0 {
			present++
		}
	}
	data, err = decodeChunkPayload(raw[nb:], m.Uncompressed, int64(present)*int64(m.BlockSize), bufs)
	if err != nil {
		return bitmap, data, err
	}
	if len(data) != present*m.BlockSize {
		return bitmap, data, fmt.Errorf("%d bytes for %d blocks", len(data), present)
	}
	if c.md5 != nil {
		h := md5.New()
		h.Write(bitmap)
		h.Write(data)
		if !bytes.Equal(h.Sum(nil), c.md5) {
			return bitmap, data, errors.New("MD5 mismatch")
		}
	}
	return bitmap, data, nil
}

// emitBlocks calls emit for each run of present blocks that data holds in full.
func emitBlocks(c Chunk, m *ChunkMap, bitmap, data []byte, emit func(absBlock uint64, data []byte) error) error {
	bs := m.BlockSize
	if m.Indexed {
		high := c.Block &^ 0xFFFFFFFF
		for stride := 4 + bs; len(data) >= stride; data = data[stride:] {
			if err := emit(high|uint64(binary.LittleEndian.Uint32(data)), data[4:stride]); err != nil {
				return err
			}
		}
		return nil
	}
	have := len(data) / bs
	k := 0
	for b := 0; b < 8*len(bitmap) && b < m.PerChunk && k < have; {
		if bitmap[b/8]&(1<<uint(b%8)) == 0 {
			b++
			continue
		}
		startB, startK := b, k
		for b < m.PerChunk && k < have && bitmap[b/8]&(1<<uint(b%8)) != 0 {
			b++
			k++
		}
		if err := emit(c.Block+uint64(startB), data[startK*bs:k*bs]); err != nil {
			return err
		}
	}
	return nil
}
