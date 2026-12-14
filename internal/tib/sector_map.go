package tib

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"math"
	"math/bits"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	tagOffset         uint16 = 0x00
	tagLength         uint16 = 0x01
	tagSectorSize     uint16 = 0x02
	tagClusterSectors uint16 = 0x03
	tagPerChunk       uint16 = 0x04
	tagSectorOffset   uint16 = 0x05
	tagEntries        uint16 = 0x06
	tagFirstSector    uint16 = 0x11
	tagSectors        uint16 = 0x12
	tagClusters       uint16 = 0x14
	tagFreeClusters   uint16 = 0x15
	tagLabel          uint16 = 0x22
	tagDisk           uint16 = 0x48
	tagDiskName       uint16 = 0x58
	tagSliceTime      uint16 = 0x60
	tagPasswordHash   uint16 = 0x62
	tagUncompressed   uint16 = 0x63
	tagExtra1         uint16 = 0x69
	tagDriveLetter    uint16 = 0x6B
	tagDevice         uint16 = 0x81
	tagIndexed64      uint16 = 0xC7
	tagEncryption     uint16 = 0xC9
	tagLabelUTF16     uint16 = 0xCB
	tagExtra2         uint16 = 0xE9
	tagWidePerChunkA  uint16 = 0xFA
	tagWidePerChunkB  uint16 = 0xF4
)

var fsTypes = []struct {
	tag  uint16
	name string
}{
	{0x0D, "NTFS"},
	{0x65, "FAT12"},
	{0x0E, "FAT16"},
	{0x0F, "FAT32"},
}

// Chunk describes one stored chunk inside a ChunkMap.
type Chunk struct {
	Block  uint64
	Offset int64
	Size   int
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

func checkedAddInt64(a, b uint64) (int64, bool) {
	sum, carry := bits.Add64(a, b, 0)
	if carry != 0 || sum > math.MaxInt64 {
		return 0, false
	}
	return int64(sum), true
}

func checkedMulInt64(a, b uint64) (int64, bool) {
	hi, lo := bits.Mul64(a, b)
	if hi != 0 || lo > math.MaxInt64 {
		return 0, false
	}
	return int64(lo), true
}

// MinImageSize returns the minimum image size implied by the last stored chunk,
// and false if the map contains no chunks or the implied size overflows int64.
func (m *ChunkMap) MinImageSize() (int64, bool) {
	if len(m.Chunks) == 0 || m.PerChunk <= 0 || m.BlockSize <= 0 || m.ByteOffset < 0 {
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
	Kind           string // "disk", "partition", or "raw"
	Partition      int    // 1-based partition number within its slice (0 for disk/raw)
	MapOffset      int64
	MapEnd         int64
	Size           int64
	HasSize        bool
	Label          string
	UsedSize       int64
	HasUsedSize    bool
	FSType         string
	Drive          string
	FirstSector    uint64
	HasFirstSector bool
	DiskSectorSize int64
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

func readTags(buf []byte) (map[uint16][]byte, error) {
	c := newCursor(buf)
	out := make(map[uint16][]byte)
	for c.remaining() > 0 {
		tag := c.u16()
		length := int(c.u8())
		if length&0x80 != 0 {
			length = (length&0x7F)<<8 | int(c.u8())
		}
		val := c.take(length)
		if c.err != nil {
			return nil, c.err
		}
		out[tag] = val
	}
	return out, nil
}

func decodeUintLE(b []byte) uint64 {
	var buf [8]byte
	copy(buf[:], b)
	return binary.LittleEndian.Uint64(buf[:])
}

func tagUint(tags map[uint16][]byte, tag uint16) (uint64, bool) {
	raw, ok := tags[tag]
	if !ok {
		return 0, false
	}
	return decodeUintLE(raw), true
}

func decode8BitLabel(raw []byte) string {
	if utf8.Valid(raw) {
		return string(raw)
	}
	runes := make([]rune, len(raw))
	for i, b := range raw {
		runes[i] = rune(b)
	}
	return string(runes)
}

func decodeASCIIReplace(raw []byte) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, c := range raw {
		if c < 0x80 {
			b.WriteByte(c)
		} else {
			b.WriteRune(utf8.RuneError)
		}
	}
	return b.String()
}

func decodeDrive(tags map[uint16][]byte) string {
	letter := bytes.TrimRight(tags[tagDriveLetter], "\x00")
	if len(letter) == 1 && ((letter[0] >= 'a' && letter[0] <= 'z') || (letter[0] >= 'A' && letter[0] <= 'Z')) {
		return string(letter) + ":"
	}
	return ""
}

func volumeLabel(tags map[uint16][]byte, fsType string) string {
	if label := decodeUTF16LELabel(tags[tagLabelUTF16]); label != "" {
		return label
	}
	raw := tags[tagLabel]
	if fsType == "NTFS" {
		return decodeUTF16LELabel(raw)
	}
	if strings.HasPrefix(fsType, "FAT") {
		if len(raw) > 11 {
			raw = raw[:11]
		}
		replaced := bytes.ReplaceAll(raw, []byte{0}, []byte{' '})
		return strings.TrimRight(decode8BitLabel(replaced), " ")
	}
	return strings.TrimRight(decode8BitLabel(raw), "\x00 ")
}

func decodeLabel(tags map[uint16][]byte, fsType, drive string) string {
	var parts []string
	if lbl := volumeLabel(tags, fsType); lbl != "" {
		parts = append(parts, lbl)
	}
	if raw := tags[tagDiskName]; len(raw) > 0 {
		if s := strings.TrimRight(decodeASCIIReplace(raw), "\x00"); s != "" {
			parts = append(parts, s)
		}
	}
	if raw := tags[tagDevice]; len(raw) > 1 {
		n := int(raw[0])
		body := raw
		if n < len(raw) {
			body = raw[1 : 1+n]
		}
		device := strings.TrimRight(decodeASCIIReplace(body), "\x00")
		if device != "" && device != strings.TrimSuffix(drive, ":") {
			parts = append(parts, device)
		}
	}
	return strings.Join(parts, ", ")
}

func usedSize(tags map[uint16][]byte, sectorSize uint64, hasSectorSize bool) (int64, bool) {
	total, okT := tagUint(tags, tagClusters)
	free, okF := tagUint(tags, tagFreeClusters)
	if !okT || !okF || free > total || !hasSectorSize || sectorSize == 0 {
		return 0, false
	}
	spc, ok := tagUint(tags, tagClusterSectors)
	if !ok {
		spc = 1
	}
	if spc == 0 {
		return 0, false
	}
	clusterBytes, ok := checkedMulInt64(sectorSize, spc)
	if !ok {
		return 0, false
	}
	return checkedMulInt64(total-free, uint64(clusterBytes))
}

func parseSliceMap(tags map[uint16][]byte) (SliceMap, bool, error) {
	if _, ok := tags[tagExtra1]; ok {
		return SliceMap{}, false, nil
	}
	if _, ok := tags[tagExtra2]; ok {
		return SliceMap{}, false, nil
	}
	offset, okOff := tagUint(tags, tagOffset)
	length, okLen := tagUint(tags, tagLength)
	if !okOff || !okLen || length == 0 {
		return SliceMap{}, false, nil
	}
	mapEnd, ok := checkedAddInt64(offset, length)
	if !ok {
		return SliceMap{}, false, fmt.Errorf("map range 0x%x+0x%x overflows", offset, length)
	}

	sectorSize, hasSectorSize := tagUint(tags, tagSectorSize)
	sectors, hasSectors := tagUint(tags, tagSectors)
	var size int64
	hasSize := hasSectorSize && hasSectors
	if hasSize {
		size, ok = checkedMulInt64(sectorSize, sectors)
		if !ok {
			return SliceMap{}, false, fmt.Errorf("image size (%d * %d) overflows", sectorSize, sectors)
		}
	}

	kind := "partition"
	if _, ok := tags[tagDisk]; ok {
		kind = "disk"
	}
	var drive string
	var used int64
	var hasUsed bool
	if kind == "partition" {
		drive = decodeDrive(tags)
		used, hasUsed = usedSize(tags, sectorSize, hasSectorSize)
	}
	var fsType string
	for _, ft := range fsTypes {
		if _, ok := tags[ft.tag]; ok {
			fsType = ft.name
			break
		}
	}
	firstSector, hasFirst := tagUint(tags, tagFirstSector)
	var diskSectorSize int64
	if kind == "disk" && hasSectorSize {
		if sectorSize > math.MaxInt64 {
			return SliceMap{}, false, fmt.Errorf("sector size %d overflows", sectorSize)
		}
		diskSectorSize = int64(sectorSize)
	}

	return SliceMap{
		Kind:           kind,
		MapOffset:      int64(offset),
		MapEnd:         mapEnd,
		Size:           size,
		HasSize:        hasSize,
		Label:          decodeLabel(tags, fsType, drive),
		UsedSize:       used,
		HasUsedSize:    hasUsed,
		FSType:         fsType,
		Drive:          drive,
		FirstSector:    firstSector,
		HasFirstSector: hasFirst,
		DiskSectorSize: diskSectorSize,
	}, true, nil
}

func parseSliceDirectory(data []byte) ([]sectorSlice, error) {
	c := newCursor(data)
	var out []sectorSlice
	partNum := 0
	for c.remaining() > 0 {
		size := int(c.u16())
		if c.err != nil {
			return nil, fmt.Errorf("malformed slice directory: %w", c.err)
		}
		if size < 2 {
			return nil, fmt.Errorf("malformed slice directory: record size %d", size)
		}
		raw := c.take(size - 2)
		if c.err != nil {
			return nil, fmt.Errorf("malformed slice directory: %w", c.err)
		}
		tags, err := readTags(raw)
		if err != nil {
			return nil, fmt.Errorf("malformed slice directory: %w", err)
		}
		if ts, ok := tagUint(tags, tagSliceTime); ok {
			var t time.Time
			if ts > 0 {
				t = time.Unix(int64(ts), 0).UTC()
			}
			out = append(out, sectorSlice{timestamp: t})
			partNum = 0
		} else if sm, ok, err := parseSliceMap(tags); err != nil {
			return nil, fmt.Errorf("malformed slice directory: %w", err)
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
	}
	if slices.ContainsFunc(out, func(s sectorSlice) bool { return len(s.maps) > 0 }) {
		return out, nil
	}
	return nil, nil
}

var errAdler32Mismatch = errors.New("Adler-32 mismatch")

func checkAdler32(stored []byte) ([]byte, error) {
	if len(stored) < 4 {
		return nil, errAdler32Mismatch
	}
	data := stored[:len(stored)-4]
	want := binary.LittleEndian.Uint32(stored[len(stored)-4:])
	if adler32.Checksum(data) != want {
		return nil, errAdler32Mismatch
	}
	return data, nil
}

func inflateZlib(raw []byte, maxBytes int64) ([]byte, error) {
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	out, readErr := readAllLimited(zr, maxBytes)
	closeErr := zr.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return out, nil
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
		tags[k] = decodeUintLE(v)
	}

	sectorSize, okSS := tags[tagSectorSize]
	nEntries, okN := tags[tagEntries]
	if !okSS || !okN {
		return nil, fmt.Errorf("chunk map at 0x%x is missing required tags", start)
	}
	clusterSectors, hasCluster := tags[tagClusterSectors]
	if !hasCluster {
		clusterSectors = 1
	}

	_, hasWideA := tags[tagWidePerChunkA]
	_, hasWideB := tags[tagWidePerChunkB]
	hasWide := hasWideA || hasWideB
	indexed := !hasCluster && !hasWide

	var width int
	var perChunk uint64
	if indexed {
		if _, ok := tags[tagIndexed64]; ok {
			width = 20
		} else {
			width = 16
		}
		perChunk = tags[tagPerChunk]
	} else {
		if hasWide {
			width = 20
		} else {
			width = 12
		}
		for _, t := range []uint16{tagWidePerChunkA, tagWidePerChunkB, tagPerChunk} {
			if v, ok := tags[t]; ok {
				perChunk = v
				break
			}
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
	byteOffset, ok := checkedMulInt64(tags[tagSectorOffset], sectorSize)
	if !ok {
		return nil, fmt.Errorf("chunk map at 0x%x has invalid sector offset", start)
	}
	if nEntries > uint64(defaultMaxRecordSize)/uint64(width) {
		return nil, fmt.Errorf("entry table at 0x%x exceeds %d-byte limit", start, defaultMaxRecordSize)
	}
	tableSize := int64(nEntries) * int64(width)

	_, uncompressed := tags[tagUncompressed]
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
		table, err = inflateZlib(body, tableSize)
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

func decodeChunkPayload(payload []byte, offset int64, uncompressed bool, maxBytes int64) ([]byte, error) {
	if uncompressed {
		data, err := checkAdler32(payload)
		if err != nil {
			return nil, fmt.Errorf("chunk at 0x%x: %w", offset, err)
		}
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("chunk at 0x%x: %w (%d bytes)", offset, errDecompressedLimit, maxBytes)
		}
		return data, nil
	}
	data, err := inflateZlib(payload, maxBytes)
	if err != nil {
		return nil, fmt.Errorf("chunk at 0x%x: %w", offset, err)
	}
	return data, nil
}

// decodeChunk reads and decodes one stored chunk, calling emit for each
// contiguous run of present blocks with its starting block index and block
// bytes. It returns the number of blocks in the chunk.
func decodeChunk(r io.ReaderAt, c Chunk, m *ChunkMap, emit func(absBlock uint64, data []byte) error) (int, error) {
	if c.Size < 0 || int64(c.Size) > defaultMaxRecordSize {
		return 0, fmt.Errorf("chunk at 0x%x has invalid stored size %d", c.Offset, c.Size)
	}
	raw := make([]byte, c.Size)
	if err := readFullAt(r, raw, c.Offset); err != nil {
		return 0, fmt.Errorf("chunk at 0x%x: %w", c.Offset, err)
	}
	bs := m.BlockSize
	if m.Indexed {
		stride := 4 + bs
		maxBytes := int64(m.PerChunk) * int64(stride)
		data, err := decodeChunkPayload(raw, c.Offset, m.Uncompressed, maxBytes)
		if err != nil {
			return 0, err
		}
		if len(data)%stride != 0 {
			return 0, fmt.Errorf("chunk at 0x%x holds %d bytes for %d-byte indexed blocks", c.Offset, len(data), stride)
		}
		high := c.Block &^ 0xFFFFFFFF
		count := len(data) / stride
		if emit != nil {
			for off := 0; off < len(data); off += stride {
				absBlock := high | uint64(binary.LittleEndian.Uint32(data[off:]))
				if err := emit(absBlock, data[off+4:off+stride]); err != nil {
					return 0, err
				}
			}
		}
		return count, nil
	}

	nb := (m.PerChunk + 7) / 8
	if len(raw) < nb {
		return 0, fmt.Errorf("chunk at 0x%x is smaller than its %d-byte bitmap", c.Offset, nb)
	}
	bitmap := raw[:nb]
	present := 0
	for b := range m.PerChunk {
		if bitmap[b/8]&(1<<uint(b%8)) != 0 {
			present++
		}
	}
	data, err := decodeChunkPayload(raw[nb:], c.Offset, m.Uncompressed, int64(present)*int64(bs))
	if err != nil {
		return 0, err
	}
	if len(data) != present*bs {
		return 0, fmt.Errorf("chunk at 0x%x holds %d bytes for %d blocks", c.Offset, len(data), present)
	}
	if emit != nil {
		k := 0
		for b := 0; b < m.PerChunk; {
			if bitmap[b/8]&(1<<uint(b%8)) == 0 {
				b++
				continue
			}
			startB, startK := b, k
			for b < m.PerChunk && bitmap[b/8]&(1<<uint(b%8)) != 0 {
				b++
				k++
			}
			if err := emit(c.Block+uint64(startB), data[startK*bs:k*bs]); err != nil {
				return 0, err
			}
		}
	}
	return present, nil
}
