package tib

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
)

const (
	magicA2B9         uint32 = 0xA2B924CE
	variantWindows    uint16 = 0
	containerFlag     uint16 = 1
	defaultHeaderSize int64  = 0x20

	magic4468        uint32 = 0x44686EB4
	header4468Size   int64  = 0x0C
	trailer4468Magic uint32 = 0x179631B4
)

func isContainerVariant(variant uint16) bool {
	return variant&containerFlag != 0
}

type volumeHeader struct {
	raw           []byte
	variant       uint16
	archiveID     [8]byte
	volumeKey     [4]byte
	sequence      uint32
	hasChecksum   bool
	checksumValid bool
	payloadOffset int64
	blockSize     uint32
	volumeBlocks  uint32
}

type volume struct {
	path          string
	payloadOffset int64
	size          int64
	headerInvalid bool
}

type trailerEntry struct {
	volumeKey [4]byte
	size      uint64
}

func readHead(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var buf [8]byte
	n, err := io.ReadFull(f, buf[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return buf[:n], nil
}

func readVolumeHeader(r io.ReaderAt) (volumeHeader, error) {
	var data [0x24]byte
	n, err := r.ReadAt(data[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return volumeHeader{}, err
	}
	if n < 8 {
		return volumeHeader{}, errors.New("volume header is truncated")
	}
	var prefix struct {
		Magic   uint32
		Length  uint16
		Variant uint16
	}
	_, _ = binary.Decode(data[:8], binary.LittleEndian, &prefix)
	if prefix.Magic != magicA2B9 {
		return volumeHeader{}, fmt.Errorf("not a 0xA2B924CE volume (magic 0x%08x)", prefix.Magic)
	}
	length := int(prefix.Length)
	container := isContainerVariant(prefix.Variant)
	switch {
	case container:
		if length < 0x20 || length > 0x24 {
			return volumeHeader{}, fmt.Errorf("unexpected header length %d", length)
		}
	case prefix.Variant == variantWindows:
		if length < 0x18 || length > 0x20 {
			return volumeHeader{}, fmt.Errorf("unexpected header length %d", length)
		}
	default:
		return volumeHeader{}, fmt.Errorf("unexpected volume variant %d", prefix.Variant)
	}
	if n < length {
		return volumeHeader{}, errors.New("volume header is truncated")
	}

	raw := bytes.Clone(data[:length])
	clear(data[length:])

	var fields struct {
		ArchiveID    [8]byte
		VolumeKey    [4]byte
		Sequence     uint32
		Checksum     uint32
		Field1C      uint32
		VolumeBlocks uint32
	}
	_, _ = binary.Decode(data[8:0x24], binary.LittleEndian, &fields)

	hasChecksum := length > 0x18
	checksumValid := true
	if hasChecksum {
		checked := bytes.Clone(raw)
		clear(checked[0x18:min(0x1C, length)])
		checksumValid = adler32.Checksum(checked) == fields.Checksum
	}

	h := volumeHeader{
		raw:           raw,
		variant:       prefix.Variant,
		archiveID:     fields.ArchiveID,
		volumeKey:     fields.VolumeKey,
		sequence:      fields.Sequence,
		hasChecksum:   hasChecksum,
		checksumValid: checksumValid,
	}
	if container {
		if fields.VolumeKey == ([4]byte{}) {
			return volumeHeader{}, errors.New("container volume identifier is zero")
		}
		if fields.Sequence == 0 {
			return volumeHeader{}, errors.New("container volume sequence is zero")
		}
		if fields.Field1C < 512 || fields.Field1C > 65536 || fields.Field1C&(fields.Field1C-1) != 0 {
			return volumeHeader{}, fmt.Errorf("invalid container block size %d", fields.Field1C)
		}
		if fields.VolumeBlocks == 1 || fields.VolumeBlocks == 2 {
			return volumeHeader{}, fmt.Errorf("invalid container volume capacity %d", fields.VolumeBlocks)
		}
		h.blockSize = fields.Field1C
		h.volumeBlocks = fields.VolumeBlocks
	} else {
		if fields.Field1C == 0 {
			h.payloadOffset = int64(length)
		} else {
			h.payloadOffset = int64(fields.Field1C)
		}
	}
	return h, nil
}

func readTrailer(r io.ReaderAt, fileSize int64, h volumeHeader) ([]trailerEntry, error) {
	if h.sequence < 1 {
		return nil, nil
	}
	hdrLen := len(h.raw)
	trailerSize := int64(h.sequence)*12 + int64(hdrLen)
	if fileSize < int64(hdrLen)+trailerSize {
		return nil, nil
	}
	buf := make([]byte, trailerSize)
	if _, err := r.ReadAt(buf, fileSize-trailerSize); err != nil {
		return nil, err
	}
	tail := buf[len(buf)-hdrLen:]
	for i := range hdrLen {
		if tail[i] != h.raw[hdrLen-1-i] {
			return nil, nil
		}
	}
	table := make([]trailerEntry, h.sequence)
	for i := range table {
		off := i * 12
		copy(table[i].volumeKey[:], buf[off:off+4])
		table[i].size = binary.LittleEndian.Uint64(buf[off+4 : off+12])
	}
	if table[len(table)-1].volumeKey != h.volumeKey {
		return nil, nil
	}
	return table, nil
}

func read4468Header(r io.ReaderAt) (archiveKey, sequence uint32, err error) {
	var data [header4468Size]byte
	n, err := r.ReadAt(data[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, 0, err
	}
	if int64(n) < header4468Size {
		return 0, 0, errors.New("0x44686eb4 volume header is truncated")
	}
	var hdr struct {
		Magic    uint32
		Key      uint32
		Sequence uint32
	}
	_, _ = binary.Decode(data[:], binary.LittleEndian, &hdr)
	if hdr.Magic != magic4468 {
		return 0, 0, fmt.Errorf("not a 0x44686EB4 volume (magic 0x%08x)", hdr.Magic)
	}
	return hdr.Key, hdr.Sequence, nil
}

func read4468Trailer(r io.ReaderAt, fileSize int64, seq uint32) ([]uint64, error) {
	if seq < 1 {
		return nil, nil
	}
	trailerSize := int64(seq)*8 + 4
	if fileSize < header4468Size+trailerSize {
		return nil, nil
	}
	buf := make([]byte, trailerSize)
	if _, err := r.ReadAt(buf, fileSize-trailerSize); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(buf[len(buf)-4:]) != trailer4468Magic {
		return nil, nil
	}
	sizes := make([]uint64, seq)
	for i := range sizes {
		sizes[i] = binary.LittleEndian.Uint64(buf[i*8:])
	}
	if sizes[len(sizes)-1] > uint64(fileSize-trailerSize-header4468Size) {
		return nil, nil
	}
	return sizes, nil
}

func forEachSibling(path string, fn func(full string, f *os.File, size int64) error) error {
	targetInfo, err := os.Stat(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, de := range entries {
		full := filepath.Join(dir, de.Name())
		info, err := os.Stat(full)
		if err != nil || info.IsDir() {
			continue
		}
		if !strings.EqualFold(filepath.Ext(de.Name()), ".tib") && !os.SameFile(info, targetInfo) {
			continue
		}
		f, err := os.Open(full)
		if err != nil {
			continue
		}
		err = fn(full, f, info.Size())
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

type discoveredVolume struct {
	vol        volume
	hasTrailer bool
}

func groupSlices(items []discoveredVolume) [][]volume {
	out := [][]volume{{}}
	for i, it := range items {
		last := len(out) - 1
		out[last] = append(out[last], it.vol)
		if it.hasTrailer && i+1 < len(items) {
			out = append(out, nil)
		}
	}
	return out
}

func missingTrailerError(path string, seqs []uint32) error {
	if len(seqs) == 1 {
		return fmt.Errorf("%s: no volume trailer found (found volume %d; the final volume of a split archive may be missing, or the file is truncated)", path, seqs[0])
	}
	return fmt.Errorf("%s: no volume trailer found across %d volumes (the final volume of the split archive may be missing or truncated)", path, len(seqs))
}

func discoverWindows(path string, requireTrailer bool) ([][]volume, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	h, err := readVolumeHeader(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	if h.variant != variantWindows {
		return nil, fmt.Errorf("%s: not a Windows volume (variant %d)", path, h.variant)
	}

	type discovered struct {
		path     string
		header   volumeHeader
		fileSize int64
		trailer  []trailerEntry
	}
	found := make(map[[4]byte]discovered)
	err = forEachSibling(path, func(full string, vf *os.File, fileSize int64) error {
		vh, err := readVolumeHeader(vf)
		if err != nil || vh.variant != variantWindows || vh.archiveID != h.archiveID {
			return nil
		}
		if other, dup := found[vh.volumeKey]; dup {
			return fmt.Errorf("%s and %s have the same volume key", full, other.path)
		}
		trailer, err := readTrailer(vf, fileSize, vh)
		if err != nil {
			return err
		}
		found[vh.volumeKey] = discovered{full, vh, fileSize, trailer}
		return nil
	})
	if err != nil {
		return nil, err
	}

	var table []trailerEntry
	if target, ok := found[h.volumeKey]; ok && target.trailer != nil {
		table = target.trailer
	} else {
		// Passed volume has no volume trailer (e.g. an earlier volume of a split slice);
		// pick the lowest-sequence valid volume trailer that covers it.
		var bestSeq uint32
		for _, d := range found {
			if d.trailer == nil {
				continue
			}
			if !slices.ContainsFunc(d.trailer, func(e trailerEntry) bool { return e.volumeKey == h.volumeKey }) {
				continue
			}
			if table == nil || d.header.sequence < bestSeq {
				bestSeq = d.header.sequence
				table = d.trailer
			}
		}
	}
	if table == nil {
		if !requireTrailer {
			return nil, nil
		}
		var seqs []uint32
		for _, d := range found {
			if d.trailer == nil {
				seqs = append(seqs, d.header.sequence)
			}
		}
		return nil, missingTrailerError(path, seqs)
	}

	items := make([]discoveredVolume, 0, len(table))
	for i, entry := range table {
		seq := uint32(i + 1)
		vol, ok := found[entry.volumeKey]
		if !ok {
			return nil, fmt.Errorf("volume %d of the archive (key %x) is missing", seq, entry.volumeKey)
		}
		if vol.header.sequence != seq {
			return nil, fmt.Errorf("%s: sequence %d, expected %d", vol.path, vol.header.sequence, seq)
		}
		hdrLen := int64(len(vol.header.raw))
		if vol.header.payloadOffset < hdrLen {
			return nil, fmt.Errorf("%s: payload offset %d precedes header end %d", vol.path, vol.header.payloadOffset, hdrLen)
		}
		var trailerSize int64
		if vol.trailer != nil {
			trailerSize = int64(vol.header.sequence)*12 + hdrLen
		}
		avail := vol.fileSize - vol.header.payloadOffset - trailerSize
		if avail < 0 || entry.size > uint64(avail) {
			return nil, fmt.Errorf("%s: volume is truncated (%d bytes, volume trailer records %d)", vol.path, vol.fileSize, entry.size)
		}
		items = append(items, discoveredVolume{
			vol: volume{
				path:          vol.path,
				payloadOffset: vol.header.payloadOffset,
				size:          int64(entry.size),
				headerInvalid: vol.header.hasChecksum && !vol.header.checksumValid,
			},
			hasTrailer: vol.trailer != nil,
		})
	}
	return groupSlices(items), nil
}

var reNumberedTib = regexp.MustCompile(`(?i)^(.*?)([0-9]+)\.tib$`)

func numberedPrefix(path string) (string, bool) {
	m := reNumberedTib.FindStringSubmatch(filepath.Base(path))
	if m == nil {
		return "", false
	}
	return m[1], true
}

func discover4468(path string, requireTrailer bool) ([][]volume, []volume4468, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	key, targetSeq, err := read4468Header(f)
	f.Close()
	if err != nil {
		return nil, nil, err
	}
	if targetSeq < 1 {
		return nil, nil, fmt.Errorf("%s: invalid volume sequence %d", path, targetSeq)
	}

	prefix, hasPrefix := numberedPrefix(path)

	type discovered struct {
		path     string
		fileSize int64
		trailer  []uint64
	}
	found := make(map[uint32]discovered)
	var hasAnyTrailer bool
	var keyMismatch error

	err = forEachSibling(path, func(full string, vf *os.File, fileSize int64) error {
		vkey, vseq, err := read4468Header(vf)
		if err != nil {
			return nil
		}
		if vkey != key {
			if hasPrefix && keyMismatch == nil {
				p, ok := numberedPrefix(full)
				if ok && p == prefix {
					keyMismatch = fmt.Errorf("%s: archive key 0x%08x differs from 0x%08x in %s", full, vkey, key, path)
				}
			}
			return nil
		}
		if vseq < 1 {
			return fmt.Errorf("%s: invalid volume sequence %d", full, vseq)
		}
		if other, dup := found[vseq]; dup {
			return fmt.Errorf("%s and %s have the same sequence %d", full, other.path, vseq)
		}
		trailer, err := read4468Trailer(vf, fileSize, vseq)
		if err != nil {
			return err
		}
		found[vseq] = discovered{full, fileSize, trailer}
		if trailer != nil {
			hasAnyTrailer = true
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	var table []uint64
	if target, ok := found[targetSeq]; ok && target.trailer != nil {
		table = target.trailer
	} else {
		var bestSeq uint32
		for seq, d := range found {
			if d.trailer == nil || seq < targetSeq {
				continue
			}
			if table == nil || seq < bestSeq {
				bestSeq = seq
				table = d.trailer
			}
		}
	}
	if table == nil {
		if hasAnyTrailer {
			if !requireTrailer {
				return nil, nil, nil
			}
			return nil, nil, missingTrailerError(path, []uint32{targetSeq})
		}
		if keyMismatch != nil {
			return nil, nil, keyMismatch
		}
		vols := make([]volume4468, 0, len(found))
		for seq, d := range found {
			vols = append(vols, volume4468{
				path:     d.path,
				sequence: seq,
				size:     d.fileSize,
			})
		}
		slices.SortFunc(vols, func(a, b volume4468) int {
			return cmp.Compare(a.sequence, b.sequence)
		})
		return nil, vols, nil
	}

	items := make([]discoveredVolume, 0, len(table))
	for i, size := range table {
		seq := uint32(i + 1)
		vol, ok := found[seq]
		if !ok {
			return nil, nil, fmt.Errorf("volume %d of the archive is missing", seq)
		}
		var trailerSize int64
		if vol.trailer != nil {
			trailerSize = int64(seq)*8 + 4
		}
		avail := vol.fileSize - header4468Size - trailerSize
		if avail < 0 || size > uint64(avail) {
			return nil, nil, fmt.Errorf("%s: volume is truncated (%d bytes, volume trailer records %d)", vol.path, vol.fileSize, size)
		}
		items = append(items, discoveredVolume{
			vol:        volume{path: vol.path, payloadOffset: header4468Size, size: int64(size)},
			hasTrailer: vol.trailer != nil,
		})
	}
	return groupSlices(items), nil, nil
}

type segment struct {
	base   int64
	path   string
	start  int64
	length int64
}

type sizedReaderAt interface {
	io.ReaderAt
	Size() int64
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

// segments concatenates file ranges into a single random-access io.ReaderAt.
type segments struct {
	list []segment
	size int64

	mu    sync.Mutex
	files map[string]*os.File
}

func newSegments() *segments {
	return &segments{files: make(map[string]*os.File)}
}

func (s *segments) append(path string, start, length int64) {
	s.list = append(s.list, segment{
		base:   s.size,
		path:   path,
		start:  start,
		length: length,
	})
	s.size += length
}

func (s *segments) Size() int64 { return s.size }

func (s *segments) openFile(path string) (*os.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f, ok := s.files[path]; ok {
		return f, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	s.files[path] = f
	return f, nil
}

func (s *segments) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative read offset %d", off)
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off >= s.size {
		return 0, io.EOF
	}
	i := sort.Search(len(s.list), func(k int) bool {
		return s.list[k].base+s.list[k].length > off
	})
	var done int
	for done < len(p) && i < len(s.list) {
		seg := s.list[i]
		pos := off + int64(done)
		if pos >= seg.base+seg.length {
			i++
			continue
		}
		f, err := s.openFile(seg.path)
		if err != nil {
			return done, err
		}
		rel := pos - seg.base
		want := int(min(int64(len(p)-done), seg.length-rel))
		n, err := f.ReadAt(p[done:done+want], seg.start+rel)
		done += n
		if err != nil && !errors.Is(err, io.EOF) {
			return done, err
		}
		if n < want {
			return done, io.EOF
		}
		i++
	}
	if done < len(p) {
		return done, io.EOF
	}
	return done, nil
}

func (s *segments) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for path, f := range s.files {
		if err := f.Close(); err != nil {
			errs = append(errs, err)
		}
		delete(s.files, path)
	}
	return errors.Join(errs...)
}

func rawPayloadOffset(r io.ReaderAt) int64 {
	var head [4]byte
	if n, err := r.ReadAt(head[:], 0); (err == nil || errors.Is(err, io.EOF)) && n == 4 {
		if binary.LittleEndian.Uint32(head[:]) == magic4468 {
			return header4468Size
		}
	}
	if h, err := readVolumeHeader(r); err == nil {
		if !isContainerVariant(h.variant) && h.checksumValid && h.payloadOffset >= int64(len(h.raw)) {
			return h.payloadOffset
		}
		return int64(len(h.raw))
	}
	return defaultHeaderSize
}

const defaultMaxRecordSize int64 = 256 << 20 // 256 MiB

var errDecompressedLimit = errors.New("decompressed data exceeds limit")

func readAllLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w (%d bytes)", errDecompressedLimit, limit)
	}
	return data, nil
}

// readFullAt reads exactly len(dst) bytes from r at off, returning
// io.ErrUnexpectedEOF if fewer bytes are available.
func readFullAt(r io.ReaderAt, dst []byte, off int64) error {
	n, err := r.ReadAt(dst, off)
	if n == len(dst) && (err == nil || errors.Is(err, io.EOF)) {
		return nil
	}
	if err == nil || errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func pickSlice[T any](items []T, number int) (T, error) {
	var zero T
	if len(items) == 0 {
		return zero, errors.New("the archive holds no slices")
	}
	if number == 0 {
		return items[len(items)-1], nil
	}
	if number < 1 || number > len(items) {
		return zero, fmt.Errorf("no slice %d; the archive has %d", number, len(items))
	}
	return items[number-1], nil
}

func selectSlices[T any](items []T, number int) ([]T, error) {
	if len(items) == 0 {
		return nil, errors.New("the archive holds no slices")
	}
	if number == 0 {
		return items, nil
	}
	s, err := pickSlice(items, number)
	if err != nil {
		return nil, err
	}
	return []T{s}, nil
}
