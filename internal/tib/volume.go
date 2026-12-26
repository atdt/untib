package tib

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	magicA2B9         uint32 = 0xA2B924CE
	variantWindows    uint16 = 0
	containerFlag     uint16 = 1
	defaultHeaderSize int64  = 0x20

	magic4468        uint32 = 0x44686EB4
	magic8F5C        uint32 = 0x8F5C36C6
	header4468Size   int64  = 0x0C
	trailer4468Magic uint32 = 0x179631B4
)

// is4468Magic reports whether magic starts a volume with the 12-byte
// header: 0x44686EB4, or 0x8F5C36C6 from older products, which is
// otherwise laid out the same.
func is4468Magic(magic uint32) bool {
	return magic == magic4468 || magic == magic8F5C
}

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

func read4468Header(r io.ReaderAt) (magic, archiveKey, sequence uint32, err error) {
	var data [header4468Size]byte
	n, err := r.ReadAt(data[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, 0, 0, err
	}
	if int64(n) < header4468Size {
		return 0, 0, 0, errors.New("12-byte volume header is truncated")
	}
	var hdr struct {
		Magic    uint32
		Key      uint32
		Sequence uint32
	}
	_, _ = binary.Decode(data[:], binary.LittleEndian, &hdr)
	if !is4468Magic(hdr.Magic) {
		return 0, 0, 0, fmt.Errorf("not a 0x44686EB4 or 0x8F5C36C6 volume (magic 0x%08x)", hdr.Magic)
	}
	return hdr.Magic, hdr.Key, hdr.Sequence, nil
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
	targetExt := filepath.Ext(path)
	for _, de := range entries {
		full := filepath.Join(dir, de.Name())
		info, err := os.Stat(full)
		if err != nil || info.IsDir() {
			continue
		}
		ext := filepath.Ext(de.Name())
		if !strings.EqualFold(ext, ".tib") && (targetExt == "" || !strings.EqualFold(ext, targetExt)) && !os.SameFile(info, targetInfo) {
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
			return nil, fmt.Errorf("this looks like part of a split archive, but volume %d (key %x) is missing", seq, entry.volumeKey)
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

func numberedPrefix(path string) (string, bool) {
	base := filepath.Base(path)
	if len(base) < 5 || !strings.EqualFold(base[len(base)-4:], ".tib") {
		return "", false
	}
	stem := base[:len(base)-4]
	trimmed := strings.TrimRight(stem, "0123456789")
	if len(trimmed) == len(stem) {
		return "", false
	}
	return trimmed, true
}

func discover4468(path string, requireTrailer bool) ([][]volume, []volume4468, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	magic, key, targetSeq, err := read4468Header(f)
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
		vmagic, vkey, vseq, err := read4468Header(vf)
		if err != nil || vmagic != magic {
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
			return nil, nil, fmt.Errorf("this looks like part of a split archive, but volume %d is missing", seq)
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

func rawPayloadOffset(r io.ReaderAt) int64 {
	var head [4]byte
	if n, err := r.ReadAt(head[:], 0); (err == nil || errors.Is(err, io.EOF)) && n == 4 {
		if is4468Magic(binary.LittleEndian.Uint32(head[:])) {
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
