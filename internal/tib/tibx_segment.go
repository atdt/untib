package tib

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"slices"
	"sync"

	"github.com/klauspost/compress/zstd"
)

const (
	tibxSegHeaderSize = 0x24
	tibxHashSHA1      = 1

	tibxCodecRaw  uint8 = 0
	tibxCodecLZ4  uint8 = 1
	tibxCodecZlib uint8 = 2
	tibxCodecZstd uint8 = 3
)

var getZstdDecoder = sync.OnceValues(func() (*zstd.Decoder, error) {
	return zstd.NewReader(
		nil,
		zstd.WithDecodeAllCapLimit(true),
		zstd.WithDecoderConcurrency(0),
		zstd.WithDecoderMaxMemory(uint64(defaultMaxRecordSize)),
	)
})

type rawTibxSegHeader struct {
	Magic     [2]byte
	_         [2]byte
	UncompLen uint32
	StoredLen uint32
	KeyID     uint32
	Codec     uint8
}

type tibxSegIndexEntry struct {
	pageCount    uint8
	globalOffset uint64
	sha1         [20]byte
}

func decodeTibxSegIndexValue(val []byte) (tibxSegIndexEntry, error) {
	if len(val) < 32 {
		return tibxSegIndexEntry{}, fmt.Errorf("segment index value is %d bytes, want 32", len(val))
	}
	pageCount := val[0]
	if pageCount == 0 {
		return tibxSegIndexEntry{}, fmt.Errorf("segment index entry has 0 pages")
	}
	pageIdx := binary.BigEndian.Uint64(val[0:8]) & 0x00ffffffffffffff
	globalOff, ok := checkedMulInt64(pageIdx, tibxPageSize)
	if !ok {
		return tibxSegIndexEntry{}, fmt.Errorf("segment page index %d overflows", pageIdx)
	}
	var e tibxSegIndexEntry
	e.pageCount = pageCount
	e.globalOffset = uint64(globalOff)
	copy(e.sha1[:], val[12:32])
	return e, nil
}

func (st *tibxStore) lookupSegment(segID uint64) (tibxSegIndexEntry, error) {
	var key [8]byte
	binary.BigEndian.PutUint64(key[:], segID)
	val, ok, err := st.segmentTree.get(key[:])
	if err != nil {
		return tibxSegIndexEntry{}, fmt.Errorf("segment %d lookup: %w", segID, err)
	}
	if !ok {
		return tibxSegIndexEntry{}, fmt.Errorf("segment %d not found in segment index", segID)
	}
	return decodeTibxSegIndexValue(val)
}

// tibxSegBuffers holds memory that successive decodeSegment calls can reuse.
type tibxSegBuffers struct {
	pages []byte
	out   []byte
}

// decodeSegment returns a segment's decoded data, which may share memory with
// bufs and is valid only until bufs is used again.
func (st *tibxStore) decodeSegment(segID uint64, idx tibxSegIndexEntry, bufs *tibxSegBuffers) ([]byte, error) {
	assembled, err := readTibxPages(st.ranges, idx.globalOffset, int(idx.pageCount), tibxPageSeg, bufs.pages)
	if err != nil {
		return nil, fmt.Errorf("segment %d: %w", segID, err)
	}
	bufs.pages = assembled
	if len(assembled) < tibxSegHeaderSize {
		return nil, fmt.Errorf("segment %d header is truncated", segID)
	}
	var hdr rawTibxSegHeader
	if _, err := binary.Decode(assembled, binary.BigEndian, &hdr); err != nil {
		return nil, err
	}
	magic := string(hdr.Magic[:])
	if magic != "SG" && magic != "SE" {
		return nil, fmt.Errorf("segment %d has invalid magic %q", segID, magic)
	}
	if uint64(tibxSegHeaderSize)+uint64(hdr.StoredLen) > uint64(len(assembled)) {
		return nil, fmt.Errorf("segment %d stored length %d exceeds assembled payload (%d bytes)", segID, hdr.StoredLen, len(assembled)-tibxSegHeaderSize)
	}
	if int64(hdr.UncompLen) > defaultMaxRecordSize {
		return nil, fmt.Errorf("segment %d uncompressed length %d exceeds limit", segID, hdr.UncompLen)
	}

	raw := assembled[tibxSegHeaderSize : tibxSegHeaderSize+hdr.StoredLen]
	if magic == "SE" {
		key, err := st.getKey(hdr.KeyID)
		if err != nil {
			return nil, fmt.Errorf("segment %d: %w", segID, err)
		}
		raw, err = decryptTibxPayload(st.header.EncryptionAlg, key, raw)
		if err != nil {
			return nil, fmt.Errorf("segment %d decrypt: %w", segID, err)
		}
	}

	var out []byte
	switch hdr.Codec {
	case tibxCodecRaw:
		if uint64(len(raw)) != uint64(hdr.UncompLen) {
			return nil, fmt.Errorf("segment %d raw length %d != declared %d", segID, len(raw), hdr.UncompLen)
		}
		out = raw
	case tibxCodecLZ4:
		out, err = decodeLZ4Block(bufs.outBuf(int(hdr.UncompLen)), raw, int(hdr.UncompLen))
		if err != nil {
			return nil, fmt.Errorf("segment %d LZ4: %w", segID, err)
		}
	case tibxCodecZlib:
		out, err = inflateZlib(raw, int64(hdr.UncompLen))
		if err != nil {
			return nil, fmt.Errorf("segment %d zlib: %w", segID, err)
		}
		if uint64(len(out)) != uint64(hdr.UncompLen) {
			return nil, fmt.Errorf("segment %d zlib length %d != declared %d", segID, len(out), hdr.UncompLen)
		}
	case tibxCodecZstd:
		dec, err := getZstdDecoder()
		if err != nil {
			return nil, fmt.Errorf("segment %d zstd init: %w", segID, err)
		}
		out, err = dec.DecodeAll(raw, bufs.outBuf(int(hdr.UncompLen)))
		if err != nil {
			return nil, fmt.Errorf("segment %d zstd: %w", segID, err)
		}
		if uint64(len(out)) != uint64(hdr.UncompLen) {
			return nil, fmt.Errorf("segment %d zstd length %d != declared %d", segID, len(out), hdr.UncompLen)
		}
	default:
		return nil, fmt.Errorf("segment %d uses unsupported compression codec %d", segID, hdr.Codec)
	}

	if st.header.SegmentHashAlg == tibxHashSHA1 {
		sum := sha1.Sum(out)
		if sum != idx.sha1 {
			return nil, fmt.Errorf("segment %d SHA-1 mismatch", segID)
		}
	}
	return out, nil
}

// outBuf returns an empty slice with capacity exactly n, because the zstd
// decoder uses the capacity as its output limit.
func (b *tibxSegBuffers) outBuf(n int) []byte {
	b.out = slices.Grow(b.out[:0], n)
	return b.out[:0:n]
}

func (st *tibxStore) readSegment(segID uint64) ([]byte, error) {
	if cached, ok := st.segCache.get(segID); ok {
		return cached, nil
	}
	idx, err := st.lookupSegment(segID)
	if err != nil {
		return nil, err
	}
	out, err := st.decodeSegment(segID, idx, new(tibxSegBuffers))
	if err != nil {
		return nil, err
	}
	st.segCache.put(segID, out)
	return out, nil
}
