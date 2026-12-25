package tib

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"
)

func FuzzVolumeHeadersAndTrailers(f *testing.F) {
	hdr := buildWinHeader([8]byte{1, 2, 3, 4, 5, 6, 7, 8}, [4]byte{5, 6, 7, 8}, 1)
	trl := buildWinTrailer(hdr, []trailerEntry{{volumeKey: [4]byte{5, 6, 7, 8}, size: 0}})
	f.Add(append(bytes.Clone(hdr), trl...))
	f.Add(append(build4468Header(0x12345678, 1), build4468Trailer([]uint64{0})...))

	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		if h, err := readVolumeHeader(r); err == nil {
			_, _ = readTrailer(r, int64(len(data)), h)
		}
		if _, _, seq, err := read4468Header(r); err == nil {
			_, _ = read4468Trailer(r, int64(len(data)), seq)
		}
	})
}

func FuzzReadTagsAndSliceDirectory(f *testing.F) {
	var rec []byte
	rec = append(rec, encodeUintTag(tagSliceTime, 1700000000)...)
	f.Add(buildSliceDirRecord(rec))
	var part []byte
	part = append(part, encodeUintTag(tagOffset, 0x100)...)
	part = append(part, encodeUintTag(tagLength, 0x80)...)
	part = append(part, encodeUintTag(tagSectorSize, 512)...)
	part = append(part, encodeUintTag(tagSectors, 2048)...)
	f.Add(buildSliceDirRecord(part))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = readTags(data)
		_, _ = parseSliceDirectory(data)
	})
}

func FuzzLoadChunkMapAndDecodeChunk(f *testing.F) {
	var hdrTags []byte
	hdrTags = append(hdrTags, encodeUintTag(tagSectorSize, 512)...)
	hdrTags = append(hdrTags, encodeUintTag(tagClusterSectors, 1)...)
	hdrTags = append(hdrTags, encodeUintTag(tagPerChunk, 4)...)
	hdrTags = append(hdrTags, encodeUintTag(tagEntries, 1)...)
	hdrTags = append(hdrTags, encodeTag(tagUncompressed, nil)...)
	tbl := appendAdler32(encodeTransposedTable([]synthMapEntry{{offset: 0, size: 10}}, 12, false))
	seed := append([]byte{byte(len(hdrTags))}, hdrTags...)
	seed = append(seed, tbl...)
	f.Add(seed)

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 {
			return
		}
		r := bytes.NewReader(data)
		m, err := loadChunkMap(r, 0, int64(len(data)))
		if err != nil {
			return
		}
		// Decode at most a few chunks to keep each fuzz iteration fast.
		for i := 0; i < len(m.Chunks) && i < 4; i++ {
			_, _ = decodeChunk(r, m.Chunks[i], m, new(decodeBuffers), nil)
		}
	})
}

func FuzzParseEncBlob(f *testing.F) {
	blob := []byte{byte(cipherAES), tagEnd}
	blob = binary.LittleEndian.AppendUint32(blob, ^crc32.ChecksumIEEE(blob))
	f.Add(blob)

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = parseEncBlob(data)
		_ = encryptionName(data)
		_ = isPasswordOnly(data)
	})
}

func FuzzParseWinRecords(f *testing.F) {
	f.Add(buildWinConfigV52([]ConfigAttr{{Key: "k", Value: "v"}}))
	f.Add(buildWinListingV4([]winEntry{{path: "C:/a.txt", name: "a.txt", size: 5}}))
	f.Add(buildWinBlockMap("", 16, nil))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseWinConfig(data)
		_ = parseWinListingStream(bytes.NewReader(data), discardWinEntry)
		_ = parseWinTreeListingStream(bytes.NewReader(data), winVersion{3, 1}, discardWinEntry)
		_ = parseBlockMapStream(bytes.NewReader(data), make(map[string]winStream))
		dec := &ntfsStreamDecoder{collectNamed: true}
		if _, err := dec.Write(data); err == nil {
			_ = dec.finalize()
		}
	})
}

func FuzzParseContainerMetadata(f *testing.F) {
	f.Add([]byte{0x01, 0x00, 0x04, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00, 0, 0, 0, 0, 0, 0, 0, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = decodeAllocNode(data)
		if us, err := openUnitStream(bytes.NewReader(data)); err == nil && us.unlocked() {
			_, _ = us.readUnit(us.firstUnitOffset)
			_, _ = us.scanMetadataStream()
		}
		_, _ = buildContainerCatalog(metadataScan{data: data})
		_, _ = decodePOSIXAttr(data)
		var xd xattrDecoder
		if _, err := xd.Write(data); err == nil {
			_ = xd.finalize()
		}
		_, _ = parseDiskParameters(data)
	})
}

func FuzzParseSeqCatalogAndPath(f *testing.F) {
	var p []byte
	p = append(p, encodeUTF16U32("hello.txt")...)
	p = append(p, seqKindFile)
	p = binary.LittleEndian.AppendUint32(p, 1)
	f.Add(p)

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = decodeSeqPath(data)
		_, _ = parseSeqCatalog(data, map[int64]seqPathRecord{0: {name: "a", kind: seqKindFile, depth: 0}})
	})
}
