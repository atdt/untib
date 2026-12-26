package tib

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/adler32"
	"hash/crc32"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func openArchive(t *testing.T, path string) Archive {
	t.Helper()
	arch, err := Open(path)
	if err != nil {
		t.Fatalf("Open(%s): %v", path, err)
	}
	t.Cleanup(func() { arch.Close() })
	return arch
}

func openSlice(t *testing.T, arch Archive, opts SnapshotOptions) Snapshot {
	t.Helper()
	sl, err := arch.OpenSnapshot(t.Context(), opts)
	if err != nil {
		t.Fatalf("OpenSnapshot(%+v): %v", opts, err)
	}
	return sl
}

func openDiskSlice(t *testing.T, arch Archive, opts SnapshotOptions) DiskSnapshot {
	t.Helper()
	sl := openSlice(t, arch, opts)
	ds, ok := sl.(DiskSnapshot)
	if !ok {
		t.Fatalf("slice %d (%T) does not implement DiskSnapshot", sl.Number(), sl)
	}
	return ds
}

func fixturesDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "..", "testdata", "fixtures")
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("fixtures directory not found at %s: %v", dir, err)
	}
	return dir
}

// extractOneFailure checks that extraction reports exactly one failure, for a
// path containing wantPath and with an error containing wantErr.
func extractOneFailure(t *testing.T, arch Archive, dest, wantPath, wantErr string) {
	t.Helper()
	var failed []string
	sum, err := openSlice(t, arch, SnapshotOptions{}).Extract(t.Context(), ExtractOptions{
		Dest: dest,
		OnError: func(p string, err error) {
			failed = append(failed, p)
			if !strings.Contains(p, wantPath) || !strings.Contains(err.Error(), wantErr) {
				t.Errorf("failed %s: %v; want %q, %q", p, err, wantPath, wantErr)
			}
		},
	})
	if err != nil || sum.Failed != 1 || len(failed) != 1 {
		t.Fatalf("Extract = %+v, %v; reported %q, want one failure", sum, err, failed)
	}
}

func hashTree(t *testing.T, root string) map[string]string {
	t.Helper()
	return collectExtractedHashes(t, root, "")
}

func collectExtractedHashes(t *testing.T, dest, stripPrefix string) map[string]string {
	t.Helper()
	got := make(map[string]string)
	err := filepath.WalkDir(dest, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dest, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if stripPrefix != "" {
			if !strings.HasPrefix(rel, stripPrefix) {
				t.Errorf("extracted path %q missing expected prefix %q", rel, stripPrefix)
			}
			rel = strings.TrimPrefix(rel, stripPrefix)
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, f)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		got[rel] = hex.EncodeToString(h.Sum(nil))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func encodeUTF16LEBytes(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[2*i:], c)
	}
	return out
}

func zlibCompress(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func rawDeflate(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	fw, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildWinHeader(archiveID [8]byte, volKey [4]byte, seq uint32) []byte {
	h := make([]byte, 0x20)
	binary.LittleEndian.PutUint32(h[0:4], magicA2B9)
	binary.LittleEndian.PutUint16(h[4:6], 0x20)
	binary.LittleEndian.PutUint16(h[6:8], variantWindows)
	copy(h[8:16], archiveID[:])
	copy(h[16:20], volKey[:])
	binary.LittleEndian.PutUint32(h[0x14:0x18], seq)
	binary.LittleEndian.PutUint32(h[0x1C:0x20], 32)
	binary.LittleEndian.PutUint32(h[0x18:0x1C], adler32.Checksum(h))
	return h
}

func buildWinTrailer(hdr []byte, entries []trailerEntry) []byte {
	var out []byte
	for _, e := range entries {
		out = append(out, e.volumeKey[:]...)
		out = binary.LittleEndian.AppendUint64(out, e.size)
	}
	for _, b := range slices.Backward(hdr) {
		out = append(out, b)
	}
	return out
}

func encodeTag(tag uint16, val []byte) []byte {
	var out []byte
	out = binary.LittleEndian.AppendUint16(out, tag)
	if len(val) < 0x80 {
		out = append(out, byte(len(val)))
	} else {
		out = append(out, byte(0x80|(len(val)>>8)), byte(len(val)))
	}
	return append(out, val...)
}

func encodeUintLE(v uint64) []byte {
	if v == 0 {
		return []byte{0}
	}
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], v)
	n := 8
	for n > 1 && buf[n-1] == 0 {
		n--
	}
	return buf[:n]
}

func encodeUintTag(tag uint16, v uint64) []byte {
	return encodeTag(tag, encodeUintLE(v))
}

func appendAdler32(data []byte) []byte {
	out := bytes.Clone(data)
	return binary.LittleEndian.AppendUint32(out, adler32.Checksum(data))
}

type synthMapEntry struct {
	offset int64
	size   uint32
	key    uint64
}

func encodeTransposedTable(entries []synthMapEntry, width int, indexed bool) []byte {
	n := len(entries)
	table := make([]byte, width*n)
	putPlane := func(lo, hi, i int, v uint64) {
		for p := lo; p < hi; p++ {
			table[p*n+i] = byte(v)
			v >>= 8
		}
	}
	var prevEnd int64
	var nextKey uint64
	for i, e := range entries {
		delta := e.offset - prevEnd
		var enc uint64
		if delta < 0 {
			enc = (uint64(-delta) << 1) | 1
		} else {
			enc = uint64(delta) << 1
		}
		putPlane(0, 8, i, enc)
		putPlane(8, 12, i, uint64(e.size))
		if width > 12 {
			storedKey := e.key
			if !indexed {
				storedKey = e.key - nextKey
			}
			putPlane(12, width, i, storedKey)
			nextKey = e.key + 1
		}
		prevEnd = e.offset + int64(e.size)
	}
	return table
}

func buildChunkMapRecord(t *testing.T, hdrTags []byte, entries []synthMapEntry, width int, indexed, uncompressed bool) []byte {
	t.Helper()
	table := encodeTransposedTable(entries, width, indexed)
	var body []byte
	if uncompressed {
		body = appendAdler32(table)
	} else {
		body = zlibCompress(t, table)
	}
	out := make([]byte, 0, 1+len(hdrTags)+len(body))
	out = append(out, byte(len(hdrTags)))
	out = append(out, hdrTags...)
	out = append(out, body...)
	return out
}

func buildPartitionChunk(t *testing.T, perChunk int, present map[int][]byte, uncompressed bool) []byte {
	t.Helper()
	nb := (perChunk + 7) / 8
	bitmap := make([]byte, nb)
	var payload []byte
	for b := range perChunk {
		if blk, ok := present[b]; ok {
			bitmap[b/8] |= 1 << uint(b%8)
			payload = append(payload, blk...)
		}
	}
	if uncompressed {
		return append(bitmap, appendAdler32(payload)...)
	}
	return append(bitmap, zlibCompress(t, payload)...)
}

func buildIndexedChunk(t *testing.T, blocks []struct {
	idx  uint32
	data []byte
}, uncompressed bool) []byte {
	t.Helper()
	var payload []byte
	for _, b := range blocks {
		payload = binary.LittleEndian.AppendUint32(payload, b.idx)
		payload = append(payload, b.data...)
	}
	if uncompressed {
		return appendAdler32(payload)
	}
	return zlibCompress(t, payload)
}

func buildSliceDirRecord(tags []byte) []byte {
	var out []byte
	out = binary.LittleEndian.AppendUint16(out, uint16(2+len(tags)))
	return append(out, tags...)
}

func buildSectorTrailer(tags []byte) []byte {
	out := bytes.Clone(tags)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(tags)))
	return append(out, trailerSector[:]...)
}

func build4468Header(key, seq uint32) []byte {
	h := make([]byte, header4468Size)
	binary.LittleEndian.PutUint32(h[0:4], magic4468)
	binary.LittleEndian.PutUint32(h[4:8], key)
	binary.LittleEndian.PutUint32(h[8:12], seq)
	return h
}

func build4468Trailer(sizes []uint64) []byte {
	var out []byte
	for _, s := range sizes {
		out = binary.LittleEndian.AppendUint64(out, s)
	}
	return binary.LittleEndian.AppendUint32(out, trailer4468Magic)
}

func wrapSingleWinVolume(stream []byte, raw bool) []byte {
	ak := [8]byte{0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44}
	vk := [4]byte{0x01, 0x02, 0x03, 0x04}
	h := buildWinHeader(ak, vk, 1)
	out := append(bytes.Clone(h), stream...)
	if !raw {
		f := buildWinTrailer(h, []trailerEntry{{volumeKey: vk, size: uint64(len(stream))}})
		out = append(out, f...)
	}
	return out
}

func wrapSingle4468Volume(stream []byte, raw bool) []byte {
	h := build4468Header(0x55667788, 1)
	out := append(bytes.Clone(h), stream...)
	if !raw {
		out = append(out, build4468Trailer([]uint64{uint64(len(stream))})...)
	}
	return out
}

func packSeqField(t *testing.T, tag byte, payload []byte) []byte {
	t.Helper()
	comp := rawDeflate(t, payload)
	out := append([]byte{tag}, comp...)
	return binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(payload))
}

func packSeqPath(t *testing.T, name string, kind byte, depth uint32) []byte {
	t.Helper()
	u := encodeUTF16LEBytes(name)
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, uint32(len(u)/2))
	b = append(b, u...)
	b = append(b, kind)
	b = binary.LittleEndian.AppendUint32(b, depth)
	return packSeqField(t, seqTagPath, b)
}

func packSeqPayload(t *testing.T, content []byte) []byte {
	t.Helper()
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, seqContentStream)
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = binary.LittleEndian.AppendUint64(b, uint64(len(content)))
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = append(b, content...)
	return packSeqField(t, seqTagPayload, b)
}

func buildSeqSection(t *testing.T, baseLogical int64, files []struct {
	name string
	data []byte
}) (section []byte, payloadOffsets []int) {
	t.Helper()

	offRoot := uint64(baseLogical) + uint64(len(section))
	section = append(section, packSeqPath(t, `C:\`, seqKindDir, 0)...)

	type catEntry struct {
		name string
		off  uint64
	}
	var catEntries []catEntry
	for _, f := range files {
		offFile := uint64(baseLogical) + uint64(len(section))
		section = append(section, packSeqPath(t, f.name, seqKindFile, 1)...)
		payloadOffsets = append(payloadOffsets, len(section))
		section = append(section, packSeqPayload(t, f.data)...)
		catEntries = append(catEntries, catEntry{name: f.name, off: offFile})
	}
	catEntries = append(catEntries, catEntry{name: `C:\`, off: offRoot})

	var cat []byte
	cat = binary.LittleEndian.AppendUint32(cat, 1)
	cat = binary.LittleEndian.AppendUint32(cat, 2)
	cat = binary.LittleEndian.AppendUint32(cat, 1)
	cat = binary.LittleEndian.AppendUint32(cat, 1)
	cat = append(cat, make([]byte, 16)...)
	for _, ce := range catEntries {
		u := encodeUTF16LEBytes(ce.name)
		for range 2 {
			cat = binary.LittleEndian.AppendUint32(cat, uint32(len(u)/2))
			cat = append(cat, u...)
		}
		meta := make([]byte, seqCatalogMinMeta)
		binary.LittleEndian.PutUint64(meta[0:8], uint64(time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC).UnixMilli()))
		binary.LittleEndian.PutUint64(meta[12:20], ce.off)
		cat = append(cat, meta...)
	}

	section = append(section, packSeqField(t, seqTagCatalog, cat)...)
	section = append(section, packSeqField(t, seqTagEnd, nil)...)
	return section, payloadOffsets
}

func packWinRecord(t *testing.T, typ byte, payload []byte) []byte {
	t.Helper()
	if isZlibType(typ) {
		return append([]byte{typ}, zlibCompress(t, payload)...)
	}
	comp := rawDeflate(t, payload)
	out := append([]byte{typ}, comp...)
	return binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(payload))
}

func encodeUTF16U32(s string) []byte {
	u := encodeUTF16LEBytes(s)
	out := binary.LittleEndian.AppendUint32(nil, uint32(len(u)/2))
	return append(out, u...)
}

func buildWinConfigV52(attrs []ConfigAttr) []byte {
	return buildWinConfigV52At(0, attrs)
}

func buildWinConfigV52At(listingOff uint64, attrs []ConfigAttr) []byte {
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, 5) // major
	b = binary.LittleEndian.AppendUint32(b, 2) // minor
	b = append(b, make([]byte, 60)...)
	b = binary.LittleEndian.AppendUint64(b, 1700000000000) // timestamp ms
	b = append(b, encodeUTF16U32("test")...)               // title
	b = binary.LittleEndian.AppendUint32(b, 0)             // pwHash
	b = binary.LittleEndian.AppendUint32(b, 2)             // full backup
	b = binary.LittleEndian.AppendUint32(b, 2)             // compression level
	b = binary.LittleEndian.AppendUint64(b, 0)             // meta offset
	b = binary.LittleEndian.AppendUint64(b, 0)             // enc data start
	b = binary.LittleEndian.AppendUint64(b, listingOff)    // enc listing offset
	if listingOff != 0 {
		b = append(b, 1)
		b = binary.LittleEndian.AppendUint32(b, 0) // keyLen = 0 (unencrypted)
	} else {
		b = append(b, 0)
	}
	b = append(b, make([]byte, 16)...) // v5.0
	b = append(b, make([]byte, 8)...)  // v5.1
	b = append(b, make([]byte, 24)...) // v5.2
	b = binary.LittleEndian.AppendUint32(b, uint32(len(attrs)))
	for _, a := range attrs {
		b = append(b, encodeUTF16U32(a.Key)...)
		b = append(b, encodeUTF16U32(a.Value)...)
	}
	b = append(b, 0)
	return b
}

func buildWinBlockMap(streamName string, streamSize uint64, blobs []struct {
	streamOff uint64
	recOff    uint64
	digest    [16]byte
}) []byte {
	var b []byte
	b = append(b, 1, 0, 0, 16) // version=1, reserved, kind, hashLen=16
	b = binary.LittleEndian.AppendUint16(b, 1)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(streamName)))
	b = append(b, []byte(streamName)...)
	b = binary.LittleEndian.AppendUint64(b, streamSize)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(blobs)))
	for _, bl := range blobs {
		b = binary.LittleEndian.AppendUint64(b, bl.streamOff)
		b = binary.LittleEndian.AppendUint64(b, bl.recOff)
		b = append(b, bl.digest[:]...)
	}
	return b
}

func appendWinListingV4Entry(dst []byte, e winEntry, shortName string) []byte {
	dst = append(dst, encodeUTF16U32(e.path+"\x00")...)
	var sub []byte
	sub = append(sub, encodeUTF16U32(e.name)...)
	sub = append(sub, encodeUTF16U32(shortName)...)
	sub = binary.LittleEndian.AppendUint64(sub, e.timeMs)
	sub = append(sub, make([]byte, 4)...)
	sub = binary.LittleEndian.AppendUint64(sub, uint64(e.size))
	sub = binary.LittleEndian.AppendUint64(sub, uint64(e.size)) // allocated
	sub = binary.LittleEndian.AppendUint64(sub, uint64(e.metaOffset))
	sub = binary.LittleEndian.AppendUint32(sub, e.flags)
	sub = binary.LittleEndian.AppendUint64(sub, uint64(e.metaOffset))
	sub = binary.LittleEndian.AppendUint32(sub, e.state)
	dst = binary.LittleEndian.AppendUint32(dst, uint32(len(sub)/2))
	return append(dst, sub...)
}

func buildWinListingV4(entries []winEntry) []byte {
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, uint32(len(entries)))
	for _, e := range entries {
		b = appendWinListingV4Entry(b, e, "")
	}
	return b
}

type synthWinFile struct {
	path string
	name string
	data []byte
}

func buildSyntheticWinFileArchive(t *testing.T, dir, filename string, files []synthWinFile) string {
	t.Helper()
	var stream []byte
	var listingEntries []winEntry
	for _, sf := range files {
		blobOff := uint64(len(stream))
		stream = append(stream, packWinRecord(t, recBlob, sf.data)...)
		stream = append(stream, packWinRecord(t, recBlobSuffix, nil)...)

		metaOff := int64(len(stream))
		stream = append(stream, packWinRecord(t, recFirstMeta, []byte{0})...)
		attr1 := make([]byte, 4)
		binary.LittleEndian.PutUint32(attr1, 0x20) // archive bit (regular file)
		stream = append(stream, packWinRecord(t, attrFileAttributes, attr1)...)
		bm := buildWinBlockMap("", uint64(len(sf.data)), []struct {
			streamOff uint64
			recOff    uint64
			digest    [16]byte
		}{{streamOff: 0, recOff: blobOff, digest: md5.Sum(sf.data)}})
		stream = append(stream, packWinRecord(t, recBlockMap, bm)...)
		stream = append(stream, packWinRecord(t, recDataEnd, nil)...)

		listingEntries = append(listingEntries, winEntry{
			path:       sf.path,
			name:       sf.name,
			timeMs:     1700000000000,
			size:       int64(len(sf.data)),
			metaOffset: metaOff,
			flags:      0,
			state:      1,
		})
	}

	metaStart := uint64(len(stream))
	stream = append(stream, packWinRecord(t, recConfig, buildWinConfigV52(nil))...)
	stream = append(stream, packWinRecord(t, recListing, buildWinListingV4(listingEntries))...)
	stream = append(stream, packWinRecord(t, recEnd, nil)...)
	stream = binary.LittleEndian.AppendUint64(stream, metaStart)
	stream = append(stream, trailerFile[:]...)

	p := filepath.Join(dir, filename)
	if err := os.WriteFile(p, wrapSingleWinVolume(stream, false), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
