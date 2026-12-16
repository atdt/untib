package tib

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type memNonstopTarget struct {
	buf          []byte
	maxTruncSize int64
}

func (m *memNonstopTarget) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative WriteAt offset %d", off)
	}
	end := int(off) + len(p)
	if end > len(m.buf) {
		grown := make([]byte, end)
		copy(grown, m.buf)
		m.buf = grown
	}
	copy(m.buf[off:end], p)
	return len(p), nil
}

func (m *memNonstopTarget) Truncate(size int64) error {
	if size < 0 {
		return fmt.Errorf("negative Truncate size %d", size)
	}
	if size > m.maxTruncSize {
		m.maxTruncSize = size
	}
	if int(size) < len(m.buf) {
		m.buf = m.buf[:size]
		return nil
	}
	if int(size) > len(m.buf) {
		grown := make([]byte, size)
		copy(grown, m.buf)
		m.buf = grown
	}
	return nil
}

func appendNonstopRecord(dst []byte, dstOff, dataOff, length uint64, op uint32, rawStreamName string) []byte {
	nameBytes := encodeUTF16LEBytes(rawStreamName)
	var hdr [nonstopRecordHeaderSize]byte
	binary.LittleEndian.PutUint64(hdr[0:8], dstOff)
	binary.LittleEndian.PutUint64(hdr[8:16], dataOff)
	binary.LittleEndian.PutUint64(hdr[16:24], length)
	binary.LittleEndian.PutUint32(hdr[24:28], op)
	binary.LittleEndian.PutUint32(hdr[28:32], uint32(len(nameBytes)/2))
	dst = append(dst, hdr[:]...)
	return append(dst, nameBytes...)
}

func buildNonstopAttrsPayload(dosAttrs uint32, ctimeMs, atimeMs, mtimeMs uint64) []byte {
	var b [nonstopAttrsPayloadSize]byte
	binary.LittleEndian.PutUint32(b[0:4], dosAttrs)
	binary.LittleEndian.PutUint64(b[4:12], ctimeMs)
	binary.LittleEndian.PutUint64(b[12:20], atimeMs)
	binary.LittleEndian.PutUint64(b[20:28], mtimeMs)
	return b[:]
}

func buildNonstopSizePayload(size uint64) []byte {
	var b [nonstopSetSizePayload]byte
	binary.LittleEndian.PutUint64(b[0:8], size)
	return b[:]
}

func TestParseNonstopIndex(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		recs, err := parseNonstopIndex(nil)
		if err != nil || len(recs) != 0 {
			t.Fatalf("parseNonstopIndex(nil) = (%v, %v), want empty nil", recs, err)
		}
	})

	t.Run("valid variable length records", func(t *testing.T) {
		var raw []byte
		raw = appendNonstopRecord(raw, 0, 0, 28, nonstopOpAttrs, "")
		raw = appendNonstopRecord(raw, 0, 28, 8, nonstopOpSetSize, "")
		raw = appendNonstopRecord(raw, 0, 36, 12, nonstopOpSecurity, "")
		raw = appendNonstopRecord(raw, 0, 48, 0, nonstopOpEA, "")
		raw = appendNonstopRecord(raw, 100, 48, 50, nonstopOpWrite, "secret:$DATA")
		raw = appendNonstopRecord(raw, 0, 98, 4, nonstopOpWrite, "日本:$DATA")

		recs, err := parseNonstopIndex(raw)
		if err != nil {
			t.Fatalf("parseNonstopIndex: %v", err)
		}
		if len(recs) != 6 {
			t.Fatalf("len(recs) = %d, want 6", len(recs))
		}
		if recs[0].op != nonstopOpAttrs || recs[0].streamName != "" {
			t.Fatalf("rec[0] = %+v", recs[0])
		}
		if recs[4].dstOffset != 100 || recs[4].dataOffset != 48 || recs[4].length != 50 || recs[4].streamName != ":secret:$DATA" {
			t.Fatalf("rec[4] = %+v", recs[4])
		}
		if recs[5].streamName != ":日本:$DATA" {
			t.Fatalf("rec[5].streamName = %q, want %q", recs[5].streamName, ":日本:$DATA")
		}
	})

	badCases := []struct {
		name string
		raw  []byte
		want string
	}{
		{
			name: "truncated header",
			raw:  make([]byte, 31),
			want: "truncated",
		},
		{
			name: "truncated stream name",
			raw: func() []byte {
				b := appendNonstopRecord(nil, 0, 0, 0, nonstopOpWrite, "abc")
				return b[:len(b)-1]
			}(),
			want: "stream name",
		},
		{
			name: "op 0 invalid",
			raw:  appendNonstopRecord(nil, 0, 0, 0, 0, ""),
			want: "unsupported operation 0",
		},
		{
			name: "op 6 invalid",
			raw:  appendNonstopRecord(nil, 0, 0, 0, 6, ""),
			want: "unsupported operation 6",
		},
		{
			name: "op 1 wrong length",
			raw:  appendNonstopRecord(nil, 0, 0, 27, nonstopOpAttrs, ""),
			want: "op 1 payload length",
		},
		{
			name: "op 2 wrong length",
			raw:  appendNonstopRecord(nil, 0, 0, 9, nonstopOpSetSize, ""),
			want: "op 2 payload length",
		},
		{
			name: "dataOffset overflows int64",
			raw:  appendNonstopRecord(nil, 0, math.MaxInt64+1, 0, nonstopOpWrite, ""),
			want: "overflows int64",
		},
		{
			name: "dataOffset+length overflows int64",
			raw:  appendNonstopRecord(nil, 0, math.MaxInt64, 1, nonstopOpWrite, ""),
			want: "payload range overflows",
		},
		{
			name: "dstOffset+length overflows int64",
			raw:  appendNonstopRecord(nil, math.MaxInt64, 0, 1, nonstopOpWrite, ""),
			want: "write range overflows",
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseNonstopIndex(tc.raw); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parseNonstopIndex error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestNonstopReplayOperations(t *testing.T) {
	// Start from base content "0123456789ABCDEF" (16 bytes), then exercise:
	// 1. op 1 (attrs/timestamps)
	// 2. op 5 partial in-place overwrite at offset 4 ("WXYZ") -> "0123WXYZ89ABCDEF"
	// 3. op 5 append past EOF with a 2-byte zero gap at offset 18 ("!!") -> len 20
	// 4. op 5 zero-length write at offset 500 (no-op, must not extend size)
	// 5. op 3 (security) and op 4 (EA) on default stream
	// 6. op 2 and op 5 on named ADS ("secret:$DATA", twice to test dedup)
	// 7. op 2 truncate to 6 bytes ("0123WX")
	// 8. op 2 extend to huge intermediate size (1<<50) then shrink to 10 bytes
	//    (must zero-fill [6:10) and must never call Truncate(1<<50))
	// 9. op 5 overwrite byte 8 with "Q" -> "0123WX\x00\x00Q\x00"
	base := []byte("0123456789ABCDEF")
	var data []byte
	var idx []byte
	add := func(dstOff uint64, op uint32, stream string, payload []byte) {
		idx = appendNonstopRecord(idx, dstOff, uint64(len(data)), uint64(len(payload)), op, stream)
		data = append(data, payload...)
	}

	add(0, nonstopOpAttrs, "", buildNonstopAttrsPayload(0x20, 1000, 0, 2000))
	add(0, nonstopOpAttrs, "meta:$DATA", buildNonstopAttrsPayload(0x20, 1000, 0, 2000))
	add(4, nonstopOpWrite, "", []byte("WXYZ"))
	add(18, nonstopOpWrite, "", []byte("!!"))
	add(500, nonstopOpWrite, "", nil)
	add(0, nonstopOpSecurity, "", []byte{1, 2, 3, 4})
	add(0, nonstopOpEA, "", []byte{5, 6})
	add(0, nonstopOpSetSize, "secret:$DATA", buildNonstopSizePayload(3))
	add(0, nonstopOpWrite, "secret:$DATA", []byte("ads"))
	add(0, nonstopOpSetSize, "", buildNonstopSizePayload(6))
	add(0, nonstopOpSetSize, "", buildNonstopSizePayload(1<<50))
	add(0, nonstopOpSetSize, "", buildNonstopSizePayload(10))
	add(8, nonstopOpWrite, "", []byte("Q"))

	want := []byte{'0', '1', '2', '3', 'W', 'X', 0, 0, 'Q', 0}

	recs, err := parseNonstopIndex(idx)
	if err != nil {
		t.Fatalf("parseNonstopIndex: %v", err)
	}
	monotonic, err := validateNonstopRanges(recs, int64(len(data)))
	if err != nil || !monotonic {
		t.Fatalf("validateNonstopRanges = (%v, %v), want (true, nil)", monotonic, err)
	}

	// Verify both streaming (1-byte chunks to stress state transitions) and
	// buffered replay produce identical results.
	for _, mode := range []string{"stream-1byte", "stream-full", "buffered"} {
		t.Run(mode, func(t *testing.T) {
			target := &memNonstopTarget{buf: slices.Clone(base)}
			var named []string
			applier := &nonstopApplier{
				dst:           target,
				size:          int64(len(base)),
				diskSize:      int64(len(base)),
				onNamedStream: func(name string) { named = append(named, name) },
			}
			switch mode {
			case "stream-1byte":
				sw := &nonstopStreamWriter{applier: applier, records: recs}
				for i := range data {
					if _, err := sw.Write(data[i : i+1]); err != nil {
						t.Fatalf("Write byte %d: %v", i, err)
					}
				}
				if err := sw.finalize(); err != nil {
					t.Fatalf("finalize: %v", err)
				}
			case "stream-full":
				sw := &nonstopStreamWriter{applier: applier, records: recs}
				if _, err := sw.Write(data); err != nil {
					t.Fatalf("Write: %v", err)
				}
				if err := sw.finalize(); err != nil {
					t.Fatalf("finalize: %v", err)
				}
			case "buffered":
				if err := replayNonstopBytes(recs, data, applier); err != nil {
					t.Fatalf("replayNonstopBytes: %v", err)
				}
			}
			if applier.size != int64(len(want)) {
				t.Fatalf("size = %d, want %d", applier.size, len(want))
			}
			if applier.diskSize != applier.size {
				if err := target.Truncate(applier.size); err != nil {
					t.Fatalf("final Truncate: %v", err)
				}
			}
			if !bytes.Equal(target.buf, want) {
				t.Fatalf("result = %x (%q), want %x (%q)", target.buf, target.buf, want, want)
			}
			if target.maxTruncSize > int64(len(want)) {
				t.Fatalf("maxTruncSize = %d, should never exceed final size %d", target.maxTruncSize, len(want))
			}
			if !slices.Equal(named, []string{":meta:$DATA", ":secret:$DATA"}) {
				t.Fatalf("named = %v, want [:meta:$DATA :secret:$DATA]", named)
			}
		})
	}
}

func TestNonstopContentReaderIntegration(t *testing.T) {
	// Helper to pack multiple nonresident attribute payloads into one unitStream.
	buildStream := func(t *testing.T, attrs map[uint32][]byte) (*unitStream, []nonresAttr) {
		t.Helper()
		var streamBuf []byte
		var out []nonresAttr
		ids := make([]uint32, 0, len(attrs))
		for id := range attrs {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		for _, id := range ids {
			payload := attrs[id]
			unitOff := uint64(len(streamBuf))
			body := append([]byte{0xc0}, binary.LittleEndian.AppendUint32(nil, id)...)
			body = append(body, payload...)
			sub := wrapSubstream(0xb0, body)
			u := buildUnit(unitTypeStandalone, unitCompRaw, sub, false, 0)
			streamBuf = append(streamBuf, u...)
			out = append(out, nonresAttr{
				id: id,
				parts: []attrPart{{
					unitOffset:   unitOff,
					inUnitOffset: 9,
					length:       uint32(len(payload)),
					storedSpan:   uint32(len(u)),
				}},
			})
		}
		us, err := openUnitStream(bytes.NewReader(streamBuf))
		if err != nil {
			t.Fatalf("openUnitStream: %v", err)
		}
		return us, out
	}

	t.Run("non-monotonic 0x70 fallback and hard link", func(t *testing.T) {
		// Record 0 reads bytes [4:8], record 1 reads bytes [0:4] (non-monotonic).
		data := []byte("BBBBAAAA")
		var idx []byte
		idx = appendNonstopRecord(idx, 0, 4, 4, nonstopOpWrite, "")
		idx = appendNonstopRecord(idx, 4, 0, 4, nonstopOpWrite, "")
		idx = appendNonstopRecord(idx, 0, 4, 4, nonstopOpWrite, "") // reuse [4:8] again

		us, attrs := buildStream(t, map[uint32][]byte{
			nonresAttrNonstopData:  data,
			nonresAttrNonstopIndex: idx,
		})
		srcNode := &itemNode{id: 10, nonresAttrs: attrs}
		linkNode := &itemNode{id: 11}
		sl := &containerSlice{
			hardSources: map[uint64]*itemNode{42: srcNode},
		}
		entry := resolvedEntry{
			node:       linkNode,
			info:       itemInfoAttr{itemType: itemTypeRegular, size: 8},
			hardLinkID: 42,
			hasHardID:  true,
		}

		cr := newContentReader(us)
		outPath := filepath.Join(t.TempDir(), "linked.bin")
		f, err := os.Create(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := cr.extractFile(sl, entry, f, nil); err != nil {
			_ = f.Close()
			t.Fatalf("extractFile: %v", err)
		}
		_ = f.Close()
		got, err := os.ReadFile(outPath)
		if err != nil || string(got) != "AAAABBBB" {
			t.Fatalf("extracted = (%q, %v), want %q", got, err, "AAAABBBB")
		}

		cv := newContentVerifier(us)
		srcEntry := resolvedEntry{
			node:       srcNode,
			info:       itemInfoAttr{itemType: itemTypeRegular, size: 8},
			hardLinkID: 42,
			hasHardID:  true,
		}
		n1, err := cv.verifyEntry(sl, srcEntry)
		if err != nil || n1 != 2 {
			t.Fatalf("verifyEntry(src) = (%d, %v), want (2, nil)", n1, err)
		}
		// A second reference to the same node counts its parts once, and a hard link
		// pointing to it via hardSources verifies cleanly without recounting srcNode.
		n2, err := cv.verifyEntry(sl, srcEntry)
		if err != nil || n2 != 0 {
			t.Fatalf("verifyEntry(src second ref) = (%d, %v), want (0, nil)", n2, err)
		}
		nLink, err := cv.verifyEntry(sl, entry)
		if err != nil || nLink != 0 {
			t.Fatalf("verifyEntry(link) = (%d, %v), want (0, nil)", nLink, err)
		}
		// A second reference with a wrong size still fails despite the visited-node cache.
		wrongSizeSrc := srcEntry
		wrongSizeSrc.info.size = 9
		if _, err := cv.verifyEntry(sl, wrongSizeSrc); err == nil {
			t.Fatal("expected verifyEntry to reject second reference with wrong size")
		}
		wrongSizeLink := entry
		wrongSizeLink.info.size = 9
		if _, err := cv.verifyEntry(sl, wrongSizeLink); err == nil {
			t.Fatal("expected verifyEntry to reject hard link with wrong size")
		}
	})

	t.Run("sparse NTFS trailing hole and nonstop shrink", func(t *testing.T) {
		appendWinHdr := func(b []byte, id, attrs uint32, size uint64) []byte {
			b = binary.LittleEndian.AppendUint32(b, id)
			b = binary.LittleEndian.AppendUint32(b, attrs)
			b = binary.LittleEndian.AppendUint64(b, size)
			return binary.LittleEndian.AppendUint32(b, 0)
		}
		// Sparse default stream: 4-byte hole, "ABCD" at [4:8], trailing hole to 16.
		var sparseNTFS []byte
		sparseNTFS = appendWinHdr(sparseNTFS, ntfsData, ntfsSparseFlag, 0)
		sparseNTFS = appendWinHdr(sparseNTFS, ntfsSparseBlock, 0, 8+4)
		sparseNTFS = binary.LittleEndian.AppendUint64(sparseNTFS, 4)
		sparseNTFS = append(sparseNTFS, "ABCD"...)
		sparseNTFS = appendWinHdr(sparseNTFS, ntfsSparseBlock, 0, 8)
		sparseNTFS = binary.LittleEndian.AppendUint64(sparseNTFS, 16)

		for _, tc := range []struct {
			name     string
			shrinkTo int64 // <0 means no nonstop attrs
			want     []byte
		}{
			{"trailing-hole-only", -1, []byte("\x00\x00\x00\x00ABCD\x00\x00\x00\x00\x00\x00\x00\x00")},
			{"shrink-keeps-shorter-hole", 12, []byte("\x00\x00\x00\x00ABCD\x00\x00\x00\x00")},
			{"shrink-below-written-end", 6, []byte("\x00\x00\x00\x00AB")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				attrMap := map[uint32][]byte{nonresAttrWinData: sparseNTFS}
				if tc.shrinkTo >= 0 {
					attrMap[nonresAttrNonstopData] = binary.LittleEndian.AppendUint64(nil, uint64(tc.shrinkTo))
					attrMap[nonresAttrNonstopIndex] = appendNonstopRecord(nil, 0, 0, 8, nonstopOpSetSize, "")
				}
				us, attrs := buildStream(t, attrMap)
				entry := resolvedEntry{
					node: &itemNode{id: 50, nonresAttrs: attrs},
					info: itemInfoAttr{itemType: itemTypeRegular, size: uint64(len(tc.want))},
				}
				outPath := filepath.Join(t.TempDir(), "sparse.bin")
				f, err := os.Create(outPath)
				if err != nil {
					t.Fatal(err)
				}
				if err := newContentReader(us).extractFile(&containerSlice{}, entry, f, nil); err != nil {
					_ = f.Close()
					t.Fatalf("extractFile: %v", err)
				}
				_ = f.Close()
				got, err := os.ReadFile(outPath)
				if err != nil || !bytes.Equal(got, tc.want) {
					t.Fatalf("extracted = (%x, %v), want %x", got, err, tc.want)
				}
				if _, err := newContentVerifier(us).verifyEntry(&containerSlice{}, entry); err != nil {
					t.Fatalf("verifyEntry: %v", err)
				}
			})
		}
	})

	t.Run("size mismatch after replay rejected", func(t *testing.T) {
		data := []byte("hello")
		idx := appendNonstopRecord(nil, 0, 0, 5, nonstopOpWrite, "")
		us, attrs := buildStream(t, map[uint32][]byte{
			nonresAttrNonstopData:  data,
			nonresAttrNonstopIndex: idx,
		})
		node := &itemNode{id: 20, nonresAttrs: attrs}
		entry := resolvedEntry{node: node, info: itemInfoAttr{itemType: itemTypeRegular, size: 6}}
		cv := newContentVerifier(us)
		if _, err := cv.verifyEntry(&containerSlice{}, entry); err == nil || !strings.Contains(err.Error(), "after continuous replay") {
			t.Fatalf("verifyEntry error = %v, want size mismatch after continuous replay", err)
		}
	})

	t.Run("unpaired 0x70 or 0x71 rejected on file and directory", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			attrID   uint32
			itemType uint32
		}{
			{"file 0x70 only", nonresAttrNonstopData, itemTypeRegular},
			{"file 0x71 only", nonresAttrNonstopIndex, itemTypeRegular},
			{"dir 0x70 only", nonresAttrNonstopData, itemTypeDir},
			{"dir 0x71 only", nonresAttrNonstopIndex, itemTypeDir},
		} {
			t.Run(tc.name, func(t *testing.T) {
				us, attrs := buildStream(t, map[uint32][]byte{tc.attrID: {1, 2, 3, 4}})
				node := &itemNode{id: 30, nonresAttrs: attrs}
				entry := resolvedEntry{node: node, info: itemInfoAttr{itemType: tc.itemType, size: 0}}
				cv := newContentVerifier(us)
				if _, err := cv.verifyEntry(&containerSlice{}, entry); err == nil || !strings.Contains(err.Error(), "incomplete continuous update") {
					t.Fatalf("verifyEntry error = %v, want incomplete continuous update", err)
				}
			})
		}
	})

	t.Run("directory 0x70/0x71 validated and corrupt op rejected", func(t *testing.T) {
		goodData := buildNonstopAttrsPayload(0x10, 1000, 0, 2000)
		goodIdx := appendNonstopRecord(nil, 0, 0, 28, nonstopOpAttrs, "")
		us, attrs := buildStream(t, map[uint32][]byte{
			nonresAttrNonstopData:  goodData,
			nonresAttrNonstopIndex: goodIdx,
		})
		dirEntry := resolvedEntry{
			node: &itemNode{id: 40, nonresAttrs: attrs},
			info: itemInfoAttr{itemType: itemTypeDir},
		}
		cv := newContentVerifier(us)
		if _, err := cv.verifyEntry(&containerSlice{}, dirEntry); err != nil {
			t.Fatalf("verifyEntry(valid dir): %v", err)
		}

		badIdx := appendNonstopRecord(nil, 0, 0, 28, 99, "")
		usBad, attrsBad := buildStream(t, map[uint32][]byte{
			nonresAttrNonstopData:  goodData,
			nonresAttrNonstopIndex: badIdx,
		})
		badDir := resolvedEntry{
			node: &itemNode{id: 41, nonresAttrs: attrsBad},
			info: itemInfoAttr{itemType: itemTypeDir},
		}
		cvBad := newContentVerifier(usBad)
		if _, err := cvBad.verifyEntry(&containerSlice{}, badDir); err == nil || !strings.Contains(err.Error(), "unsupported operation 99") {
			t.Fatalf("verifyEntry(corrupt dir) = %v, want unsupported operation 99", err)
		}
	})

	t.Run("out of bounds 0x70 range and op 2 overflow rejected", func(t *testing.T) {
		idxOOB := appendNonstopRecord(nil, 0, 4, 8, nonstopOpWrite, "")
		usOOB, attrsOOB := buildStream(t, map[uint32][]byte{
			nonresAttrNonstopData:  []byte("short"),
			nonresAttrNonstopIndex: idxOOB,
		})
		eOOB := resolvedEntry{
			node: &itemNode{id: 50, nonresAttrs: attrsOOB},
			info: itemInfoAttr{itemType: itemTypeRegular, size: 8},
		}
		if _, err := newContentVerifier(usOOB).verifyEntry(&containerSlice{}, eOOB); err == nil || !strings.Contains(err.Error(), "exceeds 0x70 attribute length") {
			t.Fatalf("verifyEntry(OOB) = %v, want exceeds 0x70 attribute length", err)
		}

		idxBig := appendNonstopRecord(nil, 0, 0, 8, nonstopOpSetSize, "")
		usBig, attrsBig := buildStream(t, map[uint32][]byte{
			nonresAttrNonstopData:  buildNonstopSizePayload(math.MaxInt64 + 1),
			nonresAttrNonstopIndex: idxBig,
		})
		eBig := resolvedEntry{
			node: &itemNode{id: 51, nonresAttrs: attrsBig},
			info: itemInfoAttr{itemType: itemTypeRegular, size: 0},
		}
		if _, err := newContentVerifier(usBig).verifyEntry(&containerSlice{}, eBig); err == nil || !strings.Contains(err.Error(), "overflows int64") {
			t.Fatalf("verifyEntry(size overflow) = %v, want overflows int64", err)
		}
	})
}
