package tib

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/flate"
	"compress/zlib"
	"context"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"math"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	fileTrailerSize = 12

	recConfig     byte = 101
	recFirstMeta  byte = 102
	recListing    byte = 103
	recEnd        byte = 104
	recDataEnd    byte = 105
	recBlockMap   byte = 108
	recBlob       byte = 109
	recBlobSuffix byte = 110

	attrFileAttributes byte = 1
	attrFileDataNTFS   byte = 2
	attrFileDataRaw    byte = 4

	fileAttrDirectory    uint32 = 0x10
	listingDirectoryFlag uint32 = 0x80

	winStateDeleted      uint32 = 3
	winStateDeletedPrior uint32 = 4
)

var reMetainfoEnc = regexp.MustCompile(`<encryption value="([^"]*)"`)

func winRecordTypeName(typ byte) string {
	switch typ {
	case recConfig:
		return "config"
	case recFirstMeta:
		return "file-meta"
	case recListing:
		return "listing"
	case recEnd:
		return "end"
	case recDataEnd:
		return "data-end"
	case recBlockMap:
		return "block-map"
	case recBlob:
		return "blob"
	case recBlobSuffix:
		return "blob-suffix"
	default:
		if isAttrType(typ) {
			return fmt.Sprintf("attribute-%d", typ)
		}
		return fmt.Sprintf("type-%d", typ)
	}
}

func isAttrType(typ byte) bool { return typ >= 1 && typ <= 99 }

func isRawDeflateType(typ byte) bool {
	return isAttrType(typ) || typ == recConfig || typ == recFirstMeta || typ == recListing || typ == recEnd || typ == recDataEnd
}

func isZlibType(typ byte) bool {
	return typ == recBlockMap || typ == recBlob || typ == recBlobSuffix
}

type winRecord struct {
	typ   byte
	start int64
	end   int64
	data  []byte
}

var winBufReaderPool = sync.Pool{
	New: func() any { return bufio.NewReaderSize(nil, 64<<10) },
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// inflateWinStreamTo inflates the raw DEFLATE or zlib stream starting at offset
// into dst. When maxBytes >= 0, decompressed output exceeding maxBytes fails
// with errDecompressedLimit. When maxBytes < 0, decompressed output is
// unbounded. Returns the decompressed byte count and the end stream offset.
func inflateWinStreamTo(ctx context.Context, r sizedReaderAt, offset int64, wrapped bool, maxBytes int64, dst io.Writer) (int64, int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	if offset >= r.Size() {
		return 0, 0, fmt.Errorf("archive ends inside the stream at 0x%x: %w", offset, io.ErrUnexpectedEOF)
	}
	sr := io.NewSectionReader(r, offset, r.Size()-offset)
	br := winBufReaderPool.Get().(*bufio.Reader)
	br.Reset(sr)
	defer func() {
		br.Reset(nil)
		winBufReaderPool.Put(br)
	}()

	var rc io.ReadCloser
	if wrapped {
		var err error
		rc, err = zlib.NewReader(br)
		if err != nil {
			return 0, 0, fmt.Errorf("inflate stream at 0x%x: %w", offset, err)
		}
	} else {
		rc = flate.NewReader(br)
	}

	capture := &errCaptureReader{r: rc}
	csrc := ctxReader{ctx: ctx, r: capture}
	var src io.Reader = csrc
	if maxBytes >= 0 {
		src = io.LimitReader(csrc, maxBytes)
	}
	n, copyErr := io.Copy(dst, src)
	var limitErr error
	if copyErr == nil && maxBytes >= 0 && n == maxBytes {
		var extra [1]byte
		for {
			m, extraErr := csrc.Read(extra[:])
			if m > 0 {
				limitErr = fmt.Errorf("%w (%d bytes)", errDecompressedLimit, maxBytes)
				break
			}
			if extraErr != nil {
				if !errors.Is(extraErr, io.EOF) && capture.err == nil {
					copyErr = extraErr
				}
				break
			}
		}
	}
	closeErr := rc.Close()

	if capture.err != nil {
		return 0, 0, fmt.Errorf("inflate stream at 0x%x: %w", offset, capture.err)
	}
	if limitErr != nil {
		return 0, 0, fmt.Errorf("inflate stream at 0x%x: %w", offset, limitErr)
	}
	if copyErr != nil {
		return 0, 0, copyErr
	}
	if closeErr != nil {
		return 0, 0, fmt.Errorf("inflate stream at 0x%x: %w", offset, closeErr)
	}
	pos, err := sr.Seek(0, io.SeekCurrent)
	if err != nil {
		return 0, 0, err
	}
	consumed := pos - int64(br.Buffered())
	return n, offset + consumed, nil
}

// streamWinRecord inflates the record at offset into dst (discarding output
// when dst is nil) and verifies the trailing CRC-32 for raw DEFLATE records.
// When maxBytes < 0, decompressed length is unbounded.
func streamWinRecord(ctx context.Context, r sizedReaderAt, offset, maxBytes int64, dst io.Writer) (typ byte, n int64, end int64, err error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, 0, err
	}
	var head [1]byte
	if err := readFullAt(r, head[:], offset); err != nil {
		return 0, 0, 0, fmt.Errorf("record at 0x%x: %w", offset, err)
	}
	typ = head[0]
	if dst == nil {
		dst = io.Discard
	}
	if isZlibType(typ) {
		n, end, err = inflateWinStreamTo(ctx, r, offset+1, true, maxBytes, dst)
		if err != nil {
			return 0, 0, 0, err
		}
		return typ, n, end, nil
	}
	if isRawDeflateType(typ) {
		limit := maxBytes
		if typ == recEnd {
			limit = 0
		}
		crc := crc32.NewIEEE()
		var w io.Writer = crc
		if dst != io.Discard {
			w = io.MultiWriter(crc, dst)
		}
		n, end, err = inflateWinStreamTo(ctx, r, offset+1, false, limit, w)
		if err != nil {
			return 0, 0, 0, err
		}
		var stored [4]byte
		if err := readFullAt(r, stored[:], end); err != nil {
			return 0, 0, 0, fmt.Errorf("record CRC-32 at 0x%x: %w", offset, err)
		}
		if binary.LittleEndian.Uint32(stored[:]) != crc.Sum32() {
			return 0, 0, 0, fmt.Errorf("CRC-32 mismatch in the record at 0x%x", offset)
		}
		return typ, n, end + 4, nil
	}
	return 0, 0, 0, fmt.Errorf("unknown record type %d at 0x%x", typ, offset)
}

func readWinRecord(r sizedReaderAt, offset, maxBytes int64) (winRecord, error) {
	var buf bytes.Buffer
	typ, _, end, err := streamWinRecord(context.Background(), r, offset, maxBytes, &buf)
	if err != nil {
		return winRecord{}, err
	}
	return winRecord{typ: typ, start: offset, end: end, data: buf.Bytes()}, nil
}

func readWinMetadata(r sizedReaderAt, s trailerSlice) ([]winRecord, error) {
	metaEnd := s.end - fileTrailerSize
	if s.metaOffset < s.start || s.metaOffset >= metaEnd {
		return nil, fmt.Errorf("metadata offset 0x%x is outside slice [0x%x, 0x%x)", s.metaOffset, s.start, metaEnd)
	}
	bounded := io.NewSectionReader(r, 0, metaEnd)
	var records []winRecord
	var sawEnd bool
	for p := s.metaOffset; p < metaEnd; {
		rec, err := readWinRecord(bounded, p, defaultMaxRecordSize)
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
		if rec.typ == recEnd {
			if rec.end != metaEnd {
				return nil, fmt.Errorf("trailing bytes after end record at 0x%x (%d bytes before trailer)", rec.start, metaEnd-rec.end)
			}
			sawEnd = true
			break
		}
		p = rec.end
	}
	if !sawEnd {
		return nil, fmt.Errorf("missing end record (104) before slice trailer at 0x%x", metaEnd)
	}
	return records, nil
}

type winVersion struct {
	major uint32
	minor uint32
}

func (v winVersion) cmp(major, minor uint32) int {
	return cmp.Or(cmp.Compare(v.major, major), cmp.Compare(v.minor, minor))
}

type winConfig struct {
	version           winVersion
	attributes        []ConfigAttr
	encrypted         bool
	keyBlob           []byte
	listingOffset     int64
	passwordProtected bool
	timestampMs       uint64
}

func parseWinConfig(data []byte) (winConfig, error) {
	c := newCursor(data)
	ver := winVersion{major: c.u32(), minor: c.u32()}
	c.skip(60)
	ts := c.u64()
	_ = c.utf16U32() // backup title
	pwHash := c.u32()
	c.skip(4) // backup type
	if ver.cmp(1, 0) > 0 {
		c.skip(4) // compression level
	}
	if ver.cmp(1, 1) > 0 {
		c.skip(8) // metadata offset
	}
	var listingOffset int64
	var encrypted bool
	var keyBlob []byte
	if ver.major >= 3 {
		c.skip(8) // encrypted data start offset
		rawListingOff := c.u64()
		encrypted = c.u8() != 0
		if encrypted {
			listingOffset = int64(rawListingOff)
			keyLen := c.u32()
			if keyLen > 0 {
				keyBlob = c.take(int(keyLen))
			}
		}
	}
	if ver.major >= 5 {
		c.skip(16)
	}
	if ver.cmp(5, 1) >= 0 {
		c.skip(8)
	}
	var attrs []ConfigAttr
	if ver.cmp(5, 2) >= 0 {
		c.skip(24) // 8-byte field + 16-byte UUID
		count := c.u32()
		if c.err != nil {
			return winConfig{}, fmt.Errorf("malformed config record (version %d.%d): %w", ver.major, ver.minor, c.err)
		}
		attrs = make([]ConfigAttr, 0, min(int(count), 64))
		for range count {
			k := c.utf16U32()
			v := strings.TrimLeft(c.utf16U32(), "\ufeff")
			if c.err != nil {
				break
			}
			attrs = append(attrs, ConfigAttr{Key: k, Value: v})
		}
		c.skip(1)
	}
	if c.err != nil || c.remaining() != 0 {
		return winConfig{}, fmt.Errorf("malformed config record (version %d.%d)", ver.major, ver.minor)
	}
	pwOnly := (ver.major < 3 && pwHash != 0) || (encrypted && len(keyBlob) > 0 && isPasswordOnly(keyBlob))
	return winConfig{
		version:           ver,
		attributes:        attrs,
		encrypted:         encrypted,
		keyBlob:           keyBlob,
		listingOffset:     listingOffset,
		passwordProtected: pwOnly,
		timestampMs:       ts,
	}, nil
}

func metainfoEncryption(cfg winConfig) string {
	for _, attr := range cfg.attributes {
		if attr.Key != "metainfo" {
			continue
		}
		if m := reMetainfoEnc.FindStringSubmatch(attr.Value); len(m) == 2 && m[1] != "none" {
			return m[1]
		}
	}
	return ""
}

func sliceConfigs(records []winRecord) ([]winConfig, error) {
	var out []winConfig
	for _, rec := range records {
		if rec.typ == recConfig {
			cfg, err := parseWinConfig(rec.data)
			if err != nil {
				return nil, err
			}
			out = append(out, cfg)
		}
	}
	return out, nil
}

func sliceEncryption(records []winRecord, configs []winConfig) (string, *winConfig) {
	var cfg *winConfig
	for i := range configs {
		c := &configs[i]
		if (c.encrypted && len(c.keyBlob) > 0) || c.passwordProtected {
			cfg = c
			break
		}
	}
	if cfg == nil && len(configs) > 0 {
		cfg = &configs[0]
	}
	hasPlaintextListing := slices.ContainsFunc(records, func(rec winRecord) bool {
		return rec.typ == recListing
	})
	hasKeyBlob := cfg != nil && cfg.encrypted && len(cfg.keyBlob) > 0 && !hasPlaintextListing
	if hasKeyBlob {
		if isPasswordOnly(cfg.keyBlob) {
			return "", cfg
		}
		if m := encryptionName(cfg.keyBlob); m != "" {
			return m, cfg
		}
	}
	for _, c := range configs {
		if m := metainfoEncryption(c); m != "" {
			return m, cfg
		}
	}
	if hasKeyBlob {
		return "unknown", cfg
	}
	return "", cfg
}

type winEntry struct {
	path       string
	name       string
	timeMs     uint64
	size       int64 // -1 if unknown
	metaOffset int64
	flags      uint32
	state      uint32
}

func (e winEntry) components() []string {
	parts := strings.FieldsFunc(e.path, func(r rune) bool { return r == '/' || r == '\\' })
	if e.name != "" && (len(parts) == 0 || parts[len(parts)-1] != e.name) {
		parts = append(parts, e.name)
	}
	return parts
}

func (e winEntry) displayPath() string { return displayPath(e.components()) }

func (e winEntry) timestamp() time.Time { return unixMilliUTC(e.timeMs) }

func parseWinListing(data []byte) ([]winEntry, error) {
	c := newCursor(data)
	count := c.u32()
	if c.err != nil {
		return nil, errors.New("malformed listing record")
	}
	entries := make([]winEntry, 0, min(int(count), 1024))
	for range count {
		path := strings.TrimRight(c.utf16U32(), "\x00")
		subUnits := c.u32()
		if c.err != nil || uint64(subUnits) > uint64(c.remaining()/2) {
			return nil, errors.New("malformed listing record")
		}
		sub := newCursor(c.take(int(subUnits) * 2))
		name := sub.utf16U32()
		_ = sub.utf16U32() // short name
		tm := sub.u64()
		sub.skip(4)
		size := sub.u64()
		sub.skip(8) // allocated size
		meta := sub.u64()
		flags := sub.u32()
		sub.skip(8) // duplicate meta offset
		state := sub.u32()
		if sub.err != nil || size > math.MaxInt64 || meta > math.MaxInt64 {
			return nil, errors.New("malformed listing record")
		}
		entries = append(entries, winEntry{
			path:       path,
			name:       name,
			timeMs:     tm,
			size:       int64(size),
			metaOffset: int64(meta),
			flags:      flags,
			state:      state,
		})
	}
	if c.err != nil || c.remaining() != 0 {
		return nil, errors.New("malformed listing record")
	}
	return entries, nil
}

func parseWinTreeListing(data []byte, ver winVersion) ([]winEntry, error) {
	type treeNode struct {
		name     string
		timeMs   uint64
		meta     int64
		flags    uint32
		state    uint32
		children []treeNode
	}
	tailSize := 21
	switch {
	case ver.cmp(2, 0) < 0:
		tailSize = 12
	case ver.cmp(3, 0) <= 0:
		tailSize = 20
	}
	c := newCursor(data)
	type frame struct {
		remaining uint32
		children  []treeNode
	}
	stack := []frame{{remaining: c.u32()}}
	if c.err != nil {
		return nil, errors.New("malformed listing record")
	}
	var roots []treeNode
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		if top.remaining > 0 {
			top.remaining--
			n := c.u32()
			if c.err != nil {
				return nil, errors.New("malformed listing record")
			}
			stack = append(stack, frame{remaining: n})
			continue
		}
		children := top.children
		stack = stack[:len(stack)-1]
		if len(stack) == 0 {
			roots = children
			break
		}
		name := strings.TrimRight(c.utf16U32(), "\x00")
		_ = c.utf16U32() // short name
		tm := c.u64()
		c.skip(4)
		meta := c.u64()
		c.skip(8) // allocated size
		flags := c.u32()
		state := c.u32() & 0xF
		c.skip(tailSize)
		if c.err != nil || meta > math.MaxInt64 {
			return nil, errors.New("malformed listing record")
		}
		parent := &stack[len(stack)-1]
		parent.children = append(parent.children, treeNode{
			name:     name,
			timeMs:   tm,
			meta:     int64(meta),
			flags:    flags,
			state:    state,
			children: children,
		})
	}
	if c.remaining() != 0 {
		return nil, errors.New("malformed listing record")
	}
	var entries []winEntry
	var walk func(nodes []treeNode, prefix []string)
	walk = func(nodes []treeNode, prefix []string) {
		for _, node := range nodes {
			part := strings.TrimRight(node.name, `/\`)
			if part == "" {
				part = node.name
			}
			parts := append(slices.Clone(prefix), part)
			entries = append(entries, winEntry{
				path:       strings.Join(parts, "/"),
				name:       part,
				timeMs:     node.timeMs,
				size:       -1,
				metaOffset: node.meta,
				flags:      node.flags,
				state:      node.state,
			})
			walk(node.children, parts)
		}
	}
	walk(roots, nil)
	return entries, nil
}

func readWinListingData(r sizedReaderAt, offset int64) ([]byte, error) {
	rec, err := readWinRecord(r, offset, defaultMaxRecordSize)
	if err != nil {
		return nil, err
	}
	if rec.typ != recListing {
		return nil, fmt.Errorf("expected listing at 0x%x, found %s", offset, winRecordTypeName(rec.typ))
	}
	return rec.data, nil
}

type winBlob struct {
	recordOffset int64
	md5          [16]byte
}

type winStream struct {
	size  int64
	blobs map[int64]winBlob
}

func parseBlockMap(data []byte) (map[string]winStream, error) {
	c := newCursor(data)
	ver := c.u8()
	c.skip(2)
	hashLen := c.u8()
	if c.err != nil {
		return nil, c.err
	}
	if ver != 1 {
		return nil, fmt.Errorf("block map version %d, expected 1", ver)
	}
	if hashLen != 16 {
		return nil, fmt.Errorf("block map hash length %d; only MD5 is supported", hashLen)
	}
	streams := make(map[string]winStream)
	streamCount := c.u16()
	for range streamCount {
		name := string(c.take(int(c.u16())))
		rawSize := c.u64()
		blobCount := c.u32()
		if c.err != nil {
			return nil, c.err
		}
		if rawSize > math.MaxInt64 {
			return nil, errors.New("block map stream size overflows int64")
		}
		size := int64(rawSize)
		blobs := streams[name].blobs
		if blobs == nil {
			blobs = make(map[int64]winBlob, min(int(blobCount), 64))
		}
		for range blobCount {
			rawOff := c.u64()
			rawRecOff := c.u64()
			digest := c.take(int(hashLen))
			if c.err != nil {
				return nil, c.err
			}
			if rawOff > math.MaxInt64 || rawRecOff > math.MaxInt64 {
				return nil, errors.New("block map offset overflows int64")
			}
			var sum [16]byte
			copy(sum[:], digest)
			blobs[int64(rawOff)] = winBlob{recordOffset: int64(rawRecOff), md5: sum}
		}
		streams[name] = winStream{size: size, blobs: blobs}
	}
	if c.err != nil {
		return nil, c.err
	}
	return streams, nil
}

func mergeWinStreams(dst, incoming map[string]winStream) {
	for name, st := range incoming {
		if existing, ok := dst[name]; ok {
			maps.Copy(existing.blobs, st.blobs)
			existing.size = st.size
			dst[name] = existing
		} else {
			dst[name] = winStream{size: st.size, blobs: maps.Clone(st.blobs)}
		}
	}
}

type winItem struct {
	fileAttrs      []byte
	streams        map[string]winStream
	hasRaw         bool
	rawSize        int64
	hasNTFS        bool
	ntfsHasDefault bool
	ntfsSize       int64
	ntfsNamed      [][]byte
	wroteInline    bool
}

func readWinItem(r sizedReaderAt, e winEntry) (winItem, error) {
	return scanWinItem(context.Background(), r, e, false, nil)
}

func scanWinItem(ctx context.Context, r sizedReaderAt, e winEntry, collectNamed bool, openDst func() (*os.File, error)) (winItem, error) {
	if err := ctx.Err(); err != nil {
		return winItem{}, err
	}
	wrapItemErr := func(err error) error {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return err
		}
		return fmt.Errorf("%s: %w", e.displayPath(), err)
	}

	first, err := readWinRecord(r, e.metaOffset, defaultMaxRecordSize)
	if err != nil {
		return winItem{}, wrapItemErr(err)
	}
	if first.typ != recFirstMeta {
		return winItem{}, fmt.Errorf("%s: meta offset 0x%x holds a %s record", e.displayPath(), e.metaOffset, winRecordTypeName(first.typ))
	}
	item := winItem{
		streams: make(map[string]winStream),
	}
	listingDir := e.flags&listingDirectoryFlag != 0

	inlineDst := func(allow bool) (*os.File, error) {
		if !allow || openDst == nil {
			return nil, nil
		}
		if _, hasBM := item.streams[""]; hasBM {
			return nil, nil
		}
		f, err := openDst()
		if err != nil {
			return nil, err
		}
		if item.wroteInline {
			if err := f.Truncate(0); err != nil {
				return nil, err
			}
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return nil, err
			}
		}
		item.wroteInline = true
		return f, nil
	}

	for p := first.end; p < r.Size(); {
		if err := ctx.Err(); err != nil {
			return winItem{}, err
		}
		var head [1]byte
		n, err := r.ReadAt(head[:], p)
		if err != nil && !errors.Is(err, io.EOF) {
			return winItem{}, wrapItemErr(err)
		}
		if n == 0 || (head[0] != recBlockMap && !isAttrType(head[0])) {
			return item, nil
		}

		switch head[0] {
		case recBlockMap:
			rec, err := readWinRecord(r, p, defaultMaxRecordSize)
			if err != nil {
				return winItem{}, wrapItemErr(err)
			}
			bm, err := parseBlockMap(rec.data)
			if err != nil {
				return winItem{}, wrapItemErr(err)
			}
			mergeWinStreams(item.streams, bm)
			p = rec.end

		case attrFileAttributes:
			rec, err := readWinRecord(r, p, defaultMaxRecordSize)
			if err != nil {
				return winItem{}, wrapItemErr(err)
			}
			item.fileAttrs = rec.data
			p = rec.end

		case attrFileDataRaw:
			limit := int64(-1)
			if !listingDir && e.size >= 0 {
				limit = e.size
			}
			f, err := inlineDst(!listingDir)
			if err != nil {
				return winItem{}, err
			}
			var dst io.Writer
			if f != nil {
				dst = f
			}
			_, size, end, err := streamWinRecord(ctx, r, p, limit, dst)
			if err != nil {
				if limit >= 0 && errors.Is(err, errDecompressedLimit) {
					return winItem{}, fmt.Errorf("%s: inline file data exceeds listed size (%d bytes)", e.displayPath(), e.size)
				}
				return winItem{}, wrapItemErr(err)
			}
			item.hasRaw = true
			item.rawSize = size
			p = end

		case attrFileDataNTFS:
			if listingDir {
				_, _, end, err := streamWinRecord(ctx, r, p, -1, nil)
				if err != nil {
					return winItem{}, wrapItemErr(err)
				}
				p = end
				continue
			}
			f, err := inlineDst(!item.hasRaw)
			if err != nil {
				return winItem{}, err
			}
			dec := &ntfsStreamDecoder{
				dst:          f,
				collectNamed: collectNamed,
				limitDefault: e.size >= 0,
				maxDefault:   e.size,
			}
			_, _, end, err := streamWinRecord(ctx, r, p, -1, dec)
			if err != nil {
				return winItem{}, wrapItemErr(err)
			}
			if err := dec.finalize(); err != nil {
				return winItem{}, wrapItemErr(err)
			}
			item.hasNTFS = true
			item.ntfsHasDefault = dec.hasDefault
			item.ntfsSize = dec.size
			item.ntfsNamed = dec.named
			p = end

		default:
			_, _, end, err := streamWinRecord(ctx, r, p, -1, nil)
			if err != nil {
				return winItem{}, wrapItemErr(err)
			}
			p = end
		}
	}
	return item, nil
}

func isWinDirectory(data []byte) (bool, error) {
	if len(data) != 4 {
		return false, errors.New("no file attributes record")
	}
	return binary.LittleEndian.Uint32(data)&fileAttrDirectory != 0, nil
}

func checkWinBlob(path string, off int64, blob winBlob, gotMD5 [16]byte, length int, streamSize int64) error {
	if gotMD5 != blob.md5 {
		return fmt.Errorf("%s: MD5 mismatch in blob at 0x%x", path, blob.recordOffset)
	}
	if off < 0 || off > streamSize || int64(length) > streamSize-off {
		return fmt.Errorf("%s: blob at 0x%x overruns the stream", path, blob.recordOffset)
	}
	return nil
}

func readWinBlob(r sizedReaderAt, path string, off int64, blob winBlob, streamSize int64) ([]byte, [16]byte, error) {
	if off < 0 || off > streamSize {
		return nil, [16]byte{}, fmt.Errorf("%s: blob at 0x%x overruns the stream", path, blob.recordOffset)
	}
	rem := streamSize - off
	limit := min(defaultMaxRecordSize, rem)
	rec, err := readWinRecord(r, blob.recordOffset, limit)
	if err != nil {
		if errors.Is(err, errDecompressedLimit) && rem < defaultMaxRecordSize {
			return nil, [16]byte{}, fmt.Errorf("%s: blob at 0x%x overruns the stream", path, blob.recordOffset)
		}
		return nil, [16]byte{}, fmt.Errorf("%s: %w", path, err)
	}
	if rec.typ != recBlob {
		return nil, [16]byte{}, fmt.Errorf("%s: block map points at a %s record", path, winRecordTypeName(rec.typ))
	}
	sum := md5.Sum(rec.data)
	if err := checkWinBlob(path, off, blob, sum, len(rec.data), streamSize); err != nil {
		return nil, [16]byte{}, err
	}
	return rec.data, sum, nil
}
