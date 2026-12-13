package tib

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/flate"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"io"
	"iter"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	seqTagPayload  byte = 0x02
	seqTagPath     byte = 0x66
	seqTagCatalog  byte = 0x67
	seqTagEnd      byte = 0x68
	seqTagBlockMap byte = 0x6C
	seqTagBlob     byte = 0x6D
	seqTagBlobEnd  byte = 0x6E

	seqKindFile byte = 0
	seqKindDir  byte = 1

	seqDefaultMaxOutput int64 = 64 << 30
	seqMaxFieldPrefix         = 64 * 1024
	seqFileEnvelopeMax        = 16 * 1024 * 1024
	seqStreamHeaderSize       = 20
	seqContentStream          = 1
	seqCatalogHeader          = 32
	seqMaxCatalogName         = 32 * 1024
	seqCatalogMinMeta         = 36
	seqCatalogMaxMeta         = 4096
	seqMaxCatalogSize   int64 = 256 * 1024 * 1024
	seqReadBufSize            = 256 * 1024
)

var reNumberedTib = regexp.MustCompile(`(?i)^(.*?)([0-9]+)\.tib$`)

type truncatedError struct {
	msg       string
	endVolume int
}

func (e *truncatedError) Error() string { return e.msg }

type volume4468 struct {
	path     string
	key      uint32
	sequence uint32
	size     int64
}

func read4468Volume(path string) (volume4468, error) {
	f, err := os.Open(path)
	if err != nil {
		return volume4468{}, err
	}
	defer f.Close()
	key, seq, err := read4468Header(f)
	if err != nil {
		return volume4468{}, fmt.Errorf("%s: %w", path, err)
	}
	info, err := f.Stat()
	if err != nil {
		return volume4468{}, err
	}
	return volume4468{path: path, key: key, sequence: seq, size: info.Size()}, nil
}

func discoverSeqStreamVolumes(path string) ([]volume4468, error) {
	first, err := read4468Volume(path)
	if err != nil {
		return nil, err
	}
	m := reNumberedTib.FindStringSubmatch(filepath.Base(path))
	if m == nil {
		return []volume4468{first}, nil
	}
	dir := filepath.Dir(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var volumes []volume4468
	for _, de := range entries {
		n := reNumberedTib.FindStringSubmatch(de.Name())
		if n == nil || n[1] != m[1] {
			continue
		}
		full := filepath.Join(dir, de.Name())
		info, err := os.Stat(full)
		if err != nil || info.IsDir() {
			continue
		}
		vol, err := read4468Volume(full)
		if err != nil {
			return nil, err
		}
		volumes = append(volumes, vol)
	}
	slices.SortFunc(volumes, func(a, b volume4468) int {
		return cmp.Compare(a.sequence, b.sequence)
	})
	for i, v := range volumes {
		wantSeq := uint32(i + 1)
		if v.key != first.key {
			return nil, fmt.Errorf("%s: archive key 0x%08x differs from 0x%08x in %s", v.path, v.key, first.key, first.path)
		}
		if v.sequence != wantSeq {
			return nil, fmt.Errorf("volume sequence gap: expected %d, found %d in %s", wantSeq, v.sequence, v.path)
		}
	}
	return volumes, nil
}

// sequentialArchive reads sequential 0x44686EB4 file-level streams (without a volume trailer).
type sequentialArchive struct {
	volumes []volume4468
}

func isSeqStreamTag(tag byte) bool {
	switch tag {
	case seqTagPayload, seqTagPath, seqTagCatalog, seqTagEnd,
		seqTagBlockMap, seqTagBlob, seqTagBlobEnd:
		return true
	}
	return false
}

// isSequentialStream reports whether the contiguous volumes starting at sequence 1
// begin with a valid sequential file-level stream field, distinguishing sequential
// streams from trailer-based 0x44686EB4 archives missing their final volume.
func isSequentialStream(volumes []volume4468) bool {
	var contiguous []volume4468
	for _, v := range volumes {
		if v.sequence != uint32(len(contiguous)+1) {
			break
		}
		contiguous = append(contiguous, v)
	}
	if len(contiguous) == 0 {
		return false
	}
	chain, err := newSeqChain(contiguous, 0)
	if err != nil {
		return false
	}
	defer chain.Close()
	tag, err := chain.peekTag()
	if err != nil || !isSeqStreamTag(tag) {
		return false
	}
	_, err = readSeqField(chain, seqDefaultMaxOutput, nil, 0)
	return err == nil
}

func openSequentialArchive(path string) (*sequentialArchive, error) {
	vols, err := discoverSeqStreamVolumes(path)
	if err != nil {
		return nil, err
	}
	return &sequentialArchive{volumes: vols}, nil
}

func (a *sequentialArchive) Close() error { return nil }

// seqChain streams volume bodies sequentially across volumes, skipping each
// volume's 12-byte header. Wrapped in bufio.Reader so flate/zlib never over-read.
type seqChain struct {
	volumes    []volume4468
	startIndex int
	index      int
	file       *os.File
	rawRead    int64
	br         *bufio.Reader
}

func newSeqChain(volumes []volume4468, startIndex int) (*seqChain, error) {
	c := &seqChain{
		volumes:    volumes,
		startIndex: startIndex,
		index:      startIndex,
	}
	if err := c.openCurrent(); err != nil {
		return nil, err
	}
	c.br = bufio.NewReaderSize(c, seqReadBufSize)
	return c, nil
}

func (c *seqChain) openCurrent() error {
	f, err := os.Open(c.volumes[c.index].path)
	if err != nil {
		return err
	}
	if _, err := f.Seek(header4468Size, io.SeekStart); err != nil {
		f.Close()
		return err
	}
	c.file = f
	return nil
}

func (c *seqChain) Close() error {
	if c.file != nil {
		err := c.file.Close()
		c.file = nil
		return err
	}
	return nil
}

func (c *seqChain) Read(p []byte) (int, error) {
	for {
		n, err := c.file.Read(p)
		c.rawRead += int64(n)
		if n > 0 || !errors.Is(err, io.EOF) {
			return n, err
		}
		if c.index+1 >= len(c.volumes) {
			return 0, io.EOF
		}
		if cerr := c.file.Close(); cerr != nil {
			c.file = nil
			return 0, cerr
		}
		c.index++
		if oerr := c.openCurrent(); oerr != nil {
			return 0, oerr
		}
	}
}

func (c *seqChain) offset() int64 {
	return c.rawRead - int64(c.br.Buffered())
}

// volumeAt returns the volume index containing the last byte consumed (offset-1).
func (c *seqChain) volumeAt(off int64) int {
	if off <= 0 {
		return c.startIndex
	}
	rem := off
	for i := c.startIndex; i < len(c.volumes); i++ {
		body := max(c.volumes[i].size-header4468Size, 0)
		if rem <= body {
			return i
		}
		rem -= body
	}
	return len(c.volumes) - 1
}

func (c *seqChain) peekTag() (byte, error) {
	start := c.offset()
	b, err := c.br.Peek(1)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, &truncatedError{
				msg:       fmt.Sprintf("field tag at 0x%x: end of archive", start),
				endVolume: c.volumeAt(start),
			}
		}
		return 0, err
	}
	return b[0], nil
}

type seqField struct {
	tag      byte
	offset   int64
	size     int64
	hasCsum  bool
	checksum uint32
	adler32  uint32
	crc32    uint32
	prefix   []byte
}

func (f seqField) checksumValid() bool {
	if !f.hasCsum {
		return true
	}
	return f.checksum == f.adler32 || f.checksum == f.crc32
}

type prefixWriter struct {
	buf   []byte
	limit int
}

func (w *prefixWriter) Write(p []byte) (int, error) {
	if rem := w.limit - len(w.buf); rem > 0 {
		w.buf = append(w.buf, p[:min(len(p), rem)]...)
	}
	return len(p), nil
}

func isSeqZlibTag(tag byte) bool {
	return tag == seqTagBlockMap || tag == seqTagBlob || tag == seqTagBlobEnd
}

func readSeqField(chain *seqChain, limit int64, sink io.Writer, prefixLimit int) (seqField, error) {
	start := chain.offset()
	tag, err := chain.br.ReadByte()
	if err != nil {
		return seqField{}, err // io.EOF between fields
	}
	wrapped := isSeqZlibTag(tag)

	wrapStreamErr := func(err error) error {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return &truncatedError{
				msg:       fmt.Sprintf("field at 0x%x: archive ends inside DEFLATE stream", start),
				endVolume: chain.volumeAt(chain.offset()),
			}
		}
		return fmt.Errorf("inflate field at 0x%x: %w", start, err)
	}

	var rc io.ReadCloser
	if wrapped {
		rc, err = zlib.NewReader(chain.br)
		if err != nil {
			return seqField{}, wrapStreamErr(err)
		}
	} else {
		rc = flate.NewReader(chain.br)
	}

	adler := adler32.New()
	crc := crc32.NewIEEE()
	pw := &prefixWriter{limit: prefixLimit}

	var writers []io.Writer
	if !wrapped {
		writers = append(writers, adler, crc)
	}
	if prefixLimit > 0 {
		writers = append(writers, pw)
	}
	if sink != nil {
		writers = append(writers, sink)
	}
	var dst io.Writer = io.Discard
	if len(writers) == 1 {
		dst = writers[0]
	} else if len(writers) > 1 {
		dst = io.MultiWriter(writers...)
	}

	n, copyErr := io.CopyN(dst, rc, limit+1)
	closeErr := rc.Close()
	if copyErr != nil && !errors.Is(copyErr, io.EOF) {
		return seqField{}, wrapStreamErr(copyErr)
	}
	if n > limit {
		return seqField{}, fmt.Errorf("field at 0x%x exceeds output limit %d", start, limit)
	}
	if closeErr != nil {
		return seqField{}, wrapStreamErr(closeErr)
	}

	field := seqField{
		tag:    tag,
		offset: start,
		size:   n,
		prefix: pw.buf,
	}
	if !wrapped {
		var csum [4]byte
		if _, err := io.ReadFull(chain.br, csum[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return seqField{}, &truncatedError{
					msg:       fmt.Sprintf("unexpected end of archive at 0x%x", chain.offset()),
					endVolume: chain.volumeAt(chain.offset()),
				}
			}
			return seqField{}, err
		}
		field.hasCsum = true
		field.checksum = binary.LittleEndian.Uint32(csum[:])
		field.adler32 = adler.Sum32()
		field.crc32 = crc.Sum32()
	}
	return field, nil
}

func readCheckedSeqField(chain *seqChain, limit int64, sink io.Writer) (seqField, error) {
	tag, err := chain.peekTag()
	if err != nil {
		return seqField{}, err
	}
	prefixLimit := 0
	if tag == seqTagPath {
		prefixLimit = seqMaxFieldPrefix
	}
	field, err := readSeqField(chain, limit, sink, prefixLimit)
	if err != nil {
		return seqField{}, err
	}
	if !field.checksumValid() {
		return seqField{}, fmt.Errorf(
			"field at 0x%x has invalid checksum: stored=%08x crc32=%08x adler32=%08x",
			field.offset, field.checksum, field.crc32, field.adler32,
		)
	}
	return field, nil
}

type seqPathRecord struct {
	name  string
	kind  byte
	depth uint32
}

func decodeSeqPath(data []byte) (seqPathRecord, error) {
	c := newCursor(data)
	name := c.utf16U32()
	kind := c.u8()
	depth := c.u32()
	if c.err != nil {
		return seqPathRecord{}, c.err
	}
	if c.remaining() != 0 {
		return seqPathRecord{}, fmt.Errorf("trailing bytes in %d-byte path field", len(data))
	}
	return seqPathRecord{name: name, kind: kind, depth: depth}, nil
}

type seqEntry struct {
	components   []string
	kind         byte
	timestampMs  uint64
	recordOffset int64
}

func (e seqEntry) displayPath() string { return displayPath(e.components) }

func (e seqEntry) sortKey() string {
	c := e.components
	if len(c) > 1 && strings.HasSuffix(c[0], `\`) {
		return strings.ToLower(c[0] + strings.Join(c[1:], `\`))
	}
	return strings.ToLower(strings.Join(c, `\`))
}

func sortSeqEntries(entries []seqEntry) []seqEntry {
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b seqEntry) int {
		return cmp.Compare(a.sortKey(), b.sortKey())
	})
	return sorted
}

func (e seqEntry) kindName() string {
	switch e.kind {
	case seqKindFile:
		return "file"
	case seqKindDir:
		return "dir"
	default:
		return "unknown"
	}
}

// seqContentWriter walks WIN32_STREAM_ID headers in a 0x02 payload and
// streams the default unnamed content stream (type 1) to target.
type seqContentWriter struct {
	target       io.Writer
	pending      []byte
	streamOffset int
	found        bool
	expected     int64
	written      int64
}

func (w *seqContentWriter) Write(data []byte) (int, error) {
	if w.found {
		return len(data), w.writeContent(data)
	}
	w.pending = append(w.pending, data...)
	for len(w.pending) >= w.streamOffset+seqStreamHeaderSize {
		var hdr struct {
			Type     uint32
			Attrs    uint32
			Length   uint64
			NameSize uint32
		}
		_, _ = binary.Decode(w.pending[w.streamOffset:], binary.LittleEndian, &hdr)
		if hdr.NameSize > seqFileEnvelopeMax || (hdr.Length > seqFileEnvelopeMax && hdr.Type != seqContentStream) {
			return 0, fmt.Errorf("auxiliary stream type %d length %d exceeds limit", hdr.Type, hdr.Length)
		}
		dataOffset := w.streamOffset + seqStreamHeaderSize + int(hdr.NameSize)
		if hdr.Type == seqContentStream && hdr.NameSize == 0 {
			w.found = true
			w.expected = int64(hdr.Length)
			rest := w.pending[dataOffset:]
			w.pending = nil
			return len(data), w.writeContent(rest)
		}
		if uint64(len(w.pending)) < uint64(dataOffset)+hdr.Length {
			break
		}
		w.streamOffset = dataOffset + int(hdr.Length)
	}
	if len(w.pending) > seqFileEnvelopeMax {
		return 0, fmt.Errorf("file envelope exceeds %d bytes", seqFileEnvelopeMax)
	}
	return len(data), nil
}

func (w *seqContentWriter) writeContent(data []byte) error {
	rem := w.expected - w.written
	if rem <= 0 {
		return nil
	}
	if int64(len(data)) > rem {
		data = data[:rem]
	}
	if len(data) == 0 {
		return nil
	}
	n, err := w.target.Write(data)
	w.written += int64(n)
	return err
}

func (w *seqContentWriter) validate() error {
	if !w.found {
		return errors.New("file payload has no default content stream")
	}
	if w.written != w.expected {
		return fmt.Errorf("file content length mismatch: wrote %d, expected %d", w.written, w.expected)
	}
	return nil
}

func extractSeqPayload(chain *seqChain, entry seqEntry, x *extractor, mtime time.Time) error {
	disp := entry.displayPath()
	if skipped, err := x.skipIfExists(entry.components, disp); err != nil {
		return err
	} else if skipped {
		// Advance past the payload field in the sequential volume stream.
		_, err := readCheckedSeqField(chain, seqDefaultMaxOutput, nil)
		return err
	}
	af, err := x.createFile(entry.components)
	if err != nil {
		return err
	}
	defer af.close()

	cw := &seqContentWriter{target: af.file}
	if _, err := readCheckedSeqField(chain, seqDefaultMaxOutput, cw); err != nil {
		return fmt.Errorf("%s: %w", disp, err)
	}
	if err := cw.validate(); err != nil {
		return fmt.Errorf("%s: %w", disp, err)
	}
	return x.commit(af, disp, time.Time{}, mtime)
}

func walkBaseSeqChain(chain *seqChain, x *extractor, warn WarnFunc) iter.Seq2[seqEntry, error] {
	return func(yield func(seqEntry, error) bool) {
		var current *seqEntry
		var components []string
		for {
			if x != nil && x.full() {
				return
			}
			wantCurrent := x != nil && current != nil && current.kind == seqKindFile && x.wants(current.displayPath())
			if wantCurrent {
				tag, err := chain.peekTag()
				if err != nil {
					yield(seqEntry{}, err)
					return
				}
				if tag == seqTagPayload {
					if err := extractSeqPayload(chain, *current, x, time.Time{}); err != nil {
						yield(seqEntry{}, err)
						return
					}
					if x.full() {
						return
					}
					continue
				}
			}
			field, err := readCheckedSeqField(chain, seqDefaultMaxOutput, nil)
			if err != nil {
				yield(seqEntry{}, err)
				return
			}
			if wantCurrent && field.tag == seqTagBlockMap {
				warnf(warn, "%s: data stored in block-map fields is not supported; not extracted", current.displayPath())
				current = nil
			}
			switch field.tag {
			case seqTagPath:
				p, err := decodeSeqPath(field.prefix)
				if err != nil {
					yield(seqEntry{}, err)
					return
				}
				if int(p.depth) > len(components) {
					yield(seqEntry{}, fmt.Errorf("path depth jumps from %d to %d", len(components), p.depth))
					return
				}
				components = append(slices.Clone(components[:p.depth]), p.name)
				e := seqEntry{components: components, kind: p.kind}
				current = &e
				if !yield(e, nil) {
					return
				}
			case seqTagEnd:
				return
			}
		}
	}
}

type seqSection struct {
	startVolume  int
	endVolume    int
	logicalStart int64
	length       int64
	catalog      []byte
}

func scanSeqSection(volumes []volume4468, startVolume int, logicalStart int64) (seqSection, map[int64]seqPathRecord, error) {
	paths := make(map[int64]seqPathRecord)
	var catalog []byte
	chain, err := newSeqChain(volumes, startVolume)
	if err != nil {
		return seqSection{}, nil, err
	}
	defer chain.Close()

	for {
		start := chain.offset()
		tag, err := chain.peekTag()
		if err != nil {
			return seqSection{}, nil, err
		}
		if tag == seqTagCatalog && catalog != nil {
			return seqSection{}, nil, errors.New("section contains multiple catalogs")
		}
		var captured bytes.Buffer
		var sink io.Writer
		fieldLimit := seqDefaultMaxOutput
		if tag == seqTagCatalog {
			sink = &captured
			fieldLimit = seqMaxCatalogSize
		}
		field, err := readCheckedSeqField(chain, fieldLimit, sink)
		if err != nil {
			return seqSection{}, nil, err
		}
		switch field.tag {
		case seqTagPath:
			p, err := decodeSeqPath(field.prefix)
			if err != nil {
				return seqSection{}, nil, err
			}
			paths[logicalStart+start] = p
		case seqTagCatalog:
			catalog = captured.Bytes()
		case seqTagEnd:
			off := chain.offset()
			sec := seqSection{
				startVolume:  startVolume,
				endVolume:    chain.volumeAt(off),
				logicalStart: logicalStart,
				length:       off,
				catalog:      catalog,
			}
			return sec, paths, nil
		}
	}
}

type catalogRecord struct {
	offset       int
	after        int
	name         string
	timestampMs  uint64
	recordOffset int64
	path         seqPathRecord
}

func decodeCatalogString(data []byte, offset int) (string, int, bool) {
	if offset+4 > len(data) {
		return "", 0, false
	}
	n := int(binary.LittleEndian.Uint32(data[offset:]))
	if n == 0 || n > seqMaxCatalogName {
		return "", 0, false
	}
	end := offset + 4 + 2*n
	if end > len(data) {
		return "", 0, false
	}
	val := decodeUTF16LE(data[offset+4 : end])
	if strings.IndexByte(val, 0) >= 0 {
		return "", 0, false
	}
	return val, end, true
}

func scanCatalogRecords(data []byte, paths map[int64]seqPathRecord) ([]catalogRecord, error) {
	var records []catalogRecord
	seen := make(map[int64]int)
	for off := seqCatalogHeader; off <= len(data)-seqCatalogMinMeta; off += 2 {
		name, pos, ok := decodeCatalogString(data, off)
		if !ok {
			continue
		}
		_, after, ok := decodeCatalogString(data, pos)
		if !ok || after+seqCatalogMinMeta > len(data) {
			continue
		}
		ts := binary.LittleEndian.Uint64(data[after:])
		recOff := int64(binary.LittleEndian.Uint64(data[after+12:]))
		path, ok := paths[recOff]
		if !ok {
			continue
		}
		if prev, dup := seen[recOff]; dup {
			return nil, fmt.Errorf("catalog records at 0x%x and 0x%x both reference path record 0x%x", prev, off, recOff)
		}
		seen[recOff] = off
		records = append(records, catalogRecord{
			offset:       off,
			after:        after,
			name:         name,
			timestampMs:  ts,
			recordOffset: recOff,
			path:         path,
		})
	}
	return records, nil
}

func parseSeqCatalog(data []byte, paths map[int64]seqPathRecord) ([]seqEntry, error) {
	if len(data) < seqCatalogHeader {
		return nil, fmt.Errorf("catalog is only %d bytes", len(data))
	}
	h0 := binary.LittleEndian.Uint32(data[0:4])
	h1 := binary.LittleEndian.Uint32(data[4:8])
	h2 := binary.LittleEndian.Uint32(data[8:12])
	h3 := binary.LittleEndian.Uint32(data[12:16])
	if h0 != 1 || h1 != 2 || h2 != 1 || h3 != 1 {
		return nil, fmt.Errorf("unsupported catalog header: (%d, %d, %d, %d)", h0, h1, h2, h3)
	}
	records, err := scanCatalogRecords(data, paths)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, errors.New("catalog contains no validated path records")
	}
	for i, r := range records {
		end := len(data)
		if i+1 < len(records) {
			end = records[i+1].offset
		}
		metaLen := end - r.after
		if metaLen < seqCatalogMinMeta || metaLen > seqCatalogMaxMeta {
			return nil, fmt.Errorf("catalog record %q at 0x%x has implausible %d-byte metadata", r.name, r.offset, metaLen)
		}
	}
	var current []string
	entries := make([]seqEntry, 0, len(records))
	seenPaths := make(map[string]struct{}, len(records))
	for _, r := range slices.Backward(records) {
		if int(r.path.depth) > len(current) {
			return nil, fmt.Errorf("catalog path %q at 0x%x jumps from reverse depth %d to %d", r.name, r.offset, len(current), r.path.depth)
		}
		current = append(slices.Clone(current[:r.path.depth]), r.name)
		key := strings.Join(current, "\x00")
		if _, dup := seenPaths[key]; dup {
			return nil, fmt.Errorf("catalog contains duplicate path %q", displayPath(current))
		}
		seenPaths[key] = struct{}{}
		entries = append(entries, seqEntry{
			components:   current,
			kind:         r.path.kind,
			timestampMs:  r.timestampMs,
			recordOffset: r.recordOffset,
		})
	}
	return entries, nil
}

type seqSnapshot struct {
	section int
	entries []seqEntry
}

type seqIncomplete struct {
	startVolume int
	err         error
}

func (inc *seqIncomplete) Error() string {
	return fmt.Sprintf("incomplete trailing snapshot starting in volume %d: %v", inc.startVolume+1, inc.err)
}

func (inc *seqIncomplete) Unwrap() error { return inc.err }

type seqIndex struct {
	sections   []seqSection
	snapshots  []seqSnapshot
	incomplete *seqIncomplete
}

func scanSeqIndex(volumes []volume4468, requireSnapshots bool) (*seqIndex, error) {
	var sections []seqSection
	paths := make(map[int64]seqPathRecord)
	var incomplete *seqIncomplete
	var logicalStart int64

	for startVol := 0; startVol < len(volumes); {
		sec, found, err := scanSeqSection(volumes, startVol, logicalStart)
		if err != nil {
			if te, ok := errors.AsType[*truncatedError](err); ok {
				if te.endVolume >= len(volumes)-1 {
					incomplete = &seqIncomplete{startVolume: startVol, err: err}
					break
				}
				return nil, fmt.Errorf("scan section starting in volume %d: %w", startVol+1, err)
			}
			return nil, err
		}
		maps.Copy(paths, found)
		sections = append(sections, sec)
		// Add each section's opening 12-byte volume header (continuation volume
		// headers within a section are excluded).
		logicalStart += sec.length + header4468Size
		startVol = sec.endVolume + 1
	}

	var snapshots []seqSnapshot
	var prevCatalog []byte
	for i, sec := range sections {
		if len(sec.catalog) == 0 || bytes.Equal(sec.catalog, prevCatalog) {
			continue
		}
		entries, err := parseSeqCatalog(sec.catalog, paths)
		if err != nil {
			return nil, fmt.Errorf("parse catalog in volume %d: %w", sec.endVolume+1, err)
		}
		snapshots = append(snapshots, seqSnapshot{section: i, entries: entries})
		prevCatalog = sec.catalog
	}
	if requireSnapshots && len(snapshots) == 0 {
		return nil, errors.New("archive contains no complete snapshot catalog; pass -slice 1 to read the base section")
	}
	return &seqIndex{sections: sections, snapshots: snapshots, incomplete: incomplete}, nil
}

func (a *sequentialArchive) openSlice(sliceNum int, warn WarnFunc, warnIncomplete bool) (*seqIndex, *seqSnapshot, error) {
	idx, err := scanSeqIndex(a.volumes, sliceNum != 1)
	if err != nil {
		return nil, nil, err
	}
	if len(idx.snapshots) == 0 {
		return idx, nil, nil
	}
	if sliceNum == 0 && idx.incomplete != nil && warnIncomplete {
		warnf(warn, "ignoring %v", idx.incomplete)
	}
	snap, err := pickSlice(idx.snapshots, sliceNum)
	if err != nil {
		return nil, nil, err
	}
	return idx, &snap, nil
}

func (a *sequentialArchive) Info(opts InfoOptions) (*InfoReport, error) {
	rep := &InfoReport{
		Layout: LayoutSequential,
		Format: "file-level",
		Magic:  magic4468,
	}
	for _, v := range a.volumes {
		rep.Volumes = append(rep.Volumes, VolumeInfo{
			Sequence: v.sequence,
			Path:     v.path,
			Size:     v.size,
		})
	}
	idx, err := scanSeqIndex(a.volumes, true)
	if err != nil {
		warnf(opts.Warn, "%v", err)
		return rep, nil
	}
	for i, snap := range idx.snapshots {
		var files, dirs int
		for _, e := range snap.entries {
			if e.kind == seqKindFile {
				files++
			} else if e.kind == seqKindDir {
				dirs++
			}
		}
		kind := "incremental"
		if i == 0 {
			kind = "base"
		}
		rep.Slices = append(rep.Slices, SliceInfo{
			Number:        i + 1,
			Kind:          kind,
			CatalogVolume: idx.sections[snap.section].endVolume + 1,
			HasEntries:    true,
			EntryCount:    len(snap.entries),
			FileCount:     files,
			DirCount:      dirs,
			TotalFileSize: -1,
		})
	}
	if idx.incomplete != nil {
		warnf(opts.Warn, "%v", idx.incomplete)
	}
	return rep, nil
}

func (a *sequentialArchive) List(opts ListOptions) iter.Seq2[ListItem, error] {
	return func(yield func(ListItem, error) bool) {
		_, snap, err := a.openSlice(opts.Slice, opts.Warn, true)
		if err != nil {
			yield(ListItem{}, err)
			return
		}
		if snap == nil {
			chain, err := newSeqChain(a.volumes, 0)
			if err != nil {
				yield(ListItem{}, err)
				return
			}
			defer chain.Close()
			for e, err := range walkBaseSeqChain(chain, nil, opts.Warn) {
				if err != nil {
					yield(ListItem{}, err)
					return
				}
				if !yield(ListItem{Kind: e.kindName(), Size: -1, Path: e.displayPath()}, nil) {
					return
				}
			}
			return
		}
		sorted := sortSeqEntries(snap.entries)
		for _, e := range sorted {
			var tm time.Time
			if e.timestampMs != 0 {
				tm = time.UnixMilli(int64(e.timestampMs)).UTC()
			}
			if !yield(ListItem{Kind: e.kindName(), Size: -1, Time: tm, Path: e.displayPath()}, nil) {
				return
			}
		}
	}
}

func (a *sequentialArchive) Verify(ctx context.Context, opts VerifyOptions) (VerifyReport, error) {
	idx, snap, err := a.openSlice(opts.Slice, opts.Warn, false)
	if err != nil {
		return VerifyReport{}, err
	}
	if snap == nil {
		chain, err := newSeqChain(a.volumes, 0)
		if err != nil {
			return VerifyReport{}, err
		}
		defer chain.Close()
		rep := VerifyReport{SliceNumber: 1, SliceCount: 1, HasFiles: true}
		for e, err := range walkBaseSeqChain(chain, nil, opts.Warn) {
			if err != nil {
				return VerifyReport{}, err
			}
			if err := ctx.Err(); err != nil {
				return VerifyReport{}, err
			}
			if e.kind == seqKindFile {
				rep.Files++
			} else if e.kind == seqKindDir {
				rep.Dirs++
			}
		}
		rep.EndVolume = chain.volumeAt(chain.offset()) + 1
		return rep, nil
	}
	if opts.Slice == 0 && idx.incomplete != nil {
		return VerifyReport{}, idx.incomplete
	}
	rep := VerifyReport{
		SliceNumber: opts.Slice,
		SliceCount:  len(idx.snapshots),
		HasFiles:    true,
	}
	for _, e := range snap.entries {
		if e.kind == seqKindFile {
			rep.Files++
		} else if e.kind == seqKindDir {
			rep.Dirs++
		}
	}
	if opts.Slice == 0 {
		rep.EndVolume = len(a.volumes)
	} else {
		rep.EndVolume = idx.sections[snap.section].endVolume + 1
	}
	return rep, nil
}

func extractSeqSection(ctx context.Context, volumes []volume4468, sec seqSection, targets map[int64]seqEntry, x *extractor) (map[int64]struct{}, error) {
	extracted := make(map[int64]struct{})
	chain, err := newSeqChain(volumes, sec.startVolume)
	if err != nil {
		return nil, err
	}
	defer chain.Close()

	var currentOffset int64 = -1
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		start := chain.offset()
		tag, err := chain.peekTag()
		if err != nil {
			return nil, err
		}
		if tag == seqTagPath {
			currentOffset = sec.logicalStart + start
		}
		if tag == seqTagPayload {
			if entry, want := targets[currentOffset]; want {
				if _, dup := extracted[currentOffset]; dup {
					return nil, fmt.Errorf("file record 0x%x has multiple payload fields", currentOffset)
				}
				var mtime time.Time
				if entry.timestampMs != 0 {
					mtime = time.UnixMilli(int64(entry.timestampMs)).UTC()
				}
				if err := extractSeqPayload(chain, entry, x, mtime); err != nil {
					return nil, err
				}
				extracted[currentOffset] = struct{}{}
				continue
			}
		}
		field, err := readCheckedSeqField(chain, seqDefaultMaxOutput, nil)
		if err != nil {
			return nil, err
		}
		if field.tag == seqTagEnd {
			endVol := chain.volumeAt(chain.offset())
			if endVol != sec.endVolume || chain.offset() != sec.length {
				return nil, fmt.Errorf(
					"section boundary changed: got volume %d length %d, expected volume %d length %d",
					endVol+1, chain.offset(), sec.endVolume+1, sec.length,
				)
			}
			return extracted, nil
		}
	}
}

func extractSeqSnapshot(ctx context.Context, volumes []volume4468, idx *seqIndex, entries []seqEntry, x *extractor) error {
	sorted := sortSeqEntries(entries)
	allEntries := x.matchLower == ""

	targets := make(map[int64]seqEntry)
	for _, e := range sorted {
		if e.kind == seqKindDir {
			if allEntries {
				if err := x.mkdirAll(e.components); err != nil {
					return err
				}
			}
			continue
		}
		if e.kind != seqKindFile || !x.wants(e.displayPath()) {
			continue
		}
		if x.limit > 0 && len(targets) >= x.limit {
			break
		}
		if skipped, err := x.skipIfExists(e.components, e.displayPath()); err != nil {
			return err
		} else if skipped {
			continue
		}
		targets[e.recordOffset] = e
	}

	remaining := maps.Clone(targets)

	for _, sec := range idx.sections {
		lo := sec.logicalStart
		hi := lo + sec.length
		hasTarget := false
		for off := range remaining {
			if off >= lo && off < hi {
				hasTarget = true
				break
			}
		}
		if !hasTarget {
			continue
		}
		done, err := extractSeqSection(ctx, volumes, sec, targets, x)
		if err != nil {
			return err
		}
		for off := range done {
			delete(remaining, off)
		}
		if len(remaining) == 0 {
			break
		}
	}

	if len(remaining) > 0 {
		var missing []string
		for off, e := range remaining {
			missing = append(missing, fmt.Sprintf("%s (0x%x)", e.displayPath(), off))
		}
		slices.Sort(missing)
		if len(missing) > 10 {
			missing = missing[:10]
		}
		return fmt.Errorf(
			"extracted %d of %d catalog files; missing: %s",
			len(targets)-len(remaining), len(targets), strings.Join(missing, ", "),
		)
	}

	if allEntries {
		var dirs []seqEntry
		for _, e := range sorted {
			if e.kind == seqKindDir && e.timestampMs != 0 {
				dirs = append(dirs, e)
			}
		}
		// Set child mtimes before parents so parent mtimes are not clobbered.
		slices.SortFunc(dirs, func(a, b seqEntry) int {
			return cmp.Compare(len(b.components), len(a.components))
		})
		for _, e := range dirs {
			t := time.UnixMilli(int64(e.timestampMs)).UTC()
			if err := x.chtimes(e.components, t, t); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a *sequentialArchive) Extract(ctx context.Context, opts ExtractOptions) (ExtractSummary, error) {
	idx, snap, err := a.openSlice(opts.Slice, opts.Warn, true)
	if err != nil {
		return ExtractSummary{}, err
	}
	x, err := newExtractor(opts, true)
	if err != nil {
		return ExtractSummary{}, err
	}
	defer x.close()

	if snap != nil {
		if err := extractSeqSnapshot(ctx, a.volumes, idx, snap.entries, x); err != nil {
			return x.summary(), err
		}
		return x.summary(), nil
	}
	chain, err := newSeqChain(a.volumes, 0)
	if err != nil {
		return x.summary(), err
	}
	defer chain.Close()
	for _, err := range walkBaseSeqChain(chain, x, opts.Warn) {
		if err != nil {
			return x.summary(), err
		}
		if err := ctx.Err(); err != nil {
			return x.summary(), err
		}
		if x.full() {
			break
		}
	}
	return x.summary(), nil
}
