package tib

import (
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	macBoxBlob          uint16 = 0x04C0
	macBoxMetadata      uint16 = 0x0040
	macFlagEmpty        byte   = 0x80
	macFlagBoxes        byte   = 0x88
	macDataStartBlocks  int64  = 3
	macHandleBoxBias    int    = 5
	macBlobPrefix       int    = 3
	macRegular          byte   = 0
	macDirectory        byte   = 128
	macRoot             byte   = 131
	macDataHandle       uint32 = 4
	macMetaRecordPrefix int64  = 16
	macChunkCacheLimit         = 64
)

var (
	// UTF-16LE BOM followed by "<?xml".
	macXMLMagic        = []byte{0xFF, 0xFE, 0x3C, 0x00, 0x3F, 0x00, 0x78, 0x00, 0x6D, 0x00, 0x6C}
	macMetaRecordMagic = []byte{0x77, 0x14}
)

type macRecord struct {
	flags      byte
	body       []byte
	nextOffset int64
}

type macBox struct {
	typ  uint16
	body []byte
}

type macHandle struct {
	typ         uint32
	recordStart int64
	start       int
	size        int
	recordSize  int64
}

type macEntry struct {
	name       string
	typ        byte
	size       int64
	mtimeMs    uint64
	atimeMs    uint64
	numEntries uint32
	handles    []macHandle
}

type macSliceMeta struct {
	sliceID   []byte
	createdMs uint64
	xml       string
	entries   []macEntry
}

// macArchive reads Mac 0xA2B924CE (variant 1) archives (NAME.tib + NAME.tib.metadata).
type macArchive struct {
	path   string
	header volumeHeader
	slices []macSliceMeta
}

func openMacArchive(path string) (*macArchive, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	h, err := readVolumeHeader(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	if h.variant != variantMac {
		return nil, fmt.Errorf("%s: not a Mac volume (variant %d)", path, h.variant)
	}
	return &macArchive{path: path, header: h}, nil
}

func (a *macArchive) Close() error { return nil }

func (a *macArchive) loadSlices(warn WarnFunc) ([]macSliceMeta, error) {
	if a.slices != nil {
		return a.slices, nil
	}
	loaded, err := readMacMetafile(a.path+".metadata", warn)
	if err != nil {
		return nil, err
	}
	a.slices = loaded
	return loaded, nil
}

func readMacRecord(r io.ReaderAt, offset int64) (macRecord, error) {
	head, err := readAtSlice(r, offset, 4)
	if err != nil {
		return macRecord{}, err
	}
	if len(head) < 4 {
		return macRecord{}, fmt.Errorf("no record at 0x%x: %w", offset, io.EOF)
	}
	flags := head[0]
	size := int(uint32(head[1]) | uint32(head[2])<<8 | uint32(head[3])<<16)
	if size < 4 {
		return macRecord{}, fmt.Errorf("record at 0x%x: size %d too small", offset, size)
	}
	body, err := readAtSlice(r, offset+4, size)
	if err != nil {
		return macRecord{}, err
	}
	if len(body) < size {
		return macRecord{}, fmt.Errorf("record at 0x%x: header and trailer sizes differ", offset)
	}
	tailSize := int(uint32(body[size-3]) | uint32(body[size-2])<<8 | uint32(body[size-1])<<16)
	if tailSize != size {
		return macRecord{}, fmt.Errorf("record at 0x%x: header and trailer sizes differ", offset)
	}
	return macRecord{
		flags:      flags,
		body:       body[:size-4],
		nextOffset: offset + 4 + int64(size),
	}, nil
}

func inflateMacChunk(inner []byte, maxBytes int64, warn WarnFunc) ([]byte, error) {
	sr := bytes.NewReader(inner)
	zr, err := zlib.NewReader(sr)
	if err != nil {
		return nil, fmt.Errorf("truncated zlib stream in record: %w", err)
	}
	data, readErr := readAllLimited(zr, maxBytes)
	closeErr := zr.Close()
	if readErr != nil {
		if errors.Is(readErr, errDecompressedLimit) {
			return nil, fmt.Errorf("chunk in record: %w", readErr)
		}
		return nil, fmt.Errorf("truncated zlib stream in record: %w", readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("truncated zlib stream in record: %w", closeErr)
	}
	// Check for non-zero bytes in trailing padding after the zlib stream.
	if !isAllZero(inner[len(inner)-sr.Len():]) {
		warnf(warn, "data in the padding after a compressed stream")
	}
	c := newCursor(data)
	size := int(c.u32())
	if c.err != nil {
		return nil, c.err
	}
	if 4+size > len(data) {
		return nil, errors.New("chunk size overruns inflated data")
	}
	return data[:4+size], nil
}

func readMacBox(c *cursor) (macBox, bool, error) {
	startPos := c.pos
	_ = c.u8()
	size := int(c.u24())
	if c.err != nil {
		return macBox{}, false, c.err
	}
	if size == 0 {
		return macBox{}, false, nil
	}
	if size < 2 {
		return macBox{}, false, fmt.Errorf("box at %d: size %d", startPos, size)
	}
	typ := c.u16()
	body := c.take(size - 2)
	if c.err != nil {
		return macBox{}, false, c.err
	}
	return macBox{typ: typ, body: body}, true, nil
}

func readMacHandles(data []byte) ([]macHandle, error) {
	c := newCursor(data)
	var handles []macHandle
	for c.remaining() > 0 {
		typ := c.u32()
		length := int(c.u32())
		if c.err != nil {
			return nil, c.err
		}
		if length%20 != 0 {
			return nil, errors.New("box handle list overruns its length")
		}
		sub := newCursor(c.take(length))
		if c.err != nil {
			return nil, c.err
		}
		for sub.remaining() > 0 {
			handles = append(handles, macHandle{
				typ:         typ,
				recordStart: int64(sub.u64Low48()),
				start:       int(sub.u32()),
				size:        int(sub.u32()),
				recordSize:  int64(sub.u32()),
			})
		}
		if sub.err != nil {
			return nil, sub.err
		}
		c.skip(4)
	}
	if c.err != nil {
		return nil, c.err
	}
	return handles, nil
}

func readMacEntry(c *cursor) (macEntry, error) {
	c.skip(int(c.u32()))
	extentBase := c.pos
	extent := extentBase + int(c.u32())
	if c.err != nil {
		return macEntry{}, c.err
	}
	p := c.peek(4)
	if p.u8() == 0x40 && p.err == nil {
		c.skip(10)
		n := int(c.u16())
		c.skip(6 + 2*n + 4)
	} else {
		c.skip(8)
	}
	nameStart := c.pos
	afterName := nameStart + 2 + int(c.u16())
	nameLen := int(c.u16())
	c.skip(2)
	typ := c.u8()
	c.skip(3)
	size := int64(c.u64Low48())
	c.skip(8)
	mtime := c.u64Low48()
	atime := c.u64Low48()
	c.skip(4)
	name := c.utf16(nameLen)
	if c.err != nil {
		return macEntry{}, c.err
	}
	if c.pos != afterName {
		return macEntry{}, fmt.Errorf("entry %q: name does not end where its length says", name)
	}

	var numEntries uint32
	switch typ {
	case macDirectory, macRoot:
		pk := c.peek(45)
		numEntries = pk.u32()
		if pk.err != nil {
			return macEntry{}, pk.err
		}
		if typ == macRoot {
			c.skip(41)
		} else {
			c.skip(85)
		}
	case macRegular:
		c.skip(35)
	default:
		return macEntry{}, fmt.Errorf("entry %q: unknown file type %d", name, typ)
	}

	handlesSize := int(c.u32())
	var handles []macHandle
	if typ == macRegular {
		rawHandles := c.take(handlesSize)
		if c.err != nil {
			return macEntry{}, c.err
		}
		var err error
		handles, err = readMacHandles(rawHandles)
		if err != nil {
			return macEntry{}, err
		}
	} else {
		c.skip(handlesSize)
	}
	c.skip(4)
	if c.err != nil {
		return macEntry{}, c.err
	}
	if typ == macRegular {
		if extent < c.pos || extent > len(c.data) {
			return macEntry{}, fmt.Errorf("entry %q: invalid extent %d", name, extent)
		}
		c.pos = extent
	}
	return macEntry{
		name:       name,
		typ:        typ,
		size:       size,
		mtimeMs:    mtime,
		atimeMs:    atime,
		numEntries: numEntries,
		handles:    handles,
	}, nil
}

func readMacMetadataBox(body []byte) (macSliceMeta, error) {
	c := newCursor(body)
	const innerStart = 3
	innerEnd := innerStart + int(c.u24())
	if c.err != nil {
		return macSliceMeta{}, c.err
	}
	if innerEnd > len(body) {
		return macSliceMeta{}, errors.New("metadata box inner length overruns box")
	}
	c.skip(53)
	sliceID := bytes.Clone(c.take(16))
	created := c.u64Low48()
	if c.err != nil {
		return macSliceMeta{}, c.err
	}
	if innerStart+100 > innerEnd {
		return macSliceMeta{}, errors.New("metadata box has no configuration XML")
	}
	relIdx := bytes.Index(body[innerStart+100:innerEnd], macXMLMagic)
	if relIdx < 0 {
		return macSliceMeta{}, errors.New("metadata box has no configuration XML")
	}
	xmlPos := innerStart + 100 + relIdx
	c.pos = xmlPos - 2
	xmlBytes := c.take(int(c.u16()))
	if c.err != nil {
		return macSliceMeta{}, c.err
	}
	xmlStr := strings.TrimLeft(decodeUTF16LE(xmlBytes), "\ufeff")
	pk := c.peek(0)
	if pk.u8() != 0 && pk.err == nil {
		c.skip(52)
	} else {
		c.skip(8)
	}
	if c.err != nil {
		return macSliceMeta{}, c.err
	}
	var entries []macEntry
	for c.pos < innerEnd-3 {
		e, err := readMacEntry(&c)
		if err != nil {
			return macSliceMeta{}, err
		}
		entries = append(entries, e)
	}
	return macSliceMeta{
		sliceID:   sliceID,
		createdMs: created,
		xml:       xmlStr,
		entries:   entries,
	}, nil
}

func readMacMetafile(path string, warn WarnFunc) ([]macSliceMeta, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := info.Size()
	var metaSlices []macSliceMeta
	for p := int64(0); p < size; {
		prefix, err := readAtSlice(f, p, 2)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(prefix, macMetaRecordMagic) {
			warnf(warn, "unusual metadata record prefix at 0x%x", p)
		}
		rec, err := readMacRecord(f, p+macMetaRecordPrefix)
		if err != nil {
			return nil, err
		}
		p = rec.nextOffset
		if rec.flags == macFlagEmpty {
			continue
		}
		if rec.flags != macFlagBoxes {
			warnf(warn, "unknown metadata record flags 0x%x", rec.flags)
			continue
		}
		chunkData, err := inflateMacChunk(rec.body, defaultMaxRecordSize, warn)
		if err != nil {
			return nil, err
		}
		c := newCursorAt(chunkData, 4)
		for c.remaining() > 0 {
			box, ok, err := readMacBox(&c)
			if err != nil {
				return nil, err
			}
			if ok && box.typ == macBoxMetadata {
				meta, err := readMacMetadataBox(box.body)
				if err != nil {
					return nil, err
				}
				metaSlices = append(metaSlices, meta)
			}
		}
	}
	return metaSlices, nil
}

type macWalkItem struct {
	components []string
	entry      macEntry
}

func walkMacEntries(entries []macEntry) iter.Seq[macWalkItem] {
	return func(yield func(macWalkItem) bool) {
		type dirLevel struct {
			components []string
			remaining  int
		}
		var stack []dirLevel
		for _, e := range entries {
			for len(stack) > 0 && stack[len(stack)-1].remaining == 0 {
				stack = stack[:len(stack)-1]
			}
			var parent []string
			if len(stack) > 0 {
				parent = stack[len(stack)-1].components
			}
			// numEntries counts all descendants, not just direct children.
			for i := range stack {
				stack[i].remaining--
			}
			var comps []string
			if e.typ == macRoot {
				comps = parent
			} else {
				comps = append(slices.Clone(parent), e.name)
				if !yield(macWalkItem{components: comps, entry: e}) {
					return
				}
			}
			if e.typ == macDirectory || e.typ == macRoot {
				stack = append(stack, dirLevel{components: comps, remaining: int(e.numEntries)})
			}
		}
	}
}

type macChunkKey struct {
	recordStart int64
	recordSize  int64
}

type macChunkCache struct {
	f         *os.File
	blockSize int64
	warn      WarnFunc
	entries   map[macChunkKey][]byte
	order     []macChunkKey
	seen      map[macChunkKey]struct{}
}

func newMacChunkCache(f *os.File, blockSize uint32, warn WarnFunc) *macChunkCache {
	return &macChunkCache{
		f:         f,
		blockSize: int64(blockSize),
		warn:      warn,
		entries:   make(map[macChunkKey][]byte, macChunkCacheLimit),
		seen:      make(map[macChunkKey]struct{}),
	}
}

func (c *macChunkCache) get(recordStart, recordSize int64) ([]byte, error) {
	key := macChunkKey{recordStart, recordSize}
	if data, ok := c.entries[key]; ok {
		return data, nil
	}
	start := macDataStartBlocks*c.blockSize + recordStart
	rec, err := readMacRecord(c.f, start)
	if err != nil {
		return nil, err
	}
	if rec.nextOffset-start != recordSize {
		return nil, fmt.Errorf("record at 0x%x: size differs from its handle", recordStart)
	}
	data, err := inflateMacChunk(rec.body, defaultMaxRecordSize, c.warn)
	if err != nil {
		return nil, err
	}
	if len(c.order) >= macChunkCacheLimit {
		evict := c.order[0]
		c.order = c.order[1:]
		delete(c.entries, evict)
	}
	c.entries[key] = data
	c.order = append(c.order, key)
	c.seen[key] = struct{}{}
	return data, nil
}

func readMacBlobFromChunk(chunkData []byte, h macHandle) ([]byte, error) {
	c := newCursorAt(chunkData, h.start-macHandleBoxBias)
	box, ok, err := readMacBox(&c)
	if err != nil {
		return nil, err
	}
	if !ok || box.typ != macBoxBlob {
		return nil, fmt.Errorf("handle at 0x%x: unexpected box type %d, expected blob", h.recordStart, box.typ)
	}
	end := min(macBlobPrefix+h.size, len(box.body))
	if macBlobPrefix > len(box.body) {
		return nil, nil
	}
	return box.body[macBlobPrefix:end], nil
}

func streamMacFileBlobs(cache *macChunkCache, path string, e macEntry, write func([]byte) error) error {
	var total int64
	for _, h := range e.handles {
		if h.typ != macDataHandle {
			continue
		}
		chunk, err := cache.get(h.recordStart, h.recordSize)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		data, err := readMacBlobFromChunk(chunk, h)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		total += int64(len(data))
		if write != nil {
			if err := write(data); err != nil {
				return err
			}
		}
	}
	if total != e.size {
		return fmt.Errorf("%s: blobs hold %d bytes, entry says %d", path, total, e.size)
	}
	return nil
}

func (a *macArchive) Info(opts InfoOptions) (*InfoReport, error) {
	metaSlices, err := a.loadSlices(opts.Warn)
	if err != nil {
		return nil, err
	}
	rep := &InfoReport{
		Layout:           LayoutMac,
		Format:           "Mac",
		Magic:            magicA2B9,
		BlockSize:        a.header.blockSize,
		HasHeaderCheck:   true,
		HeaderChecksumOK: a.header.checksumValid,
	}
	for i, s := range metaSlices {
		si := SliceInfo{
			Number:        i + 1,
			ID:            s.sliceID,
			Timestamp:     time.UnixMilli(int64(s.createdMs)).UTC(),
			EntryCount:    len(s.entries),
			TotalFileSize: -1,
		}
		if opts.Verbose {
			si.XML = s.xml
		}
		rep.Slices = append(rep.Slices, si)
	}
	return rep, nil
}

func (a *macArchive) Verify(ctx context.Context, opts VerifyOptions) (VerifyReport, error) {
	if !a.header.checksumValid {
		return VerifyReport{}, fmt.Errorf("%s: invalid volume header checksum", a.path)
	}
	metaSlices, err := a.loadSlices(opts.Warn)
	if err != nil {
		return VerifyReport{}, err
	}
	chosen, err := selectSlices(metaSlices, opts.Slice)
	if err != nil {
		return VerifyReport{}, err
	}
	f, err := os.Open(a.path)
	if err != nil {
		return VerifyReport{}, err
	}
	defer f.Close()

	cache := newMacChunkCache(f, a.header.blockSize, opts.Warn)
	rep := VerifyReport{SliceNumber: opts.Slice, SliceCount: len(chosen), HasFiles: true}
	for _, s := range chosen {
		for item := range walkMacEntries(s.entries) {
			if err := ctx.Err(); err != nil {
				return VerifyReport{}, err
			}
			if item.entry.typ == macDirectory {
				rep.Dirs++
				continue
			}
			rep.Files++
			if err := streamMacFileBlobs(cache, displayPath(item.components), item.entry, nil); err != nil {
				return VerifyReport{}, err
			}
		}
	}
	rep.Chunks = len(cache.seen)
	return rep, nil
}

func (a *macArchive) List(opts ListOptions) iter.Seq2[ListItem, error] {
	return func(yield func(ListItem, error) bool) {
		metaSlices, err := a.loadSlices(opts.Warn)
		if err != nil {
			yield(ListItem{}, err)
			return
		}
		s, err := pickSlice(metaSlices, opts.Slice)
		if err != nil {
			yield(ListItem{}, err)
			return
		}
		for item := range walkMacEntries(s.entries) {
			li := ListItem{
				Kind: "file",
				Size: item.entry.size,
				Path: displayPath(item.components),
			}
			if item.entry.typ == macDirectory {
				li.Kind = "dir"
				li.Size = -1
			}
			if item.entry.mtimeMs != 0 {
				li.Time = time.UnixMilli(int64(item.entry.mtimeMs)).UTC()
			}
			if !yield(li, nil) {
				return
			}
		}
	}
}

func (a *macArchive) Extract(ctx context.Context, opts ExtractOptions) (ExtractSummary, error) {
	metaSlices, err := a.loadSlices(opts.Warn)
	if err != nil {
		return ExtractSummary{}, err
	}
	s, err := pickSlice(metaSlices, opts.Slice)
	if err != nil {
		return ExtractSummary{}, err
	}
	x, err := newExtractor(opts, false)
	if err != nil {
		return ExtractSummary{}, err
	}
	defer x.close()

	f, err := os.Open(a.path)
	if err != nil {
		return ExtractSummary{}, err
	}
	defer f.Close()
	cache := newMacChunkCache(f, a.header.blockSize, opts.Warn)

	for item := range walkMacEntries(s.entries) {
		if err := ctx.Err(); err != nil {
			return x.summary(), err
		}
		if x.full() {
			break
		}
		path := displayPath(item.components)
		if !x.wants(path) {
			continue
		}
		if item.entry.typ == macDirectory {
			if err := x.mkdirAll(item.components); err != nil {
				return x.summary(), err
			}
			continue
		}
		if skipped, err := x.skipIfExists(item.components, path); err != nil {
			return x.summary(), err
		} else if skipped {
			continue
		}
		af, err := x.createFile(item.components)
		if err != nil {
			return x.summary(), err
		}
		err = streamMacFileBlobs(cache, path, item.entry, func(b []byte) error {
			_, werr := af.file.Write(b)
			return werr
		})
		if err != nil {
			af.close()
			return x.summary(), err
		}
		var mtime, atime time.Time
		if item.entry.mtimeMs != 0 {
			mtime = time.UnixMilli(int64(item.entry.mtimeMs)).UTC()
		}
		if item.entry.atimeMs != 0 {
			atime = time.UnixMilli(int64(item.entry.atimeMs)).UTC()
		}
		err = x.commit(af, path, atime, mtime)
		af.close()
		if err != nil {
			return x.summary(), err
		}
	}
	return x.summary(), nil
}
