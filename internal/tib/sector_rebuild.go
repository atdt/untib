package tib

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const progressInterval = 100 * time.Millisecond

// parallelDo runs fn(0..n-1) across up to jobs goroutines, stopping early on
// context cancellation or the first error.
func parallelDo(ctx context.Context, n, jobs int, fn func(i int) error) error {
	if n <= 0 {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var next atomic.Int64
	var errOnce sync.Once
	var firstErr error
	var wg sync.WaitGroup
	for range min(max(jobs, 1), n) {
		wg.Go(func() {
			for {
				if runCtx.Err() != nil {
					if err := ctx.Err(); err != nil {
						errOnce.Do(func() { firstErr = err })
					}
					return
				}
				i := int(next.Add(1) - 1)
				if i >= n {
					return
				}
				if err := fn(i); err != nil {
					errOnce.Do(func() { firstErr = err })
					cancel()
					return
				}
			}
		})
	}
	wg.Wait()
	return firstErr
}

func readSectorTrailer(r io.ReaderAt, end, sliceSize int64) (map[uint16][]byte, error) {
	if sliceSize < 8 {
		return nil, nil
	}
	var tail [8]byte
	if err := readFullAt(r, tail[:], end-8); err != nil {
		return nil, err
	}
	if !bytes.Equal(tail[4:], trailerSector[:]) {
		return nil, nil
	}
	length := int64(binary.LittleEndian.Uint32(tail[:4]))
	if length == 0 || length > sliceSize-8 {
		return nil, nil
	}
	buf := make([]byte, length)
	if err := readFullAt(r, buf, end-8-length); err != nil {
		return nil, err
	}
	return readTags(buf)
}

// readTaggedRange reads the bytes located by a pair of offset and length tags.
// It returns nil if either tag is absent or the length is 0.
func readTaggedRange(r io.ReaderAt, tags map[uint16][]byte, offTag, lenTag uint16, what string) ([]byte, error) {
	off, okOff, err := tagUint(tags, offTag)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	length, okLen, err := tagUint(tags, lenTag)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if !okOff || !okLen || length == 0 {
		return nil, nil
	}
	if length > uint64(defaultMaxRecordSize) {
		return nil, fmt.Errorf("%s at 0x%x exceeds %d-byte limit", what, off, defaultMaxRecordSize)
	}
	if _, ok := checkedAddInt64(off, length); !ok {
		return nil, fmt.Errorf("%s range 0x%x+0x%x overflows", what, off, length)
	}
	buf := make([]byte, length)
	if err := readFullAt(r, buf, int64(off)); err != nil {
		return nil, fmt.Errorf("%s at 0x%x: %w", what, off, err)
	}
	return buf, nil
}

func sliceDirsFromTags(r io.ReaderAt, tags map[uint16][]byte) ([]sectorSlice, error) {
	buf, err := readTaggedRange(r, tags, tagOffset, tagLength, "slice directory")
	if err != nil {
		return nil, err
	}
	return parseSliceDirectory(buf)
}

type loadedSectorArchive struct {
	reader    io.ReaderAt
	slices    []sectorSlice
	method    string
	protected bool
}

func openSectorStream(
	segs *fileRanges,
	last sliceBounds,
	pwFunc PasswordFunc,
	mustDecrypt bool,
) (loadedSectorArchive, map[uint16][]byte, error) {
	tags, err := readSectorTrailer(segs, last.end, last.end-last.start)
	if err != nil {
		return loadedSectorArchive{}, nil, err
	}
	var reader io.ReaderAt = segs
	var method string
	// Password without encryption (True Image 8.0) stores only a salted hash.
	_, protected := tags[tagPasswordHash]
	if blob, ok := tags[tagEncryption]; ok {
		method = encryptionName(blob)
		if method == "" {
			method = "unknown"
		}
		pw, skipped, err := resolvePassword(pwFunc, method, mustDecrypt)
		if err != nil {
			return loadedSectorArchive{}, nil, err
		}
		if skipped {
			return loadedSectorArchive{reader: reader, method: method, protected: protected}, nil, nil
		}
		dk, err := unwrapKey(blob, pw)
		if err != nil {
			return loadedSectorArchive{}, nil, err
		}
		dr, err := newDecryptReader(segs, dk)
		if err != nil {
			return loadedSectorArchive{}, nil, err
		}
		reader = dr
	}
	return loadedSectorArchive{reader: reader, method: method, protected: protected}, tags, nil
}

func loadSectorSlices(
	segs *fileRanges,
	bounds []sliceBounds,
	pwFunc PasswordFunc,
	mustDecrypt bool,
) (loadedSectorArchive, error) {
	loaded, tags, err := openSectorStream(segs, bounds[len(bounds)-1], pwFunc, mustDecrypt)
	if err != nil || len(tags) == 0 {
		return loaded, err
	}

	sectorSlices, err := sliceDirsFromTags(loaded.reader, tags)
	if err != nil {
		return loadedSectorArchive{}, err
	}
	if len(bounds) > 1 && len(sectorSlices) == 1 {
		// Fallback if each slice's directory lists only that slice rather than
		// repeating earlier slices.
		var perSlice []sectorSlice
		for _, b := range bounds[:len(bounds)-1] {
			stags, err := readSectorTrailer(segs, b.end, b.end-b.start)
			if err != nil {
				return loadedSectorArchive{}, err
			}
			sl, err := sliceDirsFromTags(loaded.reader, stags)
			if err != nil {
				return loadedSectorArchive{}, err
			}
			perSlice = append(perSlice, sl...)
		}
		if len(perSlice) > 0 {
			sectorSlices = append(perSlice, sectorSlices...)
		}
	}
	loaded.slices = sectorSlices
	return loaded, nil
}

func selectRebuildMaps(maps []SliceMap, partition int) (SliceMap, []SliceMap, error) {
	if len(maps) == 0 {
		return SliceMap{}, nil, errors.New("no slice directory found; pass -map-offset and -map-end")
	}
	var parts, disks []SliceMap
	for _, m := range maps {
		switch m.Kind {
		case "partition":
			parts = append(parts, m)
		case "disk":
			disks = append(disks, m)
		}
	}
	if partition != 0 {
		for _, p := range parts {
			if p.Partition == partition {
				return p, nil, nil
			}
		}
		return SliceMap{}, nil, fmt.Errorf("no partition %d; the archive has %d", partition, len(parts))
	}
	if len(disks) > 1 {
		return SliceMap{}, nil, errors.New("cannot rebuild multiple disks into one image")
	}
	if len(disks) == 1 {
		return disks[0], parts, nil
	}
	if len(parts) == 1 {
		return parts[0], nil, nil
	}
	return SliceMap{}, nil, fmt.Errorf(
		"archive has %d partitions and no disk map; pass -partition 1..%d (run untib info to list them)",
		len(parts), len(parts),
	)
}

type placedPartition struct {
	offset int64
	part   SliceMap
}

func computePartitionLayout(parts []SliceMap, sectorSize, diskSize int64) ([]placedPartition, error) {
	if len(parts) == 0 {
		return nil, nil
	}
	if sectorSize <= 0 {
		return nil, fmt.Errorf("invalid disk sector size %d", sectorSize)
	}
	layout := make([]placedPartition, 0, len(parts))
	for _, p := range parts {
		if !p.HasFirstSector || p.FirstSector == 0 || !p.HasSize || p.Size <= 0 {
			return nil, fmt.Errorf("partition %d has no start or size; use -partition to rebuild it separately", p.Partition)
		}
		start, ok := checkedMulInt64(p.FirstSector, uint64(sectorSize))
		if !ok || start > diskSize || p.Size > diskSize-start {
			return nil, fmt.Errorf("partition %d extends beyond the disk", p.Partition)
		}
		layout = append(layout, placedPartition{offset: start, part: p})
	}
	slices.SortFunc(layout, func(a, b placedPartition) int {
		return cmp.Or(cmp.Compare(a.offset, b.offset), cmp.Compare(a.part.Partition, b.part.Partition))
	})
	var end int64
	for _, item := range layout {
		if item.offset < end {
			return nil, errors.New("overlapping partitions; pass -partition")
		}
		end = item.offset + item.part.Size
	}
	return layout, nil
}

func checkChunks(m *ChunkMap, size int64, partition int) error {
	if len(m.Chunks) == 0 {
		return nil
	}
	if m.BlockSize <= 0 {
		return errors.New("invalid chunk map block size")
	}
	last := m.Chunks[len(m.Chunks)-1].Block
	pos, ok := checkedMulInt64(last, uint64(m.BlockSize))
	if !ok || pos-m.ByteOffset >= size {
		if partition != 0 {
			return fmt.Errorf("partition %d: chunk at block %d lies beyond the image size %d", partition, last, size)
		}
		return fmt.Errorf("chunk at block %d lies beyond the image size %d", last, size)
	}
	return nil
}

func chunksAreDisjoint(m *ChunkMap) bool {
	if m.Indexed {
		return false
	}
	for i := 1; i < len(m.Chunks); i++ {
		prev, cur := m.Chunks[i-1].Block, m.Chunks[i].Block
		if cur < prev || cur-prev < uint64(m.PerChunk) {
			return false
		}
	}
	return true
}

type layerWriteTarget struct {
	w         io.WriterAt
	outOffset int64
	size      int64
	skipZero  bool
}

// damageFunc receives the bytes of a layer that damage can affect.
type damageFunc func(start, end int64, err error)

type rebuildProgress struct {
	fn         ProgressFunc
	total      int
	totalBytes int64
	start      time.Time
	doneChunks atomic.Int64
	doneBytes  atomic.Int64
	mu         sync.Mutex
	lastReport time.Time
}

func newRebuildProgress(fn ProgressFunc, total int, totalBytes int64) *rebuildProgress {
	if fn == nil {
		return nil
	}
	now := time.Now()
	return &rebuildProgress{fn: fn, total: total, totalBytes: totalBytes, start: now, lastReport: now}
}

func (p *rebuildProgress) record(chunkBytes int) {
	if p == nil {
		return
	}
	dc := int(p.doneChunks.Add(1))
	db := p.doneBytes.Add(int64(chunkBytes))
	now := time.Now()
	p.mu.Lock()
	if now.Sub(p.lastReport) >= progressInterval {
		p.lastReport = now
		p.fn(dc, p.total, db, p.totalBytes, now.Sub(p.start))
	}
	p.mu.Unlock()
}

// writeSparse writes data to dst at byte offset pos. When dst.skipZero is set,
// all-zero slices of size granule are skipped and adjacent non-zero runs are
// merged into single WriteAt calls.
func writeSparse(dst layerWriteTarget, pos int64, data []byte, granule int) error {
	if len(data) == 0 {
		return nil
	}
	if !dst.skipZero {
		_, err := dst.w.WriteAt(data, dst.outOffset+pos)
		return err
	}
	var runPos int64
	runStart, runEnd := 0, 0
	flush := func() error {
		if runEnd == runStart {
			return nil
		}
		_, err := dst.w.WriteAt(data[runStart:runEnd], dst.outOffset+runPos)
		runStart, runEnd = 0, 0
		return err
	}
	off := 0
	for chunk := range slices.Chunk(data, granule) {
		if isAllZero(chunk) {
			if err := flush(); err != nil {
				return err
			}
		} else {
			if runEnd == runStart {
				runPos = pos + int64(off)
				runStart = off
			}
			runEnd = off + len(chunk)
		}
		off += len(chunk)
	}
	return flush()
}

func writeBlockRun(dst layerWriteTarget, m *ChunkMap, startBlock uint64, runData []byte) error {
	basePos, ok := checkedMulInt64(startBlock, uint64(m.BlockSize))
	if !ok {
		return nil
	}
	pos := basePos - m.ByteOffset
	data := runData
	if pos < 0 {
		if -pos >= int64(len(data)) {
			return nil
		}
		data = data[-pos:]
		pos = 0
	}
	if pos >= dst.size {
		return nil
	}
	if int64(len(data)) > dst.size-pos {
		data = data[:dst.size-pos]
	}
	return writeSparse(dst, pos, data, m.BlockSize)
}

// writeChunks writes what it can decode of a damaged chunk.
func writeChunks(ctx context.Context, r io.ReaderAt, m *ChunkMap, dst layerWriteTarget, jobs int, progress *rebuildProgress, damaged damageFunc) error {
	if len(m.Chunks) == 0 {
		return nil
	}

	workers := jobs
	if !chunksAreDisjoint(m) {
		workers = 1
		dst.skipZero = false
	}

	return parallelDo(ctx, len(m.Chunks), workers, func(i int) error {
		c := m.Chunks[i]
		bufs := decodeBufPool.Get().(*decodeBuffers)
		defer decodeBufPool.Put(bufs)
		bitmap, data, damage := unpackChunk(r, c, m, bufs)
		bs := int64(m.BlockSize)
		next := c.Block + uint64(m.PerChunk)
		if m.Indexed && i+1 < len(m.Chunks) {
			next = m.Chunks[i+1].Block
		} else if m.Indexed {
			next = uint64((dst.size+m.ByteOffset)/bs) + 1
		}
		if damage != nil {
			start, end := max(int64(c.Block)*bs-m.ByteOffset, 0), min(int64(next)*bs-m.ByteOffset, dst.size)
			damaged(start, end, fmt.Errorf("chunk at 0x%x: %w", c.Offset, damage))
		}
		err := emitBlocks(c, m, bitmap, data, func(absBlock uint64, data []byte) error {
			// A damaged index can point anywhere in the image.
			if damage != nil && (absBlock < c.Block || absBlock >= next) {
				return nil
			}
			return writeBlockRun(dst, m, absBlock, data)
		})
		if err != nil {
			return err
		}
		progress.record(c.Size)
		return nil
	})
}

// diskLayer is one data layer placed at a byte offset in the virtual disk.
type diskLayer struct {
	desc   DiskDescriptor
	offset int64
	size   int64
	src    diskLayerSource
	// inodeBitmap reads the ext inode bitmaps stored apart from src. It can
	// be nil or return no data.
	inodeBitmap func() ([]byte, error)
}

func (l diskLayer) name() string {
	if l.desc.Partition > 0 {
		return fmt.Sprintf("partition %d", l.desc.Partition)
	}
	return l.desc.Kind
}

// mayBe reports whether the recorded filesystem type allows a type that starts
// with prefix.
func (l diskLayer) mayBe(prefix string) bool {
	return l.desc.FSType == "" || l.desc.FSType == "unrecognized" || strings.HasPrefix(l.desc.FSType, prefix)
}

// diskLayout holds the resolved image geometry and layers in rebuild order
// (base disk map first, followed by placed partition maps).
type diskLayout struct {
	desc       DiskDescriptor
	size       int64
	sectorSize int64
	layers     []diskLayer
	wantGPT    bool
}

func resolveImageSize(recorded int64, hasRecorded bool, override *int64) (int64, error) {
	if override != nil && hasRecorded {
		return 0, fmt.Errorf("archive records an image size of %d bytes; omit -size", recorded)
	}
	var size int64
	switch {
	case hasRecorded:
		size = recorded
	case override != nil:
		size = *override
	default:
		return 0, errors.New("cannot determine image size; pass -size")
	}
	if size < 0 {
		return 0, errors.New("image size must be non-negative")
	}
	return size, nil
}

type sectorDiskImage struct {
	reader io.ReaderAt
	maps   []SliceMap
	warn   WarnFunc
}

func (d *sectorDiskImage) partitions() []DiskDescriptor {
	var descs []DiskDescriptor
	for _, m := range d.maps {
		if m.Kind == "partition" {
			descs = append(descs, m.DiskDescriptor)
		}
	}
	return descs
}

func (d *sectorDiskImage) planLayout(diskNum, partNum int, sizeOverride *int64) (diskLayout, error) {
	if diskNum != 0 {
		if partNum != 0 {
			return diskLayout{}, errors.New("cannot combine -disk and -partition")
		}
		return diskLayout{}, errors.New("-disk is only supported for .tibx archives")
	}
	base, parts, err := selectRebuildMaps(d.maps, partNum)
	if err != nil {
		return diskLayout{}, err
	}
	return planSectorLayout(d.reader, base, parts, sizeOverride, d.warn)
}

func planSectorLayout(
	r io.ReaderAt,
	base SliceMap,
	parts []SliceMap,
	sizeOverride *int64,
	warn WarnFunc,
) (diskLayout, error) {
	size, err := resolveImageSize(base.Size, base.HasSize, sizeOverride)
	if err != nil {
		return diskLayout{}, err
	}

	var layers []diskLayer
	addLayer := func(sm SliceMap, offset, size int64) (*ChunkMap, error) {
		m, err := loadChunkMap(r, sm.MapOffset, sm.MapEnd)
		if err != nil {
			return nil, err
		}
		if err := sm.setChunkMD5s(r, m, warn); err != nil {
			warnf(warn, "not checking chunk MD5s: %v", err)
		}
		layers = append(layers, diskLayer{
			desc:        sm.DiskDescriptor,
			offset:      offset,
			size:        size,
			src:         newChunkMapLayer(r, m, size),
			inodeBitmap: sm.inodeBitmapReader(r),
		})
		return m, checkChunks(m, size, sm.Partition)
	}
	m, err := addLayer(base, 0, size)
	if err != nil {
		return diskLayout{}, err
	}
	var sectorSize int64
	if base.Kind == "disk" && base.HasSectorSize {
		sectorSize = base.SectorSize
	}
	if sectorSize == 0 {
		sectorSize = int64(m.Tags[tagSectorSize])
	}
	placed, err := computePartitionLayout(parts, sectorSize, size)
	if err != nil {
		return diskLayout{}, err
	}

	for _, item := range placed {
		if _, err := addLayer(item.part, item.offset, item.part.Size); err != nil {
			return diskLayout{}, err
		}
	}
	return diskLayout{
		desc:       base.DiskDescriptor,
		size:       size,
		sectorSize: sectorSize,
		layers:     layers,
		wantGPT:    base.Kind == "disk" && sizeOverride == nil,
	}, nil
}

type countingReadWriterAt struct {
	readWriterAt
	written atomic.Int64
}

func (c *countingReadWriterAt) WriteAt(p []byte, off int64) (int, error) {
	n, err := c.readWriterAt.WriteAt(p, off)
	c.written.Add(int64(n))
	return n, err
}

// intactReader fails reads that include damaged bytes.
type intactReader struct {
	io.ReaderAt
	damaged []MapRange
}

func (r intactReader) ReadAt(p []byte, off int64) (int, error) {
	for _, d := range r.damaged {
		if off < d.End && off+int64(len(p)) > d.Offset {
			return 0, errors.New("the data needed for this is damaged")
		}
	}
	return r.ReaderAt.ReadAt(p, off)
}

type overlapTracker struct {
	w      io.WriterAt
	layers []diskLayer
	dirty  []atomic.Bool
}

func (t *overlapTracker) WriteAt(p []byte, off int64) (int, error) {
	if len(p) > 0 {
		end := off + int64(len(p))
		for i, l := range t.layers {
			if off < l.offset+l.size && end > l.offset {
				t.dirty[i].Store(true)
			}
		}
	}
	return t.w.WriteAt(p, off)
}

func rebuildDiskLayout(
	ctx context.Context,
	layout diskLayout,
	opts RebuildOptions,
	warn WarnFunc,
) (RebuildSummary, error) {
	if _, err := os.Lstat(opts.Output); err == nil {
		return RebuildSummary{}, fmt.Errorf("refusing to overwrite %s: %w", opts.Output, os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return RebuildSummary{}, err
	}

	totalUnits := 0
	var totalBytes int64
	for _, l := range layout.layers {
		u, b := l.src.rebuildStats()
		totalUnits += u
		totalBytes += b
	}

	af, err := createAtomicFile(opts.Output)
	if err != nil {
		return RebuildSummary{}, err
	}
	defer af.close()

	f := af.file
	if err := f.Truncate(layout.size); err != nil {
		return RebuildSummary{}, err
	}
	cw := &countingReadWriterAt{readWriterAt: f}
	prog := newRebuildProgress(opts.Progress, totalUnits, totalBytes)
	var damageMu sync.Mutex
	damagedRanges := make([][]MapRange, len(layout.layers))
	damagedHead := false // the partition table or primary GPT header
	problems := 0
	problem := func(msg string) {
		problems++
		warnf(warn, "%s", msg)
	}
	partDirty := make([]atomic.Bool, max(0, len(layout.layers)-1))
	for i, l := range layout.layers {
		if err := ctx.Err(); err != nil {
			return RebuildSummary{}, err
		}
		var w io.WriterAt = cw
		skipZero := true
		if i == 0 && len(partDirty) > 0 {
			w = &overlapTracker{w: cw, layers: layout.layers[1:], dirty: partDirty}
		} else if i > 0 && partDirty[i-1].Load() {
			skipZero = false
		}
		damaged := func(start, end int64, err error) {
			if start >= end {
				return
			}
			damageMu.Lock()
			defer damageMu.Unlock()
			damagedRanges[i] = append(damagedRanges[i], MapRange{l.offset + start, l.offset + end})
			damagedHead = damagedHead || l.desc.Kind == "disk" && start < 2*layout.sectorSize
			problem(fmt.Sprintf("%s, bytes %d-%d: data can be missing or wrong: %v", l.name(), start, end-1, err))
		}
		dst := layerWriteTarget{w: w, outOffset: l.offset, size: l.size, skipZero: skipZero}
		if err := l.src.writeTo(ctx, dst, opts.Jobs, prog, damaged); err != nil {
			return RebuildSummary{}, err
		}
	}
	for i, l := range layout.layers {
		if len(damagedRanges[i]) > 0 && l.desc.Kind == "disk" && len(layout.layers) > 1 {
			continue
		}
		// Damaged metadata could give wrong destinations.
		r := intactReader{cw, damagedRanges[i]}
		if err := copyFATMirrors(r, cw, findFATMirrors(r, []diskLayer{l}, problem), problem); err != nil {
			return RebuildSummary{}, err
		}
		for _, b := range findExtInodeBitmaps(r, []diskLayer{l}, problem) {
			if _, err := cw.WriteAt(b.block(), b.offset); err != nil {
				return RebuildSummary{}, err
			}
		}
	}
	if layout.wantGPT {
		if !damagedHead {
			warnMissingPartitionTable(cw, layout, warn)
		}
		before := problems
		// The CRCs in the primary GPT detect damage.
		if err := restoreBackupGPT(cw, layout.sectorSize, layout.size, problem); err != nil {
			return RebuildSummary{}, err
		}
		if damagedHead && problems == before {
			if missing, err := readsAsZeros(cw, layout.size-layout.sectorSize, layout.sectorSize); err != nil {
				return RebuildSummary{}, err
			} else if missing {
				problem("disk: the secondary GPT at the end of the disk can be missing")
			}
		}
	}
	if err := af.commit(); err != nil {
		return RebuildSummary{}, err
	}
	return RebuildSummary{Output: opts.Output, Size: layout.size, Written: cw.written.Load(), Problems: problems}, nil
}

type diskSource struct {
	reader      io.ReaderAt
	isFileLevel bool
	closer      io.Closer
}

func (d *diskSource) Close() error { return d.closer.Close() }

func openDiskSource(path string, pw PasswordFunc) (*diskSource, error) {
	if isTibxVolume(path) {
		return nil, errors.New("-map-offset and -map-end do not apply to .tibx archives")
	}
	segs, bounds, isFileLevel, err := openTrailerSegments(path)
	if err != nil {
		return nil, err
	}
	if segs == nil {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		info, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, err
		}
		hdr := min(rawPayloadOffset(f), info.Size())
		return &diskSource{
			reader: io.NewSectionReader(f, hdr, info.Size()-hdr),
			closer: f,
		}, nil
	}
	loaded, _, err := openSectorStream(segs, bounds[len(bounds)-1], pw, true)
	if err != nil {
		segs.Close()
		return nil, err
	}
	return &diskSource{
		reader:      loaded.reader,
		isFileLevel: isFileLevel,
		closer:      segs,
	}, nil
}

// RebuildRawDisk rebuilds a single raw chunk map spanning mr from path (which
// may be a truncated or damaged .tib file, or a valid trailer-based archive).
func RebuildRawDisk(ctx context.Context, path string, mr MapRange, pw PasswordFunc, warn WarnFunc, opts RebuildOptions) (RebuildSummary, error) {
	if opts.Partition != 0 || opts.Disk != 0 {
		return RebuildSummary{}, errors.New("cannot combine -map-offset/-map-end with -disk or -partition")
	}
	src, err := openDiskSource(path, pw)
	if err != nil {
		return RebuildSummary{}, err
	}
	defer src.Close()
	base := SliceMap{DiskDescriptor: DiskDescriptor{Kind: "image"}, MapOffset: mr.Offset, MapEnd: mr.End}
	layout, err := planSectorLayout(src.reader, base, nil, opts.Size, warn)
	if err != nil {
		return RebuildSummary{}, err
	}
	return rebuildDiskLayout(ctx, layout, opts, warn)
}

// InspectRawMap decodes a single raw chunk map spanning mr in path.
func InspectRawMap(path string, mr MapRange, pw PasswordFunc) (*ChunkMap, error) {
	src, err := openDiskSource(path, pw)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	if src.isFileLevel {
		return nil, errors.New("not a disk image")
	}
	return loadChunkMap(src.reader, mr.Offset, mr.End)
}

func openTrailerSegments(path string) (*fileRanges, []sliceBounds, bool, error) {
	head, err := readHead(path)
	if err != nil || len(head) < 4 {
		return nil, nil, false, err
	}
	magic := binary.LittleEndian.Uint32(head[:4])
	var groups [][]volume
	switch magic {
	case magic4468, magic8F5C:
		groups, _, err = discover4468(path, false)
	case magicA2B9:
		groups, err = discoverWindows(path, false)
	default:
		return nil, nil, false, nil
	}
	if err != nil || groups == nil {
		return nil, nil, false, err
	}
	segs := newFileRanges()
	bounds := make([]sliceBounds, 0, len(groups))
	for _, vols := range groups {
		start := segs.Size()
		for _, v := range vols {
			segs.append(v.path, v.payloadOffset, v.size)
		}
		bounds = append(bounds, sliceBounds{start: start, end: segs.Size()})
	}
	var isFileLevel bool
	if segs.Size() >= 4 {
		var tail [4]byte
		if err := readFullAt(segs, tail[:], segs.Size()-4); err != nil {
			segs.Close()
			return nil, nil, false, err
		}
		isFileLevel = bytes.Equal(tail[:], trailerFile[:])
	}
	return segs, bounds, isFileLevel, nil
}

type chunkKey struct {
	offset       int64
	size         int
	uncompressed bool
	indexed      bool
	perChunk     int
	blockSize    int
	md5          string
}

type verifiedChunk struct {
	err    error
	slices []int
	labels []string
}

func (c *verifiedChunk) addRef(sliceNum int, label string) {
	if sliceNum > 0 && !slices.Contains(c.slices, sliceNum) {
		c.slices = append(c.slices, sliceNum)
	}
	if label != "" && !slices.Contains(c.labels, label) {
		c.labels = append(c.labels, label)
	}
}

type chunkVerifier struct {
	seen  map[chunkKey]*verifiedChunk
	order []*verifiedChunk
}

func newChunkVerifier() *chunkVerifier {
	return &chunkVerifier{seen: make(map[chunkKey]*verifiedChunk)}
}

func (v *chunkVerifier) report(rec *verifyRecorder) {
	for _, vc := range v.order {
		if vc.err != nil {
			rec.addSlices(vc.slices, strings.Join(vc.labels, ", "), vc.err)
		}
	}
}

type verifyChunkWork struct {
	chunk Chunk
	m     *ChunkMap
	vc    *verifiedChunk
}

type verifyMapCounts struct {
	maps      int
	chunks    int
	badChunks int
	blocks    int
}

func mapLabel(sm SliceMap) string {
	if sm.Partition != 0 {
		return fmt.Sprintf("partition %d", sm.Partition)
	}
	if sm.Kind == "disk" {
		return "disk"
	}
	return ""
}

func (v *chunkVerifier) verifyMaps(ctx context.Context, r io.ReaderAt, sliceMaps []SliceMap, sliceNum, jobs int, progressFn ProgressFunc, warn WarnFunc, rec *verifyRecorder) (verifyMapCounts, error) {
	var work []verifyChunkWork
	mapsVerified := 0
	for _, sm := range sliceMaps {
		label := mapLabel(sm)
		m, err := loadChunkMap(r, sm.MapOffset, sm.MapEnd)
		if err != nil {
			rec.add(sliceNum, label, false, err)
			continue
		}
		if err := sm.setChunkMD5s(r, m, warn); err != nil {
			rec.add(sliceNum, label, false, err)
			continue
		}
		mapsVerified++
		for _, c := range m.Chunks {
			key := chunkKey{
				offset:       c.Offset,
				size:         c.Size,
				uncompressed: m.Uncompressed,
				indexed:      m.Indexed,
				perChunk:     m.PerChunk,
				blockSize:    m.BlockSize,
				md5:          string(c.md5),
			}
			if vc, ok := v.seen[key]; ok {
				vc.addRef(sliceNum, label)
				continue
			}
			vc := &verifiedChunk{}
			vc.addRef(sliceNum, label)
			v.seen[key] = vc
			v.order = append(v.order, vc)
			work = append(work, verifyChunkWork{chunk: c, m: m, vc: vc})
		}
	}
	var storedBytes int64
	for _, w := range work {
		storedBytes += int64(w.chunk.Size)
	}
	prog := newRebuildProgress(progressFn, len(work), storedBytes)
	var totalBlocks atomic.Int64
	err := parallelDo(ctx, len(work), jobs, func(i int) error {
		bufs := decodeBufPool.Get().(*decodeBuffers)
		defer decodeBufPool.Put(bufs)
		n, err := decodeChunk(r, work[i].chunk, work[i].m, bufs, nil)
		if err != nil {
			if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
				return err
			}
			work[i].vc.err = err
		} else {
			totalBlocks.Add(int64(n))
		}
		prog.record(work[i].chunk.Size)
		return nil
	})
	if err != nil {
		return verifyMapCounts{}, err
	}
	badChunks := 0
	for _, w := range work {
		if w.vc.err != nil {
			badChunks++
		}
	}
	return verifyMapCounts{maps: mapsVerified, chunks: len(work), badChunks: badChunks, blocks: int(totalBlocks.Load())}, nil
}
