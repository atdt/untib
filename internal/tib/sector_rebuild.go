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
	"sync"
	"sync/atomic"
	"time"
)

const progressInterval = 2 * time.Second

// parallelDo runs fn(0..n-1) across up to jobs goroutines, stopping early on
// context cancellation or the first error.
func parallelDo(ctx context.Context, n, jobs int, fn func(i int) error) error {
	if jobs <= 1 || n <= 1 {
		for i := range n {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := fn(i); err != nil {
				return err
			}
		}
		return nil
	}
	workers := min(jobs, n)
	var next atomic.Int64
	var failed atomic.Bool
	var firstErr error
	var errOnce sync.Once
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for !failed.Load() {
				if err := ctx.Err(); err != nil {
					errOnce.Do(func() { firstErr = err })
					failed.Store(true)
					return
				}
				i := int(next.Add(1) - 1)
				if i >= n {
					return
				}
				if err := fn(i); err != nil {
					errOnce.Do(func() { firstErr = err })
					failed.Store(true)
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
	tail, err := readAtSlice(r, end-8, 8)
	if err != nil || len(tail) != 8 || !bytes.Equal(tail[4:], trailerSector[:]) {
		return nil, err
	}
	length := int64(binary.LittleEndian.Uint32(tail[:4]))
	if length == 0 || length > sliceSize-8 {
		return nil, nil
	}
	buf, err := readAtSlice(r, end-8-length, int(length))
	if err != nil || int64(len(buf)) != length {
		return nil, err
	}
	return readTags(buf)
}

func sliceDirsFromTags(r io.ReaderAt, tags map[uint16][]byte) ([]sectorSlice, error) {
	if len(tags) == 0 {
		return nil, nil
	}
	off, okOff := tagUint(tags, tagOffset)
	length, okLen := tagUint(tags, tagLength)
	if !okOff || !okLen || length == 0 {
		return nil, nil
	}
	if length > uint64(defaultMaxRecordSize) {
		return nil, fmt.Errorf("slice directory at 0x%x exceeds %d-byte limit", off, defaultMaxRecordSize)
	}
	buf, err := readAtSlice(r, int64(off), int(length))
	if err != nil {
		return nil, err
	}
	return parseSliceDirectory(buf), nil
}

type loadedSectorArchive struct {
	reader    io.ReaderAt
	slices    []sectorSlice
	method    string
	protected bool
}

func loadSectorSlices(
	segs *segments,
	bounds []sliceBounds,
	pwFunc PasswordFunc,
	needSlices bool,
) (loadedSectorArchive, error) {
	last := bounds[len(bounds)-1]
	tags, err := readSectorTrailer(segs, last.end, last.end-last.start)
	if err != nil {
		return loadedSectorArchive{}, err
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
		var pw string
		if !needSlices {
			if pwFunc == nil {
				return loadedSectorArchive{reader: reader, method: method, protected: protected}, nil
			}
			pw, err = pwFunc(method)
			if err != nil {
				return loadedSectorArchive{}, err
			}
			if pw == "" {
				return loadedSectorArchive{reader: reader, method: method, protected: protected}, nil
			}
		} else {
			pw, err = requirePassword(pwFunc, method)
			if err != nil {
				return loadedSectorArchive{}, err
			}
		}
		dk, err := unwrapKey(blob, pw)
		if err != nil {
			return loadedSectorArchive{}, err
		}
		dr, err := newDecryptReader(segs, segs.Size(), dk)
		if err != nil {
			return loadedSectorArchive{}, err
		}
		reader = dr
	}

	sectorSlices, err := sliceDirsFromTags(reader, tags)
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
			sl, err := sliceDirsFromTags(reader, stags)
			if err != nil {
				return loadedSectorArchive{}, err
			}
			perSlice = append(perSlice, sl...)
		}
		if len(perSlice) > 0 {
			sectorSlices = append(perSlice, sectorSlices...)
		}
	}
	return loadedSectorArchive{
		reader:    reader,
		slices:    sectorSlices,
		method:    method,
		protected: protected,
	}, nil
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
		if partition < 1 || partition > len(parts) {
			return SliceMap{}, nil, fmt.Errorf("no partition %d; the archive has %d", partition, len(parts))
		}
		return parts[partition-1], nil, nil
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
	number int
	part   SliceMap
}

func computePartitionLayout(parts []SliceMap, sectorSize, diskSize int64) ([]placedPartition, error) {
	layout := make([]placedPartition, 0, len(parts))
	for i, p := range parts {
		num := i + 1
		if !p.HasFirstSector || p.FirstSector == 0 || !p.HasSize || p.Size == 0 {
			return nil, fmt.Errorf("partition %d has no start or size; use -partition to rebuild it separately", num)
		}
		start := int64(p.FirstSector) * sectorSize
		if start+p.Size > diskSize {
			return nil, fmt.Errorf("partition %d extends beyond the disk", num)
		}
		layout = append(layout, placedPartition{offset: start, number: num, part: p})
	}
	slices.SortFunc(layout, func(a, b placedPartition) int {
		return cmp.Or(cmp.Compare(a.offset, b.offset), cmp.Compare(a.number, b.number))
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
	last := m.Chunks[len(m.Chunks)-1].Block
	if int64(last)*int64(m.BlockSize)-m.ByteOffset >= size {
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
		if m.Chunks[i].Block < m.Chunks[i-1].Block+uint64(m.PerChunk) {
			return false
		}
	}
	return true
}

func writeBlockRun(w io.WriterAt, outOffset, size, shift, bs int64, startBlock uint64, runData []byte) error {
	var runPos int64
	runStart, runEnd := 0, 0
	flush := func() error {
		if runEnd == runStart {
			return nil
		}
		_, err := w.WriteAt(runData[runStart:runEnd], outOffset+runPos)
		runStart, runEnd = 0, 0
		return err
	}
	for off := 0; off < len(runData); off += int(bs) {
		pos := int64(startBlock)*bs + int64(off) - shift
		lo, hi := off, off+int(bs)
		if pos < 0 {
			skip := -pos
			if skip >= bs {
				continue
			}
			lo += int(skip)
			pos = 0
		}
		if pos >= size {
			break
		}
		if pos+int64(hi-lo) > size {
			hi = lo + int(size-pos)
		}
		if isAllZero(runData[lo:hi]) {
			if err := flush(); err != nil {
				return err
			}
			continue
		}
		if runEnd == runStart {
			runPos = pos
			runStart = lo
		}
		runEnd = hi
	}
	return flush()
}

func writeChunks(ctx context.Context, r io.ReaderAt, m *ChunkMap, w io.WriterAt, size, outOffset int64, jobs int, progress ProgressFunc) error {
	if len(m.Chunks) == 0 {
		return nil
	}
	shift := m.ByteOffset
	bs := int64(m.BlockSize)
	t0 := time.Now()

	var doneChunks atomic.Int64
	var doneBytes atomic.Int64
	var reportMu sync.Mutex
	lastReport := t0

	workers := jobs
	if !chunksAreDisjoint(m) {
		workers = 1
	}

	return parallelDo(ctx, len(m.Chunks), workers, func(i int) error {
		c := m.Chunks[i]
		_, err := decodeChunk(r, c, m, func(absBlock uint64, data []byte) error {
			return writeBlockRun(w, outOffset, size, shift, bs, absBlock, data)
		})
		if err != nil {
			return err
		}
		dc := int(doneChunks.Add(1))
		db := doneBytes.Add(int64(c.Size))
		if progress != nil {
			now := time.Now()
			reportMu.Lock()
			if now.Sub(lastReport) >= progressInterval {
				lastReport = now
				progress(dc, len(m.Chunks), db, now.Sub(t0))
			}
			reportMu.Unlock()
		}
		return nil
	})
}

func rebuildDiskImage(
	ctx context.Context,
	r io.ReaderAt,
	sectorSlices []sectorSlice,
	isFileLevel bool,
	opts RebuildOptions,
) (RebuildSummary, error) {
	if _, err := os.Lstat(opts.Output); err == nil {
		return RebuildSummary{}, fmt.Errorf("refusing to overwrite %s: %w", opts.Output, os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return RebuildSummary{}, err
	}

	var base SliceMap
	var parts []SliceMap
	if opts.MapRange != nil {
		if opts.Partition != 0 || opts.Slice != 0 {
			return RebuildSummary{}, errors.New("cannot combine -map-offset/-map-end with -slice or -partition")
		}
		base = SliceMap{Kind: "raw", MapOffset: opts.MapRange.Offset, MapEnd: opts.MapRange.End}
	} else {
		if isFileLevel {
			return RebuildSummary{}, errors.New("not a disk image")
		}
		var sliceMaps []SliceMap
		if len(sectorSlices) > 0 {
			picked, err := pickSlice(sectorSlices, opts.Slice)
			if err != nil {
				return RebuildSummary{}, err
			}
			sliceMaps = picked.maps
		}
		var err error
		base, parts, err = selectRebuildMaps(sliceMaps, opts.Partition)
		if err != nil {
			return RebuildSummary{}, err
		}
	}

	if opts.Size != nil && base.HasSize {
		return RebuildSummary{}, fmt.Errorf("archive records an image size of %d bytes; omit -size", base.Size)
	}
	var size int64
	switch {
	case base.HasSize:
		size = base.Size
	case opts.Size != nil:
		size = *opts.Size
	default:
		return RebuildSummary{}, errors.New("cannot determine image size; pass -size")
	}
	if size < 0 {
		return RebuildSummary{}, errors.New("image size must be non-negative")
	}

	m, err := loadChunkMap(r, base.MapOffset, base.MapEnd)
	if err != nil {
		return RebuildSummary{}, err
	}
	if err := checkChunks(m, size, opts.Partition); err != nil {
		return RebuildSummary{}, err
	}
	sectorSize := base.DiskSectorSize
	if sectorSize == 0 {
		sectorSize = int64(m.Tags[tagSectorSize])
	}
	layout, err := computePartitionLayout(parts, sectorSize, size)
	if err != nil {
		return RebuildSummary{}, err
	}

	af, err := createAtomicFile(opts.Output)
	if err != nil {
		return RebuildSummary{}, err
	}
	defer af.close()

	f := af.file
	if err := f.Truncate(size); err != nil {
		return RebuildSummary{}, err
	}
	if err := writeChunks(ctx, r, m, f, size, 0, opts.Jobs, opts.Progress); err != nil {
		return RebuildSummary{}, err
	}
	for _, item := range layout {
		if err := ctx.Err(); err != nil {
			return RebuildSummary{}, err
		}
		pm, err := loadChunkMap(r, item.part.MapOffset, item.part.MapEnd)
		if err != nil {
			return RebuildSummary{}, err
		}
		if err := checkChunks(pm, item.part.Size, item.number); err != nil {
			return RebuildSummary{}, err
		}
		if err := writeChunks(ctx, r, pm, f, item.part.Size, item.offset, opts.Jobs, opts.Progress); err != nil {
			return RebuildSummary{}, err
		}
	}
	if base.Kind == "disk" && opts.Size == nil {
		if err := restoreBackupGPT(f, sectorSize, size, opts.Warn); err != nil {
			return RebuildSummary{}, err
		}
	}
	if err := af.commit(); err != nil {
		return RebuildSummary{}, err
	}
	return RebuildSummary{Output: opts.Output, Size: size}, nil
}

type diskSource struct {
	reader      io.ReaderAt
	slices      []sectorSlice
	isFileLevel bool
	closer      io.Closer
}

func (d *diskSource) Close() error { return d.closer.Close() }

func openDiskSource(path string, pw PasswordFunc) (*diskSource, error) {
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
		hdr := min(rawVolumeHeaderSize(f), info.Size())
		return &diskSource{
			reader: io.NewSectionReader(f, hdr, info.Size()-hdr),
			closer: f,
		}, nil
	}
	loaded, err := loadSectorSlices(segs, bounds, pw, true)
	if err != nil {
		segs.Close()
		return nil, err
	}
	return &diskSource{
		reader:      loaded.reader,
		slices:      loaded.slices,
		isFileLevel: isFileLevel,
		closer:      segs,
	}, nil
}

// RebuildRawDisk rebuilds a single raw chunk map from path (which may be a
// truncated or damaged .tib file, or a valid trailer-based archive).
func RebuildRawDisk(ctx context.Context, path string, opts RebuildOptions) (RebuildSummary, error) {
	src, err := openDiskSource(path, opts.Password)
	if err != nil {
		return RebuildSummary{}, err
	}
	defer src.Close()
	return rebuildDiskImage(ctx, src.reader, src.slices, src.isFileLevel, opts)
}

// InspectRawMap decodes a single raw chunk map spanning r in path.
func InspectRawMap(path string, r MapRange, pw PasswordFunc) (*ChunkMap, error) {
	src, err := openDiskSource(path, pw)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	if src.isFileLevel {
		return nil, errors.New("not a disk image")
	}
	return loadChunkMap(src.reader, r.Offset, r.End)
}

func openTrailerSegments(path string) (*segments, []sliceBounds, bool, error) {
	head, err := readHead(path)
	if err != nil || len(head) < 4 {
		return nil, nil, false, err
	}
	magic := binary.LittleEndian.Uint32(head[:4])
	var groups [][]volume
	switch magic {
	case magic4468:
		groups, err = discover4468(path)
	case magicA2B9:
		groups, err = discoverWindows(path, false)
	default:
		return nil, nil, false, nil
	}
	if err != nil || groups == nil {
		return nil, nil, false, err
	}
	segs := newSegments()
	bounds := make([]sliceBounds, 0, len(groups))
	for _, vols := range groups {
		start := segs.Size()
		for _, v := range vols {
			segs.append(v.path, v.headerLength, v.size)
		}
		bounds = append(bounds, sliceBounds{start: start, end: segs.Size()})
	}
	var isFileLevel bool
	if segs.Size() >= 4 {
		tail, err := readAtSlice(segs, segs.Size()-4, 4)
		if err != nil {
			segs.Close()
			return nil, nil, false, err
		}
		isFileLevel = bytes.Equal(tail, trailerFile[:])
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
}

type chunkVerifier struct {
	seen map[chunkKey]struct{}
}

func newChunkVerifier() *chunkVerifier {
	return &chunkVerifier{seen: make(map[chunkKey]struct{})}
}

type verifyChunkWork struct {
	chunk Chunk
	m     *ChunkMap
}

func (v *chunkVerifier) verifyMaps(ctx context.Context, r io.ReaderAt, sliceMaps []SliceMap, jobs int) (mapsCount, chunksCount, blocksCount int, err error) {
	var work []verifyChunkWork
	for _, sm := range sliceMaps {
		m, err := loadChunkMap(r, sm.MapOffset, sm.MapEnd)
		if err != nil {
			return 0, 0, 0, err
		}
		for _, c := range m.Chunks {
			key := chunkKey{
				offset:       c.Offset,
				size:         c.Size,
				uncompressed: m.Uncompressed,
				indexed:      m.Indexed,
				perChunk:     m.PerChunk,
				blockSize:    m.BlockSize,
			}
			if _, ok := v.seen[key]; ok {
				continue
			}
			v.seen[key] = struct{}{}
			work = append(work, verifyChunkWork{chunk: c, m: m})
		}
	}
	var totalBlocks atomic.Int64
	err = parallelDo(ctx, len(work), jobs, func(i int) error {
		n, err := decodeChunk(r, work[i].chunk, work[i].m, nil)
		if err != nil {
			return err
		}
		totalBlocks.Add(int64(n))
		return nil
	})
	if err != nil {
		return 0, 0, 0, err
	}
	return len(sliceMaps), len(work), int(totalBlocks.Load()), nil
}
