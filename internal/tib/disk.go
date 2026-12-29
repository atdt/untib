package tib

import (
	"cmp"
	"context"
	"errors"
	"io"
	"io/fs"
	"iter"
	"slices"
	"strings"
)

type blockRun struct {
	start uint64
	data  []byte
}

// diskLayerSource supplies random-access reads and parallel rebuild writes for
// one layer of a virtual disk or partition image.
type diskLayerSource interface {
	// readInto overlays bytes from [layOff, layOff+len(dst)) onto dst.
	readInto(dst []byte, layOff int64) error
	// rebuildStats returns the unit count and stored byte count for progress.
	rebuildStats() (units int, storedBytes int64)
	// writeTo writes the layer's data to dst using up to jobs workers. It
	// reports damaged data to damaged, which it can call concurrently, and
	// continues.
	writeTo(ctx context.Context, dst layerWriteTarget, jobs int, progress *rebuildProgress, damaged damageFunc) error
}

type chunkMapLayer struct {
	r       io.ReaderAt
	m       *ChunkMap
	size    int64
	indexed []blockRun                     // pre-decoded runs for indexed maps
	cache   *fifoCache[uint64, []blockRun] // decoded chunks by first block, or nil
}

func newChunkMapLayer(r io.ReaderAt, m *ChunkMap, size int64) *chunkMapLayer {
	return &chunkMapLayer{r: r, m: m, size: size}
}

// cacheChunks keeps up to maxBytes of decoded chunks, for a caller that makes
// many small reads.
func (l *chunkMapLayer) cacheChunks(maxBytes int64) {
	l.cache = newFIFOCache[uint64](maxBytes, func(runs []blockRun) int64 {
		var n int64
		for _, run := range runs {
			n += int64(len(run.data))
		}
		return n
	})
}

func (l *chunkMapLayer) decodeRuns(c Chunk) ([]blockRun, error) {
	var runs []blockRun
	// runs keeps the decoded data, so each chunk needs its own buffers.
	_, err := decodeChunk(l.r, c, l.m, new(decodeBuffers), func(absBlock uint64, data []byte) error {
		runs = append(runs, blockRun{start: absBlock, data: data})
		return nil
	})
	return runs, err
}

// cachedRuns does not look chunks up by offset, because entries for different
// blocks can share a stored chunk.
func (l *chunkMapLayer) cachedRuns(c Chunk) ([]blockRun, error) {
	if runs, ok := l.cache.get(c.Block); ok {
		return runs, nil
	}
	runs, err := l.decodeRuns(c)
	if err != nil {
		return nil, err
	}
	l.cache.put(c.Block, runs)
	return runs, nil
}

func (l *chunkMapLayer) prepareForRead() error {
	if !l.m.Indexed || l.indexed != nil {
		return nil
	}
	var runs []blockRun
	for _, c := range l.m.Chunks {
		decoded, err := l.decodeRuns(c)
		if err != nil {
			return err
		}
		runs = append(runs, decoded...)
	}
	l.indexed = runs
	return nil
}

func (l *chunkMapLayer) readInto(dst []byte, layOff int64) error {
	layLo := layOff
	layHi := layOff + int64(len(dst))
	sw := &sliceWriterAt{dst: dst, base: layLo}
	target := layerWriteTarget{w: sw, outOffset: 0, size: l.size}
	bs := int64(l.m.BlockSize)
	if l.m.Indexed {
		for _, run := range l.indexed {
			blkPos, ok := checkedMulInt64(run.start, uint64(bs))
			if !ok {
				continue
			}
			runPos := blkPos - l.m.ByteOffset
			if runPos >= layHi || runPos <= layLo-int64(len(run.data)) {
				continue
			}
			if err := writeBlockRun(target, l.m, run.start, run.data); err != nil {
				return err
			}
		}
		return nil
	}

	loBlock := (uint64(layLo) + uint64(l.m.ByteOffset)) / uint64(bs)
	hiBlock := (uint64(layHi)-1+uint64(l.m.ByteOffset))/uint64(bs) + 1
	per := uint64(l.m.PerChunk)
	chunks := l.m.Chunks
	first, _ := slices.BinarySearchFunc(chunks, loBlock, func(c Chunk, want uint64) int {
		if c.Block <= want && want-c.Block >= per {
			return -1
		}
		return 1
	})
	bufs := decodeBufPool.Get().(*decodeBuffers)
	defer decodeBufPool.Put(bufs)
	for _, c := range chunks[first:] {
		if c.Block >= hiBlock {
			break
		}
		if l.cache != nil {
			runs, err := l.cachedRuns(c)
			if err != nil {
				return err
			}
			for _, run := range runs {
				if err := writeBlockRun(target, l.m, run.start, run.data); err != nil {
					return err
				}
			}
			continue
		}
		_, err := decodeChunk(l.r, c, l.m, bufs, func(absBlock uint64, data []byte) error {
			return writeBlockRun(target, l.m, absBlock, data)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (l *chunkMapLayer) rebuildStats() (int, int64) {
	var totalBytes int64
	for _, c := range l.m.Chunks {
		totalBytes += int64(c.Size)
	}
	return len(l.m.Chunks), totalBytes
}

func (l *chunkMapLayer) writeTo(ctx context.Context, dst layerWriteTarget, jobs int, progress *rebuildProgress, damaged damageFunc) error {
	return writeChunks(ctx, l.r, l.m, dst, jobs, progress, damaged)
}

// bytesLayer is a layer held in memory.
type bytesLayer []byte

func (m bytesLayer) readInto(dst []byte, off int64) error {
	clear(dst)
	if off < int64(len(m)) {
		copy(dst, m[off:])
	}
	return nil
}

func (m bytesLayer) rebuildStats() (int, int64) { return 0, 0 }

func (m bytesLayer) writeTo(_ context.Context, dst layerWriteTarget, _ int, _ *rebuildProgress, _ damageFunc) error {
	_, err := dst.w.WriteAt(m, dst.outOffset)
	return err
}

type diskImage interface {
	partitions() []DiskDescriptor
	planLayout(disk, partition int, size *int64) (diskLayout, error)
}

type diskSlice struct {
	number int
	warn   WarnFunc
	image  diskImage
}

var _ DiskSnapshot = (*diskSlice)(nil)

func (s *diskSlice) Number() int { return s.number }

func (s *diskSlice) Partitions() []DiskDescriptor {
	return s.image.partitions()
}

// openPartitionFor opens d's filesystem. It returns (nil, nil) when d should be
// skipped (an unnamed unsupported filesystem, or a damaged partition when
// onError is set), or a non-nil error when traversal must stop.
func (s *diskSlice) openPartitionFor(ctx context.Context, d DiskDescriptor, name string, patterns *Patterns, onError ErrorFunc, onSkip func(name, fsType string)) (fs.FS, error) {
	layout, err := s.image.planLayout(0, d.Partition, nil)
	if err == nil {
		var fsys fs.FS
		fsys, err = openPartitionFS(layout, d, s.warn)
		if err == nil {
			return fsys, nil
		}
	}
	if unsup, ok := errors.AsType[*ErrUnsupportedPartitionFS](err); ok {
		if patterns.namesTop(name) {
			return nil, err
		}
		warnUnsupportedPartition(s.warn, name, unsup.FSType)
		if onSkip != nil {
			onSkip(name, unsup.FSType)
		}
		return nil, nil
	}
	if ctx.Err() == nil && onError != nil {
		if patterns != nil {
			patterns.dirErrors = true
		}
		onError(name, err)
		return nil, nil
	}
	return nil, err
}

func (s *diskSlice) List(ctx context.Context, opts ListOptions) iter.Seq2[ListItem, error] {
	return func(yield func(ListItem, error) bool) {
		if err := ctx.Err(); err != nil {
			yield(ListItem{}, err)
			return
		}
		parts := s.image.partitions()
		if len(parts) == 0 {
			yield(ListItem{}, errors.New("the disk image lists no partitions; use untib rebuild or untib serve"))
			return
		}
		for _, d := range parts {
			if err := ctx.Err(); err != nil {
				yield(ListItem{}, err)
				return
			}
			name := partitionName(parts, d)
			var fsys fs.FS
			if opts.Patterns.reachesList(name) {
				var err error
				fsys, err = s.openPartitionFor(ctx, d, name, opts.Patterns, opts.OnError, nil)
				if err != nil {
					yield(ListItem{}, err)
					return
				}
			}
			if opts.match(name) {
				if !yield(partitionListItem(d, name), nil) {
					return
				}
			}
			if fsys != nil && !listImage(ctx, fsys, name, opts, s.warn, yield) {
				return
			}
		}
	}
}

func (s *diskSlice) Extract(ctx context.Context, opts ExtractOptions) (ExtractSummary, error) {
	if err := ctx.Err(); err != nil {
		return ExtractSummary{}, err
	}
	parts := s.image.partitions()
	if len(parts) == 0 {
		return ExtractSummary{}, errors.New("the disk image lists no partitions; use untib rebuild or untib serve")
	}
	x, err := newExtractor(opts, false, s.warn)
	if err != nil {
		return ExtractSummary{}, err
	}
	defer x.close()
	x.keepGoing = true

	var onOpenErr ErrorFunc
	if opts.OnError != nil {
		onOpenErr = x.fail
	}
	var openErr error
	sum, err := x.extractEntries(ctx, func(yield func(extractEntry) bool) {
		for _, d := range parts {
			if ctx.Err() != nil {
				return
			}
			name := partitionName(parts, d)
			x.patterns.Match(name)
			if !x.patterns.reachesExtract(name) {
				continue
			}
			fsys, err := s.openPartitionFor(ctx, d, name, x.patterns, onOpenErr, opts.OnSkipPartition)
			if err != nil {
				openErr = err
				return
			}
			if fsys == nil {
				continue
			}
			subdir := strings.TrimSuffix(name, ":")
			if !yieldImageEntries(ctx, fsys, name, subdir, x, yield) {
				return
			}
		}
	})
	if openErr != nil {
		return sum, openErr
	}
	return sum, err
}

func (s *diskSlice) OpenDisk(opts DiskOptions) (*Disk, error) {
	layout, err := s.image.planLayout(opts.Disk, opts.Partition, nil)
	if err != nil {
		return nil, err
	}
	return openDiskFromLayout(layout, s.warn)
}

func (s *diskSlice) Rebuild(ctx context.Context, opts RebuildOptions) (RebuildSummary, error) {
	if err := ctx.Err(); err != nil {
		return RebuildSummary{}, err
	}
	layout, err := s.image.planLayout(opts.Disk, opts.Partition, opts.Size)
	if err != nil {
		return RebuildSummary{}, err
	}
	return rebuildDiskLayout(ctx, layout, opts, s.warn)
}

// Disk provides concurrent random-access reads over a disk or partition image.
// It borrows the underlying Archive's volume files and remains valid until
// the Archive is closed.
type Disk struct {
	layout     diskLayout
	fatMirrors []fatMirror
	extBitmaps []extInodeBitmap
	gptOffset  int64
	gptPatch   []byte
}

func openDiskFromLayout(layout diskLayout, warn WarnFunc) (*Disk, error) {
	for _, l := range layout.layers {
		if cml, ok := l.src.(*chunkMapLayer); ok {
			if err := cml.prepareForRead(); err != nil {
				return nil, err
			}
		}
	}
	d := &Disk{layout: layout}
	d.fatMirrors = findFATMirrors(d, layout.layers, warn)
	d.extBitmaps = findExtInodeBitmaps(d, layout.layers, warn)
	if layout.wantGPT {
		off, patch, err := backupGPT(d, layout.sectorSize, layout.size, warn)
		if err != nil {
			return nil, err
		}
		d.gptOffset = off
		d.gptPatch = patch
	}
	return d, nil
}

// Size returns the virtual disk or partition size in bytes.
func (d *Disk) Size() int64 { return d.layout.size }

// Descriptor returns metadata for the opened disk or partition.
func (d *Disk) Descriptor() DiskDescriptor { return d.layout.desc }

// CheckPartitionTable checks whether a whole-disk image has a usable partition
// table. It returns nil for non-disk images, disks without separate partition
// layers, and disks with a usable MBR or GPT.
func (d *Disk) CheckPartitionTable() error {
	return checkPartitionTable(d, d.layout)
}

// Partitions returns the partition descriptors in this disk image, ordered by
// partition number (nil for a single-partition image).
func (d *Disk) Partitions() []DiskDescriptor {
	if d.layout.desc.Kind != "disk" {
		return nil
	}
	var parts []DiskDescriptor
	for _, l := range d.layout.layers {
		if l.desc.Kind == "partition" && l.desc.Partition > 0 {
			parts = append(parts, l.desc)
		}
	}
	slices.SortFunc(parts, func(a, b DiskDescriptor) int {
		return cmp.Compare(a.Partition, b.Partition)
	})
	return parts
}

type sliceWriterAt struct {
	dst  []byte
	base int64
}

func (s *sliceWriterAt) WriteAt(p []byte, off int64) (int, error) {
	lo := max(off, s.base)
	hi := min(off+int64(len(p)), s.base+int64(len(s.dst)))
	if lo < hi {
		copy(s.dst[lo-s.base:hi-s.base], p[lo-off:hi-off])
	}
	return len(p), nil
}

// readLayers overlays the archive data for [off, off+len(dst)) onto dst.
func (d *Disk) readLayers(dst []byte, off int64) error {
	for _, l := range d.layout.layers {
		lo := max(off, l.offset)
		hi := min(off+int64(len(dst)), l.offset+l.size)
		if lo >= hi {
			continue
		}
		if err := l.src.readInto(dst[lo-off:hi-off], lo-l.offset); err != nil {
			return err
		}
	}
	return nil
}

// ReadAt reads len(p) bytes from the virtual disk starting at off.
// It is safe for concurrent use by multiple goroutines.
func (d *Disk) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("tib: negative read offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off >= d.layout.size {
		return 0, io.EOF
	}
	n := len(p)
	var eofErr error
	if int64(n) > d.layout.size-off {
		n = int(d.layout.size - off)
		eofErr = io.EOF
	}

	dstBuf := p[:n]
	clear(dstBuf)
	if err := d.readLayers(dstBuf, off); err != nil {
		return 0, err
	}
	for _, m := range d.fatMirrors {
		lo := max(off, m.dst)
		hi := min(off+int64(n), m.dst+m.size)
		if lo >= hi {
			continue
		}
		if err := d.readLayers(dstBuf[lo-off:hi-off], m.src+lo-m.dst); err != nil {
			return 0, err
		}
	}

	sw := &sliceWriterAt{dst: dstBuf, base: off}
	for _, b := range d.extBitmaps {
		if b.offset < off+int64(n) && off < b.offset+b.blockSize {
			_, _ = sw.WriteAt(b.block(), b.offset)
		}
	}

	if len(d.gptPatch) > 0 {
		_, _ = sw.WriteAt(d.gptPatch, d.gptOffset)
	}
	return n, eofErr
}
