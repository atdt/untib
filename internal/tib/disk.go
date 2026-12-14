package tib

import (
	"errors"
	"io"
	"slices"
)

type blockRun struct {
	start uint64
	data  []byte
}

// Disk provides concurrent random-access reads over a disk or partition image.
// It borrows the underlying Archive's volume segments and remains valid until
// the Archive is closed.
type Disk struct {
	r         io.ReaderAt
	layout    diskLayout
	indexed   [][]blockRun // pre-decoded runs for indexed layers, parallel to layout.layers
	gptOffset int64
	gptPatch  []byte
}

func openDisk(
	r io.ReaderAt,
	sectorSlices []sectorSlice,
	opts DiskOptions,
) (*Disk, error) {
	layout, err := planDisk(r, sectorSlices, diskPlanOpts{
		slice:     opts.Slice,
		partition: opts.Partition,
	})
	if err != nil {
		return nil, err
	}

	indexed := make([][]blockRun, len(layout.layers))
	for i, l := range layout.layers {
		if !l.m.Indexed {
			continue
		}
		var runs []blockRun
		for _, c := range l.m.Chunks {
			_, err := decodeChunk(r, c, l.m, func(absBlock uint64, data []byte) error {
				runs = append(runs, blockRun{start: absBlock, data: data})
				return nil
			})
			if err != nil {
				return nil, err
			}
		}
		indexed[i] = runs
	}

	d := &Disk{
		r:       r,
		layout:  layout,
		indexed: indexed,
	}
	if layout.wantGPT {
		off, patch, err := backupGPT(d, layout.sectorSize, layout.size, opts.Warn)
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
	sw := &sliceWriterAt{dst: dstBuf, base: off}
	reqLo, reqHi := off, off+int64(n)

	for i, l := range d.layout.layers {
		layLo := max(reqLo, l.offset) - l.offset
		layHi := min(reqHi, l.offset+l.size) - l.offset
		if layLo >= layHi {
			continue
		}
		target := chunkWriteTarget{w: sw, outOffset: l.offset, size: l.size}
		bs := int64(l.m.BlockSize)
		if l.m.Indexed {
			for _, run := range d.indexed[i] {
				blkPos, ok := checkedMulInt64(run.start, uint64(bs))
				if !ok {
					continue
				}
				runPos := blkPos - l.m.ByteOffset
				if runPos >= layHi || runPos <= layLo-int64(len(run.data)) {
					continue
				}
				if err := writeBlockRun(target, l.m, run.start, run.data); err != nil {
					return 0, err
				}
			}
			continue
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
		for _, c := range chunks[first:] {
			if c.Block >= hiBlock {
				break
			}
			_, err := decodeChunk(d.r, c, l.m, func(absBlock uint64, data []byte) error {
				return writeBlockRun(target, l.m, absBlock, data)
			})
			if err != nil {
				return 0, err
			}
		}
	}

	if len(d.gptPatch) > 0 {
		_, _ = sw.WriteAt(d.gptPatch, d.gptOffset)
	}
	return n, eofErr
}
