package tib

import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"os"
	"sort"
	"sync"
)

const defaultMaxRecordSize int64 = 256 << 20 // 256 MiB

var errDecompressedLimit = errors.New("decompressed data exceeds limit")

type sizedReaderAt interface {
	io.ReaderAt
	Size() int64
}

func checkedAddInt64(a, b uint64) (int64, bool) {
	sum, carry := bits.Add64(a, b, 0)
	if carry != 0 || sum > math.MaxInt64 {
		return 0, false
	}
	return int64(sum), true
}

func checkedMulInt64(a, b uint64) (int64, bool) {
	hi, lo := bits.Mul64(a, b)
	if hi != 0 || lo > math.MaxInt64 {
		return 0, false
	}
	return int64(lo), true
}

type fileRange struct {
	base   int64
	path   string
	start  int64
	length int64
}

// fileRanges maps non-overlapping byte ranges from volume files into a single
// random-access io.ReaderAt. Ranges may have gaps between them; reading from a
// gap returns an error.
type fileRanges struct {
	list []fileRange
	size int64

	mu    sync.Mutex
	files map[string]*os.File
}

func newFileRanges() *fileRanges {
	return &fileRanges{files: make(map[string]*os.File)}
}

func (s *fileRanges) append(path string, start, length int64) {
	s.appendAt(s.size, path, start, length)
}

func (s *fileRanges) appendAt(base int64, path string, start, length int64) {
	s.list = append(s.list, fileRange{
		base:   base,
		path:   path,
		start:  start,
		length: length,
	})
	if end := base + length; end > s.size {
		s.size = end
	}
}

func (s *fileRanges) Size() int64 { return s.size }

func (s *fileRanges) openFile(path string) (*os.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f, ok := s.files[path]; ok {
		return f, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	s.files[path] = f
	return f, nil
}

func (s *fileRanges) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative read offset %d", off)
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off >= s.size {
		return 0, io.EOF
	}
	i := sort.Search(len(s.list), func(k int) bool {
		return s.list[k].base+s.list[k].length > off
	})
	var done int
	for done < len(p) && i < len(s.list) {
		r := s.list[i]
		pos := off + int64(done)
		if pos < r.base {
			return done, fmt.Errorf("offset 0x%x falls in a missing volume range", pos)
		}
		if pos >= r.base+r.length {
			i++
			continue
		}
		f, err := s.openFile(r.path)
		if err != nil {
			return done, err
		}
		rel := pos - r.base
		want := int(min(int64(len(p)-done), r.length-rel))
		n, err := f.ReadAt(p[done:done+want], r.start+rel)
		done += n
		if err != nil && !errors.Is(err, io.EOF) {
			return done, err
		}
		if n < want {
			return done, io.EOF
		}
		i++
	}
	if done < len(p) {
		return done, io.EOF
	}
	return done, nil
}

func (s *fileRanges) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for path, f := range s.files {
		if err := f.Close(); err != nil {
			errs = append(errs, err)
		}
		delete(s.files, path)
	}
	return errors.Join(errs...)
}

func readAllLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w (%d bytes)", errDecompressedLimit, limit)
	}
	return data, nil
}

// readFullAt reads exactly len(dst) bytes from r at off, returning
// io.ErrUnexpectedEOF if fewer bytes are available.
func readFullAt(r io.ReaderAt, dst []byte, off int64) error {
	n, err := r.ReadAt(dst, off)
	if n == len(dst) && (err == nil || errors.Is(err, io.EOF)) {
		return nil
	}
	if err == nil || errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func pickSlice[T any](items []T, number int) (T, error) {
	var zero T
	if len(items) == 0 {
		return zero, errors.New("the archive holds no snapshots")
	}
	if number == 0 {
		return items[len(items)-1], nil
	}
	if number < 1 || number > len(items) {
		return zero, fmt.Errorf("no snapshot %d; the archive has %d", number, len(items))
	}
	return items[number-1], nil
}

func selectSlices[T any](items []T, number int) ([]T, error) {
	if len(items) == 0 {
		return nil, errors.New("the archive holds no snapshots")
	}
	if number == 0 {
		return items, nil
	}
	s, err := pickSlice(items, number)
	if err != nil {
		return nil, err
	}
	return []T{s}, nil
}
