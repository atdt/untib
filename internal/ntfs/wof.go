package ntfs

import (
	"errors"
	"fmt"
	"io"
)

const wofStreamName = "WofCompressedData"

// wofFile reads a file compressed by the Windows Overlay Filter, as CompactOS
// does. Its unnamed stream is a hole of the file's size, and a named stream
// holds the contents: a table of where each chunk but the first starts,
// relative to the end of the table, then the chunks.
type wofFile struct {
	size      int64
	chunkSize int64
	chunks    int64
	entrySize int64 // of the table
	data      *stream
	decode    func(dst, src []byte) error
	cache     unitCache
}

// openWOF opens the file with the given record and size. point is the value
// of its reparse point.
func (v *FS) openWOF(rec record, point []byte, size int64) (*wofFile, error) {
	const (
		version      = 1
		providerWIM  = 1 // WOF_PROVIDER_WIM
		providerFile = 2 // WOF_PROVIDER_FILE
	)
	if len(point) < 16 {
		return nil, errors.New("reparse point is truncated")
	}
	if le.Uint32(point[8:]) == version && le.Uint32(point[12:]) == providerWIM {
		return nil, fmt.Errorf("WIMBoot file: %w", errors.ErrUnsupported)
	}
	if len(point) < 24 {
		return nil, errors.New("reparse point is truncated")
	}
	if le.Uint32(point[8:]) != version || le.Uint32(point[12:]) != providerFile || le.Uint32(point[16:]) != version {
		return nil, fmt.Errorf("unknown overlay filter provider or version: %w", errors.ErrUnsupported)
	}
	f := &wofFile{size: size, entrySize: 4}
	switch method := le.Uint32(point[20:]); method {
	case 0:
		f.chunkSize, f.decode = 4<<10, new(xpressDecoder).decode
	case 1:
		f.chunkSize, f.decode = lzxWindow, new(lzxDecoder).decode
	case 2:
		f.chunkSize, f.decode = 8<<10, new(xpressDecoder).decode
	case 3:
		f.chunkSize, f.decode = 16<<10, new(xpressDecoder).decode
	default:
		return nil, fmt.Errorf("compression method %d: %w", method, errors.ErrUnsupported)
	}
	if size >= 1<<32 {
		f.entrySize = 8
	}
	f.chunks = (size + f.chunkSize - 1) / f.chunkSize

	var err error
	if f.data, err = v.openStream(matching(rec.attrs, attrData, wofStreamName)); err != nil {
		return nil, fmt.Errorf("compressed contents: %w", err)
	}
	if f.tableSize() > f.data.size {
		return nil, errors.New("compressed contents are truncated")
	}
	return f, nil
}

func (f *wofFile) tableSize() int64 { return max(0, f.chunks-1) * f.entrySize }

func (f *wofFile) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("ntfs: negative read offset")
	}
	if off >= f.size {
		return 0, io.EOF
	}
	var eof error
	if int64(len(p)) > f.size-off {
		p, eof = p[:f.size-off], io.EOF
	}
	if err := f.cache.read(p, off, f.chunkSize, f.readChunk); err != nil {
		return 0, err
	}
	return len(p), eof
}

func (f *wofFile) readChunk(dst []byte, i int64) error {
	dst = dst[:min(f.chunkSize, f.size-i*f.chunkSize)]
	start, err := f.chunkStart(i)
	if err != nil {
		return err
	}
	end, err := f.chunkStart(i + 1)
	if err != nil {
		return err
	}
	if start < f.tableSize() || end < start || end > f.data.size || end-start > int64(len(dst)) {
		return fmt.Errorf("chunk %d has invalid bounds", i)
	}
	// A chunk as long as its contents is not compressed.
	if end-start == int64(len(dst)) {
		return readFull(f.data, dst, start)
	}
	src := make([]byte, end-start)
	if err := readFull(f.data, src, start); err != nil {
		return err
	}
	if err := f.decode(dst, src); err != nil {
		return fmt.Errorf("chunk %d: %w", i, err)
	}
	return nil
}

// chunkStart returns the offset of chunk i in the compressed stream, or the
// end of the stream if i is the number of chunks.
func (f *wofFile) chunkStart(i int64) (int64, error) {
	switch i {
	case 0:
		return f.tableSize(), nil
	case f.chunks:
		return f.data.size, nil
	}
	var b [8]byte
	if err := readFull(f.data, b[:f.entrySize], (i-1)*f.entrySize); err != nil {
		return 0, err
	}
	start := le.Uint64(b[:])
	if start > uint64(f.data.size) {
		return 0, fmt.Errorf("chunk %d has invalid bounds", i)
	}
	return f.tableSize() + int64(start), nil
}
