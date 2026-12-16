package tib

import (
	"bufio"
	"compress/flate"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/adler32"
	"hash/crc32"
	"io"
	"math"
	"os"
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
	seqContentStream          = 1
	seqReadBufSize            = 256 * 1024
)

type truncatedError struct {
	msg       string
	endVolume int
}

func (e *truncatedError) Error() string { return e.msg }

type volume4468 struct {
	path     string
	sequence uint32
	size     int64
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
	_, err = readSeqField(chain, seqDefaultMaxOutput, nil, false)
	return err == nil
}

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

type errCaptureReader struct {
	r   io.Reader
	err error
}

func (e *errCaptureReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && e.err == nil {
		e.err = err
	}
	return n, err
}

func isSeqZlibTag(tag byte) bool {
	return tag == seqTagBlockMap || tag == seqTagBlob || tag == seqTagBlobEnd
}

// readSeqField decodes one field from chain, passing a bounded reader of
// its decompressed payload to consume (when non-nil), draining any unread
// bytes, and optionally verifying the trailing 4-byte checksum.
func readSeqField(chain *seqChain, limit int64, consume func(io.Reader) error, verify bool) (byte, error) {
	start := chain.offset()
	tag, err := chain.br.ReadByte()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, &truncatedError{
				msg:       fmt.Sprintf("field tag at 0x%x: end of archive", start),
				endVolume: chain.volumeAt(start),
			}
		}
		return 0, err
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
			return 0, wrapStreamErr(err)
		}
	} else {
		rc = flate.NewReader(chain.br)
	}

	var adler, crc hash.Hash32
	capture := &errCaptureReader{r: rc}
	var src io.Reader = capture
	if !wrapped && verify {
		adler = adler32.New()
		crc = crc32.NewIEEE()
		src = io.TeeReader(capture, io.MultiWriter(adler, crc))
	}

	lr := &io.LimitedReader{R: src, N: limit + 1}
	var consumeErr error
	if consume != nil {
		consumeErr = consume(lr)
	}
	var drainErr error
	if capture.err == nil && lr.N > 0 {
		_, drainErr = io.Copy(io.Discard, lr)
	}
	closeErr := rc.Close()

	if capture.err != nil {
		return 0, wrapStreamErr(capture.err)
	}
	if lr.N == 0 {
		return 0, fmt.Errorf("field at 0x%x exceeds output limit %d", start, limit)
	}
	if drainErr != nil {
		return 0, wrapStreamErr(drainErr)
	}
	if closeErr != nil {
		return 0, wrapStreamErr(closeErr)
	}

	if !wrapped {
		var csum [4]byte
		if _, err := io.ReadFull(chain.br, csum[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, &truncatedError{
					msg:       fmt.Sprintf("unexpected end of archive at 0x%x", chain.offset()),
					endVolume: chain.volumeAt(chain.offset()),
				}
			}
			return 0, err
		}
		if verify {
			stored := binary.LittleEndian.Uint32(csum[:])
			gotCRC := crc.Sum32()
			gotAdler := adler.Sum32()
			if stored != gotCRC && stored != gotAdler {
				return 0, fmt.Errorf(
					"field at 0x%x has invalid checksum: stored=%08x crc32=%08x adler32=%08x",
					start, stored, gotCRC, gotAdler,
				)
			}
		}
	}
	if consumeErr != nil {
		return 0, consumeErr
	}
	return tag, nil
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

func readSeqPathRecord(r io.Reader) (seqPathRecord, error) {
	raw, err := readAllLimited(r, seqMaxFieldPrefix)
	if err != nil {
		return seqPathRecord{}, err
	}
	return decodeSeqPath(raw)
}

// copySeqFileContent walks WIN32_STREAM_ID headers in a 0x02 payload and
// copies the default unnamed content stream (type 1) to dst.
func copySeqFileContent(r io.Reader, dst io.Writer) error {
	var hdrBuf [win32StreamHeaderSize]byte
	for {
		_, err := io.ReadFull(r, hdrBuf[:])
		if errors.Is(err, io.EOF) {
			return errors.New("file payload has no default content stream")
		}
		if err != nil {
			return err
		}
		hdr, _ := decodeWin32StreamHeader(hdrBuf[:])
		if hdr.nameSize > seqFileEnvelopeMax || (hdr.size > seqFileEnvelopeMax && hdr.id != seqContentStream) {
			return fmt.Errorf("auxiliary stream type %d length %d exceeds limit", hdr.id, hdr.size)
		}
		if hdr.nameSize > 0 {
			if _, err := io.CopyN(io.Discard, r, int64(hdr.nameSize)); err != nil {
				return err
			}
		}
		if hdr.id == seqContentStream && hdr.nameSize == 0 {
			if hdr.size > math.MaxInt64 {
				return fmt.Errorf("file content length %d overflows int64", hdr.size)
			}
			n, err := io.CopyN(dst, r, int64(hdr.size))
			if errors.Is(err, io.EOF) {
				return fmt.Errorf("file content length mismatch: wrote %d, expected %d", n, hdr.size)
			}
			return err
		}
		if hdr.size > 0 {
			if _, err := io.CopyN(io.Discard, r, int64(hdr.size)); err != nil {
				return err
			}
		}
	}
}
