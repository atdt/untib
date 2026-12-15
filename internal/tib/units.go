package tib

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"slices"
	"sort"
	"sync"
)

const (
	unitTypeRevert     byte = 0x10
	unitTypeAux40      byte = 0x40
	unitTypeAux50      byte = 0x50
	unitTypeGrouped    byte = 0x60
	unitTypeFooter     byte = 0x70
	unitTypeMetadata   byte = 0x80
	unitTypeStandalone byte = 0x90
	unitTypeMultiFirst byte = 0xa0
	unitTypeMultiMid   byte = 0xb0
	unitTypeMultiFinal byte = 0xc0

	unitExtHeaderByte byte = 0x77
	unitEncPrefixByte byte = 0xe0

	unitCompRaw  byte = 0
	unitCompZlib byte = 8

	unitAlignPlaintext   int64 = 128
	maxUnitExtHeaderSize int64 = 4096
	maxUnitKeyInfoSize   int64 = 1 << 20
	maxUnitCacheBytes    int64 = 16 << 20 // 16 MiB
	unitCacheOverhead    int64 = 128
)

var errStreamLocked = errors.New("encrypted stream is locked")

type streamIOError struct {
	err error
}

func (e streamIOError) Error() string { return e.err.Error() }
func (e streamIOError) Unwrap() error { return e.err }

func readStreamFullAt(r io.ReaderAt, dst []byte, off int64) error {
	err := readFullAt(r, dst, off)
	if err == nil || errors.Is(err, io.ErrUnexpectedEOF) {
		return err
	}
	return streamIOError{err: err}
}

func isStreamIOError(err error) bool {
	var ioErr streamIOError
	return errors.As(err, &ioErr)
}

func isKnownUnitType(t byte) bool {
	switch t {
	case unitTypeRevert, unitTypeAux40, unitTypeAux50, unitTypeGrouped,
		unitTypeMetadata, unitTypeStandalone,
		unitTypeMultiFirst, unitTypeMultiMid, unitTypeMultiFinal:
		return true
	default:
		return false
	}
}

type unitHeader struct {
	offset     int64
	shortOff   int64
	nextOff    int64
	extended   bool
	unitType   byte
	comp       byte
	storedSize int64
	shortWord  uint32
}

type unitSubstream struct {
	start uint32
	end   uint32
}

type decodedUnit struct {
	unitHeader
	payload []byte

	subsOnce sync.Once
	subs     []unitSubstream
	subsErr  error
}

func (d *decodedUnit) substreams() ([]unitSubstream, error) {
	d.subsOnce.Do(func() {
		d.subs, d.subsErr = decodeSubstreams(d.payload)
	})
	return d.subs, d.subsErr
}

// metadataUnitSpan records where one valid 0x80 metadata unit came from in the
// metadata stream and where its concatenated substreams sit in metadataScan.data.
type metadataUnitSpan struct {
	unitOffset int64
	nextOffset int64
	dataStart  int
	dataEnd    int
}

type metadataScan struct {
	data  []byte
	units []metadataUnitSpan
}

// unitStream reads compression units from a container logical stream or
// metadata file, handling optional encryption prefixes and lazy decryption.
type unitStream struct {
	raw             sizedReaderAt
	r               sizedReaderAt
	encrypted       bool
	passwordOnly    bool
	method          string
	keyInfo         []byte
	cipherBlockSize int64
	firstUnitOffset int64

	cacheMu    sync.Mutex
	cache      map[int64]*decodedUnit
	cacheKeys  []int64
	cacheBytes int64
}

func openUnitStream(r sizedReaderAt) (*unitStream, error) {
	u := &unitStream{
		raw:   r,
		r:     r,
		cache: make(map[int64]*decodedUnit),
	}
	size := r.Size()
	if size == 0 {
		return u, nil
	}
	var first [1]byte
	if err := readStreamFullAt(r, first[:], 0); err != nil {
		return nil, err
	}
	if first[0] != unitEncPrefixByte {
		return u, nil
	}
	if size < 4 {
		return nil, errors.New("truncated encryption prefix")
	}
	var hdr [4]byte
	if err := readStreamFullAt(r, hdr[:], 0); err != nil {
		return nil, err
	}
	keyInfoLen := int64(hdr[1]) | int64(hdr[2])<<8 | int64(hdr[3])<<16
	if keyInfoLen == 0 {
		return nil, errors.New("empty encryption prefix")
	}
	if keyInfoLen > maxUnitKeyInfoSize {
		return nil, fmt.Errorf("encryption key info size %d exceeds limit", keyInfoLen)
	}
	if 4+keyInfoLen > size {
		return nil, errors.New("truncated encryption key info")
	}
	keyInfo := make([]byte, keyInfoLen)
	if err := readStreamFullAt(r, keyInfo, 4); err != nil {
		return nil, err
	}
	u.keyInfo = keyInfo

	if isPasswordOnly(keyInfo) {
		u.passwordOnly = true
		u.firstUnitOffset = 4 + keyInfoLen
		return u, nil
	}

	ct, _, err := parseEncBlob(keyInfo)
	if err != nil {
		return nil, err
	}
	spec := cipherSpecs[ct]
	bs := int64(spec.blockSize)
	ivOff := ((4 + keyInfoLen + bs - 1) / bs) * bs
	firstUnit := ivOff + bs
	if firstUnit > size {
		return nil, errors.New("encrypted stream is truncated before IV")
	}
	u.encrypted = true
	u.method = encryptionName(keyInfo)
	u.cipherBlockSize = bs
	u.firstUnitOffset = firstUnit
	u.r = nil
	return u, nil
}

func (u *unitStream) unlock(password string) error {
	if !u.encrypted || u.r != nil {
		return nil
	}
	dk, err := unwrapKey(u.keyInfo, password)
	if err != nil {
		return err
	}
	dr, err := newDecryptReader(u.raw, dk)
	if err != nil {
		return err
	}
	u.r = dr
	return nil
}

func (u *unitStream) unlocked() bool {
	return u.r != nil
}

func (u *unitStream) scanAlign() int64 {
	if u.encrypted {
		return u.cipherBlockSize
	}
	return unitAlignPlaintext
}

type unitHeaderStatus uint8

const (
	unitHdrValid     unitHeaderStatus = iota
	unitHdrTruncated                  // valid or recognizable header whose extent overruns EOF
	unitHdrDamaged                    // malformed header, bad CRC, or disallowed type/compression
	unitHdrIOErr                      // underlying stream read failure
)

func (u *unitStream) decodeUnitHeaderRaw(off int64, checkType func(unitType byte, extended bool) error) (unitHeaderStatus, unitHeader, error) {
	size := u.r.Size()
	if off+4 > size {
		return unitHdrTruncated, unitHeader{}, fmt.Errorf("unit at 0x%x is out of bounds (stream size 0x%x)", off, size)
	}
	var wordBuf [4]byte
	if err := readStreamFullAt(u.r, wordBuf[:], off); err != nil {
		return unitHdrIOErr, unitHeader{}, fmt.Errorf("unit header at 0x%x: %w", off, err)
	}
	firstWord := binary.LittleEndian.Uint32(wordBuf[:])

	var q int64
	var shortWord uint32
	var extended bool
	if byte(firstWord) == unitExtHeaderByte {
		extLen := int64(firstWord >> 8)
		if extLen < 12 || extLen > maxUnitExtHeaderSize {
			return unitHdrDamaged, unitHeader{}, fmt.Errorf("invalid extended unit header length %d at 0x%x", extLen, off)
		}
		if off+extLen > size {
			return unitHdrTruncated, unitHeader{}, fmt.Errorf("invalid extended unit header length %d at 0x%x", extLen, off)
		}
		extBuf := make([]byte, extLen)
		if err := readStreamFullAt(u.r, extBuf, off); err != nil {
			return unitHdrIOErr, unitHeader{}, fmt.Errorf("extended unit header at 0x%x: %w", off, err)
		}
		wantCRC := binary.LittleEndian.Uint32(extBuf[4:8])
		checkBuf := bytes.Clone(extBuf)
		clear(checkBuf[4:8])
		if crc32.ChecksumIEEE(checkBuf) != wantCRC {
			return unitHdrDamaged, unitHeader{}, fmt.Errorf("extended unit header CRC-32 mismatch at 0x%x", off)
		}
		shortOff := (extLen &^ 3) - 4
		q = off + shortOff
		shortWord = binary.LittleEndian.Uint32(extBuf[shortOff : shortOff+4])
		extended = true
	} else {
		q = off
		shortWord = firstWord
	}

	unitType := byte(shortWord & 0xf0)
	comp := byte(shortWord & 0x0f)
	storedSize := int64(shortWord >> 8)
	if err := checkType(unitType, extended); err != nil {
		return unitHdrDamaged, unitHeader{}, err
	}
	if comp != unitCompRaw && comp != unitCompZlib {
		return unitHdrDamaged, unitHeader{}, fmt.Errorf("unsupported unit compression %d at 0x%x", comp, off)
	}
	if storedSize < 4 {
		return unitHdrDamaged, unitHeader{}, fmt.Errorf("invalid unit stored size %d at 0x%x", storedSize, off)
	}
	nextOff, ok := checkedAddInt64(uint64(q), uint64(storedSize)+4)
	if !ok || nextOff > size {
		return unitHdrTruncated, unitHeader{}, fmt.Errorf("unit at 0x%x (size 0x%x) overruns stream (0x%x)", off, storedSize, size)
	}

	return unitHdrValid, unitHeader{
		offset:     off,
		shortOff:   q,
		nextOff:    nextOff,
		extended:   extended,
		unitType:   unitType,
		comp:       comp,
		storedSize: storedSize,
		shortWord:  shortWord,
	}, nil
}

func (u *unitStream) readUnitHeaderAt(off int64) (unitHeader, error) {
	if u.r == nil {
		return unitHeader{}, errStreamLocked
	}
	if off < u.firstUnitOffset {
		return unitHeader{}, fmt.Errorf("unit at 0x%x is out of bounds (stream size 0x%x)", off, u.r.Size())
	}
	status, hdr, err := u.decodeUnitHeaderRaw(off, func(unitType byte, _ bool) error {
		if !isKnownUnitType(unitType) {
			return fmt.Errorf("unknown unit type 0x%02x at 0x%x", unitType, off)
		}
		return nil
	})
	if status != unitHdrValid {
		return unitHeader{}, err
	}
	return hdr, nil
}

func (u *unitStream) readUnitBody(hdr unitHeader) (*decodedUnit, error) {
	var footerBuf [4]byte
	if err := readStreamFullAt(u.r, footerBuf[:], hdr.shortOff+hdr.storedSize); err != nil {
		return nil, fmt.Errorf("unit footer at 0x%x: %w", hdr.offset, err)
	}
	footerWord := binary.LittleEndian.Uint32(footerBuf[:])
	footerType := byte(footerWord & 0xf0)
	footerComp := byte(footerWord & 0x0f)
	footerSize := int64(footerWord >> 8)
	if footerType != unitTypeFooter || footerComp != hdr.comp || footerSize != hdr.storedSize {
		return nil, fmt.Errorf("unit footer mismatch at 0x%x (got type 0x%02x comp %d size 0x%x, want 0x%02x/%d/0x%x)",
			hdr.offset, footerType, footerComp, footerSize, unitTypeFooter, hdr.comp, hdr.storedSize)
	}

	bodyLen := hdr.storedSize - 4
	body := make([]byte, bodyLen)
	if err := readStreamFullAt(u.r, body, hdr.shortOff+4); err != nil {
		return nil, fmt.Errorf("unit body at 0x%x: %w", hdr.offset, err)
	}

	var unpacked []byte
	var err error
	if hdr.comp == unitCompRaw {
		unpacked = body
	} else {
		unpacked, err = inflateZlib(body, defaultMaxRecordSize)
		if err != nil {
			return nil, fmt.Errorf("unit at 0x%x: %w", hdr.offset, err)
		}
	}

	if len(unpacked) == 0 && (hdr.unitType == unitTypeAux40 || hdr.unitType == unitTypeRevert) {
		return &decodedUnit{unitHeader: hdr}, nil
	}
	if len(unpacked) < 4 {
		return nil, fmt.Errorf("unit at 0x%x unpacked to %d bytes without length prefix", hdr.offset, len(unpacked))
	}
	uLen := binary.LittleEndian.Uint32(unpacked[:4])
	if uint64(4)+uint64(uLen) > uint64(len(unpacked)) {
		return nil, fmt.Errorf("unit at 0x%x declares unpacked length %d, only %d bytes available", hdr.offset, uLen, len(unpacked)-4)
	}
	payload := unpacked[4 : 4+uLen]
	if cap(payload) > len(payload)+4096 {
		payload = bytes.Clone(payload)
	}
	return &decodedUnit{
		unitHeader: hdr,
		payload:    payload,
	}, nil
}

func (u *unitStream) readUnitUncached(off int64) (*decodedUnit, error) {
	hdr, err := u.readUnitHeaderAt(off)
	if err != nil {
		return nil, err
	}
	return u.readUnitBody(hdr)
}

func unitCacheSize(unit *decodedUnit) int64 {
	return int64(cap(unit.payload)) + unitCacheOverhead
}

func (u *unitStream) readUnit(off int64) (*decodedUnit, error) {
	if u.r == nil {
		return nil, errStreamLocked
	}
	u.cacheMu.Lock()
	if cached, ok := u.cache[off]; ok {
		u.cacheMu.Unlock()
		return cached, nil
	}
	u.cacheMu.Unlock()

	unit, err := u.readUnitUncached(off)
	if err != nil {
		return nil, err
	}

	u.cacheUnit(off, unit)
	return unit, nil
}

func (u *unitStream) cacheUnit(off int64, unit *decodedUnit) {
	entryBytes := unitCacheSize(unit)
	if entryBytes > maxUnitCacheBytes {
		return
	}
	u.cacheMu.Lock()
	defer u.cacheMu.Unlock()
	if _, exists := u.cache[off]; exists {
		return
	}
	for len(u.cacheKeys) > 0 && u.cacheBytes+entryBytes > maxUnitCacheBytes {
		evict := u.cacheKeys[0]
		u.cacheKeys = u.cacheKeys[1:]
		old, ok := u.cache[evict]
		if !ok {
			continue
		}
		u.cacheBytes -= unitCacheSize(old)
		delete(u.cache, evict)
	}
	u.cache[off] = unit
	u.cacheKeys = append(u.cacheKeys, off)
	u.cacheBytes += entryBytes
}

// decodeSubstreams splits an unpacked unit payload into its framed substreams.
func decodeSubstreams(payload []byte) ([]unitSubstream, error) {
	var out []unitSubstream
	pos := 0
	for pos < len(payload) {
		if pos+4 > len(payload) {
			return nil, fmt.Errorf("truncated substream header at offset %d", pos)
		}
		w := binary.LittleEndian.Uint32(payload[pos : pos+4])
		subLen := int(w >> 8)
		start := pos + 4
		end := start + subLen
		if end > len(payload) {
			return nil, fmt.Errorf("substream length %d at offset %d overruns %d-byte unit", subLen, pos, len(payload))
		}
		out = append(out, unitSubstream{
			start: uint32(start),
			end:   uint32(end),
		})
		pos = end
	}
	return slices.Clip(out), nil
}

func appendSubstreams(dst, payload []byte) ([]byte, error) {
	subs, err := decodeSubstreams(payload)
	if err != nil {
		return nil, err
	}
	for _, s := range subs {
		dst = append(dst, payload[s.start:s.end]...)
	}
	return dst, nil
}

// readSubstreamAt reads the substream whose payload starts at payloadOff within
// the unpacked unit at unitOff, verifying that payloadOff is an actual
// substream boundary and following continuation units (0xa0 -> 0xb0 -> 0xc0).
func (u *unitStream) readSubstreamAt(unitOff int64, payloadOff uint32) ([]byte, error) {
	return u.readSubstreamTracked(unitOff, payloadOff, nil)
}

func (u *unitStream) readSubstreamTracked(unitOff int64, payloadOff uint32, unitSeen map[uint64]struct{}) ([]byte, error) {
	if u.r == nil {
		return nil, errStreamLocked
	}
	if payloadOff < 4 {
		return nil, fmt.Errorf("substream payload offset %d precedes length word", payloadOff)
	}
	unit, err := u.readUnit(unitOff)
	if err != nil {
		return nil, err
	}
	if unitSeen != nil {
		unitSeen[uint64(unit.offset)] = struct{}{}
	}
	subs, err := unit.substreams()
	if err != nil {
		return nil, fmt.Errorf("unit at 0x%x: %w", unitOff, err)
	}
	idx, ok := slices.BinarySearchFunc(subs, payloadOff, func(s unitSubstream, t uint32) int {
		return cmp.Compare(s.start, t)
	})
	if !ok {
		return nil, fmt.Errorf("offset %d is not a substream start in %d-byte unit at 0x%x", payloadOff, len(unit.payload), unitOff)
	}
	firstChunk := unit.payload[subs[idx].start:subs[idx].end]
	if (unit.unitType != unitTypeMultiFirst && unit.unitType != unitTypeMultiMid) || idx != len(subs)-1 {
		return firstChunk, nil
	}

	out := bytes.Clone(firstChunk)
	for unit.unitType == unitTypeMultiFirst || unit.unitType == unitTypeMultiMid {
		curOff := unit.nextOff
		unit, err = u.readUnit(curOff)
		if err != nil {
			return nil, err
		}
		if unitSeen != nil {
			unitSeen[uint64(unit.offset)] = struct{}{}
		}
		if unit.unitType != unitTypeMultiMid && unit.unitType != unitTypeMultiFinal {
			return nil, fmt.Errorf("expected continuation unit (0xb0/0xc0) at 0x%x, got 0x%02x", curOff, unit.unitType)
		}
		subs, err = unit.substreams()
		if err != nil {
			return nil, fmt.Errorf("unit at 0x%x: %w", curOff, err)
		}
		if len(subs) == 0 {
			return nil, fmt.Errorf("empty continuation substream at 0x%x", curOff)
		}
		chunk := unit.payload[subs[0].start:subs[0].end]
		if int64(len(out))+int64(len(chunk)) > defaultMaxRecordSize {
			return nil, fmt.Errorf("multi-unit substream at 0x%x exceeds %d-byte limit", unitOff, defaultMaxRecordSize)
		}
		out = append(out, chunk...)
		if len(subs) > 1 {
			break
		}
	}
	return out, nil
}

// copyDataPart writes length bytes of a nonresident attribute part to w,
// following multi-unit continuations (0xa0 -> 0xb0 -> 0xc0) as needed.
func (u *unitStream) copyDataPart(w io.Writer, unitOff int64, inUnitOff, length uint32) error {
	return u.copyDataPartTracked(w, unitOff, inUnitOff, length, nil)
}

// copyDataPartTracked behaves like copyDataPart and records every traversed
// unit's stream offset in unitSeen when non-nil.
func (u *unitStream) copyDataPartTracked(w io.Writer, unitOff int64, inUnitOff, length uint32, unitSeen map[uint64]struct{}) error {
	if u.r == nil {
		return errStreamLocked
	}
	if length == 0 {
		return nil
	}
	if unitOff < u.firstUnitOffset {
		return fmt.Errorf("unit offset 0x%x precedes stream start 0x%x", unitOff, u.firstUnitOffset)
	}

	remaining := int(length)
	curOff := unitOff
	var unit *decodedUnit

	for first := true; remaining > 0; first = false {
		if !first {
			if unit.unitType != unitTypeMultiFirst && unit.unitType != unitTypeMultiMid {
				return fmt.Errorf("part needs %d more bytes after non-continuable unit type 0x%02x at 0x%x", remaining, unit.unitType, unit.offset)
			}
			curOff = unit.nextOff
		}

		var err error
		unit, err = u.readUnit(curOff)
		if err != nil {
			return err
		}
		if unitSeen != nil {
			unitSeen[uint64(unit.offset)] = struct{}{}
		}
		if !first && unit.unitType != unitTypeMultiMid && unit.unitType != unitTypeMultiFinal {
			return fmt.Errorf("expected continuation unit (0xb0/0xc0) at 0x%x, got 0x%02x", curOff, unit.unitType)
		}

		subs, err := unit.substreams()
		if err != nil {
			return fmt.Errorf("unit at 0x%x: %w", curOff, err)
		}

		var subIdx, target int
		if first {
			target = int(inUnitOff)
			subIdx = sort.Search(len(subs), func(i int) bool {
				return subs[i].start > inUnitOff
			}) - 1
			if subIdx < 0 || inUnitOff >= subs[subIdx].end {
				return fmt.Errorf("unit at 0x%x: offset %d does not fall inside any substream of %d-byte unit", curOff, inUnitOff, len(unit.payload))
			}
		} else {
			// Only the first substream of a continuation unit continues the prior
			// attribute; any subsequent substream belongs to a different attribute.
			if len(subs) == 0 || subs[0].end == subs[0].start {
				return fmt.Errorf("empty continuation substream at 0x%x", curOff)
			}
			subIdx = 0
			target = int(subs[0].start)
		}

		take := min(remaining, int(subs[subIdx].end)-target)
		if _, err := w.Write(unit.payload[target : target+take]); err != nil {
			return err
		}
		remaining -= take

		if remaining > 0 {
			if subIdx != len(subs)-1 {
				return fmt.Errorf("part at 0x%x+%d crosses substream boundary within unit at 0x%x", unitOff, inUnitOff, curOff)
			}
			if !first && unit.unitType == unitTypeMultiFinal {
				return fmt.Errorf("part needs %d more bytes after final continuation unit at 0x%x", remaining, curOff)
			}
		}
	}
	return nil
}

func nextAligned(pos, align int64) int64 {
	return ((pos / align) + 1) * align
}

func isZeroRange(r io.ReaderAt, start, end int64) (bool, error) {
	if end <= start {
		return true, nil
	}
	buf := make([]byte, end-start)
	if err := readStreamFullAt(r, buf, start); err != nil {
		return false, err
	}
	for _, b := range buf {
		if b != 0 {
			return false, nil
		}
	}
	return true, nil
}

type metadataHeaderKind uint8

const (
	metaHeaderValid     metadataHeaderKind = iota
	metaHeaderTruncated                    // valid/recognizable header whose extent overruns EOF
	metaHeaderDamaged                      // non-zero corrupt header without a known extent
)

func (u *unitStream) probeMetadataHeaderAt(off int64, sawExtended bool) (metadataHeaderKind, unitHeader, error) {
	status, hdr, err := u.decodeUnitHeaderRaw(off, func(unitType byte, extended bool) error {
		// Empty 0x40 alignment-padding units use short headers even in streams
		// whose 0x10/0x80 metadata units use 0x77 extended headers.
		if sawExtended && !extended && unitType != unitTypeAux40 {
			return errors.New("short header in extended metadata stream")
		}
		if unitType != unitTypeMetadata && unitType != unitTypeRevert && unitType != unitTypeAux40 {
			return errors.New("unexpected metadata unit type")
		}
		return nil
	})
	switch status {
	case unitHdrIOErr:
		return metaHeaderDamaged, unitHeader{}, err
	case unitHdrTruncated:
		return metaHeaderTruncated, unitHeader{}, nil
	case unitHdrDamaged:
		return metaHeaderDamaged, unitHeader{}, nil
	default:
		return metaHeaderValid, hdr, nil
	}
}

// isInterveningIV reports whether [pos, pos+align) is a one-block CBC IV
// immediately preceding a valid metadata or alignment-padding unit.
func (u *unitStream) isInterveningIV(pos, align int64, sawExtended bool) (bool, error) {
	if !u.encrypted || pos+align+4 > u.r.Size() {
		return false, nil
	}
	nextKind, nextHdr, err := u.probeMetadataHeaderAt(pos+align, sawExtended)
	if isStreamIOError(err) {
		return false, err
	}
	if nextKind != metaHeaderValid {
		return false, nil
	}
	if nextHdr.extended {
		return true, nil
	}
	_, err = u.readUnitBody(nextHdr)
	if isStreamIOError(err) {
		return false, err
	}
	return err == nil, nil
}

// scanMetadataStream scans a metadata stream from its first unit offset to EOF,
// concatenating the substream payloads of valid 0x80 units, preserving each
// unit's stream offsets, and enforcing 0x10 revert-marker recovery after any
// corrupt or truncated unit.
func (u *unitStream) scanMetadataStream() (metadataScan, error) {
	if u.r == nil {
		return metadataScan{}, errStreamLocked
	}
	size := u.r.Size()
	align := u.scanAlign()
	pos := u.firstUnitOffset

	var scan metadataScan
	needRevert := false
	sawExtended := false

	for pos < size {
		if pos+4 > size {
			zero, err := isZeroRange(u.r, pos, size)
			if isStreamIOError(err) {
				return metadataScan{}, err
			}
			if !zero {
				needRevert = true
			}
			break
		}

		kind, hdr, err := u.probeMetadataHeaderAt(pos, sawExtended)
		if isStreamIOError(err) {
			return metadataScan{}, err
		}
		if kind == metaHeaderTruncated {
			needRevert = true
			break
		}
		if kind == metaHeaderDamaged {
			gapEnd := min(nextAligned(pos, align), size)
			zero, zerr := isZeroRange(u.r, pos, gapEnd)
			if isStreamIOError(zerr) {
				return metadataScan{}, zerr
			}
			if zero {
				pos = gapEnd
				continue
			}
			if isIV, ivErr := u.isInterveningIV(pos, align, sawExtended); ivErr != nil {
				return metadataScan{}, ivErr
			} else if isIV {
				pos += align
				continue
			}
			needRevert = true
			pos = gapEnd
			continue
		}

		if hdr.extended {
			sawExtended = true
		}

		// Known metadata unit extent: I/O errors propagate immediately;
		// validation failures require a subsequent 0x10 revert marker.
		unit, err := u.readUnitBody(hdr)
		if err != nil {
			if isStreamIOError(err) {
				return metadataScan{}, err
			}
			needRevert = true
			pos = hdr.nextOff
			continue
		}

		if hdr.unitType == unitTypeAux40 {
			pos = hdr.nextOff
			continue
		}

		if hdr.unitType == unitTypeRevert {
			if needRevert {
				needRevert = false
			} else if len(scan.units) > 0 {
				last := scan.units[len(scan.units)-1]
				scan.data = scan.data[:last.dataStart]
				scan.units = scan.units[:len(scan.units)-1]
			}
			pos = hdr.nextOff
			continue
		}

		if needRevert {
			return metadataScan{}, fmt.Errorf("metadata unit at 0x%x follows corrupt unit without revert marker", pos)
		}
		startLen := len(scan.data)
		nextOut, err := appendSubstreams(scan.data, unit.payload)
		if err != nil {
			needRevert = true
			pos = hdr.nextOff
			continue
		}
		scan.data = nextOut
		scan.units = append(scan.units, metadataUnitSpan{
			unitOffset: hdr.offset,
			nextOffset: hdr.nextOff,
			dataStart:  startLen,
			dataEnd:    len(scan.data),
		})
		pos = hdr.nextOff
	}

	if needRevert {
		return metadataScan{}, errors.New("corrupt or truncated metadata unit without trailing revert marker")
	}
	return scan, nil
}
