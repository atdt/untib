package ntfs

const (
	lzxWindow = 32 << 10

	lzxLengthHeaders  = 8
	lzxPositionSlots  = 30 // for a 32 KiB window
	lzxMainSymbols    = 256 + lzxLengthHeaders*lzxPositionSlots
	lzxLengthSymbols  = 249
	lzxPreSymbols     = 20
	lzxAlignedSymbols = 8

	lzxVerbatim     = 1
	lzxAligned      = 2
	lzxUncompressed = 3

	// x86 call targets are translated as if the file had this size.
	lzxCallFileSize = 12_000_000
)

// lzxDecoder decodes the LZX format of [MS-PATCH] with the differences it has
// in WIM archives: each chunk stands alone, a block size is one bit for 32 KiB
// or else 16 bits, and x86 call translation has no header and always applies.
type lzxDecoder struct {
	main, length, aligned, pre huffman
	mainLengths                [lzxMainSymbols]byte
	lengthLengths              [lzxLengthSymbols]byte
}

func (d *lzxDecoder) decode(dst, src []byte) error {
	clear(d.mainLengths[:])
	clear(d.lengthLengths[:])
	recent := [3]int{1, 1, 1}
	r := newBitReader(src)
	for pos := 0; pos < len(dst); {
		kind := r.read(3)
		size := lzxWindow
		if r.read(1) == 0 {
			size = r.read(16)
		}
		if size == 0 || size > len(dst)-pos {
			return errCompressed
		}
		block := dst[:pos+size]
		var err error
		switch kind {
		case lzxVerbatim, lzxAligned:
			if err = d.readCodes(r, kind == lzxAligned); err == nil {
				err = d.decodeBlock(r, block, pos, &recent, kind == lzxAligned)
			}
		case lzxUncompressed:
			err = copyLZXBlock(r, block[pos:], &recent)
		default:
			err = errCompressed
		}
		if err != nil {
			return err
		}
		if r.overrun() {
			return errCompressed
		}
		pos += size
	}
	untranslateCalls(dst)
	return nil
}

func (d *lzxDecoder) readCodes(r *bitReader, aligned bool) error {
	if aligned {
		var lengths [lzxAlignedSymbols]byte
		for i := range lengths {
			lengths[i] = byte(r.read(3))
		}
		if err := d.aligned.build(lengths[:]); err != nil {
			return err
		}
	}
	for _, lengths := range [][]byte{d.mainLengths[:256], d.mainLengths[256:], d.lengthLengths[:]} {
		if err := d.readLengths(r, lengths); err != nil {
			return err
		}
	}
	if err := d.main.build(d.mainLengths[:]); err != nil {
		return err
	}
	return d.length.build(d.lengthLengths[:])
}

// readLengths updates code lengths, which are stored as differences from those
// of the previous block.
func (d *lzxDecoder) readLengths(r *bitReader, lengths []byte) error {
	var pre [lzxPreSymbols]byte
	for i := range pre {
		pre[i] = byte(r.read(4))
	}
	if err := d.pre.build(pre[:]); err != nil {
		return err
	}
	for i := 0; i < len(lengths); {
		s, err := d.pre.decode(r)
		if err != nil {
			return err
		}
		run, value := 1, byte(0)
		switch s {
		case 17:
			run = 4 + r.read(4)
		case 18:
			run = 20 + r.read(5)
		case 19:
			run = 4 + r.read(1)
			if s, err = d.pre.decode(r); err != nil {
				return err
			}
			if s > 16 {
				return errCompressed
			}
			fallthrough
		default:
			value = byte((int(lengths[i]) - s + 17) % 17)
		}
		if run > len(lengths)-i {
			return errCompressed
		}
		for range run {
			lengths[i] = value
			i++
		}
	}
	return nil
}

func (d *lzxDecoder) decodeBlock(r *bitReader, dst []byte, pos int, recent *[3]int, aligned bool) error {
	for pos < len(dst) {
		s, err := d.main.decode(r)
		if err != nil {
			return err
		}
		if s < 256 {
			dst[pos] = byte(s)
			pos++
			continue
		}
		s -= 256
		length, slot := s%lzxLengthHeaders, s/lzxLengthHeaders
		if length == lzxLengthHeaders-1 {
			more, err := d.length.decode(r)
			if err != nil {
				return err
			}
			length += more
		}
		if slot < len(recent) {
			recent[0], recent[slot] = recent[slot], recent[0]
		} else {
			base, extra := lzxPosition(slot)
			position := base
			if aligned && extra >= 3 {
				position += r.read(extra-3) << 3
				low, err := d.aligned.decode(r)
				if err != nil {
					return err
				}
				position += low
			} else {
				position += r.read(extra)
			}
			recent[2], recent[1], recent[0] = recent[1], recent[0], position-2
		}
		if pos, err = copyMatch(dst, pos, recent[0], length+2); err != nil {
			return err
		}
	}
	return nil
}

// lzxPosition returns the first position of a slot and how many more bits
// select one within it. From slot 2 on, each power of two has two slots.
func lzxPosition(slot int) (base, extraBits int) {
	if slot < 4 {
		return slot, 0
	}
	extraBits = slot/2 - 1
	return (2 + slot%2) << extraBits, extraBits
}

// copyLZXBlock reads an uncompressed block. Its header is followed by 1 to 16
// bits of padding, up to a 16-bit boundary.
func copyLZXBlock(r *bitReader, dst []byte, recent *[3]int) error {
	src := r.src[min(len(r.src), r.consumed()/16*2+2):]
	if len(src) < 12+len(dst) {
		return errCompressed
	}
	for i := range recent {
		recent[i] = int(le.Uint32(src[4*i:]))
	}
	copy(dst, src[12:])
	r.start(len(r.src) - len(src) + 12 + (len(dst)+1)&^1)
	return nil
}

// untranslateCalls restores the relative targets of x86 call instructions,
// which are stored as absolute ones.
func untranslateCalls(b []byte) {
	for i := 0; i < len(b)-10; i++ {
		if b[i] != 0xe8 {
			continue
		}
		target := int(int32(le.Uint32(b[i+1:])))
		if target >= -i && target < lzxCallFileSize {
			if target >= 0 {
				target -= i
			} else {
				target += lzxCallFileSize
			}
			le.PutUint32(b[i+1:], uint32(target))
		}
		i += 4
	}
}
