package ntfs

// xpressDecoder decodes the LZ77+Huffman format of [MS-XCA] section 2.2, for
// outputs of at most 64 KiB.
type xpressDecoder struct{ code huffman }

func (d *xpressDecoder) decode(dst, src []byte) error {
	const symbols = 512
	if len(src) < symbols/2 {
		return errCompressed
	}
	var lengths [symbols]byte
	for i, b := range src[:symbols/2] {
		lengths[2*i], lengths[2*i+1] = b&0xf, b>>4
	}
	if err := d.code.build(lengths[:]); err != nil {
		return err
	}
	r := newBitReader(src[symbols/2:])
	for pos := 0; pos < len(dst); {
		s, err := d.code.decode(r)
		if err != nil {
			return err
		}
		if s < 256 {
			dst[pos] = byte(s)
			pos++
			continue
		}
		s -= 256
		length := s & 0xf
		if length == 15 {
			length += int(r.byte())
			if length == 15+255 {
				length = int(r.word())
			}
			if r.pos > len(r.src) {
				return errCompressed
			}
		}
		distanceBits := s >> 4
		distance := 1<<distanceBits + r.read(distanceBits)
		if pos, err = copyMatch(dst, pos, distance, length+3); err != nil {
			return err
		}
	}
	if r.overrun() {
		return errCompressed
	}
	return nil
}
