package ntfs

import "errors"

const lznt1Chunk = 4096

var errLZNT1 = errors.New("invalid LZNT1 data")

// decodeLZNT1 fills dst from the chunks in src. Each chunk covers 4096 bytes
// of dst; bytes no chunk provides are zero.
func decodeLZNT1(dst, src []byte) error {
	clear(dst)
	for len(dst) > 0 && len(src) >= 2 {
		header := le.Uint16(src)
		if header == 0 {
			return nil
		}
		n := int(header&0xfff) + 1
		if n > len(src)-2 {
			return errLZNT1
		}
		chunk := dst[:min(lznt1Chunk, len(dst))]
		if header&0x8000 == 0 {
			copy(chunk, src[2:2+n])
		} else if err := decodeLZNT1Chunk(chunk, src[2:2+n]); err != nil {
			return err
		}
		dst, src = dst[len(chunk):], src[2+n:]
	}
	return nil
}

func decodeLZNT1Chunk(dst, src []byte) error {
	pos := 0
	for len(src) > 0 {
		tokens := src[0]
		src = src[1:]
		for i := 0; i < 8 && len(src) > 0; i++ {
			if tokens>>i&1 == 0 {
				if pos == len(dst) {
					return errLZNT1
				}
				dst[pos] = src[0]
				pos++
				src = src[1:]
				continue
			}
			if len(src) < 2 || pos == 0 {
				return errLZNT1
			}
			// The further into the chunk, the more bits hold the distance
			// and the fewer the length.
			lengthBits := 12
			for p := pos - 1; p >= 0x10; p >>= 1 {
				lengthBits--
			}
			pair := int(le.Uint16(src))
			src = src[2:]
			length, distance := pair&(1<<lengthBits-1)+3, pair>>lengthBits+1
			if distance > pos || length > len(dst)-pos {
				return errLZNT1
			}
			for range length {
				dst[pos] = dst[pos-distance]
				pos++
			}
		}
	}
	return nil
}
