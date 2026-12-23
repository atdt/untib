package ntfs

import "errors"

const (
	maxCodeLen = 16
	fastBits   = 10
)

var errCompressed = errors.New("invalid compressed data")

// bitReader reads little-endian 16-bit words, most significant bit first. At
// least 16 bits are always buffered, so whole bytes between the words, which
// both formats have, start at pos. Reads past the end give zeros, and overrun
// reports them.
type bitReader struct {
	src   []byte
	pos   int
	bits  uint32
	extra int // buffered bits beyond 16
}

func newBitReader(src []byte) *bitReader {
	r := &bitReader{src: src}
	r.start(0)
	return r
}

func (r *bitReader) start(pos int) {
	r.pos = pos
	r.bits = r.word() << 16
	r.bits |= r.word()
	r.extra = 16
}

func (r *bitReader) byte() uint32 {
	r.pos++
	if r.pos > len(r.src) {
		return 0
	}
	return uint32(r.src[r.pos-1])
}

func (r *bitReader) word() uint32 {
	lo := r.byte()
	return lo | r.byte()<<8
}

// consumed returns the offset in src, in bits, of the next unread bit.
func (r *bitReader) consumed() int { return 8*r.pos - 16 - r.extra }

func (r *bitReader) overrun() bool {
	end := len(r.src)
	if r.pos > end {
		end -= (r.pos - end) % 2 // half of the last word is missing
	}
	return r.consumed() > 8*end
}

// read returns the next n bits, for n up to 16.
func (r *bitReader) read(n int) int {
	v := r.bits >> 1 >> (31 - n)
	r.bits <<= n
	if r.extra -= n; r.extra < 0 {
		r.bits |= r.word() << -r.extra
		r.extra += 16
	}
	return int(v)
}

// huffman decodes a canonical prefix code.
type huffman struct {
	fast    [1 << fastBits]uint16 // symbol<<4 | length, or 0 for longer codes
	count   [maxCodeLen + 1]int
	symbols []uint16
}

// build prepares the code whose symbols have the given lengths, where 0 means
// unused. Symbols are numbered below 1<<12.
func (h *huffman) build(lengths []byte) error {
	h.count = [maxCodeLen + 1]int{}
	for _, n := range lengths {
		h.count[n]++
	}
	h.count[0] = 0
	var next [maxCodeLen + 2]int
	left := 1
	for n := 1; n <= maxCodeLen; n++ {
		if left = left<<1 - h.count[n]; left < 0 {
			return errCompressed
		}
		next[n+1] = next[n] + h.count[n]
	}
	h.symbols = append(h.symbols[:0], make([]uint16, next[maxCodeLen+1])...)
	for s, n := range lengths {
		if n != 0 {
			h.symbols[next[n]] = uint16(s)
			next[n]++
		}
	}

	clear(h.fast[:])
	at, i := 0, 0
	for n := 1; n <= fastBits; n++ {
		span := 1 << (fastBits - n)
		for range h.count[n] {
			for j := range span {
				h.fast[at+j] = h.symbols[i]<<4 | uint16(n)
			}
			at += span
			i++
		}
	}
	return nil
}

func (h *huffman) decode(r *bitReader) (int, error) {
	if e := h.fast[r.bits>>(32-fastBits)]; e != 0 {
		r.read(int(e & 0xf))
		return int(e >> 4), nil
	}
	code, first, index := 0, 0, 0
	for n := 1; n <= maxCodeLen; n++ {
		code = int(r.bits >> (32 - n))
		if code-first < h.count[n] {
			r.read(n)
			return int(h.symbols[index+code-first]), nil
		}
		index += h.count[n]
		first = (first + h.count[n]) << 1
	}
	return 0, errCompressed
}

// copyMatch appends length bytes from distance bytes back to dst[:pos].
func copyMatch(dst []byte, pos, distance, length int) (int, error) {
	if distance <= 0 || distance > pos || length > len(dst)-pos {
		return 0, errCompressed
	}
	for range length {
		dst[pos] = dst[pos-distance]
		pos++
	}
	return pos, nil
}
