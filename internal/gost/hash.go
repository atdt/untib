package gost

import (
	"encoding/binary"
	"errors"
	"hash"
	"math/bits"
)

const (
	HashSize      = 32
	HashBlockSize = 32

	marshalMagic  = "g94\x01"
	marshaledSize = len(marshalMagic) + 32 + 32 + HashBlockSize + 8
)

// RFC 5831 section 5.3 round constant C3 (little-endian uint64 words).
var c3 = [4]uint64{
	0xff00ff00ff00ff00,
	0x00ff00ff00ff00ff,
	0xff0000ff00ffff00,
	0xff00ffff000000ff,
}

type digest94 struct {
	h      [4]uint64
	sigma  [4]uint64
	bytes  uint64
	buf    [32]byte
	n      int
	tables *tables
}

// NewHash returns a GOST R 34.11-94 hash.Hash using the CryptoPro-A S-box.
func NewHash() hash.Hash {
	return &digest94{tables: &defaultTables}
}

func newHashWithSBox(sb sbox) hash.Hash {
	return &digest94{tables: new(makeTables(sb))}
}

func (d *digest94) Size() int      { return HashSize }
func (d *digest94) BlockSize() int { return HashBlockSize }

func (d *digest94) Reset() {
	d.h = [4]uint64{}
	d.sigma = [4]uint64{}
	d.bytes = 0
	d.n = 0
}

// MarshalBinary implements encoding.BinaryMarshaler so crypto/hmac can cache
// the precomputed ipad and opad hash states across Reset/Sum calls.
func (d *digest94) MarshalBinary() ([]byte, error) {
	b := make([]byte, marshaledSize)
	copy(b, marshalMagic)
	for i := range 4 {
		binary.LittleEndian.PutUint64(b[4+8*i:], d.h[i])
		binary.LittleEndian.PutUint64(b[36+8*i:], d.sigma[i])
	}
	copy(b[68:68+d.n], d.buf[:d.n])
	binary.LittleEndian.PutUint64(b[100:108], d.bytes)
	return b, nil
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler.
func (d *digest94) UnmarshalBinary(b []byte) error {
	if len(b) < len(marshalMagic) || string(b[:len(marshalMagic)]) != marshalMagic {
		return errors.New("gost: invalid hash state identifier")
	}
	if len(b) != marshaledSize {
		return errors.New("gost: invalid hash state size")
	}
	for i := range 4 {
		d.h[i] = binary.LittleEndian.Uint64(b[4+8*i:])
		d.sigma[i] = binary.LittleEndian.Uint64(b[36+8*i:])
	}
	copy(d.buf[:], b[68:100])
	d.bytes = binary.LittleEndian.Uint64(b[100:108])
	d.n = int(d.bytes % HashBlockSize)
	return nil
}

func (d *digest94) Write(p []byte) (int, error) {
	total := len(p)
	d.bytes += uint64(total)
	if d.n > 0 {
		copied := copy(d.buf[d.n:], p)
		d.n += copied
		p = p[copied:]
		if d.n == HashBlockSize {
			d.processBlock(&d.buf)
			d.n = 0
		}
	}
	for len(p) >= HashBlockSize {
		d.processBlock((*[HashBlockSize]byte)(p[:HashBlockSize]))
		p = p[HashBlockSize:]
	}
	if len(p) > 0 {
		d.n = copy(d.buf[:], p)
	}
	return total, nil
}

func (d *digest94) Sum(b []byte) []byte {
	copyState := *d
	sum := copyState.checkSum()
	return append(b, sum[:]...)
}

func (d *digest94) checkSum() [32]byte {
	if d.n > 0 {
		clear(d.buf[d.n:])
		d.processBlock(&d.buf)
	}
	bitLen := [4]uint64{d.bytes << 3, d.bytes >> 61}
	d.h = gost94Step(d.h, bitLen, d.tables)
	d.h = gost94Step(d.h, d.sigma, d.tables)

	var out [32]byte
	for i := range 4 {
		binary.LittleEndian.PutUint64(out[8*i:], d.h[i])
	}
	return out
}

func (d *digest94) processBlock(blk *[32]byte) {
	var m [4]uint64
	for i := range 4 {
		m[i] = binary.LittleEndian.Uint64(blk[8*i:])
	}
	d.h = gost94Step(d.h, m, d.tables)
	var carry uint64
	for i := range 4 {
		d.sigma[i], carry = bits.Add64(d.sigma[i], m[i], carry)
	}
}

func xor4(a, b [4]uint64) [4]uint64 {
	return [4]uint64{a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]}
}

func transformA(y [4]uint64) [4]uint64 {
	return [4]uint64{y[1], y[2], y[3], y[0] ^ y[1]}
}

func transformP(x [4]uint64) (k [8]uint32) {
	for i := range 8 {
		s := uint(i * 8)
		k[i] = uint32(byte(x[0]>>s)) |
			uint32(byte(x[1]>>s))<<8 |
			uint32(byte(x[2]>>s))<<16 |
			uint32(byte(x[3]>>s))<<24
	}
	return k
}

func psi(x [4]uint64, rounds int) [4]uint64 {
	x0, x1, x2, x3 := x[0], x[1], x[2], x[3]
	for range rounds {
		// Low 16 bits of next are w[0]^w[1]^w[2]^w[3]^w[12]^w[15]; <<48 discards the rest.
		t := x0 ^ (x0 >> 32)
		next := t ^ (t >> 16) ^ x3 ^ (x3 >> 48)
		x0 = (x0 >> 16) | (x1 << 48)
		x1 = (x1 >> 16) | (x2 << 48)
		x2 = (x2 >> 16) | (x3 << 48)
		x3 = (x3 >> 16) | (next << 48)
	}
	return [4]uint64{x0, x1, x2, x3}
}

func gost94Step(h, m [4]uint64, t *tables) [4]uint64 {
	u, v := h, m
	var keys [4][8]uint32
	keys[0] = transformP(xor4(u, v))
	for i := 1; i < 4; i++ {
		u = transformA(u)
		if i == 2 {
			u = xor4(u, c3)
		}
		v = transformA(transformA(v))
		keys[i] = transformP(xor4(u, v))
	}
	s := encryptQuad(h, &keys, t)
	res := xor4(m, psi(s, 12))
	res = xor4(h, psi(res, 1))
	return psi(res, 61)
}
