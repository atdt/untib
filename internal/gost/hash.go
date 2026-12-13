package gost

import (
	"encoding/binary"
	"hash"
	"math/bits"
)

const (
	HashSize      = 32
	HashBlockSize = 32
)

// RFC 5831 section 5.3 round constant C3 (little-endian).
var c3 = [32]byte{
	0x00, 0xff, 0x00, 0xff, 0x00, 0xff, 0x00, 0xff,
	0xff, 0x00, 0xff, 0x00, 0xff, 0x00, 0xff, 0x00,
	0x00, 0xff, 0xff, 0x00, 0xff, 0x00, 0x00, 0xff,
	0xff, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0xff,
}

type digest94 struct {
	h      [32]byte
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

// NewHashWithSBox returns a GOST R 34.11-94 hash.Hash with the given S-box.
func NewHashWithSBox(sbox SBox) hash.Hash {
	return &digest94{tables: tablesFor(sbox)}
}

// Sum94 returns the GOST R 34.11-94 digest of data using the CryptoPro-A S-box.
func Sum94(data []byte) [32]byte {
	d := digest94{tables: &defaultTables}
	d.Write(data)
	return d.checkSum()
}

func (d *digest94) Size() int      { return HashSize }
func (d *digest94) BlockSize() int { return HashBlockSize }

func (d *digest94) Reset() {
	d.h = [32]byte{}
	d.sigma = [4]uint64{}
	d.bytes = 0
	d.n = 0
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
	var bitLen [32]byte
	binary.LittleEndian.PutUint64(bitLen[0:8], d.bytes<<3)
	binary.LittleEndian.PutUint64(bitLen[8:16], d.bytes>>61)
	d.h = gost94Step(d.h, bitLen, d.tables)

	var sig [32]byte
	for i := range 4 {
		binary.LittleEndian.PutUint64(sig[8*i:], d.sigma[i])
	}
	return gost94Step(d.h, sig, d.tables)
}

func (d *digest94) processBlock(blk *[32]byte) {
	d.h = gost94Step(d.h, *blk, d.tables)
	var carry uint64
	for i := range 4 {
		d.sigma[i], carry = bits.Add64(d.sigma[i], binary.LittleEndian.Uint64(blk[8*i:]), carry)
	}
}

func xor32(a, b [32]byte) [32]byte {
	var out [32]byte
	for i := range 32 {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func transformA(y [32]byte) [32]byte {
	var out [32]byte
	copy(out[0:24], y[8:32])
	for i := range 8 {
		out[24+i] = y[i] ^ y[8+i]
	}
	return out
}

func transformP(y [32]byte) [32]byte {
	var out [32]byte
	for i := range 8 {
		for j := range 4 {
			out[4*i+j] = y[8*j+i]
		}
	}
	return out
}

func psi(buf [32]byte, rounds int) [32]byte {
	var w [16]uint16
	for i := range 16 {
		w[i] = binary.LittleEndian.Uint16(buf[2*i:])
	}
	head := 0
	for range rounds {
		next := w[head] ^
			w[(head+1)&15] ^
			w[(head+2)&15] ^
			w[(head+3)&15] ^
			w[(head+12)&15] ^
			w[(head+15)&15]
		w[head] = next
		head = (head + 1) & 15
	}
	var out [32]byte
	for i := range 16 {
		binary.LittleEndian.PutUint16(out[2*i:], w[(head+i)&15])
	}
	return out
}

func gost94Step(h, m [32]byte, t *tables) [32]byte {
	u, v := h, m
	var keys [4][32]byte
	keys[0] = transformP(xor32(u, v))
	for i := range 3 {
		u = transformA(u)
		if i == 1 {
			u = xor32(u, c3)
		}
		v = transformA(transformA(v))
		keys[i+1] = transformP(xor32(u, v))
	}
	var s [32]byte
	for i := range 4 {
		sched, _ := keySchedules(&keys[i])
		n1 := binary.LittleEndian.Uint32(h[8*i:])
		n2 := binary.LittleEndian.Uint32(h[8*i+4:])
		o1, o2 := cryptBlock(n1, n2, &sched, t)
		binary.LittleEndian.PutUint32(s[8*i:], o1)
		binary.LittleEndian.PutUint32(s[8*i+4:], o2)
	}
	res := xor32(m, psi(s, 12))
	res = xor32(h, psi(res, 1))
	return psi(res, 61)
}
