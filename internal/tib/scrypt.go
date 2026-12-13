package tib

import (
	"crypto/pbkdf2"
	"encoding/binary"
	"errors"
	"hash"
	"math/bits"
)

// scryptKey implements RFC 7914 scrypt with a caller-supplied hash function
// so both SHA-256 (AES) and GOST R 34.11-94 (GOST) share one implementation.
func scryptKey(newHash func() hash.Hash, password string, salt []byte, n, r, p, dkLen int) ([]byte, error) {
	if n <= 1 || n&(n-1) != 0 || r < 1 || p < 1 {
		return nil, errors.New("scrypt requires power-of-two N > 1, r >= 1, p >= 1")
	}
	stride := 128 * r
	buf, err := pbkdf2.Key(newHash, password, salt, 1, p*stride)
	if err != nil {
		return nil, err
	}
	for i := 0; i < len(buf); i += stride {
		romix(buf[i:i+stride], n, r)
	}
	return pbkdf2.Key(newHash, password, buf, 1, dkLen)
}

func salsa208(b *[16]uint32) {
	x := *b
	for range 4 {
		x[4] ^= bits.RotateLeft32(x[0]+x[12], 7)
		x[8] ^= bits.RotateLeft32(x[4]+x[0], 9)
		x[12] ^= bits.RotateLeft32(x[8]+x[4], 13)
		x[0] ^= bits.RotateLeft32(x[12]+x[8], 18)

		x[9] ^= bits.RotateLeft32(x[5]+x[1], 7)
		x[13] ^= bits.RotateLeft32(x[9]+x[5], 9)
		x[1] ^= bits.RotateLeft32(x[13]+x[9], 13)
		x[5] ^= bits.RotateLeft32(x[1]+x[13], 18)

		x[14] ^= bits.RotateLeft32(x[10]+x[6], 7)
		x[2] ^= bits.RotateLeft32(x[14]+x[10], 9)
		x[6] ^= bits.RotateLeft32(x[2]+x[14], 13)
		x[10] ^= bits.RotateLeft32(x[6]+x[2], 18)

		x[3] ^= bits.RotateLeft32(x[15]+x[11], 7)
		x[7] ^= bits.RotateLeft32(x[3]+x[15], 9)
		x[11] ^= bits.RotateLeft32(x[7]+x[3], 13)
		x[15] ^= bits.RotateLeft32(x[11]+x[7], 18)

		x[1] ^= bits.RotateLeft32(x[0]+x[3], 7)
		x[2] ^= bits.RotateLeft32(x[1]+x[0], 9)
		x[3] ^= bits.RotateLeft32(x[2]+x[1], 13)
		x[0] ^= bits.RotateLeft32(x[3]+x[2], 18)

		x[6] ^= bits.RotateLeft32(x[5]+x[4], 7)
		x[7] ^= bits.RotateLeft32(x[6]+x[5], 9)
		x[4] ^= bits.RotateLeft32(x[7]+x[6], 13)
		x[5] ^= bits.RotateLeft32(x[4]+x[7], 18)

		x[11] ^= bits.RotateLeft32(x[10]+x[9], 7)
		x[8] ^= bits.RotateLeft32(x[11]+x[10], 9)
		x[9] ^= bits.RotateLeft32(x[8]+x[11], 13)
		x[10] ^= bits.RotateLeft32(x[9]+x[8], 18)

		x[12] ^= bits.RotateLeft32(x[15]+x[14], 7)
		x[13] ^= bits.RotateLeft32(x[12]+x[15], 9)
		x[14] ^= bits.RotateLeft32(x[13]+x[12], 13)
		x[15] ^= bits.RotateLeft32(x[14]+x[13], 18)
	}
	for i := range 16 {
		b[i] += x[i]
	}
}

func blockMix(dst, src []uint32, r int) {
	var x [16]uint32
	copy(x[:], src[len(src)-16:])
	for i := range 2 * r {
		chunk := src[i*16 : (i+1)*16]
		for k := range 16 {
			x[k] ^= chunk[k]
		}
		salsa208(&x)
		var out []uint32
		if i&1 == 0 {
			out = dst[(i/2)*16:]
		} else {
			out = dst[(r+i/2)*16:]
		}
		copy(out[:16], x[:])
	}
}

func romix(block []byte, n, r int) {
	words := 32 * r
	x := make([]uint32, words)
	y := make([]uint32, words)
	v := make([]uint32, n*words)
	for i := range words {
		x[i] = binary.LittleEndian.Uint32(block[4*i:])
	}
	for i := range n {
		copy(v[i*words:(i+1)*words], x)
		blockMix(y, x, r)
		x, y = y, x
	}
	mask := uint32(n - 1)
	for range n {
		j := int(x[words-16] & mask)
		vj := v[j*words : (j+1)*words]
		for k := range words {
			x[k] ^= vj[k]
		}
		blockMix(y, x, r)
		x, y = y, x
	}
	for i := range words {
		binary.LittleEndian.PutUint32(block[4*i:], x[i])
	}
}
