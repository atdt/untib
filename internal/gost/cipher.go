// Package gost implements GOST 28147-89 (RFC 5830) and GOST R 34.11-94 (RFC 5831).
package gost

import (
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"math/bits"
)

const (
	BlockSize = 8
	KeySize   = 32
)

// SBox holds the eight 4-bit substitution boxes (k1 through k8).
type SBox [8][16]byte

// CryptoProA is id-Gost28147-89-CryptoPro-A-ParamSet (RFC 4357 section 11.2).
var CryptoProA = SBox{
	{9, 6, 3, 2, 8, 11, 1, 7, 10, 4, 14, 15, 12, 0, 13, 5},
	{3, 7, 14, 9, 8, 10, 15, 0, 5, 2, 6, 12, 11, 4, 13, 1},
	{14, 4, 6, 2, 11, 3, 13, 8, 12, 15, 5, 10, 0, 7, 1, 9},
	{14, 7, 10, 12, 13, 1, 3, 9, 0, 2, 11, 4, 15, 8, 5, 6},
	{11, 5, 1, 9, 8, 13, 15, 0, 14, 4, 2, 3, 12, 7, 10, 6},
	{3, 10, 13, 12, 1, 2, 0, 11, 7, 5, 9, 4, 8, 15, 14, 6},
	{1, 13, 2, 9, 7, 10, 6, 0, 8, 12, 4, 5, 15, 3, 11, 14},
	{11, 10, 15, 5, 0, 12, 14, 8, 6, 2, 3, 9, 1, 7, 13, 4},
}

// tables combines adjacent 4-bit S-box pairs with the 11-bit left rotation.
type tables [4][256]uint32

var defaultTables = makeTables(CryptoProA)

func makeTables(sbox SBox) tables {
	var t tables
	for i := range 4 {
		lo, hi := sbox[2*i], sbox[2*i+1]
		shift := uint(i * 8)
		for b := range 256 {
			v := uint32(lo[b&0xF]|(hi[b>>4]<<4)) << shift
			t[i][b] = bits.RotateLeft32(v, 11)
		}
	}
	return t
}

func tablesFor(sbox SBox) *tables {
	if sbox == CryptoProA {
		return &defaultTables
	}
	t := makeTables(sbox)
	return &t
}

type blockCipher struct {
	enc    [32]uint32
	dec    [32]uint32
	tables *tables
}

// NewCipher returns a GOST 28147-89 cipher.Block using the CryptoPro-A S-box.
func NewCipher(key []byte) (cipher.Block, error) {
	return NewCipherWithSBox(key, CryptoProA)
}

// NewCipherWithSBox returns a GOST 28147-89 cipher.Block with the given S-box.
func NewCipherWithSBox(key []byte, sbox SBox) (cipher.Block, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("gost: invalid key size %d (want %d)", len(key), KeySize)
	}
	enc, dec := keySchedules((*[KeySize]byte)(key))
	return &blockCipher{enc: enc, dec: dec, tables: tablesFor(sbox)}, nil
}

func (c *blockCipher) BlockSize() int { return BlockSize }

func (c *blockCipher) Encrypt(dst, src []byte) {
	if len(src) < BlockSize {
		panic("gost: input not full block")
	}
	if len(dst) < BlockSize {
		panic("gost: output not full block")
	}
	n1 := binary.LittleEndian.Uint32(src[0:4])
	n2 := binary.LittleEndian.Uint32(src[4:8])
	o1, o2 := cryptBlock(n1, n2, &c.enc, c.tables)
	binary.LittleEndian.PutUint32(dst[0:4], o1)
	binary.LittleEndian.PutUint32(dst[4:8], o2)
}

func (c *blockCipher) Decrypt(dst, src []byte) {
	if len(src) < BlockSize {
		panic("gost: input not full block")
	}
	if len(dst) < BlockSize {
		panic("gost: output not full block")
	}
	n1 := binary.LittleEndian.Uint32(src[0:4])
	n2 := binary.LittleEndian.Uint32(src[4:8])
	o1, o2 := cryptBlock(n1, n2, &c.dec, c.tables)
	binary.LittleEndian.PutUint32(dst[0:4], o1)
	binary.LittleEndian.PutUint32(dst[4:8], o2)
}

func keySchedules(key *[KeySize]byte) (enc, dec [32]uint32) {
	var k [8]uint32
	for i := range 8 {
		k[i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	for i := range 8 {
		enc[i] = k[i]
		enc[8+i] = k[i]
		enc[16+i] = k[i]
		enc[24+i] = k[7-i]

		dec[i] = k[i]
		dec[8+i] = k[7-i]
		dec[16+i] = k[7-i]
		dec[24+i] = k[7-i]
	}
	return enc, dec
}

func cryptBlock(n1, n2 uint32, schedule *[32]uint32, t *tables) (uint32, uint32) {
	for _, rk := range schedule {
		s := n1 + rk
		f := t[0][byte(s)] | t[1][byte(s>>8)] | t[2][byte(s>>16)] | t[3][byte(s>>24)]
		n1, n2 = n2^f, n1
	}
	return n2, n1
}
