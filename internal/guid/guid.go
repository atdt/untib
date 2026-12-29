// Package guid encodes GUIDs in their mixed-endian on-disk form.
package guid

import (
	"crypto/rand"
	"encoding/binary"
)

func Make(d1 uint32, d2, d3 uint16, d4 [8]byte) [16]byte {
	var g [16]byte
	binary.LittleEndian.PutUint32(g[0:4], d1)
	binary.LittleEndian.PutUint16(g[4:6], d2)
	binary.LittleEndian.PutUint16(g[6:8], d3)
	copy(g[8:16], d4[:])
	return g
}

func Random() [16]byte {
	var g [16]byte
	_, _ = rand.Read(g[:])
	g[7] = (g[7] & 0x0f) | 0x40 // version 4 (mixed-endian Data3 high nibble)
	g[8] = (g[8] & 0x3f) | 0x80 // RFC 4122 variant
	return g
}
