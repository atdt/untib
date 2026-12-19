package tib

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/atdt/untib/internal/gost"
)

// bitWriter writes LSB-first bit-packed fields matching decodeAllocNode.
type bitWriter struct {
	buf    []byte
	bitPos int
}

func (w *bitWriter) write(val uint64, width int) {
	for i := range width {
		byteIdx := w.bitPos >> 3
		bitOff := w.bitPos & 7
		if byteIdx >= len(w.buf) {
			w.buf = append(w.buf, 0)
		}
		if (val>>uint(i))&1 != 0 {
			w.buf[byteIdx] |= 1 << uint(bitOff)
		}
		w.bitPos++
	}
}

func encodeAllocNodeForTest(a, g int, s bool, d, w int, extents []allocExtent) []byte {
	var bw bitWriter
	if len(extents) == 0 {
		bw.write(0, 6)
		return bw.buf
	}
	bw.write(uint64(a), 6)
	bw.write(uint64(g), 6)
	if s {
		bw.write(1, 1)
	} else {
		bw.write(0, 1)
	}
	bw.write(uint64(d), 6)
	bw.write(uint64(w), 6)

	e0 := extents[0]
	bw.write(e0.logical, a)
	bw.write(e0.physical, a)
	bw.write(e0.count-1, w)
	if d == 0 {
		return bw.buf
	}

	prev := e0
	modulus := uint64(1) << uint(d)
	for _, e := range extents[1:] {
		gap := e.logical - (prev.logical + prev.count)
		r := e.count - 1
		var delta uint64
		if e.physical >= prev.physical+prev.count {
			delta = e.physical - (prev.physical + prev.count) + 1
		} else {
			if !s {
				panic("backward physical delta requires s=1")
			}
			// P' = P + delta - 2^d - r => delta = 2^d + P' + r - P
			delta = modulus + e.physical + r - prev.physical
		}
		bw.write(gap, g)
		bw.write(delta, d)
		bw.write(r, w)
		prev = e
	}
	// Terminate with zero delta.
	bw.write(0, g)
	bw.write(0, d)
	return bw.buf
}

func buildRootBlock(blockSize int, seq uint32, H, T uint32, logicalSize uint64, level uint8, tree0Payload []byte) []byte {
	blk := make([]byte, blockSize)
	binary.LittleEndian.PutUint32(blk[0x04:0x08], seq)
	binary.LittleEndian.PutUint32(blk[0x08:0x0c], 0x12345678)
	binary.LittleEndian.PutUint32(blk[0x10:0x14], H)
	binary.LittleEndian.PutUint32(blk[0x14:0x18], T)
	binary.LittleEndian.PutUint64(blk[0x18:0x20], 3)
	binary.LittleEndian.PutUint64(blk[0x20:0x28], logicalSize)
	if int(H) < blockSize && int(H+T) <= blockSize {
		blk[H] = level
		copy(blk[H+1:H+T], tree0Payload)
	}
	binary.LittleEndian.PutUint32(blk[0:4], adler32.Checksum(blk[4:]))
	return blk
}

func buildUnit(unitType, comp byte, payload []byte, extended bool, padBeforeFooter int) []byte {
	unpacked := make([]byte, 4+len(payload))
	binary.LittleEndian.PutUint32(unpacked[:4], uint32(len(payload)))
	copy(unpacked[4:], payload)
	return buildRawUnpackedUnit(unitType, comp, unpacked, extended, padBeforeFooter)
}

func buildRawUnpackedUnit(unitType, comp byte, unpacked []byte, extended bool, padBeforeFooter int) []byte {
	var body []byte
	if comp == unitCompRaw {
		body = bytes.Clone(unpacked)
	} else {
		var zb bytes.Buffer
		zw := zlib.NewWriter(&zb)
		_, _ = zw.Write(unpacked)
		_ = zw.Close()
		body = zb.Bytes()
	}
	body = append(body, make([]byte, padBeforeFooter)...)
	storedSize := uint32(4 + len(body))
	shortWord := (storedSize << 8) | uint32(unitType) | uint32(comp)
	footerWord := (storedSize << 8) | uint32(unitTypeFooter) | uint32(comp)

	var out []byte
	if extended {
		ext := make([]byte, 20)
		binary.LittleEndian.PutUint32(ext[0:4], (20<<8)|uint32(unitExtHeaderByte))
		binary.LittleEndian.PutUint32(ext[16:20], shortWord)
		binary.LittleEndian.PutUint32(ext[4:8], crc32.ChecksumIEEE(ext))
		out = append(out, ext...)
	} else {
		var sh [4]byte
		binary.LittleEndian.PutUint32(sh[:], shortWord)
		out = append(out, sh[:]...)
	}
	out = append(out, body...)
	var ft [4]byte
	binary.LittleEndian.PutUint32(ft[:], footerWord)
	out = append(out, ft[:]...)
	return out
}

func wrapSubstream(flag byte, data []byte) []byte {
	out := make([]byte, 4+len(data))
	binary.LittleEndian.PutUint32(out[:4], (uint32(len(data))<<8)|uint32(flag))
	copy(out[4:], data)
	return out
}

func encryptUnitStreamForTest(t *testing.T, ct cipherType, key []byte, password string, plaintextUnits []byte, iv []byte) []byte {
	t.Helper()
	keyInfo := buildTestEncBlob(t, ct, key, password)
	var out []byte
	out = append(out, byte(unitEncPrefixByte), byte(len(keyInfo)), byte(len(keyInfo)>>8), byte(len(keyInfo)>>16))
	out = append(out, keyInfo...)

	bs := cipherSpecs[ct].blockSize
	for len(out)%bs != 0 {
		out = append(out, 0)
	}
	if len(iv) != bs {
		t.Fatalf("iv len %d != block size %d", len(iv), bs)
	}
	out = append(out, iv...)

	padded := bytes.Clone(plaintextUnits)
	for len(padded)%bs != 0 {
		padded = append(padded, 0)
	}
	var blk cipher.Block
	var err error
	if ct == cipherAES {
		blk, err = aes.NewCipher(key)
	} else {
		blk, err = gost.NewCipher(key)
	}
	if err != nil {
		t.Fatal(err)
	}
	ctBuf := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ctBuf, padded)
	out = append(out, ctBuf...)
	return out
}

func buildTestEncBlob(t *testing.T, ct cipherType, dataKey []byte, password string) []byte {
	t.Helper()
	spec := cipherSpecs[ct]
	bs := spec.blockSize
	keyLen := len(dataKey)

	salt := bytes.Repeat([]byte{0x33}, keyLen)
	kek := iteratedHash(spec.newHash, []byte(password), salt, 1001)[:keyLen]
	kekBlk, err := spec.newBlock(kek)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := make([]byte, keyLen)
	cipher.NewCBCEncrypter(kekBlk, salt[len(salt)-bs:]).CryptBlocks(wrapped, dataKey)

	challenge := bytes.Repeat([]byte{0x55}, bs)
	dataBlk, err := spec.newBlock(dataKey)
	if err != nil {
		t.Fatal(err)
	}
	enc := make([]byte, bs)
	dataBlk.Encrypt(enc, challenge)
	check := iteratedHash(spec.newHash, enc, challenge, 1001)[:4]

	var blob []byte
	blob = append(blob, byte(ct))
	// Tag 0x02 iterated-hash key slot
	slotPayload := append(bytes.Clone(salt), wrapped...)
	blob = append(blob, tagIteratedKey, byte(len(slotPayload)/4-1))
	blob = append(blob, slotPayload...)
	// Tag 0x04 verify block
	verifyPayload := append(bytes.Clone(challenge), check...)
	blob = append(blob, tagVerify, byte(len(verifyPayload)/4-1))
	blob = append(blob, verifyPayload...)
	blob = append(blob, tagEnd)

	crc := ^crc32.ChecksumIEEE(blob)
	var crcBytes [4]byte
	binary.LittleEndian.PutUint32(crcBytes[:], crc)
	blob = append(blob, crcBytes[:]...)
	return blob
}

func TestDecodeAllocNode(t *testing.T) {
	// Empty node.
	got, err := decodeAllocNode([]byte{0x00})
	if err != nil || len(got) != 0 {
		t.Fatalf("empty node: got=%+v err=%v", got, err)
	}

	// Single extent (d=0, s=0).
	single := []allocExtent{{logical: 10, physical: 42, count: 5}}
	rawSingle := encodeAllocNodeForTest(8, 0, false, 0, 4, single)
	got, err = decodeAllocNode(rawSingle)
	if err != nil || len(got) != 1 || got[0] != single[0] {
		t.Fatalf("single extent: got=%+v err=%v", got, err)
	}

	// Invalid s=1, d=0 must be rejected.
	var badSD bitWriter
	badSD.write(8, 6) // a
	badSD.write(0, 6) // g
	badSD.write(1, 1) // s=1
	badSD.write(0, 6) // d=0
	badSD.write(4, 6) // w
	badSD.write(0, 8) // L
	badSD.write(3, 8) // P
	badSD.write(0, 4) // r
	if _, err := decodeAllocNode(badSD.buf); err == nil {
		t.Fatal("expected error for s=1 with d=0")
	}

	// Multiple extents with holes, forward physical deltas, and backward physical deltas.
	want := []allocExtent{
		{logical: 2, physical: 100, count: 4},  // [2..6) -> [100..104)
		{logical: 6, physical: 104, count: 2},  // contiguous forward (delta=1)
		{logical: 11, physical: 120, count: 3}, // gap=3, forward delta=15
		{logical: 14, physical: 117, count: 3}, // gap=0, backward adjacent (P'=120-1-2=117)
		{logical: 20, physical: 50, count: 5},  // gap=3, larger backward jump
		{logical: 25, physical: 60, count: 1},  // forward jump after backward
	}
	raw := encodeAllocNodeForTest(12, 4, true, 10, 4, want)
	got, err = decodeAllocNode(raw)
	if err != nil {
		t.Fatalf("decodeAllocNode: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("len(got) = %d, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("extent %d = %+v, want %+v", i, got[i], want[i])
		}
	}

	// Physical underflow on backward delta must be rejected.
	var underflow bitWriter
	underflow.write(8, 6) // a
	underflow.write(2, 6) // g
	underflow.write(1, 1) // s=1
	underflow.write(4, 6) // d=4 (modulus 16, signBit 8)
	underflow.write(2, 6) // w=2
	underflow.write(0, 8) // L=0
	underflow.write(2, 8) // P=2
	underflow.write(0, 2) // r=0 -> N=1
	underflow.write(0, 2) // gap=0
	underflow.write(8, 4) // delta=8 -> back=8, sub=8+0 > P=2 -> underflow
	underflow.write(0, 2) // r=0
	if _, err := decodeAllocNode(underflow.buf); err == nil {
		t.Fatal("expected error for physical block underflow")
	}

	// Truncated node header must be rejected.
	if _, err := decodeAllocNode(nil); err == nil {
		t.Fatal("expected error for empty buffer")
	}
}

func TestContainerRootSelectionAndValidation(t *testing.T) {
	const B = 512
	H := uint32(0x38)
	T := uint32((B - int(H)) / 3)

	makeVol := func(r1, r2 []byte) *bytes.Reader {
		buf := make([]byte, 4*B)
		hdr := buildTestVolumeHeader(testHeaderSpec{
			length:       36,
			variant:      containerFlag,
			archiveID:    [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
			volumeKey:    [4]byte{1, 1, 1, 1},
			sequence:     1,
			field1C:      B,
			volumeBlocks: 0,
		})
		copy(buf[0:len(hdr)], hdr)
		copy(buf[B:2*B], r1)
		copy(buf[2*B:3*B], r2)
		return bytes.NewReader(buf)
	}

	emptyTree := encodeAllocNodeForTest(8, 0, false, 0, 4, nil)
	validSeq5 := buildRootBlock(B, 5, H, T, 100, 0, emptyTree)
	validSeq6 := buildRootBlock(B, 6, H, T, 200, 0, emptyTree)
	validSeq5Alt := buildRootBlock(B, 5, H, T, 300, 0, emptyTree)
	corrupt := bytes.Clone(validSeq6)
	corrupt[10] ^= 0xff

	// Higher sequence wins.
	c, err := openContainerVolumes(makeVol(validSeq5, validSeq6))
	if err != nil {
		t.Fatalf("higher seq: %v", err)
	}
	if c.root.slot != 2 || c.Size() != 200 {
		t.Fatalf("got slot=%d size=%d, want slot=2 size=200", c.root.slot, c.Size())
	}

	// Tie prefers block 1.
	c, err = openContainerVolumes(makeVol(validSeq5, validSeq5Alt))
	if err != nil {
		t.Fatalf("tie: %v", err)
	}
	if c.root.slot != 1 || c.Size() != 100 {
		t.Fatalf("tie got slot=%d size=%d, want slot=1 size=100", c.root.slot, c.Size())
	}

	// Corrupt slot 1 falls back to valid slot 2.
	c, err = openContainerVolumes(makeVol(corrupt, validSeq5))
	if err != nil {
		t.Fatalf("fallback to slot 2: %v", err)
	}
	if c.root.slot != 2 || c.Size() != 100 {
		t.Fatalf("got slot=%d size=%d, want slot=2 size=100", c.root.slot, c.Size())
	}

	// Corrupt slot 2 falls back to valid slot 1.
	c, err = openContainerVolumes(makeVol(validSeq5, corrupt))
	if err != nil {
		t.Fatalf("fallback to slot 1: %v", err)
	}
	if c.root.slot != 1 || c.Size() != 100 {
		t.Fatalf("got slot=%d size=%d, want slot=1 size=100", c.root.slot, c.Size())
	}

	// Invalid roots in both slots fail.
	badCases := []struct {
		name string
		blk  []byte
	}{
		{"bad checksum", corrupt},
		{"zero sequence", buildRootBlock(B, 0, H, T, 100, 0, emptyTree)},
		{"H < 0x30", buildRootBlock(B, 1, 0x28, T, 100, 0, emptyTree)},
		{"H > B", buildRootBlock(B, 1, B+8, T, 100, 0, emptyTree)},
		{"T < 32", buildRootBlock(B, 1, H, 16, 100, 0, emptyTree)},
		{"3*T > B-H", buildRootBlock(B, 1, H, T+1, 100, 0, emptyTree)},
		{"logical size > MaxInt64", buildRootBlock(B, 1, H, T, uint64(math.MaxInt64)+1, 0, emptyTree)},
		{"level > max", buildRootBlock(B, 1, H, T, 100, maxAllocTreeDepth+1, emptyTree)},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := openContainerVolumes(makeVol(tc.blk, tc.blk)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestContainerMultiLevelTreeHolesAndSplitVolumes(t *testing.T) {
	const B = 512
	const V = 5 // 4 data blocks per volume: vol1=1..4, vol2=5..8, vol3=9..12
	H := uint32(0x38)
	T := uint32((B - int(H)) / 3)
	archID := [8]byte{0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4}

	// Allocate 12 physical blocks across 3 volumes:
	//   phys 1, 2: roots (vol 1 blocks 1, 2)
	//   phys 3: leaf node A (vol 1 block 3)
	//   phys 4: leaf node B (vol 1 block 4)
	//   phys 5, 6: data for logical [1, 3) (vol 2 blocks 1, 2)
	//   phys 7: data for logical [4, 5) (vol 2 block 3)
	//   phys 8, 9: data for logical [6, 8) (vol 2 block 4, vol 3 block 1)
	//   phys 10: data for logical [10, 11) (vol 3 block 2)
	// Logical blocks:
	//   0: hole
	//   1, 2 -> phys 5, 6
	//   3: hole
	//   4 -> phys 7
	//   5: hole (between leaf A and leaf B)
	//   6, 7 -> phys 8, 9 (spans vol 2 -> vol 3!)
	//   8, 9: hole
	//   10 -> phys 10
	//   11: partial tail hole (logicalSize = 11*B + 123)
	leafA := encodeAllocNodeForTest(8, 4, true, 6, 4, []allocExtent{
		{logical: 1, physical: 5, count: 2},
		{logical: 4, physical: 7, count: 1},
	})
	leafB := encodeAllocNodeForTest(8, 4, true, 6, 4, []allocExtent{
		{logical: 6, physical: 8, count: 2},
		{logical: 10, physical: 10, count: 1},
	})
	rootTree := encodeAllocNodeForTest(8, 4, false, 6, 4, []allocExtent{
		{logical: 1, physical: 3, count: 1},
		{logical: 6, physical: 4, count: 1},
	})

	logicalSize := int64(11*B + 123)
	rootBlk := buildRootBlock(B, 1, H, T, uint64(logicalSize), 1, rootTree)

	// Build 3 volume buffers, each V*B bytes.
	vols := make([][]byte, 3)
	for i := range vols {
		vols[i] = make([]byte, V*B)
		hdr := buildTestVolumeHeader(testHeaderSpec{
			length:       36,
			variant:      containerFlag,
			archiveID:    archID,
			volumeKey:    [4]byte{byte(i + 1), 0x11, 0x22, 0x33},
			sequence:     uint32(i + 1),
			field1C:      B,
			volumeBlocks: V,
		})
		copy(vols[i][0:len(hdr)], hdr)
	}
	putPhys := func(phys int, data []byte) {
		volIdx := (phys - 1) / (V - 1)
		blkIdx := (phys-1)%(V-1) + 1
		copy(vols[volIdx][blkIdx*B:(blkIdx+1)*B], data)
	}
	putPhys(1, rootBlk)
	putPhys(2, rootBlk)
	putPhys(3, leafA)
	putPhys(4, leafB)

	wantLogical := make([]byte, logicalSize)
	fillBlock := func(logicalBlk, physBlk int, marker byte) {
		blk := make([]byte, B)
		for i := range blk {
			blk[i] = marker ^ byte(i)
		}
		putPhys(physBlk, blk)
		copy(wantLogical[logicalBlk*B:(logicalBlk+1)*B], blk)
	}
	fillBlock(1, 5, 0x11)
	fillBlock(2, 6, 0x22)
	fillBlock(4, 7, 0x44)
	fillBlock(6, 8, 0x66)
	fillBlock(7, 9, 0x77)
	fillBlock(10, 10, 0xaa)

	// Write split volumes to a temp dir and open via volume 2 to exercise discovery.
	dir := t.TempDir()
	var paths [3]string
	for i := range vols {
		paths[i] = filepath.Join(dir, "split"+string(rune('1'+i))+".tib")
		if err := os.WriteFile(paths[i], vols[i], 0o600); err != nil {
			t.Fatal(err)
		}
	}

	c, err := openContainer(paths[1])
	if err != nil {
		t.Fatalf("openContainer(vol 2): %v", err)
	}
	defer c.Close()

	if c.Size() != logicalSize {
		t.Fatalf("Size() = %d, want %d", c.Size(), logicalSize)
	}

	// Read entire logical stream in one shot.
	gotAll := make([]byte, logicalSize)
	n, err := c.ReadAt(gotAll, 0)
	if err != nil || n != len(gotAll) {
		t.Fatalf("ReadAt(all): n=%d err=%v", n, err)
	}
	if !bytes.Equal(gotAll, wantLogical) {
		t.Fatal("logical stream mismatch")
	}

	// Unaligned read crossing hole -> mapped -> volume boundary -> hole.
	sub := make([]byte, 2000)
	off := int64(5*B + 300)
	if n, err := c.ReadAt(sub, off); err != nil || n != len(sub) {
		t.Fatalf("ReadAt(unaligned): n=%d err=%v", n, err)
	}
	if !bytes.Equal(sub, wantLogical[off:off+int64(len(sub))]) {
		t.Fatal("unaligned cross-volume read mismatch")
	}

	// Read past EOF returns partial bytes + io.EOF.
	tail := make([]byte, 300)
	n, err = c.ReadAt(tail, logicalSize-100)
	if !errors.Is(err, io.EOF) || n != 100 || !bytes.Equal(tail[:100], wantLogical[logicalSize-100:]) {
		t.Fatalf("ReadAt(past EOF): n=%d err=%v", n, err)
	}
	if n, err := c.ReadAt(tail, logicalSize); !errors.Is(err, io.EOF) || n != 0 {
		t.Fatalf("ReadAt(at EOF): n=%d err=%v", n, err)
	}
	if _, err := c.ReadAt(tail, -1); err == nil {
		t.Fatal("expected error for negative offset")
	}

	// Missing volume 3 causes read of logical block 7 (phys 9) to fail cleanly.
	c2, err := openContainerVolumes(bytes.NewReader(vols[0]), bytes.NewReader(vols[1]))
	if err != nil {
		t.Fatalf("openContainerVolumes(2 vols): %v", err)
	}
	var oneBlk [B]byte
	if _, err := c2.ReadAt(oneBlk[:], 7*B); err == nil {
		t.Fatal("expected error reading block on missing volume 3")
	}
}

func TestUnitStreamEncryptionPrefixes(t *testing.T) {
	t.Parallel()
	payload := wrapSubstream(0x00, []byte("hello container"))
	unit := buildUnit(unitTypeMetadata, unitCompZlib, payload, true, 0)

	// Zero-length key info.
	if _, err := openUnitStream(bytes.NewReader([]byte{0xe0, 0x00, 0x00, 0x00})); err == nil {
		t.Fatal("expected error for empty 0xe0 prefix")
	}
	// Truncated key info.
	if _, err := openUnitStream(bytes.NewReader([]byte{0xe0, 0x20, 0x00, 0x00, 0x01})); err == nil {
		t.Fatal("expected error for truncated key info")
	}

	// Password-only scheme 0x00 (21 bytes) and scheme 0x02 (5 bytes).
	for _, tc := range []struct {
		name    string
		keyInfo []byte
	}{
		{"scheme 0x00", append([]byte{0x00}, make([]byte, 20)...)},
		{"scheme 0x02", []byte{0x02, 0x11, 0x22, 0x33, 0x44}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var raw []byte
			raw = append(raw, 0xe0, byte(len(tc.keyInfo)), 0, 0)
			raw = append(raw, tc.keyInfo...)
			raw = append(raw, unit...)

			us, err := openUnitStream(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("openUnitStream: %v", err)
			}
			if !us.passwordOnly || us.encrypted || us.firstUnitOffset != int64(4+len(tc.keyInfo)) {
				t.Fatalf("unexpected prefix state: passwordOnly=%v encrypted=%v first=%d", us.passwordOnly, us.encrypted, us.firstUnitOffset)
			}
			scan, err := us.scanMetadataStream()
			if err != nil || len(scan.units) != 1 || !bytes.Equal(scan.data, []byte("hello container")) {
				t.Fatalf("scanMetadataStream: units=%d data=%q err=%v", len(scan.units), scan.data, err)
			}
		})
	}

	// Encrypted AES-256 and GOST streams.
	for _, tc := range []struct {
		name   string
		ct     cipherType
		key    []byte
		iv     []byte
		method string
	}{
		{"AES-256", cipherAES, bytes.Repeat([]byte{0x42}, 32), bytes.Repeat([]byte{0x99}, 16), "aes256"},
		{"GOST", cipherGOST, bytes.Repeat([]byte{0x42}, 32), bytes.Repeat([]byte{0x77}, 8), "gost"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			encStream := encryptUnitStreamForTest(t, tc.ct, tc.key, "secret", unit, tc.iv)
			us, err := openUnitStream(bytes.NewReader(encStream))
			if err != nil {
				t.Fatalf("openUnitStream: %v", err)
			}
			if !us.encrypted || us.method != tc.method {
				t.Fatalf("encrypted=%v method=%q, want true/%q", us.encrypted, us.method, tc.method)
			}
			if _, err := us.scanMetadataStream(); !errors.Is(err, errStreamLocked) {
				t.Fatalf("locked read got %v, want errStreamLocked", err)
			}
			if err := us.unlock("wrong"); !errors.Is(err, ErrWrongPassword) {
				t.Fatalf("wrong password got %v, want ErrWrongPassword", err)
			}
			if err := us.unlock("secret"); err != nil {
				t.Fatalf("unlock: %v", err)
			}
			scan, err := us.scanMetadataStream()
			if err != nil || len(scan.units) != 1 || !bytes.Equal(scan.data, []byte("hello container")) {
				t.Fatalf("scanMetadataStream: units=%d data=%q err=%v", len(scan.units), scan.data, err)
			}
		})
	}
}

func TestUnitsRawZlibSubstreamsAndContinuation(t *testing.T) {
	// 1. Grouped 0x60 unit (raw comp=0 with trailing padding) holding two data substreams.
	sub1Val := []byte("alpha-data-payload")
	sub2Val := []byte("beta-data-payload-0123456789")
	sub1Body := append([]byte{0xc0, 4, 0, 0, 0}, sub1Val...)
	sub2Body := append([]byte{0xc0, 4, 0, 0, 0}, sub2Val...)
	groupedPayload := append(wrapSubstream(0xb0, sub1Body), wrapSubstream(0xb0, sub2Body)...)
	groupedUnit := buildUnit(unitTypeGrouped, unitCompRaw, groupedPayload, false, 13)

	// 2. Empty 0x40 unit (inflates to 0 bytes).
	empty40 := buildRawUnpackedUnit(unitTypeAux40, unitCompZlib, nil, false, 0)

	// 3. Multi-unit stream: 0xa0 -> 0xb0 -> 0xc0 (zlib).
	partA := []byte("FIRST-CHUNK-")
	partB := []byte("MIDDLE-CHUNK-")
	partC := []byte("FINAL-CHUNK!")
	uA := buildUnit(unitTypeMultiFirst, unitCompZlib, wrapSubstream(0xb0, append([]byte{0xc0, 4, 0, 0, 0}, partA...)), false, 5)
	uB := buildUnit(unitTypeMultiMid, unitCompZlib, wrapSubstream(0xb0, partB), false, 3)
	uC := buildUnit(unitTypeMultiFinal, unitCompZlib, wrapSubstream(0xb0, partC), false, 7)

	// 4. Standalone 0x90 hash unit with an extended 24-byte header (testing variable-length 0x77).
	hashBytes := []byte{0x20, 1, 2, 3, 4, 5, 6, 7, 8}
	hashUnitPayload := wrapSubstream(0x00, hashBytes)
	uHash := buildUnit(unitTypeStandalone, unitCompZlib, hashUnitPayload, false, 0)
	// Wrap uHash's short header inside a 24-byte extended header.
	ext24 := make([]byte, 24)
	binary.LittleEndian.PutUint32(ext24[0:4], (24<<8)|uint32(unitExtHeaderByte))
	copy(ext24[20:24], uHash[:4])
	binary.LittleEndian.PutUint32(ext24[4:8], crc32.ChecksumIEEE(ext24))
	uHashExt24 := append(ext24, uHash[4:]...)

	var stream []byte
	offGrouped := int64(len(stream))
	stream = append(stream, groupedUnit...)
	offEmpty40 := int64(len(stream))
	stream = append(stream, empty40...)
	offMulti := int64(len(stream))
	stream = append(stream, uA...)
	offMid := int64(len(stream))
	stream = append(stream, uB...)
	stream = append(stream, uC...)
	offHash := int64(len(stream))
	stream = append(stream, uHashExt24...)

	us, err := openUnitStream(bytes.NewReader(stream))
	if err != nil {
		t.Fatalf("openUnitStream: %v", err)
	}

	// Read from second substream inside 0x60 grouped unit, starting mid-value.
	sub2Start := uint32(len(wrapSubstream(0xb0, sub1Body)) + 4 + 5)
	got, err := us.readDataPart(offGrouped, sub2Start+5, 12)
	if err != nil {
		t.Fatalf("readDataPart(grouped): %v", err)
	}
	if !bytes.Equal(got, sub2Val[5:17]) {
		t.Fatalf("grouped mid-slice = %q, want %q", got, sub2Val[5:17])
	}
	// Reading past substream boundary inside 0x60 must fail.
	if _, err := us.readDataPart(offGrouped, 9, uint32(len(sub1Val)+1)); err == nil {
		t.Fatal("expected error reading past 0x60 substream end")
	}

	// Empty 0x40 unit decodes with empty payload.
	u40, err := us.readUnit(offEmpty40)
	if err != nil || len(u40.payload) != 0 || u40.unitType != unitTypeAux40 {
		t.Fatalf("empty 0x40 unit: u=%+v err=%v", u40, err)
	}

	// Multi-unit continuation across 0xa0 -> 0xb0 -> 0xc0.
	wantAll := append(append(bytes.Clone(partA), partB...), partC...)
	gotMulti, err := us.readDataPart(offMulti, 9, uint32(len(wantAll)))
	if err != nil {
		t.Fatalf("readDataPart(multi): %v", err)
	}
	if !bytes.Equal(gotMulti, wantAll) {
		t.Fatalf("multi = %q, want %q", gotMulti, wantAll)
	}
	// Sub-part finishing inside the first 0xa0 unit without reading 0xb0/0xc0.
	gotSubA, err := us.readDataPart(offMulti, 9+2, 6)
	if err != nil || !bytes.Equal(gotSubA, partA[2:8]) {
		t.Fatalf("sub-part inside 0xa0 = (%q, %v), want %q", gotSubA, err, partA[2:8])
	}
	// Starting in the middle of 0xb0 and reading into 0xc0.
	wantMid := append(bytes.Clone(partB[3:]), partC[:5]...)
	gotMid, err := us.readDataPart(offMid, 4+3, uint32(len(wantMid)))
	if err != nil {
		t.Fatalf("readDataPart(mid): %v", err)
	}
	if !bytes.Equal(gotMid, wantMid) {
		t.Fatalf("mid = %q, want %q", gotMid, wantMid)
	}
	// Requesting 1 byte past final 0xc0 must fail.
	if _, err := us.readDataPart(offMulti, 9, uint32(len(wantAll)+1)); err == nil {
		t.Fatal("expected error reading past 0xc0 final unit")
	}

	// Multi-unit substream read (e.g., hash payload spanning 0xa0 -> 0xb0 -> 0xc0).
	seen := make(map[uint64]struct{})
	gotSubMulti, err := us.readSubstreamTracked(offMulti, 4, seen)
	if err != nil {
		t.Fatalf("readSubstreamTracked(multi): %v", err)
	}
	wantSubMulti := append([]byte{0xc0, 4, 0, 0, 0}, wantAll...)
	if !bytes.Equal(gotSubMulti, wantSubMulti) || len(seen) != 3 {
		t.Fatalf("multi-unit substream = (%q, units=%d), want (%q, 3)", gotSubMulti, len(seen), wantSubMulti)
	}

	// Variable-length 24-byte extended header + readSubstreamTracked (payloadOff - 4).
	gotHash, err := us.readSubstreamTracked(offHash, 4, nil)
	if err != nil {
		t.Fatalf("readSubstreamTracked: %v", err)
	}
	if !bytes.Equal(gotHash, hashBytes) {
		t.Fatalf("hash substream = %x, want %x", gotHash, hashBytes)
	}

	// Finding 2a: readSubstreamTracked must reject an interior offset even if the
	// preceding 4 bytes look like a valid substream length word.
	fakeInner := make([]byte, 16)
	binary.LittleEndian.PutUint32(fakeInner[4:8], (4<<8)|0x00) // fake 4-byte substream word inside data
	copy(fakeInner[8:12], "FAKE")
	fakeUnit := buildUnit(unitTypeStandalone, unitCompRaw, wrapSubstream(0x00, fakeInner), false, 0)
	usFake, _ := openUnitStream(bytes.NewReader(fakeUnit))
	if _, err := usFake.readSubstreamTracked(0, 4+8, nil); err == nil {
		t.Fatal("expected readSubstreamTracked to reject interior offset")
	}

	// Finding 2b: continuation unit containing a second substream (another
	// attribute) must not leak bytes across substream boundaries.
	contFirst := buildUnit(unitTypeMultiFirst, unitCompRaw, wrapSubstream(0xb0, append([]byte{0xc0, 4, 0, 0, 0}, []byte("AAAA")...)), false, 0)
	contFinalTwoSubs := buildUnit(unitTypeMultiFinal, unitCompRaw,
		append(
			wrapSubstream(0xb0, []byte("BBBB")),
			wrapSubstream(0xb0, append([]byte{0xc0, 4, 0, 0, 0}, []byte("OTHER-ATTR")...))...,
		), false, 0)
	contStream := append(bytes.Clone(contFirst), contFinalTwoSubs...)
	usCont, _ := openUnitStream(bytes.NewReader(contStream))
	gotCont, err := usCont.readDataPart(0, 9, 8)
	if err != nil || string(gotCont) != "AAAABBBB" {
		t.Fatalf("exact continuation read: got (%q, %v), want (%q, nil)", gotCont, err, "AAAABBBB")
	}
	if _, err := usCont.readDataPart(0, 9, 9); err == nil {
		t.Fatal("expected error when continuation read crosses into second substream")
	}

	// Corrupt footer must fail.
	badFooter := bytes.Clone(groupedUnit)
	badFooter[len(badFooter)-4] = 0x90 // wrong footer type
	usBad, _ := openUnitStream(bytes.NewReader(badFooter))
	if _, err := usBad.readUnit(0); err == nil {
		t.Fatal("expected error for bad unit footer")
	}
}

func TestMetadataScanRevertRecovery(t *testing.T) {
	padTo128 := func(b []byte) []byte {
		for len(b)%128 != 0 {
			b = append(b, 0)
		}
		return b
	}
	u1 := buildUnit(unitTypeMetadata, unitCompZlib, wrapSubstream(0x00, []byte("ONE")), true, 0)
	u2 := buildUnit(unitTypeMetadata, unitCompZlib, wrapSubstream(0x00, []byte("TWO")), true, 0)
	uCorrupt := bytes.Clone(u2)
	uCorrupt[len(uCorrupt)-4] ^= 0xff // break footer while keeping valid 0x77 extended header
	uRevert := buildRawUnpackedUnit(unitTypeRevert, unitCompRaw, nil, true, 0)
	u3 := buildUnit(unitTypeMetadata, unitCompZlib, wrapSubstream(0x00, []byte("THREE")), true, 0)

	// 1. Corrupt unit followed by 0x10 revert marker recovers cleanly.
	var okStream []byte
	okStream = padTo128(append(okStream, u1...))
	okStream = padTo128(append(okStream, uCorrupt...))
	okStream = padTo128(append(okStream, uRevert...))
	okStream = padTo128(append(okStream, u3...))

	us, err := openUnitStream(bytes.NewReader(okStream))
	if err != nil {
		t.Fatal(err)
	}
	scan, err := us.scanMetadataStream()
	if err != nil {
		t.Fatalf("revert recovery: %v", err)
	}
	if len(scan.units) != 2 || string(scan.data) != "ONETHREE" {
		t.Fatalf("got (%d, %q), want (2, %q)", len(scan.units), scan.data, "ONETHREE")
	}
	if scan.units[0].unitOffset != 0 || scan.units[0].dataStart != 0 || scan.units[0].dataEnd != 3 ||
		scan.units[1].dataStart != 3 || scan.units[1].dataEnd != 8 {
		t.Fatalf("unexpected metadata unit spans: %+v", scan.units)
	}

	// 2. Corrupt unit followed by ordinary 0x80 without 0x10 must fail.
	var badNoRevert []byte
	badNoRevert = padTo128(append(badNoRevert, u1...))
	badNoRevert = padTo128(append(badNoRevert, uCorrupt...))
	badNoRevert = padTo128(append(badNoRevert, u3...))
	usBad, _ := openUnitStream(bytes.NewReader(badNoRevert))
	if _, err := usBad.scanMetadataStream(); err == nil {
		t.Fatal("expected error when 0x80 follows corrupt unit without 0x10")
	}

	// 3. Corrupt unit at EOF without 0x10 must fail.
	var badEOF []byte
	badEOF = padTo128(append(badEOF, u1...))
	badEOF = padTo128(append(badEOF, uCorrupt...))
	usEOF, _ := openUnitStream(bytes.NewReader(badEOF))
	if _, err := usEOF.scanMetadataStream(); err == nil {
		t.Fatal("expected error for corrupt trailing metadata unit without 0x10")
	}

	// 4. Corrupt extended header CRC followed by 0x80 must fail.
	uBadExt := bytes.Clone(u2)
	uBadExt[8] ^= 0x01 // breaks CRC-32 of 0x77 extended header
	var badExtStream []byte
	badExtStream = padTo128(append(badExtStream, u1...))
	badExtStream = padTo128(append(badExtStream, uBadExt...))
	badExtStream = padTo128(append(badExtStream, u3...))
	usBadExt, _ := openUnitStream(bytes.NewReader(badExtStream))
	if _, err := usBadExt.scanMetadataStream(); err == nil {
		t.Fatal("expected error when extended header CRC is corrupted without 0x10")
	}

	// 5. Truncated trailing unit must fail.
	truncExact := append(padTo128(bytes.Clone(u1)), u3[:len(u3)-1]...)
	usTrunc, _ := openUnitStream(bytes.NewReader(truncExact))
	if _, err := usTrunc.scanMetadataStream(); err == nil {
		t.Fatal("expected error for truncated trailing metadata unit")
	}
	// Truncate immediately after u3's 20-byte extended header.
	truncAfterHdr := append(padTo128(bytes.Clone(u1)), u3[:20]...)
	usTruncHdr, _ := openUnitStream(bytes.NewReader(truncAfterHdr))
	if _, err := usTruncHdr.scanMetadataStream(); err == nil {
		t.Fatal("expected error for metadata unit truncated right after extended header")
	}

	// 6. Underlying I/O error at a header read must propagate immediately.
	errDisk := errors.New("simulated disk read failure")
	validTwo := append(padTo128(bytes.Clone(u1)), u3...)
	failAt := int64(len(padTo128(bytes.Clone(u1))))
	ioFailReader := &failingReaderAt{r: bytes.NewReader(validTwo), failOff: failAt, err: errDisk}
	usIOFail, err := openUnitStream(ioFailReader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := usIOFail.scanMetadataStream(); !errors.Is(err, errDisk) {
		t.Fatalf("expected disk I/O error %v, got %v", errDisk, err)
	}

	// 7. Valid 0x80 followed by 0x10 pops the reverted 0x80 unit.
	var popStream []byte
	popStream = padTo128(append(popStream, u1...))
	popStream = padTo128(append(popStream, u2...))
	popStream = padTo128(append(popStream, uRevert...))
	popStream = padTo128(append(popStream, u3...))
	usPop, _ := openUnitStream(bytes.NewReader(popStream))
	scan, err = usPop.scanMetadataStream()
	if err != nil || len(scan.units) != 2 || string(scan.data) != "ONETHREE" {
		t.Fatalf("valid-unit revert: got (%d, %q, %v), want (2, %q, nil)", len(scan.units), scan.data, err, "ONETHREE")
	}
}

type failingReaderAt struct {
	r       sizedReaderAt
	failOff int64
	err     error
}

func (f *failingReaderAt) Size() int64 { return f.r.Size() }
func (f *failingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off <= f.failOff && f.failOff < off+int64(len(p)) {
		return 0, f.err
	}
	return f.r.ReadAt(p, off)
}

func TestCacheByteBudgets(t *testing.T) {
	t.Parallel()
	// Verify unitStream cache respects maxUnitCacheBytes and evicts FIFO.
	// Build two 10 MiB raw units (total 20 MiB > 16 MiB budget).
	bigPayload := bytes.Repeat([]byte{'X'}, 10<<20)
	uA := buildUnit(unitTypeStandalone, unitCompRaw, bigPayload, false, 0)
	uB := buildUnit(unitTypeStandalone, unitCompRaw, bigPayload, false, 0)
	stream := append(bytes.Clone(uA), uB...)
	us, err := openUnitStream(bytes.NewReader(stream))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := us.readUnit(0); err != nil {
		t.Fatal(err)
	}
	if _, err := us.readUnit(int64(len(uA))); err != nil {
		t.Fatal(err)
	}
	if us.cacheBytes > maxUnitCacheBytes || len(us.cache) != 1 {
		t.Fatalf("unit cache exceeded budget: bytes=%d entries=%d limit=%d", us.cacheBytes, len(us.cache), maxUnitCacheBytes)
	}

	// Verify oversized unit (> maxUnitCacheBytes) is returned without being cached.
	oversized := buildUnit(unitTypeStandalone, unitCompZlib, make([]byte, maxUnitCacheBytes+1024), false, 0)
	usBig, err := openUnitStream(bytes.NewReader(oversized))
	if err != nil {
		t.Fatal(err)
	}
	if u, err := usBig.readUnit(0); err != nil || len(u.payload) != int(maxUnitCacheBytes+1024) {
		t.Fatalf("oversized readUnit: err=%v", err)
	}
	if len(usBig.cache) != 0 || usBig.cacheBytes != 0 {
		t.Fatalf("oversized unit should not be cached: entries=%d bytes=%d", len(usBig.cache), usBig.cacheBytes)
	}
}

func TestRealMacFixturesContainerAndUnits(t *testing.T) {
	t.Parallel()
	fixtures := []struct {
		name     string
		method   string
		password string
	}{
		{"mac-files.tib", "", ""},
		{"mac-files-incremental.tib", "", ""},
		{"mac-files-chain-3slices.tib", "", ""},
		{"mac-files-chain-retention.tib", "", ""},
		{"mac-files-20000-killed-resumed.tib", "", ""},
		{"mac-posix.tib", "", ""},
		{"mac-disk.tib", "", ""},
		{"mac-files-aes128-password-tibpass.tib", "aes128", "tibpass"},
		{"mac-files-aes192-password-tibpass.tib", "aes192", "tibpass"},
		{"mac-files-aes256-password-tibpass.tib", "aes256", "tibpass"},
		{"mac-files-aes256-incremental-password-tibpass.tib", "aes256", "tibpass"},
	}

	fix := fixturesDir(t)
	for _, tc := range fixtures {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tibPath := filepath.Join(fix, tc.name)
			metaPath := tibPath + ".metadata"

			c, err := openContainer(tibPath)
			if err != nil {
				t.Fatalf("openContainer: %v", err)
			}
			defer c.Close()
			if c.blockSize != 4096 || c.Size() <= 0 {
				t.Fatalf("unexpected container geometry: B=%d size=%d", c.blockSize, c.Size())
			}

			dataStream, err := openUnitStream(c)
			if err != nil {
				t.Fatalf("openUnitStream(data): %v", err)
			}
			mf, err := os.Open(metaPath)
			if err != nil {
				t.Fatalf("open metadata: %v", err)
			}
			defer mf.Close()
			minfo, err := mf.Stat()
			if err != nil {
				t.Fatal(err)
			}
			metaStream, err := openUnitStream(io.NewSectionReader(mf, 0, minfo.Size()))
			if err != nil {
				t.Fatalf("openUnitStream(meta): %v", err)
			}

			if tc.method == "" {
				if dataStream.encrypted || metaStream.encrypted {
					t.Fatalf("expected plaintext streams, got data=%v meta=%v", dataStream.encrypted, metaStream.encrypted)
				}
			} else {
				if !dataStream.encrypted || dataStream.method != tc.method {
					t.Fatalf("data encryption = (%v, %q), want (true, %q)", dataStream.encrypted, dataStream.method, tc.method)
				}
				if !metaStream.encrypted || metaStream.method != tc.method {
					t.Fatalf("meta encryption = (%v, %q), want (true, %q)", metaStream.encrypted, metaStream.method, tc.method)
				}
				if err := dataStream.unlock("wrong"); !errors.Is(err, ErrWrongPassword) {
					t.Fatalf("data wrong password = %v, want ErrWrongPassword", err)
				}
				if err := metaStream.unlock("wrong"); !errors.Is(err, ErrWrongPassword) {
					t.Fatalf("meta wrong password = %v, want ErrWrongPassword", err)
				}
				if err := dataStream.unlock(tc.password); err != nil {
					t.Fatalf("data unlock: %v", err)
				}
				if err := metaStream.unlock(tc.password); err != nil {
					t.Fatalf("meta unlock: %v", err)
				}
			}

			// Every real fixture's metadata stream must scan cleanly.
			scan, err := metaStream.scanMetadataStream()
			if err != nil {
				t.Fatalf("scanMetadataStream: %v", err)
			}
			if len(scan.units) == 0 || len(scan.data) == 0 {
				t.Fatalf("empty metadata scan: units=%d bytes=%d", len(scan.units), len(scan.data))
			}

			// Walk data units sequentially from firstUnitOffset to verify every
			// unit header, footer, and decompression across the real container.
			align := dataStream.scanAlign()
			pos := dataStream.firstUnitOffset
			dataUnits := 0
			for pos+4 <= c.Size() {
				u, err := dataStream.readUnitUncached(pos)
				if err != nil {
					// Skip aligned zero padding (plaintext holes/gaps) or a 16-byte
					// IV block written at the start of an appended encrypted slice.
					var w [4]byte
					if rerr := readFullAt(dataStream.r, w[:], pos); rerr == nil && binary.LittleEndian.Uint32(w[:]) == 0 {
						pos = nextAligned(pos, align)
						continue
					}
					if dataStream.encrypted {
						nextPos := nextAligned(pos, align)
						if _, nextErr := dataStream.readUnitUncached(nextPos); nextErr == nil {
							pos = nextPos
							continue
						}
					}
					t.Fatalf("data unit at 0x%x failed: %v", pos, err)
				}
				dataUnits++
				pos = u.nextOff
			}
			if dataUnits == 0 {
				t.Fatal("found zero data units in container")
			}
		})
	}
}

func TestRealMacMetadataCorruptionRejected(t *testing.T) {
	fix := fixturesDir(t)
	filesMeta := filepath.Join(fix, "mac-files.tib.metadata")
	raw, err := os.ReadFile(filesMeta)
	if err != nil {
		t.Fatal(err)
	}

	// Corrupt second extended header CRC (unit 2 starts at 0x80).
	badCRC := bytes.Clone(raw)
	badCRC[0x84] ^= 0x01
	usBadCRC, err := openUnitStream(bytes.NewReader(badCRC))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := usBadCRC.scanMetadataStream(); err == nil {
		t.Fatal("expected error for corrupted second extended header CRC")
	}

	// Simulated disk read failure at second header must propagate.
	errDisk := errors.New("simulated EIO")
	usIO, err := openUnitStream(&failingReaderAt{r: bytes.NewReader(raw), failOff: 0x80, err: errDisk})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := usIO.scanMetadataStream(); !errors.Is(err, errDisk) {
		t.Fatalf("expected disk error %v, got %v", errDisk, err)
	}

	// Removing last byte of metadata file must fail.
	usShort, err := openUnitStream(bytes.NewReader(raw[:len(raw)-1]))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := usShort.scanMetadataStream(); err == nil {
		t.Fatal("expected error for metadata file missing final byte")
	}

	// Truncating mac-files-incremental.tib.metadata immediately after the
	// fourth extended header (at 0x714) must fail rather than silently dropping
	// the second session.
	incMeta := filepath.Join(fix, "mac-files-incremental.tib.metadata")
	incRaw, err := os.ReadFile(incMeta)
	if err != nil {
		t.Fatal(err)
	}
	if len(incRaw) <= 0x714 {
		t.Fatalf("unexpected mac-files-incremental.tib.metadata size %d", len(incRaw))
	}
	usIncTrunc, err := openUnitStream(bytes.NewReader(incRaw[:0x714]))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := usIncTrunc.scanMetadataStream(); err == nil {
		t.Fatal("expected error for incremental metadata truncated at 0x714")
	}
}

// openContainerVolumes opens a container directly from pre-opened volume readers
// in sequence order (1..N).
func openContainerVolumes(readers ...sizedReaderAt) (*container, error) {
	if len(readers) == 0 {
		return nil, errors.New("no container volumes provided")
	}
	var first volumeHeader
	vols := make([]containerVolume, 0, len(readers))
	for i, r := range readers {
		vh, err := readVolumeHeader(r)
		if err != nil {
			return nil, fmt.Errorf("volume %d: %w", i+1, err)
		}
		if !isContainerVariant(vh.variant) {
			return nil, fmt.Errorf("volume %d: not a container volume (variant %d)", i+1, vh.variant)
		}
		if vh.sequence != uint32(i+1) {
			return nil, fmt.Errorf("volume %d: sequence %d, expected %d", i+1, vh.sequence, i+1)
		}
		if i == 0 {
			first = vh
			if vh.volumeBlocks == 0 && len(readers) > 1 {
				return nil, errors.New("single-volume container header with multiple volumes")
			}
		} else {
			if vh.archiveID != first.archiveID {
				return nil, fmt.Errorf("volume %d: archive ID mismatch", i+1)
			}
			if vh.blockSize != first.blockSize {
				return nil, fmt.Errorf("volume %d: block size %d, expected %d", i+1, vh.blockSize, first.blockSize)
			}
			if vh.volumeBlocks != first.volumeBlocks {
				return nil, fmt.Errorf("volume %d: volume capacity %d, expected %d", i+1, vh.volumeBlocks, first.volumeBlocks)
			}
		}
		vols = append(vols, containerVolume{
			r:             r,
			size:          r.Size(),
			sequence:      vh.sequence,
			headerInvalid: vh.hasChecksum && !vh.checksumValid,
		})
	}
	return newContainer(first.blockSize, first.volumeBlocks, vols)
}

func (u *unitStream) readDataPart(unitOff int64, inUnitOff, length uint32) ([]byte, error) {
	if length == 0 {
		return nil, nil
	}
	var buf bytes.Buffer
	buf.Grow(min(int(length), 64<<10))
	if err := u.copyDataPart(&buf, unitOff, inUnitOff, length); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
