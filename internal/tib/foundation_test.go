package tib

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/atdt/untib/internal/gost"
)

func TestCursorBasicsAndStickyError(t *testing.T) {
	var buf []byte
	buf = append(buf, 0x11)
	buf = binary.LittleEndian.AppendUint16(buf, 0x2233)
	buf = append(buf, 0x44, 0x55, 0x66)
	buf = binary.LittleEndian.AppendUint32(buf, 0x778899aa)
	buf = binary.LittleEndian.AppendUint64(buf, 0xdead010203040506)
	// UTF-16LE "hi" with u32 length 2
	buf = binary.LittleEndian.AppendUint32(buf, 2)
	buf = append(buf, 'h', 0, 'i', 0)

	c := newCursor(buf)
	if got := c.u8(); got != 0x11 {
		t.Fatalf("u8 = %x", got)
	}
	if got := c.u16(); got != 0x2233 {
		t.Fatalf("u16 = %x", got)
	}
	if got := c.u24(); got != 0x665544 {
		t.Fatalf("u24 = %x", got)
	}
	if got := c.u32(); got != 0x778899aa {
		t.Fatalf("u32 = %x", got)
	}
	if got := c.u64Low48(); got != 0x010203040506 {
		t.Fatalf("u64Low48 = %x", got)
	}
	if got := c.utf16U32(); got != "hi" {
		t.Fatalf("utf16U32 = %q", got)
	}
	if c.err != nil || c.remaining() != 0 {
		t.Fatalf("unexpected err=%v rem=%d", c.err, c.remaining())
	}
	// Reading past EOF sets sticky error.
	_ = c.u8()
	if c.err == nil {
		t.Fatal("expected EOF error")
	}
	err1 := c.err
	_ = c.u32()
	if c.err != err1 {
		t.Fatal("sticky error changed")
	}
}

func TestScryptRFC7914Vectors(t *testing.T) {
	cases := []struct {
		pw, salt string
		n, r, p  int
		wantHex  string
	}{
		{
			"", "", 16, 1, 1,
			"77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442" +
				"fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
		},
		{
			"password", "NaCl", 1024, 8, 16,
			"fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162" +
				"2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
		},
	}
	for _, tc := range cases {
		got, err := scryptKey(sha256.New, tc.pw, []byte(tc.salt), tc.n, tc.r, tc.p, 64)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(got) != tc.wantHex {
			t.Errorf("scrypt(%q,%q,N=%d) mismatch:\ngot  %x\nwant %s", tc.pw, tc.salt, tc.n, got, tc.wantHex)
		}
	}
}

func pseudoBytes(seed byte, n int) []byte {
	out := make([]byte, n)
	x := uint32(seed)*1103515245 + 12345
	for i := range out {
		x = x*1103515245 + 12345
		out[i] = byte(x >> 16)
	}
	return out
}

func wrapKeyForTest(t *testing.T, ct cipherType, key []byte, pw string, salt, challenge []byte, kdf string, log2N, r, p byte) []byte {
	t.Helper()
	spec := cipherSpecs[ct]
	var kek []byte
	var err error
	var slotPayload []byte
	var slotTag byte

	switch kdf {
	case "iterated":
		slotTag = tagIteratedKey
		kek = iteratedHash(spec.newHash, []byte(pw), salt, 1001)[:len(key)]
	case "pbkdf2":
		slotTag = tagKDFKey
		kek, err = pbkdf2.Key(spec.newHash, pw, salt, 1<<log2N, len(key))
		if err != nil {
			t.Fatal(err)
		}
	case "scrypt":
		slotTag = tagKDFKey
		kek, err = scryptKey(spec.newHash, pw, salt, 1<<log2N, int(r), int(p), len(key))
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unknown kdf %q", kdf)
	}

	blk, err := spec.newBlock(kek)
	if err != nil {
		t.Fatal(err)
	}
	bs := spec.blockSize
	iv := salt[len(salt)-bs:]
	var wrapped []byte
	if len(kek) == 24 && bs == aes.BlockSize {
		// CBC-CS3 ciphertext stealing wrap.
		p0, p1 := key[:bs], key[bs:]
		var x0 [aes.BlockSize]byte
		subtle.XORBytes(x0[:], p0, iv)
		var c0 [aes.BlockSize]byte
		blk.Encrypt(c0[:], x0[:])
		var x1 [aes.BlockSize]byte
		subtle.XORBytes(x1[:len(p1)], p1, c0[:])
		copy(x1[len(p1):], c0[len(p1):])
		var c1 [aes.BlockSize]byte
		blk.Encrypt(c1[:], x1[:])
		wrapped = append(c1[:], c0[:len(p1)]...)
	} else {
		wrapped = make([]byte, len(key))
		cipher.NewCBCEncrypter(blk, iv).CryptBlocks(wrapped, key)
	}

	slotPayload = append(slotPayload, salt...)
	slotPayload = append(slotPayload, wrapped...)
	if slotTag == tagKDFKey {
		slotPayload = append(slotPayload, log2N, r, p, 0)
	}

	dataBlk, err := spec.newBlock(key)
	if err != nil {
		t.Fatal(err)
	}
	enc := make([]byte, bs)
	dataBlk.Encrypt(enc, challenge)
	check := iteratedHash(spec.newHash, enc, challenge, 1001)[:4]
	verifyPayload := append(bytes.Clone(challenge), check...)

	var blob []byte
	blob = append(blob, byte(ct))
	appendTLV := func(tag byte, payload []byte) {
		blob = append(blob, tag, byte(len(payload)/4-1))
		blob = append(blob, payload...)
	}
	appendTLV(slotTag, slotPayload)
	appendTLV(tagVerify, verifyPayload)
	blob = append(blob, tagEnd)
	blob = binary.LittleEndian.AppendUint32(blob, ^crc32.ChecksumIEEE(blob))
	return blob
}

func TestUnwrapKeyRoundTrip(t *testing.T) {
	kdfs := []struct {
		name        string
		log2N, r, p byte
	}{
		{"iterated", 0, 0, 0},
		{"pbkdf2", 6, 0, 0},
		{"scrypt", 4, 1, 1},
	}
	for _, keyLen := range []int{16, 24, 32} {
		for _, kdf := range kdfs {
			key := pseudoBytes(byte(100+keyLen), keyLen)
			salt := pseudoBytes(byte(200+keyLen), keyLen)
			challenge := pseudoBytes(33, aes.BlockSize)
			pw := "pässwörd-123"
			blob := wrapKeyForTest(t, cipherAES, key, pw, salt, challenge, kdf.name, kdf.log2N, kdf.r, kdf.p)
			wantName := cipherSpecs[cipherAES].name(keyLen)
			if got := encryptionName(blob); got != wantName {
				t.Fatalf("encryptionName = %q, want %q", got, wantName)
			}
			dk, err := unwrapKey(blob, pw)
			if err != nil {
				t.Fatalf("AES-%d/%s unwrapKey: %v", keyLen*8, kdf.name, err)
			}
			if dk.cipher != cipherAES || !bytes.Equal(dk.key, key) {
				t.Fatalf("AES-%d/%s key mismatch", keyLen*8, kdf.name)
			}
			if _, err := unwrapKey(blob, "wrong"); !errors.Is(err, ErrWrongPassword) {
				t.Fatalf("AES-%d/%s wrong password err = %v", keyLen*8, kdf.name, err)
			}
		}
	}

	for _, kdf := range kdfs {
		key := pseudoBytes(40, gost.KeySize)
		salt := pseudoBytes(41, gost.KeySize)
		challenge := pseudoBytes(42, gost.BlockSize)
		pw := "пароль-123"
		blob := wrapKeyForTest(t, cipherGOST, key, pw, salt, challenge, kdf.name, kdf.log2N, kdf.r, kdf.p)
		if got := encryptionName(blob); got != "gost" {
			t.Fatalf("encryptionName = %q, want gost", got)
		}
		dk, err := unwrapKey(blob, pw)
		if err != nil {
			t.Fatalf("GOST/%s unwrapKey: %v", kdf.name, err)
		}
		if dk.cipher != cipherGOST || !bytes.Equal(dk.key, key) {
			t.Fatalf("GOST/%s key mismatch", kdf.name)
		}
		if _, err := unwrapKey(blob, "wrong"); !errors.Is(err, ErrWrongPassword) {
			t.Fatalf("GOST/%s wrong password err = %v", kdf.name, err)
		}
	}
}

func TestPasswordOnlySchemes(t *testing.T) {
	md5Blob := make([]byte, 21)
	md5Blob[0] = byte(cipherNone)
	crcBlob := make([]byte, 5)
	crcBlob[0] = byte(cipherPasswordCRC)

	cases := []struct {
		name string
		blob []byte
		want bool
	}{
		{"empty", nil, false},
		{"scheme0-valid", md5Blob, true},
		{"scheme0-short", md5Blob[:20], false},
		{"scheme0-long", append(bytes.Clone(md5Blob), 0), false},
		{"scheme2-valid", crcBlob, true},
		{"scheme2-short", crcBlob[:4], false},
		{"scheme2-long", append(bytes.Clone(crcBlob), 0), false},
		{"aes-21-bytes", append([]byte{byte(cipherAES)}, make([]byte, 20)...), false},
		{"gost-5-bytes", append([]byte{byte(cipherGOST)}, make([]byte, 4)...), false},
	}
	for _, tc := range cases {
		if got := isPasswordOnly(tc.blob); got != tc.want {
			t.Errorf("%s: isPasswordOnly = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestEncBlobTrimmedChecksum(t *testing.T) {
	key := pseudoBytes(11, 32)
	pw := "tibpass"
	base := wrapKeyForTest(t, cipherAES, key, pw, pseudoBytes(12, 32), pseudoBytes(13, 16), "iterated", 0, 0, 0)
	// Insert a dummy 4-byte TLV entry (tag 0x70, words=0) right before 0xff with
	// precomputed payloads yielding ^CRC-32 values that end in 1..4 zero bytes.
	bodyPrefix := base[:len(base)-5]
	for _, tc := range []struct {
		name    string
		nonce   [4]byte
		wantCRC uint32
		crcLen  int
	}{
		{"3-byte-crc", [4]byte{0x33, 0x41, 0x91, 0x45}, 0x00123456, 3},
		{"2-byte-crc", [4]byte{0x35, 0x37, 0x50, 0xf8}, 0x00001234, 2},
		{"1-byte-crc", [4]byte{0x2a, 0x8c, 0x93, 0xcc}, 0x00000012, 1},
		{"0-byte-crc", [4]byte{0x54, 0xee, 0x9f, 0x98}, 0x00000000, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := append(bytes.Clone(bodyPrefix), 0x70, 0x00, tc.nonce[0], tc.nonce[1], tc.nonce[2], tc.nonce[3], tagEnd)
			if got := ^crc32.ChecksumIEEE(body); got != tc.wantCRC {
				t.Fatalf("vector CRC mismatch: got 0x%08x, want 0x%08x", got, tc.wantCRC)
			}
			var crcBuf [4]byte
			binary.LittleEndian.PutUint32(crcBuf[:], tc.wantCRC)

			trimmed := append(bytes.Clone(body), crcBuf[:tc.crcLen]...)
			dk, err := unwrapKey(trimmed, pw)
			if err != nil {
				t.Fatalf("unwrapKey(trimmed len=%d): %v", tc.crcLen, err)
			}
			if !bytes.Equal(dk.key, key) {
				t.Fatal("key mismatch")
			}
			// Full 4-byte untrimmed form must also be accepted.
			full := append(bytes.Clone(body), crcBuf[:]...)
			if _, err := unwrapKey(full, pw); err != nil {
				t.Fatalf("unwrapKey(untrimmed): %v", err)
			}
			// Extra trailing byte past 4-byte checksum must be rejected.
			extra := append(bytes.Clone(full), 0)
			if _, err := unwrapKey(extra, pw); err == nil || !strings.Contains(err.Error(), "trailing") {
				t.Fatalf("expected trailing bytes error, got %v", err)
			}
		})
	}
}

func TestUnwrapKeyErrors(t *testing.T) {
	if _, err := unwrapKey([]byte{1}, "pw"); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected truncated error, got %v", err)
	}
	if _, err := unwrapKey([]byte{1, 0x04, 0x04}, "pw"); err == nil {
		t.Fatal("expected error for truncated TLV entry")
	}
	if _, err := unwrapKey([]byte{1, 0xff}, "pw"); err == nil || !strings.Contains(err.Error(), "CRC-32") {
		t.Fatalf("expected CRC error for missing checksum, got %v", err)
	}
	blob := wrapKeyForTest(t, cipherAES, pseudoBytes(1, 32), "pw", pseudoBytes(2, 32), pseudoBytes(3, 16), "iterated", 0, 0, 0)
	badCRC := bytes.Clone(blob)
	badCRC[len(badCRC)-1] ^= 1
	if _, err := unwrapKey(badCRC, "pw"); err == nil || !strings.Contains(err.Error(), "CRC-32") {
		t.Fatalf("expected CRC error, got %v", err)
	}
	unknown := []byte{9, 0xff}
	unknown = binary.LittleEndian.AppendUint32(unknown, ^crc32.ChecksumIEEE(unknown))
	if _, err := unwrapKey(unknown, "pw"); err == nil || !strings.Contains(err.Error(), "unsupported encryption type 9") {
		t.Fatalf("expected unsupported cipher error, got %v", err)
	}
}

func TestReadWinRecordEnd104(t *testing.T) {
	valid := []byte{recEnd, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00}
	rec, err := readWinRecord(bytes.NewReader(valid), 0, defaultMaxRecordSize)
	if err != nil {
		t.Fatalf("valid record 104: %v", err)
	}
	if rec.typ != recEnd || rec.start != 0 || rec.end != 7 || len(rec.data) != 0 {
		t.Fatalf("unexpected record 104: %+v", rec)
	}

	// Bare 1-byte record 104 without DEFLATE stream and CRC must be rejected.
	if _, err := readWinRecord(bytes.NewReader([]byte{recEnd}), 0, defaultMaxRecordSize); err == nil {
		t.Fatal("expected error for truncated 1-byte record 104")
	}

	// Corrupted CRC-32 on record 104 must be rejected.
	badCRC := []byte{recEnd, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00}
	if _, err := readWinRecord(bytes.NewReader(badCRC), 0, defaultMaxRecordSize); err == nil || !strings.Contains(err.Error(), "CRC-32") {
		t.Fatalf("expected CRC-32 error, got %v", err)
	}

	// Non-empty record 104 must hit the zero-byte decompression limit immediately.
	nonEmpty := packWinRecord(t, recEnd, []byte("x"))
	if _, err := readWinRecord(bytes.NewReader(nonEmpty), 0, defaultMaxRecordSize); !errors.Is(err, errDecompressedLimit) {
		t.Fatalf("non-empty record 104 err = %v, want errDecompressedLimit", err)
	}

	// Missing record 104 before slice trailer must be rejected.
	cfg := packWinRecord(t, recConfig, buildWinConfigV52(nil))
	noEnd := append(bytes.Clone(cfg), make([]byte, fileTrailerSize)...)
	s := trailerSlice{start: 0, end: int64(len(noEnd)), metaOffset: 0}
	if _, err := readWinMetadata(bytes.NewReader(noEnd), s); err == nil || !strings.Contains(err.Error(), "missing end record") {
		t.Fatalf("missing end record err = %v", err)
	}
}

func TestDecryptReaderRandomAccess(t *testing.T) {
	for _, ct := range []cipherType{cipherAES, cipherGOST} {
		spec := cipherSpecs[ct]
		bs := spec.blockSize
		key := pseudoBytes(byte(10+ct), 32)
		iv := pseudoBytes(byte(20+ct), bs)
		pt := pseudoBytes(byte(30+ct), bs*10)

		blk, err := spec.newBlock(key)
		if err != nil {
			t.Fatal(err)
		}
		ctBuf := make([]byte, len(pt))
		cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ctBuf, pt)
		raw := append(bytes.Clone(iv), ctBuf...)

		dr, err := newDecryptReader(bytes.NewReader(raw), dataKey{cipher: ct, key: key})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dr.ReadAt(make([]byte, 4), -1); err == nil {
			t.Fatalf("ct=%d ReadAt(-1) should return error", ct)
		}
		for _, tc := range [][2]int{{bs, len(pt)}, {bs + 3, 17}, {bs*5 + 1, bs*3 + 5}} {
			off, n := tc[0], tc[1]
			got := make([]byte, n)
			readN, err := dr.ReadAt(got, int64(off))
			if err != nil || readN != n {
				t.Fatalf("ct=%d ReadAt(%d,%d) = %d, %v", ct, off, n, readN, err)
			}
			want := pt[off-bs : off-bs+n]
			if !bytes.Equal(got, want) {
				t.Fatalf("ct=%d ReadAt(%d,%d) mismatch", ct, off, n)
			}
		}
	}
}

func TestDiscoverWindowsAndSegments(t *testing.T) {
	dir := t.TempDir()
	ak := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	vk1 := [4]byte{0x11, 0, 0, 0}
	vk2 := [4]byte{0x22, 0, 0, 0}
	vk3 := [4]byte{0x33, 0, 0, 0}

	d1 := []byte("volume-one-payload")
	d2 := []byte("volume-two-end-slice1")
	d3 := []byte("volume-three-slice2")

	h1 := buildWinHeader(ak, vk1, 1)
	h2 := buildWinHeader(ak, vk2, 2)
	h3 := buildWinHeader(ak, vk3, 3)

	// Slice 1 spans vol1 + vol2 (volume trailer on vol2); slice 2 is vol3 (volume trailer on vol3).
	f2 := buildWinTrailer(h2, []trailerEntry{{vk1, uint64(len(d1))}, {vk2, uint64(len(d2))}})
	f3 := buildWinTrailer(h3, []trailerEntry{{vk1, uint64(len(d1))}, {vk2, uint64(len(d2))}, {vk3, uint64(len(d3))}})

	p1 := filepath.Join(dir, "a.tib")
	p2 := filepath.Join(dir, "b.tib")
	p3 := filepath.Join(dir, "c.tib")
	if err := os.WriteFile(p1, append(bytes.Clone(h1), d1...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p2, append(append(bytes.Clone(h2), d2...), f2...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p3, append(append(bytes.Clone(h3), d3...), f3...), 0o600); err != nil {
		t.Fatal(err)
	}

	// Passing volume 1 of slice 1 discovers slice 1 ([p1, p2]); passing p3 discovers both slices.
	s1, err := discoverWindows(p1, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(s1) != 1 || len(s1[0]) != 2 {
		t.Fatalf("discoverWindows(p1) = %+v, want 1 slice of 2 volumes", s1)
	}
	slices, err := discoverWindows(p3, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(slices) != 2 || len(slices[0]) != 2 || len(slices[1]) != 1 {
		t.Fatalf("unexpected slice grouping: %+v", slices)
	}

	segs := newSegments()
	defer segs.Close()
	for _, sl := range slices {
		for _, v := range sl {
			segs.append(v.path, v.payloadOffset, v.size)
		}
	}
	want := append(append(bytes.Clone(d1), d2...), d3...)
	if segs.Size() != int64(len(want)) {
		t.Fatalf("Size = %d, want %d", segs.Size(), len(want))
	}

	// Verify concurrent ReadAt across segment boundaries under -race.
	var wg sync.WaitGroup
	for id := range 8 {
		wg.Go(func() {
			for off := range len(want) {
				buf := make([]byte, len(want)-off+5)
				n, err := segs.ReadAt(buf, int64(off))
				if !errors.Is(err, io.EOF) || n != len(want)-off {
					t.Errorf("goroutine %d off %d: n=%d err=%v", id, off, n, err)
					return
				}
				if !bytes.Equal(buf[:n], want[off:]) {
					t.Errorf("goroutine %d off %d: data mismatch", id, off)
					return
				}
			}
		})
	}
	wg.Wait()
}

// A volume trailer size of 2^63 or more must not wrap to a negative int64 and
// slip past the truncation check.
func TestDiscoverRejectsOversizedTrailerSize(t *testing.T) {
	sizes := []uint64{1 << 63, 1<<64 - 1, 1<<63 - 1}
	for _, size := range sizes {
		t.Run(fmt.Sprintf("windows-%#x", size), func(t *testing.T) {
			dir := t.TempDir()
			ak := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
			vk1 := [4]byte{0x11, 0, 0, 0}
			vk2 := [4]byte{0x22, 0, 0, 0}
			d1 := []byte("volume-one")
			d2 := []byte("volume-two")
			h1 := buildWinHeader(ak, vk1, 1)
			h2 := buildWinHeader(ak, vk2, 2)
			f2 := buildWinTrailer(h2, []trailerEntry{{vk1, size}, {vk2, uint64(len(d2))}})
			p1 := filepath.Join(dir, "a.tib")
			p2 := filepath.Join(dir, "b.tib")
			if err := os.WriteFile(p1, append(bytes.Clone(h1), d1...), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p2, append(append(bytes.Clone(h2), d2...), f2...), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := discoverWindows(p1, true)
			if err == nil || !strings.Contains(err.Error(), "truncated") {
				t.Fatalf("discoverWindows err = %v, want truncated error", err)
			}
		})
		t.Run(fmt.Sprintf("4468-%#x", size), func(t *testing.T) {
			dir := t.TempDir()
			d1 := []byte("volume-one")
			d2 := []byte("volume-two")
			v1 := append(build4468Header(0x55667788, 1), d1...)
			v2 := append(append(build4468Header(0x55667788, 2), d2...),
				build4468Trailer([]uint64{size, uint64(len(d2))})...)
			p1 := filepath.Join(dir, "a.tib")
			p2 := filepath.Join(dir, "b.tib")
			if err := os.WriteFile(p1, v1, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p2, v2, 0o600); err != nil {
				t.Fatal(err)
			}
			_, _, err := discover4468(p1, true)
			if err == nil || !strings.Contains(err.Error(), "truncated") {
				t.Fatalf("discover4468 err = %v, want truncated error", err)
			}
		})
	}
}

type testHeaderSpec struct {
	length       uint16
	variant      uint16
	archiveID    [8]byte
	volumeKey    [4]byte
	sequence     uint32
	field1C      uint32
	volumeBlocks uint32
	tail         []byte // bytes appended after declared header length
}

func buildTestVolumeHeader(s testHeaderSpec) []byte {
	var full [0x24]byte
	binary.LittleEndian.PutUint32(full[0:4], magicA2B9)
	binary.LittleEndian.PutUint16(full[4:6], s.length)
	binary.LittleEndian.PutUint16(full[6:8], s.variant)
	copy(full[8:16], s.archiveID[:])
	copy(full[16:20], s.volumeKey[:])
	binary.LittleEndian.PutUint32(full[20:24], s.sequence)
	binary.LittleEndian.PutUint32(full[0x1C:0x20], s.field1C)
	binary.LittleEndian.PutUint32(full[0x20:0x24], s.volumeBlocks)

	n := int(s.length)
	if n > len(full) {
		hdr := make([]byte, n)
		copy(hdr, full[:])
		return append(hdr, s.tail...)
	}
	hdr := bytes.Clone(full[:n])
	if n > 0x18 {
		clear(hdr[0x18:min(0x1C, n)])
		var csum [4]byte
		binary.LittleEndian.PutUint32(csum[:], adler32.Checksum(hdr))
		copy(hdr[0x18:min(0x1C, n)], csum[:])
	}
	return append(hdr, s.tail...)
}

func TestReadVolumeHeaderVariantsAndLengths(t *testing.T) {
	aid := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	vk := [4]byte{9, 10, 11, 12}
	garbage := []byte{0xFF, 0xFF, 0xFF, 0xFF}

	validCases := []struct {
		name              string
		spec              testHeaderSpec
		wantHasChecksum   bool
		wantPayloadOffset int64
		wantBlockSize     uint32
		wantVolumeBlocks  uint32
	}{
		{
			name:              "trailer-24-no-checksum",
			spec:              testHeaderSpec{length: 24, variant: 0, archiveID: aid, volumeKey: vk, sequence: 1, tail: garbage},
			wantHasChecksum:   false,
			wantPayloadOffset: 24,
		},
		{
			name:              "trailer-28-default-payload",
			spec:              testHeaderSpec{length: 28, variant: 0, archiveID: aid, volumeKey: vk, sequence: 1, tail: garbage},
			wantHasChecksum:   true,
			wantPayloadOffset: 28,
		},
		{
			name:              "trailer-32-zero-payload-defaults",
			spec:              testHeaderSpec{length: 32, variant: 0, archiveID: aid, volumeKey: vk, sequence: 1, field1C: 0},
			wantHasChecksum:   true,
			wantPayloadOffset: 32,
		},
		{
			name:              "trailer-32-custom-payload",
			spec:              testHeaderSpec{length: 32, variant: 0, archiveID: aid, volumeKey: vk, sequence: 1, field1C: 64},
			wantHasChecksum:   true,
			wantPayloadOffset: 64,
		},
		{
			name:             "container-32-variant3-zero-capacity",
			spec:             testHeaderSpec{length: 32, variant: 3, archiveID: aid, volumeKey: vk, sequence: 1, field1C: 4096, tail: garbage},
			wantHasChecksum:  true,
			wantBlockSize:    4096,
			wantVolumeBlocks: 0,
		},
		{
			name:             "container-33-partial-capacity",
			spec:             testHeaderSpec{length: 33, variant: 1, archiveID: aid, volumeKey: vk, sequence: 1, field1C: 512, volumeBlocks: 0x00000005, tail: garbage},
			wantHasChecksum:  true,
			wantBlockSize:    512,
			wantVolumeBlocks: 0x05,
		},
		{
			name:             "container-34-partial-capacity",
			spec:             testHeaderSpec{length: 34, variant: 1, archiveID: aid, volumeKey: vk, sequence: 1, field1C: 4096, volumeBlocks: 0x00000205, tail: garbage},
			wantHasChecksum:  true,
			wantBlockSize:    4096,
			wantVolumeBlocks: 0x0205,
		},
		{
			name:             "container-35-partial-capacity",
			spec:             testHeaderSpec{length: 35, variant: 1, archiveID: aid, volumeKey: vk, sequence: 1, field1C: 65536, volumeBlocks: 0x00030205, tail: garbage},
			wantHasChecksum:  true,
			wantBlockSize:    65536,
			wantVolumeBlocks: 0x030205,
		},
		{
			name:             "container-36-full-capacity",
			spec:             testHeaderSpec{length: 36, variant: 1, archiveID: aid, volumeKey: vk, sequence: 2, field1C: 4096, volumeBlocks: 100},
			wantHasChecksum:  true,
			wantBlockSize:    4096,
			wantVolumeBlocks: 100,
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildTestVolumeHeader(tc.spec)
			got, err := readVolumeHeader(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("readVolumeHeader: %v", err)
			}
			if got.archiveID != tc.spec.archiveID || got.volumeKey != tc.spec.volumeKey || got.sequence != tc.spec.sequence {
				t.Fatalf("identity mismatch: %+v", got)
			}
			if got.hasChecksum != tc.wantHasChecksum || !got.checksumValid {
				t.Fatalf("checksum: has=%v valid=%v, want has=%v valid=true", got.hasChecksum, got.checksumValid, tc.wantHasChecksum)
			}
			if got.payloadOffset != tc.wantPayloadOffset || got.blockSize != tc.wantBlockSize || got.volumeBlocks != tc.wantVolumeBlocks {
				t.Fatalf("fields: payload=%d block=%d cap=%d, want %d/%d/%d",
					got.payloadOffset, got.blockSize, got.volumeBlocks,
					tc.wantPayloadOffset, tc.wantBlockSize, tc.wantVolumeBlocks)
			}
		})
	}

	baseContainer := testHeaderSpec{length: 36, variant: 1, archiveID: aid, volumeKey: vk, sequence: 1, field1C: 4096}
	invalidCases := []struct {
		name string
		spec testHeaderSpec
	}{
		{"trailer-too-short", testHeaderSpec{length: 23, variant: 0}},
		{"trailer-too-long", testHeaderSpec{length: 33, variant: 0}},
		{"container-too-short", testHeaderSpec{length: 31, variant: 1, volumeKey: vk, sequence: 1, field1C: 4096}},
		{"container-too-long", testHeaderSpec{length: 37, variant: 1, volumeKey: vk, sequence: 1, field1C: 4096}},
		{"unknown-even-variant", testHeaderSpec{length: 32, variant: 2}},
		{"container-zero-volkey", func() testHeaderSpec { s := baseContainer; s.volumeKey = [4]byte{}; return s }()},
		{"container-zero-sequence", func() testHeaderSpec { s := baseContainer; s.sequence = 0; return s }()},
		{"container-block-too-small", func() testHeaderSpec { s := baseContainer; s.field1C = 256; return s }()},
		{"container-block-too-large", func() testHeaderSpec { s := baseContainer; s.field1C = 131072; return s }()},
		{"container-block-non-pow2", func() testHeaderSpec { s := baseContainer; s.field1C = 3000; return s }()},
		{"container-capacity-1", func() testHeaderSpec { s := baseContainer; s.volumeBlocks = 1; return s }()},
		{"container-capacity-2", func() testHeaderSpec { s := baseContainer; s.volumeBlocks = 2; return s }()},
		{"container-33-capacity-2", testHeaderSpec{length: 33, variant: 1, archiveID: aid, volumeKey: vk, sequence: 1, field1C: 4096, volumeBlocks: 2, tail: garbage}},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildTestVolumeHeader(tc.spec)
			if _, err := readVolumeHeader(bytes.NewReader(raw)); err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}
}

func TestDiscoverWindowsFullArchiveIDAndPayloadOffset(t *testing.T) {
	dir := t.TempDir()
	ak1 := [8]byte{1, 2, 3, 4, 0xAA, 0xBB, 0xCC, 0xDD}
	ak2 := [8]byte{1, 2, 3, 4, 0xEE, 0xFF, 0x00, 0x11} // same first 4 bytes, different high 4 bytes
	vk := [4]byte{0x11, 0x22, 0x33, 0x44}

	// Volume with custom payload offset (64) and 32 bytes of padding between header and payload.
	h1 := buildTestVolumeHeader(testHeaderSpec{length: 32, variant: 0, archiveID: ak1, volumeKey: vk, sequence: 1, field1C: 64})
	payload1 := []byte("payload-at-offset-64")
	pad := bytes.Repeat([]byte{0xCC}, 32)
	f1 := buildWinTrailer(h1, []trailerEntry{{vk, uint64(len(payload1))}})
	p1 := filepath.Join(dir, "arch1.tib")
	if err := os.WriteFile(p1, append(append(append(bytes.Clone(h1), pad...), payload1...), f1...), 0o600); err != nil {
		t.Fatal(err)
	}

	// Sibling archive with same first 4 archive-ID bytes AND same volumeKey must NOT collide.
	h2 := buildWinHeader(ak2, vk, 1)
	payload2 := []byte("other-archive")
	f2 := buildWinTrailer(h2, []trailerEntry{{vk, uint64(len(payload2))}})
	p2 := filepath.Join(dir, "arch2.tib")
	if err := os.WriteFile(p2, append(append(bytes.Clone(h2), payload2...), f2...), 0o600); err != nil {
		t.Fatal(err)
	}

	groups, err := discoverWindows(p1, true)
	if err != nil {
		t.Fatalf("discoverWindows(p1): %v", err)
	}
	if len(groups) != 1 || len(groups[0]) != 1 {
		t.Fatalf("unexpected groups: %+v", groups)
	}
	v := groups[0][0]
	if v.payloadOffset != 64 || v.headerInvalid {
		t.Fatalf("unexpected volume: %+v", v)
	}

	segs := newSegments()
	defer segs.Close()
	segs.append(v.path, v.payloadOffset, v.size)
	got := make([]byte, len(payload1))
	if err := readFullAt(segs, got, 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload1) {
		t.Fatalf("payload = %q, want %q", got, payload1)
	}

	// 24-byte header (no checksum) must not set headerInvalid.
	h24 := buildTestVolumeHeader(testHeaderSpec{length: 24, variant: 0, archiveID: [8]byte{9, 8, 7, 6, 5, 4, 3, 2}, volumeKey: vk, sequence: 1})
	p24 := filepath.Join(dir, "hdr24.tib")
	f24 := buildWinTrailer(h24, []trailerEntry{{vk, uint64(len(payload2))}})
	if err := os.WriteFile(p24, append(append(bytes.Clone(h24), payload2...), f24...), 0o600); err != nil {
		t.Fatal(err)
	}
	g24, err := discoverWindows(p24, true)
	if err != nil {
		t.Fatalf("discoverWindows(p24): %v", err)
	}
	if g24[0][0].headerInvalid || g24[0][0].payloadOffset != 24 {
		t.Fatalf("24-byte volume: %+v", g24[0][0])
	}

	// Payload offset preceding header end must be rejected.
	hBad := buildTestVolumeHeader(testHeaderSpec{length: 32, variant: 0, archiveID: [8]byte{2, 2, 2, 2, 2, 2, 2, 2}, volumeKey: vk, sequence: 1, field1C: 16})
	fBad := buildWinTrailer(hBad, []trailerEntry{{vk, uint64(len(payload2))}})
	pBad := filepath.Join(dir, "bad-off.tib")
	if err := os.WriteFile(pBad, append(append(bytes.Clone(hBad), payload2...), fBad...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := discoverWindows(pBad, true); err == nil {
		t.Fatal("expected error for payloadOffset < headerLength")
	}
}
