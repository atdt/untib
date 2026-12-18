package gost

import (
	"bytes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"encoding"
	"encoding/hex"
	"testing"
)

// RFC 5831 section 8.1 test S-box (k1 through k8).
var rfc5831TestSBox = sbox{
	{4, 10, 9, 2, 13, 8, 0, 14, 6, 11, 1, 12, 7, 15, 5, 3},
	{14, 11, 4, 12, 6, 13, 15, 10, 2, 3, 8, 1, 0, 7, 5, 9},
	{5, 8, 1, 13, 10, 3, 4, 2, 14, 15, 12, 7, 6, 0, 9, 11},
	{7, 13, 10, 1, 0, 8, 9, 15, 14, 4, 6, 12, 11, 2, 5, 3},
	{6, 12, 7, 1, 5, 15, 13, 8, 4, 10, 9, 14, 0, 3, 11, 2},
	{4, 11, 10, 0, 7, 2, 1, 13, 3, 6, 8, 5, 9, 12, 15, 14},
	{13, 11, 4, 1, 3, 15, 5, 9, 0, 10, 14, 7, 6, 8, 2, 12},
	{1, 15, 13, 0, 5, 7, 10, 4, 9, 2, 3, 14, 6, 11, 8, 12},
}

func TestHashRFC5831Vectors(t *testing.T) {
	cases := []struct {
		msg  string
		want string
	}{
		{"", "ce85b99cc46752fffee35cab9a7b0278abb4c2d2055cff685af4912c49490f8d"},
		{"This is message, length=32 bytes", "b1c466d37519b82e8319819ff32595e047a28cb6f83eff1c6916a815a637fffa"},
		{"Suppose the original message has length = 50 bytes", "471aba57a60a770d3a76130635c1fbea4ef14de51f78b4ae57dd893b62f55208"},
	}
	for _, tc := range cases {
		h := newHashWithSBox(rfc5831TestSBox)
		h.Write([]byte(tc.msg))
		got := hex.EncodeToString(h.Sum(nil))
		if got != tc.want {
			t.Errorf("hash(%q) = %s, want %s", tc.msg, got, tc.want)
		}
		// Verify streaming byte-by-byte produces identical output and Sum is idempotent.
		h.Reset()
		for i := range len(tc.msg) {
			h.Write([]byte{tc.msg[i]})
		}
		if got2 := hex.EncodeToString(h.Sum(nil)); got2 != tc.want {
			t.Errorf("streaming hash(%q) = %s, want %s", tc.msg, got2, tc.want)
		}
		if got3 := hex.EncodeToString(h.Sum(nil)); got3 != tc.want {
			t.Errorf("second Sum(%q) = %s, want %s", tc.msg, got3, tc.want)
		}
	}
}

func TestCipherCBCVector(t *testing.T) {
	// Cross-checked against OpenSSL gost-engine (gost89-cbc, CryptoPro-A).
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	iv, _ := hex.DecodeString("f0e1d2c3b4a59687")
	pt := []byte("0123456789abcdef0123456789abcdef")
	wantHex := "98bb1ffb2733f91190f95665ebac5aab34b1090f1ae2fe9334fc814a029ffe80"

	blk, err := NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	ct := make([]byte, len(pt))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ct, pt)
	if got := hex.EncodeToString(ct); got != wantHex {
		t.Fatalf("CBC encrypt = %s, want %s", got, wantHex)
	}
	dec := make([]byte, len(ct))
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(dec, ct)
	if !bytes.Equal(dec, pt) {
		t.Fatalf("CBC decrypt = %q, want %q", dec, pt)
	}
}

func TestPBKDF2RealFixtureKEKs(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 2^18-iteration PBKDF2-GOST94 test in -short mode")
	}
	// Real Acronis 2^18-iteration PBKDF2-HMAC-GOST94 KEKs.
	cases := []struct {
		name    string
		saltHex string
		wantHex string
	}{
		{
			"file-archive",
			"cb1965d8b9227da6768c292c3f216a4c9f47c9d915b7ef2be26dde9795774d38",
			"95db113b2de725bd3847562b3ba7ad377be0e935a35b6394c0286537db91b316",
		},
		{
			"disk-image",
			"203b6607ca7121ca90753d13cbbc2f171c42773446839a2b505ebda2ee9356a8",
			"4fc045bf1a04d796076b4e791e9a6678982d3c90364fbd5b8211f4dcde719fea",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			salt, _ := hex.DecodeString(tc.saltHex)
			got, err := pbkdf2.Key(NewHash, "tibpass", salt, 1<<18, 32)
			if err != nil {
				t.Fatal(err)
			}
			if gotHex := hex.EncodeToString(got); gotHex != tc.wantHex {
				t.Errorf("pbkdf2(salt=%s) = %s, want %s", tc.saltHex, gotHex, tc.wantHex)
			}
		})
	}
}

func TestHMACShortAndLongKey(t *testing.T) {
	// Smoke test that crypto/hmac accepts NewHash for both <=32 and >32 byte keys.
	for _, key := range [][]byte{[]byte("short"), bytes.Repeat([]byte("K"), 50)} {
		m := hmac.New(NewHash, key)
		m.Write([]byte("hello gost"))
		if got := m.Sum(nil); len(got) != HashSize {
			t.Fatalf("unexpected HMAC length %d", len(got))
		}
	}
}

func TestHashMarshalUnmarshal(t *testing.T) {
	msg := []byte("Suppose the original message has length = 50 bytes")
	want := NewHash()
	want.Write(msg)
	wantSum := want.Sum(nil)

	for _, split := range []int{0, 17, 32, 45, len(msg)} {
		h1 := NewHash()
		h1.Write(msg[:split])
		state, err := h1.(encoding.BinaryMarshaler).MarshalBinary()
		if err != nil {
			t.Fatalf("split=%d MarshalBinary: %v", split, err)
		}
		h2 := NewHash()
		if err := h2.(encoding.BinaryUnmarshaler).UnmarshalBinary(state); err != nil {
			t.Fatalf("split=%d UnmarshalBinary: %v", split, err)
		}
		h2.Write(msg[split:])
		if got := h2.Sum(nil); !bytes.Equal(got, wantSum) {
			t.Fatalf("split=%d sum mismatch: got %x, want %x", split, got, wantSum)
		}
	}

	h := NewHash().(encoding.BinaryUnmarshaler)
	if err := h.UnmarshalBinary([]byte("bad!")); err == nil {
		t.Fatal("expected error for invalid magic")
	}
	if err := h.UnmarshalBinary([]byte(marshalMagic + "short")); err == nil {
		t.Fatal("expected error for truncated state")
	}
}
