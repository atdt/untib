package tib

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"slices"

	"github.com/atdt/untib/internal/gost"
)

type cipherType uint8

const (
	cipherNone        cipherType = 0
	cipherAES         cipherType = 1
	cipherPasswordCRC cipherType = 2
	cipherGOST        cipherType = 3

	passwordOnlyBlobSize = 21
	passwordCRCBlobSize  = 5

	tagIteratedKey = 0x02
	tagVerify      = 0x04
	tagKDFKey      = 0x08
	tagEnd         = 0xFF

	maxScryptMem = 0x7FFFFFFF
)

// ErrWrongPassword indicates that none of the key slots unlocked the archive.
var ErrWrongPassword = errors.New("wrong password")

type dataKey struct {
	cipher cipherType
	key    []byte
}

type cipherSpec struct {
	blockSize int
	keySizes  []int
	newBlock  func(key []byte) (cipher.Block, error)
	newHash   func() hash.Hash
	name      func(keyLen int) string
}

var cipherSpecs = map[cipherType]cipherSpec{
	cipherAES: {
		blockSize: aes.BlockSize,
		keySizes:  []int{16, 24, 32},
		newBlock:  aes.NewCipher,
		newHash:   sha256.New,
		name:      func(keyLen int) string { return fmt.Sprintf("aes%d", keyLen*8) },
	},
	cipherGOST: {
		blockSize: gost.BlockSize,
		keySizes:  []int{gost.KeySize},
		newBlock:  gost.NewCipher,
		newHash:   gost.NewHash,
		name:      func(int) string { return "gost" },
	},
}

type encEntry struct {
	tag     byte
	payload []byte
}

type keySlot struct {
	salt    []byte
	wrapped []byte
	params  []byte // nil for iterated-hash KDF; 4 bytes (log2N, r, p, reserved) for PBKDF2/scrypt
}

func isPasswordOnly(blob []byte) bool {
	if len(blob) == 0 {
		return false
	}
	switch cipherType(blob[0]) {
	case cipherNone:
		return len(blob) == passwordOnlyBlobSize
	case cipherPasswordCRC:
		return len(blob) == passwordCRCBlobSize
	default:
		return false
	}
}

func parseEncBlob(blob []byte) (cipherType, []encEntry, error) {
	if len(blob) < 2 {
		return 0, nil, errors.New("encryption header is truncated")
	}
	c := newCursor(blob)
	ct := cipherType(c.u8())
	if _, ok := cipherSpecs[ct]; !ok {
		return 0, nil, fmt.Errorf("unsupported encryption type %d", ct)
	}
	var entries []encEntry
	for {
		tag := c.u8()
		if c.err != nil {
			return 0, nil, fmt.Errorf("encryption header: %w", c.err)
		}
		if tag == tagEnd {
			break
		}
		words := c.u8()
		payload := c.take((int(words) + 1) * 4)
		if c.err != nil {
			return 0, nil, fmt.Errorf("encryption header: %w", c.err)
		}
		entries = append(entries, encEntry{tag: tag, payload: payload})
	}
	body := blob[:c.pos]
	rem := blob[c.pos:]
	if len(rem) > 4 {
		return 0, nil, errors.New("encryption header has trailing bytes after checksum")
	}
	var rawCRC [4]byte
	copy(rawCRC[:], rem)
	if ^crc32.ChecksumIEEE(body) != binary.LittleEndian.Uint32(rawCRC[:]) {
		return 0, nil, errors.New("encryption header CRC-32 mismatch")
	}
	return ct, entries, nil
}

func parseKeySlot(spec cipherSpec, tag byte, payload []byte) (keySlot, bool) {
	var keyLen, rem int
	var params []byte
	switch tag {
	case tagIteratedKey:
		keyLen, rem = len(payload)/2, len(payload)%2
	case tagKDFKey:
		if len(payload) < 4 {
			return keySlot{}, false
		}
		keyLen, rem = (len(payload)-4)/2, (len(payload)-4)%2
		params = payload[2*keyLen:]
	default:
		return keySlot{}, false
	}
	if rem != 0 || !slices.Contains(spec.keySizes, keyLen) {
		return keySlot{}, false
	}
	return keySlot{
		salt:    payload[:keyLen],
		wrapped: payload[keyLen : 2*keyLen],
		params:  params,
	}, true
}

func encryptionName(blob []byte) string {
	ct, entries, err := parseEncBlob(blob)
	if err != nil {
		return ""
	}
	spec := cipherSpecs[ct]
	for _, e := range entries {
		if slot, ok := parseKeySlot(spec, e.tag, e.payload); ok {
			return spec.name(len(slot.salt))
		}
	}
	return ""
}

func iteratedHash(newHash func() hash.Hash, data, salt []byte, rounds int) []byte {
	h := newHash()
	cur := data
	var sum []byte
	for range rounds {
		h.Reset()
		h.Write(cur)
		h.Write(salt)
		sum = h.Sum(sum[:0])
		cur = sum
	}
	return bytes.Clone(cur)
}

func deriveKEK(spec cipherSpec, slot keySlot, password string) ([]byte, error) {
	keyLen := len(slot.salt)
	if slot.params == nil {
		return iteratedHash(spec.newHash, []byte(password), slot.salt, 1001)[:keyLen], nil
	}
	log2N, r, p, reserved := int(slot.params[0]), int(slot.params[1]), int(slot.params[2]), slot.params[3]
	if reserved != 0 || log2N < 1 || log2N > 24 {
		return nil, nil
	}
	n := 1 << log2N
	if r == 0 && p == 0 {
		return pbkdf2.Key(spec.newHash, password, slot.salt, n, keyLen)
	}
	if r > 0 && p > 0 && int64(128)*int64(r)*int64(n+p+2) <= maxScryptMem {
		return scryptKey(spec.newHash, password, slot.salt, n, r, p, keyLen)
	}
	return nil, nil
}

func unwrapKeyBytes(spec cipherSpec, kek, salt, wrapped []byte) ([]byte, error) {
	blk, err := spec.newBlock(kek)
	if err != nil {
		return nil, err
	}
	bs := spec.blockSize
	iv := salt[len(salt)-bs:]
	if len(kek) == 24 && bs == aes.BlockSize {
		// 24-byte AES-192 key wrapping uses CBC-CS3 ciphertext stealing.
		tail := wrapped[bs:]
		var d0 [aes.BlockSize]byte
		blk.Decrypt(d0[:], wrapped[:bs])
		p1 := make([]byte, len(tail))
		subtle.XORBytes(p1, d0[:], tail)
		var c0 [aes.BlockSize]byte
		copy(c0[:], tail)
		copy(c0[len(tail):], d0[len(tail):])
		var p0 [aes.BlockSize]byte
		blk.Decrypt(p0[:], c0[:])
		subtle.XORBytes(p0[:], p0[:], iv)
		return append(p0[:], p1...), nil
	}
	out := make([]byte, len(wrapped))
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(out, wrapped)
	return out, nil
}

func unwrapKey(blob []byte, password string) (dataKey, error) {
	ct, entries, err := parseEncBlob(blob)
	if err != nil {
		return dataKey{}, err
	}
	spec := cipherSpecs[ct]
	bs := spec.blockSize
	var verify []byte
	for _, e := range entries {
		if e.tag == tagVerify && len(e.payload) == bs+4 {
			verify = e.payload
			break
		}
	}
	if verify == nil {
		return dataKey{}, errors.New("encryption header has no verification block")
	}
	challenge, expected := verify[:bs], verify[bs:]
	enc := make([]byte, bs)

	for _, e := range entries {
		slot, ok := parseKeySlot(spec, e.tag, e.payload)
		if !ok {
			continue
		}
		kek, err := deriveKEK(spec, slot, password)
		if err != nil {
			return dataKey{}, err
		}
		if kek == nil {
			continue
		}
		key, err := unwrapKeyBytes(spec, kek, slot.salt, slot.wrapped)
		if err != nil {
			return dataKey{}, err
		}
		blk, err := spec.newBlock(key)
		if err != nil {
			return dataKey{}, err
		}
		blk.Encrypt(enc, challenge)
		if bytes.Equal(iteratedHash(spec.newHash, enc, challenge, 1001)[:4], expected) {
			return dataKey{cipher: ct, key: key}, nil
		}
	}
	return dataKey{}, ErrWrongPassword
}

// decryptReader provides random-access CBC decryption over a sizedReaderAt.
type decryptReader struct {
	r     sizedReaderAt
	block cipher.Block
}

func newDecryptReader(r sizedReaderAt, key dataKey) (*decryptReader, error) {
	spec, ok := cipherSpecs[key.cipher]
	if !ok {
		return nil, fmt.Errorf("unsupported cipher %d", key.cipher)
	}
	blk, err := spec.newBlock(key.key)
	if err != nil {
		return nil, err
	}
	return &decryptReader{r: r, block: blk}, nil
}

func (d *decryptReader) Size() int64 { return d.r.Size() }

// ReadAt decrypts len(p) bytes starting at off. Each block-aligned offset >= bs
// uses the preceding bs ciphertext bytes as its CBC IV.
func (d *decryptReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative read offset %d", off)
	}
	if len(p) == 0 {
		return 0, nil
	}
	bs := int64(d.block.BlockSize())
	if off < bs {
		return 0, io.EOF
	}
	firstBlock := off / bs
	skip := int(off % bs)
	start := (firstBlock - 1) * bs
	end := ((off + int64(len(p)) + bs - 1) / bs) * bs

	buf := make([]byte, end-start)
	n, err := d.r.ReadAt(buf, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	fullLen := n - n%int(bs)
	if fullLen <= int(bs) {
		return 0, io.EOF
	}
	cipher.NewCBCDecrypter(d.block, buf[:bs]).CryptBlocks(buf[bs:fullLen], buf[bs:fullLen])
	if int(bs)+skip >= fullLen {
		return 0, io.EOF
	}
	copied := copy(p, buf[int(bs)+skip:fullLen])
	if copied < len(p) {
		return copied, io.EOF
	}
	return copied, nil
}
