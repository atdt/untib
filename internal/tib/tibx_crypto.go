package tib

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"errors"
	"fmt"
)

// tibxCipherSpec describes one .tibx encryption algorithm ID.
type tibxCipherSpec struct {
	name   string
	keyLen int
	gcm    bool
}

var tibxCipherSpecs = map[uint8]tibxCipherSpec{
	1: {name: "aes128", keyLen: 16},
	2: {name: "aes192", keyLen: 24},
	3: {name: "aes256", keyLen: 32},
	5: {name: "aes128-gcm", keyLen: 16, gcm: true},
	6: {name: "aes192-gcm", keyLen: 24, gcm: true},
	7: {name: "aes256-gcm", keyLen: 32, gcm: true},
}

func tibxEncryptionName(alg uint8) string {
	if alg == 0 {
		return ""
	}
	if spec, ok := tibxCipherSpecs[alg]; ok {
		return spec.name
	}
	return fmt.Sprintf("unknown (%d)", alg)
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, bool) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, false
	}
	pad := int(data[len(data)-1])
	if pad < 1 || pad > blockSize || pad > len(data) {
		return nil, false
	}
	for _, b := range data[len(data)-pad:] {
		if int(b) != pad {
			return nil, false
		}
	}
	return data[:len(data)-pad], true
}

func unwrapTibxKeySlot(slot []byte, alg uint8, password string) ([]byte, bool, error) {
	spec, ok := tibxCipherSpecs[alg]
	if !ok {
		return nil, false, fmt.Errorf("unsupported .tibx encryption algorithm %d", alg)
	}
	if len(slot) < 0x14+aes.BlockSize {
		return nil, false, nil
	}
	iterExp := slot[2]
	if iterExp > 30 {
		return nil, false, fmt.Errorf("PBKDF2 iteration exponent %d exceeds limit", iterExp)
	}
	salt := slot[4:20]
	wrapped := slot[20:]
	if len(wrapped)%aes.BlockSize != 0 {
		return nil, false, nil
	}

	kek, err := pbkdf2.Key(sha256.New, password, salt, 1<<iterExp, 32)
	if err != nil {
		return nil, false, err
	}
	blk, err := aes.NewCipher(kek)
	if err != nil {
		return nil, false, err
	}
	plain := make([]byte, len(wrapped))
	var zeroIV [aes.BlockSize]byte
	cipher.NewCBCDecrypter(blk, zeroIV[:]).CryptBlocks(plain, wrapped)

	unpadded, ok := pkcs7Unpad(plain, aes.BlockSize)
	if !ok || len(unpadded) != spec.keyLen {
		return nil, false, nil
	}
	return bytes.Clone(unpadded), true, nil
}

// decryptTibxPayload decrypts ct in place, overwriting it. The returned
// plaintext shares ct's memory.
func decryptTibxPayload(alg uint8, key, ct []byte) ([]byte, error) {
	spec, ok := tibxCipherSpecs[alg]
	if !ok {
		return nil, fmt.Errorf("unsupported .tibx encryption algorithm %d", alg)
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if spec.gcm {
		if len(ct) < 32 {
			return nil, errors.New("truncated AES-GCM payload")
		}
		gcm, err := cipher.NewGCMWithNonceSize(blk, 16)
		if err != nil {
			return nil, err
		}
		// The tag precedes the ciphertext, but Open expects it at the end.
		nonce, sealed := ct[:16], ct[16:]
		tag := [16]byte(sealed)
		n := copy(sealed, sealed[16:])
		copy(sealed[n:], tag[:])
		plain, err := gcm.Open(sealed[:0], nonce, sealed, nil)
		if err != nil {
			return nil, fmt.Errorf("AES-GCM authentication failed: %w", err)
		}
		return plain, nil
	}
	if len(ct) <= aes.BlockSize || (len(ct)-aes.BlockSize)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("invalid AES-CBC payload length %d", len(ct))
	}
	iv := ct[:aes.BlockSize]
	body := ct[aes.BlockSize:]
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(body, body)
	unpadded, ok := pkcs7Unpad(body, aes.BlockSize)
	if !ok {
		return nil, errors.New("invalid AES-CBC padding")
	}
	return unpadded, nil
}

func (st *tibxStore) isEncrypted() bool {
	return st.header.EncryptionAlg != 0
}

func (st *tibxStore) encryptionMethod() string {
	return tibxEncryptionName(st.header.EncryptionAlg)
}

func (st *tibxStore) getKey(keyID uint32) ([]byte, error) {
	st.keyMu.RLock()
	k, ok := st.keys[keyID]
	st.keyMu.RUnlock()
	if ok {
		return k, nil
	}
	if st.isEncrypted() && keyID == 1 {
		return nil, errStreamLocked
	}
	return nil, fmt.Errorf("missing decryption key %d", keyID)
}

func (st *tibxStore) unlocked() bool {
	if !st.isEncrypted() {
		return true
	}
	st.keyMu.RLock()
	_, ok := st.keys[1]
	st.keyMu.RUnlock()
	return ok
}

func (st *tibxStore) unlock(password string) error {
	if !st.isEncrypted() {
		return nil
	}
	if st.unlocked() {
		return nil
	}
	if st.keyTree == nil {
		return errors.New("encrypted archive has no key store")
	}
	entries, err := st.keyTree.scanAll()
	if err != nil {
		return fmt.Errorf("reading key store: %w", err)
	}
	hasPasswordSlot := false
	var firstErr error
	for _, e := range entries {
		if len(e.key) == 0 || e.key[0] != 0x01 {
			continue
		}
		hasPasswordSlot = true
		key, ok, err := unwrapTibxKeySlot(e.val, st.header.EncryptionAlg, password)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if ok {
			st.keyMu.Lock()
			st.keys[1] = key
			st.keyMu.Unlock()
			return nil
		}
	}
	if !hasPasswordSlot {
		return errors.New("encrypted archive has no password key slot")
	}
	if firstErr != nil {
		return firstErr
	}
	return ErrWrongPassword
}

func (st *tibxStore) ensureUnlocked(pwFunc PasswordFunc, required bool) (skipped bool, err error) {
	if !st.isEncrypted() || st.unlocked() {
		return false, nil
	}
	pw, skipped, err := resolvePassword(pwFunc, st.encryptionMethod(), required)
	if err != nil || skipped {
		return skipped, err
	}
	if err := st.unlock(pw); err != nil {
		return false, err
	}
	return false, nil
}
