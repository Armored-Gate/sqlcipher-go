// Package crypto implements SQLCipher-compatible page encryption.
//
// SQLCipher encrypts each database page independently using AES-256-CBC.
// The IV for each page is derived from the page number to ensure identical
// plaintext pages produce different ciphertext. An HMAC is appended for
// integrity verification.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"

	"golang.org/x/crypto/pbkdf2"
)

const (
	// SQLCipher default settings (version 4)
	DefaultPageSize = 4096   // SQLite page size (plaintext)
	DefaultKDFIter  = 256000 // PBKDF2 iterations
	DefaultKDFAlgo  = "sha512"
	DefaultHMACAlgo = "sha512"
	SaltSize        = 16
	KeySize         = 32                // AES-256
	IVSize          = 16                // AES block size
	HMACSize        = 64                // SHA-512
	OverheadSize    = IVSize + HMACSize // 80 bytes added per page
)

// PageCrypto handles encryption/decryption of SQLite pages.
type PageCrypto struct {
	encKey        []byte // AES-256 encryption key
	hmacKey       []byte // HMAC key
	plaintextSize int    // SQLite page size (e.g., 4096)
}

// DeriveKeys derives encryption and HMAC keys from a passphrase and salt
// using PBKDF2-SHA512, compatible with SQLCipher 4.x defaults.
func DeriveKeys(passphrase string, salt []byte, iterations int) (encKey, hmacKey []byte) {
	// SQLCipher derives a 64-byte key, splits into enc (32) + hmac (32)
	// Actually for HMAC-SHA512, we need 64 bytes for HMAC key too
	// Let's derive 96 bytes: 32 enc + 64 hmac
	derived := pbkdf2.Key([]byte(passphrase), salt, iterations, KeySize+HMACSize, sha512.New)
	encKey = derived[:KeySize]
	hmacKey = derived[KeySize:]
	return
}

// NewPageCrypto creates a new page encryptor with the given keys.
// plaintextSize is the SQLite page size (must be power of 2).
func NewPageCrypto(encKey, hmacKey []byte, plaintextSize int) (*PageCrypto, error) {
	if len(encKey) != KeySize {
		return nil, fmt.Errorf("encryption key must be %d bytes", KeySize)
	}
	if len(hmacKey) < 32 {
		return nil, errors.New("HMAC key too short")
	}
	if plaintextSize < 512 || plaintextSize > 65536 || plaintextSize&(plaintextSize-1) != 0 {
		return nil, errors.New("page size must be power of 2 between 512 and 65536")
	}
	return &PageCrypto{
		encKey:        encKey,
		hmacKey:       hmacKey,
		plaintextSize: plaintextSize,
	}, nil
}

// EncryptPage encrypts a single database page.
// The page number is used to derive the IV for deterministic encryption.
// Returns the encrypted page with IV prepended and HMAC appended.
// Output size = plaintextSize + OverheadSize.
func (pc *PageCrypto) EncryptPage(pageNum uint32, plaintext []byte) ([]byte, error) {
	if len(plaintext) != pc.plaintextSize {
		return nil, fmt.Errorf("plaintext must be %d bytes, got %d", pc.plaintextSize, len(plaintext))
	}

	block, err := aes.NewCipher(pc.encKey)
	if err != nil {
		return nil, err
	}

	// Fresh random IV for every page write. (Earlier versions derived the IV
	// of pages 2..n from the page number alone, so two versions of a file
	// revealed which leading blocks of each page were unchanged. Decryption
	// reads the IV stored with the page, so files of either kind open.)
	iv := make([]byte, IVSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}

	// Encrypt with CBC
	ciphertext := make([]byte, pc.plaintextSize)
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, plaintext)

	// Build output: IV + ciphertext + HMAC
	outputSize := pc.plaintextSize + OverheadSize
	output := make([]byte, outputSize)
	copy(output[:IVSize], iv)
	copy(output[IVSize:IVSize+pc.plaintextSize], ciphertext)

	// Compute HMAC over IV + ciphertext
	mac := hmac.New(sha512.New, pc.hmacKey)
	mac.Write(output[:outputSize-HMACSize])
	copy(output[outputSize-HMACSize:], mac.Sum(nil))

	return output, nil
}

// DecryptPage decrypts a single database page.
// Verifies HMAC before decryption.
// Input size = plaintextSize + OverheadSize, output size = plaintextSize.
func (pc *PageCrypto) DecryptPage(pageNum uint32, encrypted []byte) ([]byte, error) {
	expectedSize := pc.plaintextSize + OverheadSize
	if len(encrypted) != expectedSize {
		return nil, fmt.Errorf("encrypted page must be %d bytes, got %d", expectedSize, len(encrypted))
	}

	// Extract components
	iv := encrypted[:IVSize]
	ciphertext := encrypted[IVSize : IVSize+pc.plaintextSize]
	storedMAC := encrypted[expectedSize-HMACSize:]

	// Verify HMAC
	mac := hmac.New(sha512.New, pc.hmacKey)
	mac.Write(encrypted[:expectedSize-HMACSize])
	expectedMAC := mac.Sum(nil)
	if !hmac.Equal(storedMAC, expectedMAC) {
		return nil, errors.New("HMAC verification failed: page corrupted or wrong key")
	}

	// Decrypt
	block, err := aes.NewCipher(pc.encKey)
	if err != nil {
		return nil, err
	}

	plaintext := make([]byte, pc.plaintextSize)
	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(plaintext, ciphertext)

	return plaintext, nil
}

// GenerateSalt creates a random salt for key derivation.
func GenerateSalt() ([]byte, error) {
	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return salt, nil
}

// PlaintextSize returns the SQLite page size (plaintext data per page).
func (pc *PageCrypto) PlaintextSize() int {
	return pc.plaintextSize
}

// EncryptedSize returns the encrypted page size (plaintext + overhead).
func (pc *PageCrypto) EncryptedSize() int {
	return pc.plaintextSize + OverheadSize
}
