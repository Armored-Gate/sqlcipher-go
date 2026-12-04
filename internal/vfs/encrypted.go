// Package vfs provides an encrypted VFS layer for SQLite.
//
// This implements transparent page-level encryption by intercepting
// all file I/O operations and encrypting/decrypting on the fly.
package vfs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/Armored-Gate/sqlcipher-go/internal/crypto"
)

// EncryptedVFS wraps a SQLite database file with page-level encryption.
type EncryptedVFS struct {
	file          *os.File
	crypto        *crypto.PageCrypto
	salt          []byte
	plaintextSize int // SQLite page size
	mu            sync.RWMutex

	// Cache for frequently accessed pages
	cache    map[uint32][]byte
	cacheMu  sync.RWMutex
	maxCache int
}

// Open opens or creates an encrypted database file.
// plaintextSize is the SQLite page size (must be power of 2, e.g., 4096).
func Open(path, passphrase string, plaintextSize int) (*EncryptedVFS, error) {
	_, err := os.Stat(path)
	isNew := os.IsNotExist(err)

	var salt []byte
	var iterations int

	if isNew {
		salt, err = crypto.GenerateSalt()
		if err != nil {
			return nil, fmt.Errorf("generate salt: %w", err)
		}
		iterations = crypto.DefaultKDFIter
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open for salt: %w", err)
		}
		header, err := crypto.ReadHeader(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("read salt: %w", err)
		}
		salt = header.Salt
		iterations = crypto.DefaultKDFIter
	}

	encKey, hmacKey := crypto.DeriveKeys(passphrase, salt, iterations)

	pc, err := crypto.NewPageCrypto(encKey, hmacKey, plaintextSize)
	if err != nil {
		return nil, fmt.Errorf("create crypto: %w", err)
	}

	var file *os.File
	if isNew {
		file, err = os.Create(path)
		if err != nil {
			return nil, fmt.Errorf("create file: %w", err)
		}
		// Write salt header only — SQLite will create page 1 when it opens the temp file
		if err := crypto.WriteHeader(file, salt); err != nil {
			file.Close()
			return nil, fmt.Errorf("write header: %w", err)
		}
	} else {
		file, err = os.OpenFile(path, os.O_RDWR, 0600)
		if err != nil {
			return nil, fmt.Errorf("open file: %w", err)
		}
	}

	vfs := &EncryptedVFS{
		file:          file,
		crypto:        pc,
		salt:          salt,
		plaintextSize: plaintextSize,
		cache:         make(map[uint32][]byte),
		maxCache:      256,
	}

	// Verify key on existing database (only if it has pages)
	if !isNew {
		pageCount, err := vfs.Size()
		if err != nil {
			file.Close()
			return nil, err
		}
		if pageCount > 0 {
			if err := vfs.verifyKey(); err != nil {
				file.Close()
				return nil, err
			}
		}
	}

	return vfs, nil
}

// verifyKey checks that the passphrase is correct by decrypting page 1.
func (v *EncryptedVFS) verifyKey() error {
	page, err := v.ReadPage(1)
	if err != nil {
		return fmt.Errorf("decrypt page 1: %w", err)
	}
	return crypto.VerifyDecryptedPage1(page)
}

// ReadPage reads and decrypts a page (1-indexed).
func (v *EncryptedVFS) ReadPage(pageNum uint32) ([]byte, error) {
	if pageNum == 0 {
		return nil, errors.New("page numbers are 1-indexed")
	}

	// Check cache
	v.cacheMu.RLock()
	if cached, ok := v.cache[pageNum]; ok {
		v.cacheMu.RUnlock()
		result := make([]byte, len(cached))
		copy(result, cached)
		return result, nil
	}
	v.cacheMu.RUnlock()

	v.mu.RLock()
	defer v.mu.RUnlock()

	encryptedSize := v.crypto.EncryptedSize()

	// Calculate file offset: salt header + (pageNum-1) * encryptedSize
	offset := int64(crypto.SaltSize) + int64(pageNum-1)*int64(encryptedSize)

	if _, err := v.file.Seek(offset, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek: %w", err)
	}

	encrypted := make([]byte, encryptedSize)
	n, err := io.ReadFull(v.file, encrypted)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			// Page doesn't exist yet — return zeros
			return make([]byte, v.plaintextSize), nil
		}
		return nil, fmt.Errorf("read %d bytes at offset %d: %w", encryptedSize, offset, err)
	}
	if n != encryptedSize {
		return nil, fmt.Errorf("short read: got %d, want %d", n, encryptedSize)
	}

	plaintext, err := v.crypto.DecryptPage(pageNum, encrypted)
	if err != nil {
		return nil, fmt.Errorf("decrypt page %d: %w", pageNum, err)
	}

	// Cache the result
	v.cacheMu.Lock()
	if len(v.cache) < v.maxCache {
		cached := make([]byte, len(plaintext))
		copy(cached, plaintext)
		v.cache[pageNum] = cached
	}
	v.cacheMu.Unlock()

	return plaintext, nil
}

// WritePage encrypts and writes a page (1-indexed).
func (v *EncryptedVFS) WritePage(pageNum uint32, plaintext []byte) error {
	if pageNum == 0 {
		return errors.New("page numbers are 1-indexed")
	}
	if len(plaintext) != v.plaintextSize {
		return fmt.Errorf("page data must be %d bytes, got %d", v.plaintextSize, len(plaintext))
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	encrypted, err := v.crypto.EncryptPage(pageNum, plaintext)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}

	encryptedSize := v.crypto.EncryptedSize()
	offset := int64(crypto.SaltSize) + int64(pageNum-1)*int64(encryptedSize)

	if _, err := v.file.Seek(offset, io.SeekStart); err != nil {
		return fmt.Errorf("seek: %w", err)
	}

	if _, err := v.file.Write(encrypted); err != nil {
		return fmt.Errorf("write: %w", err)
	}

	// Invalidate cache
	v.cacheMu.Lock()
	delete(v.cache, pageNum)
	v.cacheMu.Unlock()

	return nil
}

// Size returns the number of pages in the database.
func (v *EncryptedVFS) Size() (uint32, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	info, err := v.file.Stat()
	if err != nil {
		return 0, err
	}

	dataSize := info.Size() - int64(crypto.SaltSize)
	if dataSize <= 0 {
		return 0, nil
	}

	encryptedSize := v.crypto.EncryptedSize()
	return uint32(dataSize / int64(encryptedSize)), nil
}

// Truncate resizes the database to the given number of pages.
func (v *EncryptedVFS) Truncate(pageCount uint32) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	encryptedSize := v.crypto.EncryptedSize()
	newSize := int64(crypto.SaltSize) + int64(pageCount)*int64(encryptedSize)
	if err := v.file.Truncate(newSize); err != nil {
		return err
	}

	// Clear cache entries beyond new size
	v.cacheMu.Lock()
	for pg := range v.cache {
		if pg > pageCount {
			delete(v.cache, pg)
		}
	}
	v.cacheMu.Unlock()

	return nil
}

// Sync flushes writes to disk.
func (v *EncryptedVFS) Sync() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.file.Sync()
}

// Close closes the encrypted database file.
func (v *EncryptedVFS) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()

	v.cacheMu.Lock()
	v.cache = nil
	v.cacheMu.Unlock()

	return v.file.Close()
}

// Salt returns the database's salt (for key derivation verification).
func (v *EncryptedVFS) Salt() []byte {
	result := make([]byte, len(v.salt))
	copy(result, v.salt)
	return result
}

// PlaintextSize returns the SQLite page size.
func (v *EncryptedVFS) PlaintextSize() int {
	return v.plaintextSize
}

// EncryptedSize returns the encrypted page size (plaintext + overhead).
func (v *EncryptedVFS) EncryptedSize() int {
	return v.crypto.EncryptedSize()
}
