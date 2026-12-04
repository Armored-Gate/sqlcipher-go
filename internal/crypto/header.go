package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
)

// SQLCipher database header format:
// Bytes 0-15:  Salt for PBKDF2 key derivation
// Bytes 16+:   Encrypted page 1 (contains SQLite header after decryption)

const (
	SQLiteHeaderString = "SQLite format 3\x00"
	SQLiteHeaderLen    = 100
)

// Header contains the SQLCipher database header information.
type Header struct {
	Salt       []byte // 16-byte salt for key derivation
	PageSize   int    // Page size (from decrypted SQLite header)
	Iterations int    // PBKDF2 iterations (default 256000)
}

// ReadHeader reads the SQLCipher header from an encrypted database.
// Returns the salt needed for key derivation.
func ReadHeader(r io.Reader) (*Header, error) {
	salt := make([]byte, SaltSize)
	if _, err := io.ReadFull(r, salt); err != nil {
		return nil, err
	}
	return &Header{
		Salt:       salt,
		Iterations: DefaultKDFIter,
	}, nil
}

// WriteHeader writes a new SQLCipher header with the given salt.
func WriteHeader(w io.Writer, salt []byte) error {
	if len(salt) != SaltSize {
		return errors.New("salt must be 16 bytes")
	}
	_, err := w.Write(salt)
	return err
}

// VerifyDecryptedPage1 checks if page 1 decrypts to a valid SQLite header.
// This is used to verify the encryption key is correct.
func VerifyDecryptedPage1(decrypted []byte) error {
	if len(decrypted) < SQLiteHeaderLen {
		return errors.New("decrypted page too small")
	}

	// Check SQLite magic string
	if !bytes.HasPrefix(decrypted, []byte(SQLiteHeaderString)) {
		return errors.New("invalid SQLite header: wrong key or corrupted database")
	}

	return nil
}

// ParseSQLiteHeader extracts database parameters from a decrypted page 1.
func ParseSQLiteHeader(page1 []byte) (pageSize int, pageCount uint32, err error) {
	if len(page1) < SQLiteHeaderLen {
		return 0, 0, errors.New("page too small for SQLite header")
	}

	// Page size at offset 16, 2 bytes big-endian
	ps := binary.BigEndian.Uint16(page1[16:18])
	if ps == 1 {
		pageSize = 65536 // Special encoding for 64KB pages
	} else {
		pageSize = int(ps)
	}

	// Database size in pages at offset 28, 4 bytes big-endian
	pageCount = binary.BigEndian.Uint32(page1[28:32])

	return pageSize, pageCount, nil
}

// BuildSQLiteHeader creates a minimal SQLite header for a new database.
func BuildSQLiteHeader(pageSize int) []byte {
	header := make([]byte, SQLiteHeaderLen)

	// Magic string
	copy(header[0:16], SQLiteHeaderString)

	// Page size (offset 16, 2 bytes)
	if pageSize == 65536 {
		binary.BigEndian.PutUint16(header[16:18], 1)
	} else {
		binary.BigEndian.PutUint16(header[16:18], uint16(pageSize))
	}

	// File format write version (offset 18)
	header[18] = 1
	// File format read version (offset 19)
	header[19] = 1
	// Reserved space per page (offset 20) - 0 for standard SQLite
	header[20] = 0
	// Max embedded payload fraction (offset 21)
	header[21] = 64
	// Min embedded payload fraction (offset 22)
	header[22] = 32
	// Leaf payload fraction (offset 23)
	header[23] = 32
	// File change counter (offset 24, 4 bytes)
	binary.BigEndian.PutUint32(header[24:28], 1)
	// Database size in pages (offset 28, 4 bytes) - initially 1
	binary.BigEndian.PutUint32(header[28:32], 1)
	// First freelist trunk page (offset 32, 4 bytes)
	binary.BigEndian.PutUint32(header[32:36], 0)
	// Total freelist pages (offset 36, 4 bytes)
	binary.BigEndian.PutUint32(header[36:40], 0)
	// Schema cookie (offset 40, 4 bytes)
	binary.BigEndian.PutUint32(header[40:44], 0)
	// Schema format number (offset 44, 4 bytes)
	binary.BigEndian.PutUint32(header[44:48], 4)
	// Default page cache size (offset 48, 4 bytes)
	binary.BigEndian.PutUint32(header[48:52], 0)
	// Largest root b-tree page (offset 52, 4 bytes)
	binary.BigEndian.PutUint32(header[52:56], 0)
	// Text encoding (offset 56, 4 bytes) - 1 = UTF-8
	binary.BigEndian.PutUint32(header[56:60], 1)
	// User version (offset 60, 4 bytes)
	binary.BigEndian.PutUint32(header[60:64], 0)
	// Incremental vacuum mode (offset 64, 4 bytes)
	binary.BigEndian.PutUint32(header[64:68], 0)
	// Application ID (offset 68, 4 bytes)
	binary.BigEndian.PutUint32(header[68:72], 0)
	// Reserved (offset 72-91, 20 bytes)
	// Version-valid-for (offset 92, 4 bytes)
	binary.BigEndian.PutUint32(header[92:96], 1)
	// SQLite version number (offset 96, 4 bytes)
	binary.BigEndian.PutUint32(header[96:100], 3046000) // 3.46.0

	return header
}
