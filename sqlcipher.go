package sqlcipher

import (
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/Armored-Gate/sqlcipher-go/internal/crypto"
	"github.com/Armored-Gate/sqlcipher-go/internal/vfs"
	_ "modernc.org/sqlite"
)

// DB wraps sql.DB with transparent encryption.
// It decrypts the database to a temp file for SQLite to work on,
// then syncs changes back encrypted on Close or Sync.
type DB struct {
	*sql.DB
	encryptedPath string
	tempPath      string
	vfs           *vfs.EncryptedVFS
	passphrase    string
	pageSize      int
	mu            sync.Mutex
	closed        bool
}

// Open opens an encrypted SQLite database.
func Open(path, passphrase string) (*DB, error) {
	return OpenWithPageSize(path, passphrase, crypto.DefaultPageSize)
}

// OpenWithPageSize opens with a custom page size.
func OpenWithPageSize(path, passphrase string, pageSize int) (*DB, error) {
	// Open the encrypted VFS
	encVFS, err := vfs.Open(path, passphrase, pageSize)
	if err != nil {
		return nil, fmt.Errorf("open encrypted: %w", err)
	}

	// Create temp file for SQLite
	tempDir := os.TempDir()
	tempPath := filepath.Join(tempDir, fmt.Sprintf("sqlcipher-%d.db", os.Getpid()))

	// Decrypt entire database to temp file
	if err := decryptToFile(encVFS, tempPath); err != nil {
		encVFS.Close()
		return nil, fmt.Errorf("decrypt to temp: %w", err)
	}

	// Open SQLite on the temp file
	sqlDB, err := sql.Open("sqlite", tempPath)
	if err != nil {
		encVFS.Close()
		os.Remove(tempPath)
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	// Set pragmas for consistency
	if _, err := sqlDB.Exec("PRAGMA journal_mode=WAL"); err != nil {
		sqlDB.Close()
		encVFS.Close()
		os.Remove(tempPath)
		return nil, fmt.Errorf("set journal mode: %w", err)
	}

	return &DB{
		DB:            sqlDB,
		encryptedPath: path,
		tempPath:      tempPath,
		vfs:           encVFS,
		passphrase:    passphrase,
		pageSize:      pageSize,
	}, nil
}

// decryptToFile decrypts all pages to a temp file.
// If there are no pages (new database), creates an empty file so SQLite can initialize it.
func decryptToFile(v *vfs.EncryptedVFS, tempPath string) error {
	pageCount, err := v.Size()
	if err != nil {
		return err
	}

	f, err := os.Create(tempPath)
	if err != nil {
		return err
	}
	defer f.Close()

	// For new databases (no pages), just create empty file
	if pageCount == 0 {
		return nil
	}

	for i := uint32(1); i <= pageCount; i++ {
		page, err := v.ReadPage(i)
		if err != nil {
			return fmt.Errorf("read page %d: %w", i, err)
		}
		// Page is already the correct SQLite page size
		if _, err := f.Write(page); err != nil {
			return fmt.Errorf("write page %d: %w", i, err)
		}
	}

	return f.Sync()
}

// encryptFromFile encrypts all pages from temp file back to encrypted file.
func encryptFromFile(v *vfs.EncryptedVFS, tempPath string) error {
	f, err := os.Open(tempPath)
	if err != nil {
		return err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return err
	}

	plaintextSize := v.PlaintextSize()
	pageCount := uint32(info.Size() / int64(plaintextSize))
	if info.Size()%int64(plaintextSize) != 0 {
		pageCount++
	}

	// Truncate encrypted file to new size
	if err := v.Truncate(pageCount); err != nil {
		return fmt.Errorf("truncate: %w", err)
	}

	buf := make([]byte, plaintextSize)

	for i := uint32(1); i <= pageCount; i++ {
		n, err := io.ReadFull(f, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return fmt.Errorf("read page %d: %w", i, err)
		}
		if n == 0 {
			break
		}

		// Pad if necessary
		page := buf[:plaintextSize]
		if n < plaintextSize {
			page = make([]byte, plaintextSize)
			copy(page, buf[:n])
		}

		if err := v.WritePage(i, page); err != nil {
			return fmt.Errorf("write page %d: %w", i, err)
		}
	}

	return v.Sync()
}

// Sync encrypts current state back to the encrypted file.
func (db *DB) Sync() error {
	db.mu.Lock()
	defer db.mu.Unlock()

	if db.closed {
		return sql.ErrConnDone
	}

	// Checkpoint WAL to main database
	if _, err := db.DB.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return fmt.Errorf("checkpoint: %w", err)
	}

	return encryptFromFile(db.vfs, db.tempPath)
}

// Close syncs and closes the database.
func (db *DB) Close() error {
	db.mu.Lock()
	defer db.mu.Unlock()

	if db.closed {
		return nil
	}
	db.closed = true

	// Sync before closing
	if _, err := db.DB.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		// Log but continue
		fmt.Fprintf(os.Stderr, "sqlcipher: checkpoint failed: %v\n", err)
	}

	if err := encryptFromFile(db.vfs, db.tempPath); err != nil {
		fmt.Fprintf(os.Stderr, "sqlcipher: encrypt failed: %v\n", err)
	}

	// Close SQLite
	if err := db.DB.Close(); err != nil {
		return err
	}

	// Close encrypted VFS
	if err := db.vfs.Close(); err != nil {
		return err
	}

	// Remove temp files
	os.Remove(db.tempPath)
	os.Remove(db.tempPath + "-wal")
	os.Remove(db.tempPath + "-shm")

	return nil
}

// ChangePassphrase re-encrypts the database with a new passphrase.
func (db *DB) ChangePassphrase(newPassphrase string) error {
	db.mu.Lock()
	defer db.mu.Unlock()

	if db.closed {
		return sql.ErrConnDone
	}

	// Sync current state
	if _, err := db.DB.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return fmt.Errorf("checkpoint: %w", err)
	}

	// Generate new salt and keys
	newSalt, err := crypto.GenerateSalt()
	if err != nil {
		return err
	}

	newEncKey, newHmacKey := crypto.DeriveKeys(newPassphrase, newSalt, crypto.DefaultKDFIter)

	newCrypto, err := crypto.NewPageCrypto(newEncKey, newHmacKey, db.pageSize)
	if err != nil {
		return err
	}

	// Create new encrypted file
	newPath := db.encryptedPath + ".rekey"
	newVFS, err := vfs.Open(newPath, newPassphrase, db.pageSize)
	if err != nil {
		return fmt.Errorf("create new encrypted: %w", err)
	}

	// Copy pages with new encryption
	pageCount, err := db.vfs.Size()
	if err != nil {
		newVFS.Close()
		os.Remove(newPath)
		return err
	}

	for i := uint32(1); i <= pageCount; i++ {
		page, err := db.vfs.ReadPage(i)
		if err != nil {
			newVFS.Close()
			os.Remove(newPath)
			return fmt.Errorf("read page %d: %w", i, err)
		}

		if err := newVFS.WritePage(i, page); err != nil {
			newVFS.Close()
			os.Remove(newPath)
			return fmt.Errorf("write page %d: %w", i, err)
		}
	}

	if err := newVFS.Sync(); err != nil {
		newVFS.Close()
		os.Remove(newPath)
		return err
	}

	// Swap files
	oldVFS := db.vfs
	db.vfs = newVFS
	db.passphrase = newPassphrase

	oldVFS.Close()

	if err := os.Rename(newPath, db.encryptedPath); err != nil {
		return err
	}

	// Silence unused variable warning
	_ = newCrypto

	return nil
}

// Path returns the encrypted database path.
func (db *DB) Path() string {
	return db.encryptedPath
}
