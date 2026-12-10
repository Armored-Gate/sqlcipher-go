package sqlcipher

import (
	"database/sql"
	"sync"

	"github.com/Armored-Gate/sqlcipher-go/internal/crypto"
)

// DB wraps sql.DB with transparent encryption.
//
// The database is decrypted once per process into SQLite's in-memory VFS
// and shared by every connection that opens the same file (through Open or
// through the "sqlite3"/"sqlcipher" database/sql drivers). Plaintext is never
// written to a filesystem. Changes are re-encrypted and written back
// atomically (temporary file in the same directory, fsync, rename) on Sync,
// every FlushInterval when changed, and when the last user closes it.
type DB struct {
	*sql.DB
	encryptedPath string
	conn          *connector
	mu            sync.Mutex
	closed        bool
}

// Open opens an encrypted SQLite database.
func Open(path, passphrase string) (*DB, error) {
	return OpenWithPageSize(path, passphrase, crypto.DefaultPageSize)
}

// OpenWithPageSize opens with a custom page size.
func OpenWithPageSize(path, passphrase string, pageSize int) (*DB, error) {
	c := &connector{path: path, passphrase: passphrase, pageSize: pageSize, busy: DefaultBusyTimeout}
	// Load eagerly so that a wrong key or unreadable file fails here.
	if _, err := c.getStore(); err != nil {
		return nil, err
	}
	return &DB{DB: sql.OpenDB(c), encryptedPath: path, conn: c}, nil
}

// Sync encrypts the current state back to the encrypted file.
func (db *DB) Sync() error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.closed {
		return sql.ErrConnDone
	}
	s, err := db.conn.getStore()
	if err != nil {
		return err
	}
	return s.flush(true)
}

// Close closes the pool. When no other user of the same file remains in this
// process, the database is written back encrypted and the memory is freed.
func (db *DB) Close() error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.closed {
		return nil
	}
	db.closed = true
	// sql.DB.Close closes every pooled connection, then the connector,
	// which releases the store.
	return db.DB.Close()
}

// ChangePassphrase re-encrypts the database with a new passphrase and a
// fresh salt. Other handles on the same file in this process keep working.
func (db *DB) ChangePassphrase(newPassphrase string) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.closed {
		return sql.ErrConnDone
	}
	s, err := db.conn.getStore()
	if err != nil {
		return err
	}
	if err := s.rekey(newPassphrase); err != nil {
		return err
	}
	db.conn.mu.Lock()
	db.conn.passphrase = newPassphrase
	db.conn.mu.Unlock()
	return nil
}

// Path returns the encrypted database path.
func (db *DB) Path() string {
	return db.encryptedPath
}
