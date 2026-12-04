package sqlcipher

import (
	"database/sql"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestDriverOpen(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	passphrase := "test-passphrase"

	// Use the driver via sql.Open
	dsn := dbPath + "?_pragma_key=" + passphrase
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatalf("sql.Open failed: %v", err)
	}
	defer db.Close()

	// Create table
	_, err = db.Exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
	if err != nil {
		t.Fatalf("CREATE TABLE failed: %v", err)
	}

	// Insert
	_, err = db.Exec("INSERT INTO users (name) VALUES (?)", "Bob")
	if err != nil {
		t.Fatalf("INSERT failed: %v", err)
	}

	// Query
	var name string
	err = db.QueryRow("SELECT name FROM users WHERE id = 1").Scan(&name)
	if err != nil {
		t.Fatalf("SELECT failed: %v", err)
	}
	if name != "Bob" {
		t.Errorf("got name %q, want Bob", name)
	}
}

func TestDriverHexKey(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "hex.db")
	passphrase := "my-secret-key"
	hexKey := hex.EncodeToString([]byte(passphrase))

	// Use hex-encoded key format
	dsn := dbPath + "?_pragma_key=x'" + hexKey + "'"
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatalf("sql.Open failed: %v", err)
	}
	defer db.Close()

	_, err = db.Exec("CREATE TABLE t (x TEXT)")
	if err != nil {
		t.Fatalf("CREATE TABLE failed: %v", err)
	}

	_, err = db.Exec("INSERT INTO t (x) VALUES (?)", "value")
	if err != nil {
		t.Fatalf("INSERT failed: %v", err)
	}

	// Verify file is encrypted
	content, _ := os.ReadFile(dbPath)
	if len(content) > 32 && string(content[16:32]) == "SQLite format 3\x00" {
		t.Error("file appears unencrypted")
	}
}

func TestDriverPersistence(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "persist.db")
	passphrase := "secret"

	// Create and populate
	{
		dsn := dbPath + "?_pragma_key=" + passphrase
		db, err := sql.Open("sqlite3", dsn)
		if err != nil {
			t.Fatalf("sql.Open failed: %v", err)
		}

		_, err = db.Exec("CREATE TABLE data (id INTEGER PRIMARY KEY, val TEXT)")
		if err != nil {
			t.Fatalf("CREATE TABLE failed: %v", err)
		}

		_, err = db.Exec("INSERT INTO data (val) VALUES (?)", "persisted")
		if err != nil {
			t.Fatalf("INSERT failed: %v", err)
		}

		db.Close()
	}

	// Reopen and verify
	{
		dsn := dbPath + "?_pragma_key=" + passphrase
		db, err := sql.Open("sqlite3", dsn)
		if err != nil {
			t.Fatalf("sql.Open failed: %v", err)
		}
		defer db.Close()

		var val string
		err = db.QueryRow("SELECT val FROM data WHERE id = 1").Scan(&val)
		if err != nil {
			t.Fatalf("SELECT failed: %v", err)
		}
		if val != "persisted" {
			t.Errorf("got val %q, want persisted", val)
		}
	}
}

func TestDriverTransaction(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "tx.db")

	dsn := dbPath + "?_pragma_key=txkey"
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatalf("sql.Open failed: %v", err)
	}
	defer db.Close()

	_, err = db.Exec("CREATE TABLE accounts (id INTEGER PRIMARY KEY, balance INTEGER)")
	if err != nil {
		t.Fatalf("CREATE TABLE failed: %v", err)
	}

	_, err = db.Exec("INSERT INTO accounts (balance) VALUES (?), (?)", 100, 200)
	if err != nil {
		t.Fatalf("INSERT failed: %v", err)
	}

	// Transaction
	tx, err := db.Begin()
	if err != nil {
		t.Fatalf("Begin failed: %v", err)
	}

	_, err = tx.Exec("UPDATE accounts SET balance = balance - 50 WHERE id = 1")
	if err != nil {
		tx.Rollback()
		t.Fatalf("UPDATE 1 failed: %v", err)
	}

	_, err = tx.Exec("UPDATE accounts SET balance = balance + 50 WHERE id = 2")
	if err != nil {
		tx.Rollback()
		t.Fatalf("UPDATE 2 failed: %v", err)
	}

	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	// Verify
	var b1, b2 int
	db.QueryRow("SELECT balance FROM accounts WHERE id = 1").Scan(&b1)
	db.QueryRow("SELECT balance FROM accounts WHERE id = 2").Scan(&b2)

	if b1 != 50 || b2 != 250 {
		t.Errorf("got balances %d, %d; want 50, 250", b1, b2)
	}
}
