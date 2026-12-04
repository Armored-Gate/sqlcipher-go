package sqlcipher

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenCreate(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")

	db, err := Open(dbPath, "test-passphrase")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer db.Close()

	// Create a table
	_, err = db.Exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
	if err != nil {
		t.Fatalf("CREATE TABLE failed: %v", err)
	}

	// Insert data
	_, err = db.Exec("INSERT INTO users (name) VALUES (?)", "Alice")
	if err != nil {
		t.Fatalf("INSERT failed: %v", err)
	}

	// Query data
	var name string
	err = db.QueryRow("SELECT name FROM users WHERE id = 1").Scan(&name)
	if err != nil {
		t.Fatalf("SELECT failed: %v", err)
	}
	if name != "Alice" {
		t.Errorf("got name %q, want Alice", name)
	}
}

func TestPersistence(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "persist.db")
	passphrase := "my-secret-key"

	// Create and populate
	{
		db, err := Open(dbPath, passphrase)
		if err != nil {
			t.Fatalf("Open failed: %v", err)
		}

		_, err = db.Exec("CREATE TABLE data (id INTEGER PRIMARY KEY, value TEXT)")
		if err != nil {
			t.Fatalf("CREATE TABLE failed: %v", err)
		}

		_, err = db.Exec("INSERT INTO data (value) VALUES (?)", "persisted-value")
		if err != nil {
			t.Fatalf("INSERT failed: %v", err)
		}

		if err := db.Close(); err != nil {
			t.Fatalf("Close failed: %v", err)
		}
	}

	// Verify file exists and is encrypted (doesn't start with SQLite header)
	content, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if len(content) < 32 {
		t.Fatal("encrypted file too small")
	}
	// First 16 bytes are salt, then encrypted data
	// SQLite header would be "SQLite format 3\x00" but we should see encrypted bytes
	if string(content[16:32]) == "SQLite format 3\x00" {
		t.Error("file appears unencrypted — SQLite header visible")
	}

	// Reopen and verify data
	{
		db, err := Open(dbPath, passphrase)
		if err != nil {
			t.Fatalf("Reopen failed: %v", err)
		}
		defer db.Close()

		var value string
		err = db.QueryRow("SELECT value FROM data WHERE id = 1").Scan(&value)
		if err != nil {
			t.Fatalf("SELECT failed: %v", err)
		}
		if value != "persisted-value" {
			t.Errorf("got value %q, want persisted-value", value)
		}
	}
}

func TestWrongPassphrase(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "wrong.db")

	// Create with one passphrase
	db, err := Open(dbPath, "correct-password")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	_, _ = db.Exec("CREATE TABLE t (x TEXT)")
	db.Close()

	// Try to open with wrong passphrase
	_, err = Open(dbPath, "wrong-password")
	if err == nil {
		t.Error("expected error with wrong passphrase, got nil")
	}
}

func TestMultipleRows(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "multi.db")

	db, err := Open(dbPath, "passphrase")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer db.Close()

	_, err = db.Exec("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, qty INTEGER)")
	if err != nil {
		t.Fatalf("CREATE TABLE failed: %v", err)
	}

	// Insert multiple rows
	for i := 0; i < 100; i++ {
		_, err = db.Exec("INSERT INTO items (name, qty) VALUES (?, ?)", "item", i)
		if err != nil {
			t.Fatalf("INSERT %d failed: %v", i, err)
		}
	}

	// Count rows
	var count int
	err = db.QueryRow("SELECT COUNT(*) FROM items").Scan(&count)
	if err != nil {
		t.Fatalf("COUNT failed: %v", err)
	}
	if count != 100 {
		t.Errorf("got count %d, want 100", count)
	}
}

func TestTransaction(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "tx.db")

	db, err := Open(dbPath, "passphrase")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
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
