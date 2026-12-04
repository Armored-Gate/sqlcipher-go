package sqlcipher

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"sync"
)

func init() {
	sql.Register("sqlite3", &Driver{})
	sql.Register("sqlcipher", &Driver{})
}

// Driver implements database/sql/driver.Driver for encrypted SQLite.
type Driver struct{}

// Open opens a new connection to an encrypted database.
// The DSN format is compatible with go-sqlcipher:
//
//	path/to/db.sqlite?_pragma_key=passphrase
//	path/to/db.sqlite?_pragma_key=x'hexkey'
func (d *Driver) Open(dsn string) (driver.Conn, error) {
	path, passphrase, err := parseDSN(dsn)
	if err != nil {
		return nil, err
	}

	db, err := Open(path, passphrase)
	if err != nil {
		return nil, err
	}

	return &Conn{db: db}, nil
}

// parseDSN extracts path and passphrase from a go-sqlcipher compatible DSN.
func parseDSN(dsn string) (path, passphrase string, err error) {
	// Split path from query string
	parts := strings.SplitN(dsn, "?", 2)
	path = parts[0]

	if len(parts) < 2 {
		return "", "", fmt.Errorf("missing _pragma_key in DSN")
	}

	values, err := url.ParseQuery(parts[1])
	if err != nil {
		return "", "", fmt.Errorf("parse DSN query: %w", err)
	}

	key := values.Get("_pragma_key")
	if key == "" {
		return "", "", fmt.Errorf("missing _pragma_key in DSN")
	}

	// Handle hex-encoded key: x'hexstring' or X'hexstring'
	if strings.HasPrefix(key, "x'") || strings.HasPrefix(key, "X'") {
		if !strings.HasSuffix(key, "'") {
			return "", "", fmt.Errorf("invalid hex key format")
		}
		hexStr := key[2 : len(key)-1]
		decoded, err := hex.DecodeString(hexStr)
		if err != nil {
			return "", "", fmt.Errorf("decode hex key: %w", err)
		}
		passphrase = string(decoded)
	} else {
		passphrase = key
	}

	return path, passphrase, nil
}

// Conn wraps a sqlcipher.DB as a driver.Conn.
type Conn struct {
	db *DB
	mu sync.Mutex
}

func (c *Conn) Prepare(query string) (driver.Stmt, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	stmt, err := c.db.Prepare(query)
	if err != nil {
		return nil, err
	}
	return &Stmt{stmt: stmt}, nil
}

func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.db.Close()
}

func (c *Conn) Begin() (driver.Tx, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	tx, err := c.db.Begin()
	if err != nil {
		return nil, err
	}
	return &Tx{tx: tx}, nil
}

// Implement driver.ConnBeginTx for context support
func (c *Conn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	return &Tx{tx: tx}, nil
}

// Implement driver.ExecerContext
func (c *Conn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	dargs := namedToInterface(args)
	result, err := c.db.ExecContext(ctx, query, dargs...)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Implement driver.QueryerContext
func (c *Conn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	dargs := namedToInterface(args)
	rows, err := c.db.QueryContext(ctx, query, dargs...)
	if err != nil {
		return nil, err
	}
	return &Rows{rows: rows}, nil
}

func namedToInterface(args []driver.NamedValue) []interface{} {
	result := make([]interface{}, len(args))
	for i, arg := range args {
		result[i] = arg.Value
	}
	return result
}

// Stmt wraps sql.Stmt as driver.Stmt
type Stmt struct {
	stmt *sql.Stmt
}

func (s *Stmt) Close() error {
	return s.stmt.Close()
}

func (s *Stmt) NumInput() int {
	return -1 // Unknown
}

func (s *Stmt) Exec(args []driver.Value) (driver.Result, error) {
	dargs := valuesToInterface(args)
	return s.stmt.Exec(dargs...)
}

func (s *Stmt) Query(args []driver.Value) (driver.Rows, error) {
	dargs := valuesToInterface(args)
	rows, err := s.stmt.Query(dargs...)
	if err != nil {
		return nil, err
	}
	return &Rows{rows: rows}, nil
}

func valuesToInterface(args []driver.Value) []interface{} {
	result := make([]interface{}, len(args))
	for i, arg := range args {
		result[i] = arg
	}
	return result
}

// Tx wraps sql.Tx as driver.Tx
type Tx struct {
	tx *sql.Tx
}

func (t *Tx) Commit() error {
	return t.tx.Commit()
}

func (t *Tx) Rollback() error {
	return t.tx.Rollback()
}

// Rows wraps sql.Rows as driver.Rows
type Rows struct {
	rows    *sql.Rows
	columns []string
}

func (r *Rows) Columns() []string {
	if r.columns == nil {
		r.columns, _ = r.rows.Columns()
	}
	return r.columns
}

func (r *Rows) Close() error {
	return r.rows.Close()
}

func (r *Rows) Next(dest []driver.Value) error {
	if !r.rows.Next() {
		return r.rows.Err()
	}

	// Create interface slice for Scan
	ptrs := make([]interface{}, len(dest))
	for i := range dest {
		ptrs[i] = new(interface{})
	}

	if err := r.rows.Scan(ptrs...); err != nil {
		return err
	}

	for i, ptr := range ptrs {
		dest[i] = *(ptr.(*interface{}))
	}

	return nil
}
