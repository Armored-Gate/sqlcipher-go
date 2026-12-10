package sqlcipher

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Armored-Gate/sqlcipher-go/internal/crypto"
)

func init() {
	sql.Register("sqlite3", &Driver{})
	sql.Register("sqlcipher", &Driver{})
}

// Driver implements database/sql/driver.Driver for encrypted SQLite.
//
// The DSN format is compatible with go-sqlcipher:
//
//	path/to/db.sqlite?_pragma_key=passphrase
//	path/to/db.sqlite?_pragma_key=x'hexkey'
//
// Optional: _pragma_cipher_page_size=N (default 4096), _busy_timeout=ms.
//
// All connections of all pools that open the same file in one process share
// one decrypted in-memory database, so they see one consistent state and
// SQLite's own locking applies between them.
type Driver struct{}

// Open opens a single connection. database/sql uses OpenConnector instead;
// Open exists for callers that use the driver directly.
func (d *Driver) Open(dsn string) (driver.Conn, error) {
	c, err := newConnectorFromDSN(dsn)
	if err != nil {
		return nil, err
	}
	conn, err := c.Connect(context.Background())
	if err != nil {
		c.Close()
		return nil, err
	}
	return &Conn{Conn: conn, onClose: c.Close}, nil
}

// OpenConnector implements driver.DriverContext. The store is loaded on the
// first connection and held until sql.DB.Close.
func (d *Driver) OpenConnector(dsn string) (driver.Connector, error) {
	return newConnectorFromDSN(dsn)
}

func newConnectorFromDSN(dsn string) (*connector, error) {
	path, passphrase, opts, err := parseDSN(dsn)
	if err != nil {
		return nil, err
	}
	return &connector{path: path, passphrase: passphrase, pageSize: opts.pageSize, busy: opts.busy}, nil
}

type dsnOptions struct {
	pageSize int
	busy     time.Duration
}

// parseDSN extracts path and passphrase from a go-sqlcipher compatible DSN.
func parseDSN(dsn string) (path, passphrase string, opts dsnOptions, err error) {
	opts = dsnOptions{pageSize: crypto.DefaultPageSize, busy: DefaultBusyTimeout}
	parts := strings.SplitN(dsn, "?", 2)
	path = strings.TrimPrefix(parts[0], "file:")

	if len(parts) < 2 {
		return "", "", opts, fmt.Errorf("missing _pragma_key in DSN")
	}
	values, err := url.ParseQuery(parts[1])
	if err != nil {
		return "", "", opts, fmt.Errorf("parse DSN query: %w", err)
	}

	key := values.Get("_pragma_key")
	if key == "" {
		return "", "", opts, fmt.Errorf("missing _pragma_key in DSN")
	}
	// Hex-encoded key: x'hexstring' or X'hexstring'
	if strings.HasPrefix(key, "x'") || strings.HasPrefix(key, "X'") {
		if !strings.HasSuffix(key, "'") || len(key) < 3 {
			return "", "", opts, fmt.Errorf("invalid hex key format")
		}
		decoded, err := hex.DecodeString(key[2 : len(key)-1])
		if err != nil {
			return "", "", opts, fmt.Errorf("decode hex key: %w", err)
		}
		passphrase = string(decoded)
	} else {
		passphrase = key
	}

	if v := values.Get("_pragma_cipher_page_size"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return "", "", opts, fmt.Errorf("invalid _pragma_cipher_page_size %q", v)
		}
		opts.pageSize = n
	}
	for _, k := range []string{"_busy_timeout", "_timeout"} {
		if v := values.Get(k); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return "", "", opts, fmt.Errorf("invalid %s %q", k, v)
			}
			opts.busy = time.Duration(n) * time.Millisecond
		}
	}
	return path, passphrase, opts, nil
}

// connector opens connections to the shared in-memory copy of one database.
type connector struct {
	mu         sync.Mutex
	path       string
	passphrase string
	pageSize   int
	busy       time.Duration
	s          *store
	closed     bool
}

func (c *connector) getStore() (*store, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, sql.ErrConnDone
	}
	if c.s != nil {
		return c.s, nil
	}
	s, err := acquire(c.path, c.passphrase, c.pageSize, c.busy)
	if err != nil {
		return nil, err
	}
	c.s = s
	return s, nil
}

func (c *connector) Connect(ctx context.Context) (driver.Conn, error) {
	s, err := c.getStore()
	if err != nil {
		return nil, err
	}
	return openMem(s.memURI)
}

func (c *connector) Driver() driver.Driver { return &Driver{} }

// Close releases the store; called by sql.DB.Close after the pool's
// connections are closed. The last release writes the database back.
func (c *connector) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	if c.s == nil {
		return nil
	}
	s := c.s
	c.s = nil
	return s.release()
}

// Conn is a connection returned by Driver.Open. It forwards to the
// in-memory SQLite connection and releases its database on Close.
type Conn struct {
	driver.Conn
	onClose func() error
	once    sync.Once
}

func (c *Conn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if cerr := c.onClose(); err == nil {
			err = cerr
		}
	})
	return err
}

func (c *Conn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
}

func (c *Conn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	return c.Conn.(driver.ConnPrepareContext).PrepareContext(ctx, query)
}

func (c *Conn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

func (c *Conn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
}

func (c *Conn) Ping(ctx context.Context) error {
	return c.Conn.(driver.Pinger).Ping(ctx)
}
