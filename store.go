package sqlcipher

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Armored-Gate/sqlcipher-go/internal/crypto"
	"modernc.org/sqlite"
)

// FlushInterval is how often each open database re-encrypts its in-memory
// copy to disk when it has changed. Changes made after the last flush are
// lost if the process dies without closing the database. Zero disables
// periodic flushing (the database is then written only on Sync and on the
// last Close). The value is read when a database is first opened.
var FlushInterval = 2 * time.Second

// DefaultBusyTimeout is how long a connection waits for a lock held by
// another connection of the same database before failing with SQLITE_BUSY.
var DefaultBusyTimeout = 10 * time.Second

// MaxDatabaseSize is the largest decrypted database the in-memory engine
// holds (SQLite's SQLITE_MEMDB_DEFAULT_MAXSIZE, 1 GiB). Writes beyond it fail
// with SQLITE_FULL.
const MaxDatabaseSize = 1 << 30

// ErrKeyMismatch is returned when a database already open in this process
// is opened again with a different key or page size.
var ErrKeyMismatch = errors.New("sqlcipher: database is already open in this process with a different key or page size")

// The decrypted database lives in SQLite's own in-memory VFS ("memdb"),
// shared by name between every connection of this process. Nothing
// decrypted is written to any filesystem: not a temp file, not a journal,
// not a WAL (memdb keeps its journal in memory and ignores journal_mode=WAL).
//
// One store exists per encrypted file per process. It holds:
//   - the anchor connection, which keeps the shared in-memory database alive
//     and is used for loading and for consistent snapshots;
//   - the page cipher (keys derived once);
//   - a reference count: the last release flushes and frees the memory.
type store struct {
	path     string // absolute path of the encrypted file
	keyFP    [32]byte
	pageSize int
	memURI   string // file:/<name>?vfs=memdb&...

	mu      sync.Mutex // serialises anchor use, flush, rekey
	anchor  driver.Conn
	pc      *crypto.PageCrypto
	salt    []byte
	lastVer int64 // anchor's PRAGMA data_version at the last flush/load

	refs    int           // guarded by registryMu
	closing chan struct{} // non-nil once refs reached 0; closed when gone
	stop    chan struct{}
	stopped chan struct{}
}

var (
	registryMu sync.Mutex
	registry   = map[string]*store{}
)

func keyFingerprint(passphrase string) [32]byte {
	h := sha256.New()
	h.Write([]byte("sqlcipher-go store key fingerprint v1\x00"))
	h.Write([]byte(passphrase))
	var fp [32]byte
	copy(fp[:], h.Sum(nil))
	return fp
}

// canonicalPath returns an absolute path with the directory's symlinks
// resolved, so two spellings of one file share one store.
func canonicalPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	dir, base := filepath.Split(abs)
	if rd, err := filepath.EvalSymlinks(dir); err == nil {
		dir = rd
	}
	full := filepath.Join(dir, base)
	if target, err := filepath.EvalSymlinks(full); err == nil {
		full = target
	}
	return full, nil
}

// acquire returns the process-wide store for path, loading it on first use.
func acquire(path, passphrase string, pageSize int, busy time.Duration) (*store, error) {
	key, err := canonicalPath(path)
	if err != nil {
		return nil, err
	}
	fp := keyFingerprint(passphrase)
	for {
		registryMu.Lock()
		s, ok := registry[key]
		if ok && s.closing != nil {
			ch := s.closing
			registryMu.Unlock()
			<-ch // wait for the final flush, then reload from disk
			continue
		}
		if ok {
			if subtle.ConstantTimeCompare(s.keyFP[:], fp[:]) != 1 || s.pageSize != pageSize {
				registryMu.Unlock()
				return nil, ErrKeyMismatch
			}
			s.refs++
			registryMu.Unlock()
			return s, nil
		}
		// Load while holding the registry lock so that two concurrent first
		// opens of the same file cannot create two divergent copies.
		s, err = loadStore(key, passphrase, fp, pageSize, busy)
		if err != nil {
			registryMu.Unlock()
			return nil, err
		}
		s.refs = 1
		registry[key] = s
		registryMu.Unlock()
		if FlushInterval > 0 {
			go s.flushLoop(FlushInterval)
		} else {
			close(s.stopped)
		}
		return s, nil
	}
}

// release drops one reference. The last one stops the flusher, writes the
// database back encrypted and frees the in-memory copy.
func (s *store) release() error {
	registryMu.Lock()
	s.refs--
	if s.refs > 0 {
		registryMu.Unlock()
		return nil
	}
	s.closing = make(chan struct{})
	registryMu.Unlock()

	close(s.stop)
	<-s.stopped

	s.mu.Lock()
	err := s.flushLocked(false)
	if cerr := s.anchor.Close(); err == nil && cerr != nil {
		err = cerr
	}
	s.anchor = nil
	s.mu.Unlock()
	if err != nil {
		// Callers often ignore Close errors; this one means lost changes.
		fmt.Fprintf(os.Stderr, "sqlcipher: final write-back of %s failed, changes since the last write-back are lost: %v\n", s.path, err)
	}

	registryMu.Lock()
	delete(registry, s.path)
	close(s.closing)
	registryMu.Unlock()
	return err
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func memdbURI(name string, busy time.Duration) string {
	// _pragma and _txlock are applied by modernc.org/sqlite on every new
	// connection. temp_store=memory keeps temp tables, sorts and statement
	// journals off disk; BEGIN IMMEDIATE avoids lock-upgrade deadlocks
	// between pooled connections.
	return fmt.Sprintf("file:/%s?vfs=memdb&_txlock=immediate&_pragma=busy_timeout(%d)&_pragma=temp_store(memory)",
		name, busy.Milliseconds())
}

func openMem(uri string) (driver.Conn, error) {
	return (&sqlite.Driver{}).Open(uri)
}

func loadStore(path, passphrase string, fp [32]byte, pageSize int, busy time.Duration) (*store, error) {
	if pageSize < 512 || pageSize > 65536 || pageSize&(pageSize-1) != 0 {
		return nil, fmt.Errorf("sqlcipher: invalid page size %d", pageSize)
	}
	name, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	s := &store{
		path:     path,
		keyFP:    fp,
		pageSize: pageSize,
		memURI:   memdbURI("sqlcipher-go-"+name, busy),
		stop:     make(chan struct{}),
		stopped:  make(chan struct{}),
	}

	image, err := s.readEncrypted(passphrase)
	if err != nil {
		return nil, err
	}
	defer wipe(image)
	if len(image) > MaxDatabaseSize {
		return nil, fmt.Errorf("sqlcipher: %s is %d bytes decrypted; the in-memory engine holds at most %d", path, len(image), MaxDatabaseSize)
	}

	anchor, err := openMem(s.memURI)
	if err != nil {
		return nil, fmt.Errorf("sqlcipher: open in-memory database: %w", err)
	}
	s.anchor = anchor
	if len(image) > 0 {
		if err := restoreInto(anchor, image); err != nil {
			anchor.Close()
			return nil, fmt.Errorf("sqlcipher: load decrypted database: %w", err)
		}
	}
	v, err := s.dataVersion()
	if err != nil {
		anchor.Close()
		return nil, err
	}
	s.lastVer = v
	return s, nil
}

// readEncrypted decrypts the file at s.path into memory. A missing file is
// created (header only, written atomically) and yields an empty image.
func (s *store) readEncrypted(passphrase string) ([]byte, error) {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		salt, err := crypto.GenerateSalt()
		if err != nil {
			return nil, err
		}
		if err := s.setKey(passphrase, salt); err != nil {
			return nil, err
		}
		if err := s.writeEncrypted(nil, s.pc, s.salt); err != nil {
			return nil, fmt.Errorf("sqlcipher: create %s: %w", s.path, err)
		}
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("sqlcipher: read %s: %w", s.path, err)
	}
	hdr, err := crypto.ReadHeader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("sqlcipher: read salt: %w", err)
	}
	if err := s.setKey(passphrase, hdr.Salt); err != nil {
		return nil, err
	}
	encSize := s.pc.EncryptedSize()
	body := data[crypto.SaltSize:]
	n := len(body) / encSize
	if n == 0 {
		return nil, nil
	}
	image := make([]byte, n*s.pageSize)
	for i := 0; i < n; i++ {
		page, err := s.pc.DecryptPage(uint32(i+1), body[i*encSize:(i+1)*encSize])
		if err != nil {
			wipe(image)
			if i == 0 {
				return nil, fmt.Errorf("sqlcipher: decrypt page 1: %w", err)
			}
			return nil, fmt.Errorf("sqlcipher: decrypt page %d: %w", i+1, err)
		}
		copy(image[i*s.pageSize:], page)
		wipe(page)
	}
	if err := crypto.VerifyDecryptedPage1(image[:s.pageSize]); err != nil {
		wipe(image)
		return nil, err
	}
	// Files written by earlier versions were in WAL mode (header bytes 18-19
	// = 2). Their WAL was always checkpointed before encryption, so the image
	// is complete; mark it rollback-journal so it can be loaded in memory.
	if image[18] == 2 && image[19] == 2 {
		image[18], image[19] = 1, 1
	}
	// Drop zero padding beyond the size SQLite records in its header (the
	// in-header size is valid only when "version-valid-for" matches the
	// change counter).
	valid := bytes.Equal(image[24:28], image[92:96])
	if ps, pc, err := crypto.ParseSQLiteHeader(image[:s.pageSize]); err == nil && pc > 0 && valid {
		if sz := int64(ps) * int64(pc); sz > 0 && sz < int64(len(image)) {
			wipe(image[sz:])
			image = image[:sz]
		}
	}
	return image, nil
}

func (s *store) setKey(passphrase string, salt []byte) error {
	encKey, hmacKey := crypto.DeriveKeys(passphrase, salt, crypto.DefaultKDFIter)
	pc, err := crypto.NewPageCrypto(encKey, hmacKey, s.pageSize)
	if err != nil {
		return err
	}
	s.pc = pc
	s.salt = append([]byte(nil), salt...)
	return nil
}

// writeEncrypted writes image encrypted to a temporary file in the same
// directory, fsyncs it and renames it over the database file, then fsyncs the
// directory. The temporary file only ever holds ciphertext.
func (s *store) writeEncrypted(image []byte, pc *crypto.PageCrypto, salt []byte) (err error) {
	dir, base := filepath.Split(s.path)
	tmp, err := os.CreateTemp(dir, "."+base+".tmp-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()

	out, err := encryptImage(image, pc, salt, s.pageSize)
	if err != nil {
		return err
	}
	if _, err = tmp.Write(out); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	// Keep the existing file's permissions and, when we can, its owner.
	if fi, serr := os.Stat(s.path); serr == nil {
		if err = tmp.Chmod(fi.Mode().Perm()); err != nil {
			return err
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
			_ = tmp.Chown(int(st.Uid), int(st.Gid))
		}
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmpName, s.path); err != nil {
		return err
	}
	if d, derr := os.Open(filepath.Clean(dir)); derr == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// encryptImage returns the salt header followed by every page of image
// encrypted, using all CPUs. A short last page is zero-padded.
func encryptImage(image []byte, pc *crypto.PageCrypto, salt []byte, ps int) ([]byte, error) {
	var hdr bytes.Buffer
	if err := crypto.WriteHeader(&hdr, salt); err != nil {
		return nil, err
	}
	n := (len(image) + ps - 1) / ps
	es := pc.EncryptedSize()
	out := make([]byte, hdr.Len()+n*es)
	copy(out, hdr.Bytes())
	body := out[hdr.Len():]

	workers := min(runtime.GOMAXPROCS(0), max(1, n/64))
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			var pad []byte
			for i := w; i < n; i += workers {
				chunk := image[i*ps : min((i+1)*ps, len(image))]
				if len(chunk) < ps {
					pad = make([]byte, ps)
					copy(pad, chunk)
					chunk = pad
				}
				enc, err := pc.EncryptPage(uint32(i+1), chunk)
				if err != nil {
					errs[w] = err
					return
				}
				copy(body[i*es:], enc)
			}
			wipe(pad)
		}(w)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// flush writes the database back if it changed since the last write, or
// always when force is set.
func (s *store) flush(force bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flushLocked(force)
}

func (s *store) flushLocked(force bool) error {
	return s.snapshotLocked(force, func(image []byte, ver int64) error {
		if err := s.writeEncrypted(image, s.pc, s.salt); err != nil {
			return fmt.Errorf("sqlcipher: write %s: %w", s.path, err)
		}
		s.lastVer = ver
		return nil
	})
}

// snapshotLocked takes a consistent copy of the in-memory database (under a
// read transaction, so no writer can commit while it is copied) and passes it
// to fn. It skips fn when nothing changed and force is false.
func (s *store) snapshotLocked(force bool, fn func(image []byte, ver int64) error) (err error) {
	if s.anchor == nil {
		return errors.New("sqlcipher: database is closed")
	}
	ctx := context.Background()
	ex := s.anchor.(driver.ExecerContext)
	if _, err := ex.ExecContext(ctx, "BEGIN DEFERRED", nil); err != nil {
		return fmt.Errorf("sqlcipher: begin snapshot: %w", err)
	}
	defer func() {
		if _, cerr := ex.ExecContext(ctx, "COMMIT", nil); err == nil && cerr != nil {
			err = fmt.Errorf("sqlcipher: end snapshot: %w", cerr)
		}
	}()
	// Reading the schema takes the shared lock that holds writers off.
	if _, err := s.queryInt("SELECT count(*) FROM sqlite_master"); err != nil {
		return fmt.Errorf("sqlcipher: snapshot lock: %w", err)
	}
	ver, err := s.queryInt("PRAGMA data_version")
	if err != nil {
		return err
	}
	if !force && ver == s.lastVer {
		return nil
	}
	image, err := s.anchor.(interface{ Serialize() ([]byte, error) }).Serialize()
	if err != nil {
		// modernc reports an empty database as an error; an empty database
		// has nothing to write beyond the header.
		if strings.Contains(err.Error(), "invalid length returned: 0") {
			image, err = nil, nil
		} else {
			return fmt.Errorf("sqlcipher: serialize: %w", err)
		}
	}
	defer wipe(image)
	return fn(image, ver)
}

func (s *store) dataVersion() (int64, error) {
	return s.queryInt("PRAGMA data_version")
}

func (s *store) queryInt(q string) (int64, error) {
	rows, err := s.anchor.(driver.QueryerContext).QueryContext(context.Background(), q, nil)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	vals := make([]driver.Value, len(rows.Columns()))
	if err := rows.Next(vals); err != nil {
		if err == io.EOF {
			return 0, fmt.Errorf("sqlcipher: %s returned no rows", q)
		}
		return 0, err
	}
	switch v := vals[0].(type) {
	case int64:
		return v, nil
	default:
		return 0, fmt.Errorf("sqlcipher: %s returned %T", q, v)
	}
}

func (s *store) flushLoop(every time.Duration) {
	defer close(s.stopped)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			if err := s.flush(false); err != nil {
				fmt.Fprintf(os.Stderr, "sqlcipher: periodic write-back of %s failed (will retry): %v\n", s.path, err)
			}
		}
	}
}

// rekey re-encrypts the database under a new passphrase and fresh salt.
func (s *store) rekey(newPassphrase string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	salt, err := crypto.GenerateSalt()
	if err != nil {
		return err
	}
	encKey, hmacKey := crypto.DeriveKeys(newPassphrase, salt, crypto.DefaultKDFIter)
	pc, err := crypto.NewPageCrypto(encKey, hmacKey, s.pageSize)
	if err != nil {
		return err
	}
	err = s.snapshotLocked(true, func(image []byte, ver int64) error {
		if err := s.writeEncrypted(image, pc, salt); err != nil {
			return fmt.Errorf("sqlcipher: write %s: %w", s.path, err)
		}
		s.lastVer = ver
		return nil
	})
	if err != nil {
		return err
	}
	s.pc, s.salt = pc, salt
	registryMu.Lock()
	s.keyFP = keyFingerprint(newPassphrase)
	registryMu.Unlock()
	return nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
