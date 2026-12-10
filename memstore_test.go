package sqlcipher

import (
	"bufio"
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const plaintextMarker = "PLAINTEXT-MARKER-7f3a9c"

// plaintextName matches the old implementation's temp files.
var plaintextName = regexp.MustCompile(`sqlcipher-[0-9]+\.db`)

// tempDirs are the places the old implementation (and SQLite's own temp
// files) would leave plaintext.
func tempDirs() []string {
	ds := []string{"/tmp", "/var/tmp", "/dev/shm", os.TempDir()}
	for _, k := range []string{"TMPDIR", "SQLITE_TMPDIR"} {
		if v := os.Getenv(k); v != "" {
			ds = append(ds, v)
		}
	}
	return ds
}

func sqlcipherTempFiles(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, d := range tempDirs() {
		m, _ := filepath.Glob(filepath.Join(d, "sqlcipher-*"))
		out = append(out, m...)
	}
	return out
}

// assertNoPlaintextAnywhere checks the temp directories, this process's open
// file descriptors and its file-backed memory mappings.
func assertNoPlaintextAnywhere(t *testing.T, before []string) {
	t.Helper()
	// Other processes on a shared machine may still run the old library, so
	// only files named after this process count.
	mine := fmt.Sprintf("sqlcipher-%d.db", os.Getpid())
	seen := map[string]bool{}
	for _, f := range before {
		seen[f] = true
	}
	for _, f := range sqlcipherTempFiles(t) {
		if !seen[f] && strings.HasPrefix(filepath.Base(f), mine) {
			t.Errorf("plaintext temp file appeared: %s", f)
		}
	}
	fds, _ := os.ReadDir("/proc/self/fd")
	for _, fd := range fds {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", fd.Name()))
		if err == nil && (plaintextName.MatchString(target) || strings.Contains(target, "memfd:")) {
			t.Errorf("unexpected open file %s -> %s", fd.Name(), target)
		}
	}
	maps, _ := os.ReadFile("/proc/self/maps")
	for _, line := range strings.Split(string(maps), "\n") {
		if plaintextName.MatchString(line) || strings.HasSuffix(line, ".db") || strings.Contains(line, ".db (deleted)") {
			t.Errorf("database file mapped into memory: %s", line)
		}
	}
}

func assertEncryptedOnDisk(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte(plaintextMarker)) || bytes.Contains(b, []byte("SQLite format 3")) {
		t.Fatalf("%s contains plaintext", path)
	}
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

func TestTwoDatabasesOneProcess(t *testing.T) {
	before := sqlcipherTempFiles(t)
	dir := t.TempDir()
	pa, pb := filepath.Join(dir, "a.db"), filepath.Join(dir, "b.db")

	a, err := sql.Open("sqlite3", pa+"?_pragma_key=key-a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(pb, "key-b")
	if err != nil {
		t.Fatal(err)
	}
	for _, db := range []*sql.DB{a, b.DB} {
		if _, err := db.Exec("CREATE TABLE t (v TEXT)"); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 50; i++ {
		if _, err := a.Exec("INSERT INTO t VALUES (?)", fmt.Sprintf("a-%d-%s", i, plaintextMarker)); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Exec("INSERT INTO t VALUES (?)", fmt.Sprintf("b-%d-%s", i, plaintextMarker)); err != nil {
			t.Fatal(err)
		}
	}
	var na, nb int
	a.QueryRow("SELECT count(*) FROM t WHERE v LIKE 'a-%'").Scan(&na)
	b.QueryRow("SELECT count(*) FROM t WHERE v LIKE 'b-%'").Scan(&nb)
	if na != 50 || nb != 50 {
		t.Fatalf("counts a=%d b=%d", na, nb)
	}
	assertNoPlaintextAnywhere(t, before)
	if err := b.Sync(); err != nil {
		t.Fatal(err)
	}
	assertEncryptedOnDisk(t, pb)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	assertEncryptedOnDisk(t, pa)
	assertEncryptedOnDisk(t, pb)
	if got := dirEntries(t, dir); len(got) != 2 {
		t.Fatalf("directory holds %v, want only a.db and b.db", got)
	}

	// Each file reopens with its own key and its own rows only.
	a2, err := Open(pa, "key-a")
	if err != nil {
		t.Fatal(err)
	}
	defer a2.Close()
	var cross int
	a2.QueryRow("SELECT count(*) FROM t WHERE v LIKE 'b-%'").Scan(&cross)
	a2.QueryRow("SELECT count(*) FROM t").Scan(&na)
	if na != 50 || cross != 0 {
		t.Fatalf("a after reopen: %d rows, %d from b", na, cross)
	}
	if _, err := Open(pb, "key-a"); err == nil {
		t.Fatal("b opened with a's key")
	}
	assertNoPlaintextAnywhere(t, before)
}

func TestSameFileWrongKeyWhileOpen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k.db")
	db, err := Open(p, "right")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := Open(p, "wrong"); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("got %v, want ErrKeyMismatch", err)
	}
	// A different spelling of the same path shares the same store.
	other, err := Open(filepath.Join(filepath.Dir(p), ".", "k.db"), "right")
	if err != nil {
		t.Fatal(err)
	}
	if other.conn.s != db.conn.s {
		t.Fatal("two stores for one file")
	}
	other.Close()
}

// TestConcurrentPooledConnections is the VoltStudio 522 case: many pooled
// connections of one sql.DB (plus a second sql.DB on the same file) reading
// and writing at once must see one database, without I/O errors.
func TestConcurrentPooledConnections(t *testing.T) {
	before := sqlcipherTempFiles(t)
	p := filepath.Join(t.TempDir(), "pool.db")
	dsn := p + "?_pragma_key=x'" + fmt.Sprintf("%x", "pool-key-0123456789") + "'&_pragma_cipher_page_size=4096&_busy_timeout=20000"
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(16)
	if _, err := db.Exec("CREATE TABLE ev (w INTEGER, i INTEGER, v TEXT)"); err != nil {
		t.Fatal(err)
	}
	other, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	const workers, per = 16, 60
	var wg sync.WaitGroup
	errs := make(chan error, workers*per)
	start := make(chan struct{})
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			<-start
			for i := 0; i < per; i++ {
				if i%3 == 0 {
					tx, err := db.Begin()
					if err != nil {
						errs <- err
						return
					}
					if _, err := tx.Exec("INSERT INTO ev VALUES (?,?,?)", w, i, plaintextMarker); err != nil {
						tx.Rollback()
						errs <- err
						return
					}
					var n int
					if err := tx.QueryRow("SELECT count(*) FROM ev WHERE w=?", w).Scan(&n); err != nil || n != i+1 {
						tx.Rollback()
						errs <- fmt.Errorf("worker %d in tx sees %d rows (want %d): %v", w, n, i+1, err)
						return
					}
					if err := tx.Commit(); err != nil {
						errs <- err
						return
					}
				} else {
					if _, err := db.Exec("INSERT INTO ev VALUES (?,?,?)", w, i, plaintextMarker); err != nil {
						errs <- err
						return
					}
				}
				var n int
				if err := other.QueryRow("SELECT count(*) FROM ev WHERE w=?", w).Scan(&n); err != nil {
					errs <- err
					return
				}
				if n != i+1 {
					errs <- fmt.Errorf("worker %d: second pool sees %d rows, want %d", w, n, i+1)
					return
				}
			}
		}(w)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if st := db.Stats(); st.MaxOpenConnections != 16 || st.OpenConnections < 2 {
		t.Logf("pool stats: %+v", st)
	} else {
		t.Logf("pool had %d open connections", st.OpenConnections)
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM ev").Scan(&n); err != nil || n != workers*per {
		t.Fatalf("total %d (%v), want %d", n, err, workers*per)
	}
	assertNoPlaintextAnywhere(t, before)
	db.Close()
	other.Close()
	assertEncryptedOnDisk(t, p)

	re, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer re.Close()
	if err := re.QueryRow("SELECT count(*) FROM ev").Scan(&n); err != nil || n != workers*per {
		t.Fatalf("after reopen %d (%v), want %d", n, err, workers*per)
	}
}

func TestReencryptRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rekey.db")
	db, err := Open(p, "old-pass")
	if err != nil {
		t.Fatal(err)
	}
	db.Exec("CREATE TABLE t (v TEXT)")
	db.Exec("INSERT INTO t VALUES ('before')")
	if err := db.Sync(); err != nil {
		t.Fatal(err)
	}
	oldBytes, _ := os.ReadFile(p)
	if err := db.ChangePassphrase("new-pass"); err != nil {
		t.Fatal(err)
	}
	db.Exec("INSERT INTO t VALUES ('after')")
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	newBytes, _ := os.ReadFile(p)
	if bytes.Equal(oldBytes[:16], newBytes[:16]) {
		t.Fatal("salt not changed by rekey")
	}
	if _, err := Open(p, "old-pass"); err == nil {
		t.Fatal("old passphrase still opens the database")
	}
	db2, err := Open(p, "new-pass")
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	var got []string
	rows, err := db2.Query("SELECT v FROM t ORDER BY rowid")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var v string
		rows.Scan(&v)
		got = append(got, v)
	}
	if strings.Join(got, ",") != "before,after" {
		t.Fatalf("rows %v", got)
	}

	// Sync twice without changes leaves a readable file; two syncs of
	// unchanged data produce different ciphertext (fresh IVs).
	db2.Sync()
	b1, _ := os.ReadFile(p)
	db2.Sync()
	b2, _ := os.ReadFile(p)
	if bytes.Equal(b1, b2) {
		t.Fatal("re-encryption reused IVs")
	}
}

func TestPeriodicFlush(t *testing.T) {
	old := FlushInterval
	FlushInterval = 100 * time.Millisecond
	defer func() { FlushInterval = old }()
	p := filepath.Join(t.TempDir(), "flush.db")
	db, err := Open(p, "k")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.Exec("CREATE TABLE t (v TEXT)")
	db.Exec("INSERT INTO t VALUES ('x')")
	deadline := time.Now().Add(10 * time.Second)
	for {
		if fi, err := os.Stat(p); err == nil && fi.Size() > 16 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("periodic flush never wrote the database")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := countRowsOnDisk(t, p, "k"); n != 1 {
		t.Fatalf("on-disk copy has %d rows, want 1", n)
	}
}

// countRowsOnDisk decrypts the file as it is on disk, independently of the
// store the process already holds for it.
func countRowsOnDisk(t *testing.T, path, key string) int {
	t.Helper()
	s := &store{path: path, pageSize: 4096}
	image, err := s.readEncrypted(key)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := openMem("file:/check-" + strconv.FormatInt(time.Now().UnixNano(), 36) + "?vfs=memdb")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := restoreInto(conn, image); err != nil {
		t.Fatal(err)
	}
	s.anchor = conn
	n, err := s.queryInt("SELECT count(*) FROM t")
	if err != nil {
		t.Fatal(err)
	}
	return int(n)
}

// TestCrashLeavesNothingInTmp kills a writer with SIGKILL mid-write and
// checks that no plaintext is left anywhere, the encrypted file is intact and
// everything synced before the kill is there.
func TestCrashLeavesNothingInTmp(t *testing.T) {
	if os.Getenv("SQLCIPHER_CRASH_CHILD") != "" {
		t.Skip("child")
	}
	dir := t.TempDir()
	tmp := t.TempDir() // the child's TMPDIR and SQLITE_TMPDIR; must stay empty
	p := filepath.Join(dir, "crash.db")
	before := sqlcipherTempFiles(t)

	for round := 0; round < 3; round++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCrashChild$", "-test.v")
		cmd.Env = append(os.Environ(), "SQLCIPHER_CRASH_CHILD="+p, "TMPDIR="+tmp, "SQLITE_TMPDIR="+tmp)
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(out)
		synced := -1
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "SYNCED ") {
				synced, _ = strconv.Atoi(strings.TrimPrefix(line, "SYNCED "))
				if synced >= 200*(round+1) {
					// Kill while the child is inside its write loop.
					time.Sleep(time.Duration(round*7) * time.Millisecond)
					cmd.Process.Signal(syscall.SIGKILL)
					break
				}
			}
		}
		cmd.Wait()
		if synced < 0 {
			t.Fatal("child never synced")
		}
		if m, _ := filepath.Glob(filepath.Join("/tmp", fmt.Sprintf("sqlcipher-%d.db*", cmd.Process.Pid))); len(m) != 0 {
			t.Fatalf("child left %v", m)
		}
		if es := dirEntries(t, tmp); len(es) != 0 {
			t.Fatalf("child left files in its TMPDIR: %v", es)
		}
		assertNoPlaintextAnywhere(t, before)
		assertEncryptedOnDisk(t, p)
		n := countRowsOnDisk(t, p, "crash-key")
		if n < synced {
			t.Fatalf("round %d: %d rows on disk, child had synced %d", round, n, synced)
		}
		t.Logf("round %d: killed after SYNCED %d; %d rows on disk; dir=%v", round, synced, n, dirEntries(t, dir))
	}
}

// TestCrashChild is the writer process for TestCrashLeavesNothingInTmp.
func TestCrashChild(t *testing.T) {
	p := os.Getenv("SQLCIPHER_CRASH_CHILD")
	if p == "" {
		t.Skip("only run as a child")
	}
	FlushInterval = 20 * time.Millisecond
	db, err := Open(p, "crash-key")
	if err != nil {
		t.Fatal(err)
	}
	db.Exec("CREATE TABLE IF NOT EXISTS t (i INTEGER, v TEXT)")
	var n int
	db.QueryRow("SELECT count(*) FROM t").Scan(&n)
	for i := n; ; i++ {
		if _, err := db.Exec("INSERT INTO t VALUES (?, ?)", i, strings.Repeat(plaintextMarker, 20)); err != nil {
			t.Fatal(err)
		}
		if i%25 == 0 {
			if err := db.Sync(); err != nil {
				t.Fatal(err)
			}
			fmt.Printf("SYNCED %d\n", i+1)
		}
	}
}

// TestOpensLegacyFile opens a file written by the previous implementation
// (temp-file design, page-number IVs) and rewrites it in the new form.
func TestOpensLegacyFile(t *testing.T) {
	src, err := os.ReadFile("testdata/legacy-v0.db")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "legacy.db")
	if err := os.WriteFile(p, src, 0o640); err != nil {
		t.Fatal(err)
	}
	for pass := 0; pass < 2; pass++ {
		db, err := Open(p, "legacy-key")
		if err != nil {
			t.Fatal(err)
		}
		var n int
		var v string
		if err := db.QueryRow("SELECT count(*), (SELECT max(v) FROM t WHERE v LIKE 'legacy%') FROM t").Scan(&n, &v); err != nil {
			t.Fatal(err)
		}
		if n != 300+pass || v != "legacy-row-299-padding-padding-padding" {
			t.Fatalf("pass %d: %d rows, max %q", pass, n, v)
		}
		if _, err := db.Exec("INSERT INTO t (v) VALUES ('new')"); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("write-back changed permissions to %v", fi.Mode().Perm())
	}
	if _, err := Open(p, "wrong"); err == nil {
		t.Fatal("legacy file opened with wrong key")
	}
}

// TestStoresNeverShared: two databases get different in-memory names, the
// same file with a different key is refused without creating a store, and
// the driver path with a different key is refused as well.
func TestStoresNeverShared(t *testing.T) {
	dir := t.TempDir()
	pa, pb := filepath.Join(dir, "a.db"), filepath.Join(dir, "b.db")
	a, err := Open(pa, "key-a")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(pb, "key-b")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if a.conn.s == b.conn.s || a.conn.s.memURI == b.conn.s.memURI {
		t.Fatalf("two databases share an in-memory store: %q", a.conn.s.memURI)
	}
	a.Exec("CREATE TABLE only_in_a (x)")
	var n int
	b.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='only_in_a'").Scan(&n)
	if n != 0 {
		t.Fatal("table created in a is visible in b")
	}

	registryMu.Lock()
	before := len(registry)
	registryMu.Unlock()
	if _, err := Open(pa, "key-b"); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("Open with another key: got %v, want ErrKeyMismatch", err)
	}
	drv, _ := sql.Open("sqlite3", pa+"?_pragma_key=key-b")
	if err := drv.Ping(); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("driver with another key: got %v, want ErrKeyMismatch", err)
	}
	drv.Close()
	registryMu.Lock()
	after := len(registry)
	registryMu.Unlock()
	if after != before {
		t.Fatalf("a refused open changed the registry: %d -> %d stores", before, after)
	}
	if a.conn.s.refs != 1 {
		t.Fatalf("refused opens took references: refs=%d", a.conn.s.refs)
	}
}

// TestKillBeforeSyncKeepsPreviousFile: with periodic write-back off, a child
// syncs N rows, then writes many more without syncing and is killed. The file
// must still be the synced one: readable, exactly N rows, no temp files.
func TestKillBeforeSyncKeepsPreviousFile(t *testing.T) {
	if os.Getenv("SQLCIPHER_CRASH_CHILD") != "" {
		t.Skip("child")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "presync.db")
	cmd := exec.Command(os.Args[0], "-test.run=^TestUnsyncedChild$", "-test.v")
	cmd.Env = append(os.Environ(), "SQLCIPHER_UNSYNCED_CHILD="+p)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var synced, unsynced int
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && f[0] == "SYNCED" {
			synced, _ = strconv.Atoi(f[1])
		}
		if len(f) == 2 && f[0] == "UNSYNCED" {
			unsynced, _ = strconv.Atoi(f[1])
			if unsynced >= 500 {
				cmd.Process.Signal(syscall.SIGKILL)
				break
			}
		}
	}
	cmd.Wait()
	if synced == 0 || unsynced < 500 {
		t.Fatalf("child did not get far enough: synced=%d unsynced=%d", synced, unsynced)
	}
	assertEncryptedOnDisk(t, p)
	if n := countRowsOnDisk(t, p, "presync-key"); n != synced {
		t.Fatalf("%d rows on disk, want exactly the %d synced (unsynced %d)", n, synced, unsynced)
	}
	if es := dirEntries(t, dir); len(es) != 1 {
		t.Fatalf("directory holds %v", es)
	}
	t.Logf("synced %d, killed after %d unsynced rows; file has %d rows", synced, unsynced, synced)
}

func TestUnsyncedChild(t *testing.T) {
	p := os.Getenv("SQLCIPHER_UNSYNCED_CHILD")
	if p == "" {
		t.Skip("only run as a child")
	}
	FlushInterval = 0 // no periodic write-back: only Sync writes
	db, err := Open(p, "presync-key")
	if err != nil {
		t.Fatal(err)
	}
	db.Exec("CREATE TABLE t (i INTEGER, v TEXT)")
	for i := 0; i < 100; i++ {
		db.Exec("INSERT INTO t VALUES (?, ?)", i, plaintextMarker)
	}
	if err := db.Sync(); err != nil {
		t.Fatal(err)
	}
	fmt.Println("SYNCED 100")
	for i := 1; ; i++ {
		if _, err := db.Exec("INSERT INTO t VALUES (?, ?)", -i, plaintextMarker); err != nil {
			t.Fatal(err)
		}
		if i%50 == 0 {
			fmt.Printf("UNSYNCED %d\n", i)
		}
	}
}
