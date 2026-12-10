package sqlcipher

import (
	"bytes"
	"database/sql/driver"
	"fmt"
	"io/fs"
	"sync"
	"time"

	"modernc.org/sqlite"
	sqlitevfs "modernc.org/sqlite/vfs"
)

// Loading a decrypted image into the shared in-memory database.
//
// sqlite3_deserialize cannot be used: it detaches the connection from the
// shared memdb store (it reopens "main" as a private database), and in
// modernc.org/sqlite v1.33.1 its buffer is allocated from the TLS stack and
// later freed with sqlite3_free. Instead the image is exposed, read-only and
// in Go memory, through one process-wide read-only VFS (modernc's fs.FS
// bridge), and copied into the shared database with SQLite's backup API.
//
// The VFS is registered once and never unregistered: in v1.33.1 closing a
// modernc vfs.FS corrupts the libc allocator (the next connection Close
// crashes).

var (
	loaderOnce sync.Once
	loaderName string
	loaderErr  error
	loaderFS   = &imageFS{files: map[string][]byte{}}
)

type imageFS struct {
	mu    sync.Mutex
	files map[string][]byte
}

func (f *imageFS) put(name string, b []byte) {
	f.mu.Lock()
	f.files[name] = b
	f.mu.Unlock()
}

func (f *imageFS) drop(name string) {
	f.mu.Lock()
	delete(f.files, name)
	f.mu.Unlock()
}

func (f *imageFS) Open(name string) (fs.File, error) {
	f.mu.Lock()
	b, ok := f.files[name]
	f.mu.Unlock()
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return &imageFile{Reader: bytes.NewReader(b), name: name, size: int64(len(b))}, nil
}

type imageFile struct {
	*bytes.Reader
	name string
	size int64
}

func (f *imageFile) Stat() (fs.FileInfo, error) { return imageInfo{f.name, f.size}, nil }
func (f *imageFile) Close() error               { return nil }

type imageInfo struct {
	name string
	size int64
}

func (i imageInfo) Name() string       { return i.name }
func (i imageInfo) Size() int64        { return i.size }
func (i imageInfo) Mode() fs.FileMode  { return 0o400 }
func (i imageInfo) ModTime() time.Time { return time.Time{} }
func (i imageInfo) IsDir() bool        { return false }
func (i imageInfo) Sys() any           { return nil }

type restorer interface {
	NewRestore(srcURI string) (*sqlite.Backup, error)
}

// restoreInto copies image into the database of conn (the shared memdb).
func restoreInto(conn driver.Conn, image []byte) error {
	loaderOnce.Do(func() {
		loaderName, _, loaderErr = sqlitevfs.New(loaderFS)
	})
	if loaderErr != nil {
		return fmt.Errorf("register loader vfs: %w", loaderErr)
	}
	if len(image) == 0 {
		return fmt.Errorf("empty database image")
	}
	r, ok := conn.(restorer)
	if !ok {
		return fmt.Errorf("sqlite driver connection %T has no backup API", conn)
	}
	id, err := randomHex(16)
	if err != nil {
		return err
	}
	name := "image-" + id
	loaderFS.put(name, image)
	defer loaderFS.drop(name)

	b, err := r.NewRestore("file:" + name + "?vfs=" + loaderName + "&mode=ro")
	if err != nil {
		return err
	}
	for {
		more, err := b.Step(-1)
		if err != nil {
			b.Finish()
			return err
		}
		if !more {
			break
		}
	}
	return b.Finish()
}
