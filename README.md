# sqlcipher-go

A pure Go implementation of SQLCipher-compatible encryption for SQLite databases. Zero CGO dependencies.

## Features

- **Drop-in replacement** for `database/sql` with SQLite
- **AES-256-CBC** page-level encryption
- **PBKDF2-SHA512** key derivation (256,000 iterations)
- **HMAC-SHA512** integrity verification per page
- **Zero CGO** — pure Go, fully compatible with static binaries
- **Compatible API** with `github.com/mutecomm/go-sqlcipher`

## Installation

```bash
go get github.com/Armored-Gate/sqlcipher-go
```

## Usage

```go
package main

import (
    "log"
    
    sqlcipher "github.com/Armored-Gate/sqlcipher-go"
)

func main() {
    // Open or create an encrypted database
    db, err := sqlcipher.Open("secure.db", "my-secret-passphrase")
    if err != nil {
        log.Fatal(err)
    }
    defer db.Close()

    // Use it like any *sql.DB
    db.Exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
    db.Exec("INSERT INTO users (name) VALUES (?)", "Alice")

    var name string
    db.QueryRow("SELECT name FROM users WHERE id = 1").Scan(&name)
    // name = "Alice"
}
```

### DSN-style (go-sqlcipher compatible)

```go
import (
    "database/sql"
    _ "github.com/Armored-Gate/sqlcipher-go"
)

func main() {
    // Registers as "sqlite3" driver with _pragma_key support
    db, err := sql.Open("sqlite3", "secure.db?_pragma_key=my-secret")
    // ...
}
```

## How It Works

1. **On first open in a process**: the file is read and decrypted in memory, then
   loaded into SQLite's in-memory VFS (`memdb`) under a random shared name. The
   decrypted database is never written to a filesystem: no temp file, no journal
   (memdb keeps its journal in memory and treats `journal_mode=WAL` as memory),
   and `temp_store=memory` keeps sorts and temp tables in memory too.
2. **During use**: every connection of every pool that opens the same file in the
   process (through `Open` or the `sqlite3`/`sqlcipher` drivers) attaches to that
   one in-memory database, so all of them see one consistent state and SQLite's
   own locking applies (`busy_timeout`, write transactions `BEGIN IMMEDIATE`).
3. **Write-back**: the in-memory database is copied under a read lock, encrypted
   with a fresh random IV per page into a temporary file in the same directory
   (mode 0600, then the existing file's mode), fsynced and renamed over the file,
   then the directory is fsynced. This happens on `Sync()`, every `FlushInterval`
   (default 2 s) when something changed, and when the last user closes it.

Durability, stated plainly: everything committed before a `Sync()` returns is on
disk. If the process is killed, the encrypted file is the one from the last
completed write-back, intact (never partly written); changes after it are lost.
With the default `FlushInterval` that is at most about 2 s of changes; with
`FlushInterval = 0` it is everything since the last `Sync()` or `Close()`.

Limits and notes:

- The decrypted database must fit in memory, and SQLite's memdb caps it at
  1 GiB (`MaxDatabaseSize`).
- Opening a file that is already open in the process with a different key
  returns `ErrKeyMismatch`.
- Two *processes* that open the same file each hold their own copy; the last one
  to write back wins. Do not open one file from two processes at once.
- `memfd_create` was considered and rejected: SQLite resolves symlinks in
  database paths, so `/proc/self/fd/N` becomes `/memfd:... (deleted)` and cannot
  be opened.
- The file format is this library's own (below); it is not readable by
  SQLCipher (C) or go-sqlcipher, and vice versa.

### File Format

```
+----------------+------------------+------------------+-----+
| Salt (16B)     | Encrypted Page 1 | Encrypted Page 2 | ... |
+----------------+------------------+------------------+-----+

Each encrypted page:
+--------+------------+----------+
| IV(16B)| Ciphertext | HMAC(64B)|
+--------+------------+----------+
```

## Security

- **Key Derivation**: PBKDF2-SHA512 with 256,000 iterations
- **Encryption**: AES-256-CBC with a fresh random IV for every page write
- **Integrity**: HMAC-SHA512 on each page (IV + ciphertext)
- **Salt**: Random 16-byte salt stored at file start

## API

### Open

```go
// Open with default page size (4096)
db, err := sqlcipher.Open(path, passphrase)

// Open with custom page size
db, err := sqlcipher.OpenWithPageSize(path, passphrase, 8192)
```

### Sync

```go
// Flush changes to encrypted file without closing
err := db.Sync()
```

### Change Passphrase

```go
// Re-encrypt with a new passphrase
err := db.ChangePassphrase("new-secret")
```

## Comparison with go-sqlcipher

| Feature | go-sqlcipher | sqlcipher-go |
|---------|-------------|--------------|
| CGO required | Yes | No |
| Cross-compile | Difficult | Easy |
| Static binary | Requires setup | Works out of the box |
| Encryption | SQLCipher (C) | Native Go |

## License

MIT License — see [LICENSE](LICENSE) for details.

## Contributing

Contributions are welcome! Please open an issue or submit a pull request.
