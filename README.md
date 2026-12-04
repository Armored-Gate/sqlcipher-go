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

1. **On Open**: The encrypted database is decrypted to a temporary file
2. **During Use**: SQLite operates on the unencrypted temp file
3. **On Close/Sync**: Changes are encrypted back to the main file

This approach provides full SQLite compatibility while keeping the data encrypted at rest.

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
- **Encryption**: AES-256-CBC with per-page IV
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
