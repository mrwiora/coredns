//go:build !mips && !mips64le

package sazu

import _ "modernc.org/sqlite" // pure-Go driver, registers as "sqlite"

// sqliteAvailable reports whether this build includes the SQLite driver
// Open needs.
const sqliteAvailable = true
