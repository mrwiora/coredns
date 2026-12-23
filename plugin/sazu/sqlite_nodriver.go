//go:build mips || mips64le

package sazu

// modernc.org/sqlite does not support MIPS. On these platforms sazu runs
// with its in-memory store only, and Open (the db directive) fails.
const sqliteAvailable = false
