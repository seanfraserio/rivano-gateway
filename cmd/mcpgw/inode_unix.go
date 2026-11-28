//go:build unix

package main

import (
	"os"
	"syscall"
)

// inodeFromStat extracts the inode number from a FileInfo on UNIX-family
// platforms (Linux/Darwin/BSD). Used by the audit-follow rotation detector
// to spot when the logger has rotated underneath us.
//
// A separate _windows.go file returns 0 so callers fall back to size-based
// detection — sufficient for our rotation strategy.
func inodeFromStat(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}
