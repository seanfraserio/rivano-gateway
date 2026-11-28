//go:build windows

package main

import "os"

// inodeFromStat is a no-op on Windows — there is no portable Stat_t.Ino
// equivalent in syscall.Win32FileAttributeData. The audit-follow rotation
// detector falls back to size-only checks, which is fine because mcpgw's
// audit rotation strategy renames-then-creates rather than truncating in
// place.
func inodeFromStat(_ os.FileInfo) uint64 { return 0 }
