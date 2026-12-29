//go:build !darwin

package main

// replaceOrphan: macOS only (orphan_darwin.go).
func (u *ui) replaceOrphan() bool { return false }
