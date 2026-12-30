//go:build !darwin

package main

// replaceOrphan: macOS only (orphan_darwin.go).
func (u *ui) replaceOrphan() bool { return false }

// stopAgent: macOS only; elsewhere the agent outlives the window.
func (u *ui) stopAgent() {}
