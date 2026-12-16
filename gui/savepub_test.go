package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Save to ~/.ssh: a new file, the same key again (not written twice),
// another key under the same label (-2), nothing overwritten.
func TestSavePubIn(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".ssh")
	a, b := "ssh-ed25519 AAAAone laptop", "ssh-ed25519 AAAAtwo laptop"
	p, err := savePubIn(dir, "laptop", a)
	if err != nil || filepath.Base(p) != "laptop.pub" {
		t.Fatalf("%s %v", p, err)
	}
	if got, _ := os.ReadFile(p); string(got) != a+"\n" {
		t.Errorf("%q", got)
	}
	if p, err := savePubIn(dir, "laptop", a); !errors.Is(err, os.ErrExist) || filepath.Base(p) != "laptop.pub" {
		t.Errorf("same key: %s %v", p, err)
	}
	if p, err := savePubIn(dir, "laptop", b); err != nil || filepath.Base(p) != "laptop-2.pub" {
		t.Errorf("another key: %s %v", p, err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "laptop.pub")); string(got) != a+"\n" {
		t.Error("overwritten")
	}
	// Unix permissions; Windows has none of these bits (a directory is 0777).
	if st, _ := os.Stat(dir); runtime.GOOS != "windows" && st.Mode().Perm() != 0o700 {
		t.Errorf("~/.ssh made %v", st.Mode().Perm())
	}
}
