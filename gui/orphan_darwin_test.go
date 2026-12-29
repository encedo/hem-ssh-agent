package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestLeftBehind(t *testing.T) {
	const agent = "/Applications/HEM SSH agent.app/Contents/MacOS/hem-ssh-agent"
	args := []string{"run"}
	line := agent + " run --log-file " + agentLog()
	for ps, want := range map[string]bool{
		"    1 " + line + "\n":                   true,
		"  812 " + line + "\n":                   false, // its window lives
		"    1 /opt/" + line:                     false, // another copy
		"    1 " + agent + " run":                false, // started by hand
		"    1 " + agent + " --config x " + line: false,
		"":                                       false,
	} {
		if got := leftBehind(ps, agent, args); got != want {
			t.Errorf("%q: %v", ps, got)
		}
	}
}

func TestPeerPID(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "hsa") // short: a socket path has 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	l, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("unix", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if pid, err := peerPID(c); err != nil || pid != os.Getpid() {
		t.Fatalf("%d %v", pid, err)
	}
}
