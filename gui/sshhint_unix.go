//go:build !windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// agentSocket: where the agent listens (src/listen.rs default_address), next
// to the control channel.
var agentSocket = filepath.Join(filepath.Dir(defaultControl), "hem-ssh-agent.sock")

// sshLine: the ~/.ssh/config line that points ssh at the agent.
func sshLine() string { return "IdentityAgent " + tilde(agentSocket) }

// sshUsesAgent: ssh's own reading of ~/.ssh/config (ssh -G) names the agent
// for every host. False also when only some hosts name it, or the shell sets
// SSH_AUTH_SOCK - neither is visible from here.
func sshUsesAgent() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ssh", "-G", "hem-ssh-agent.invalid").Output()
	if err != nil {
		return false
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "identityagent "); ok {
			return expandTilde(strings.Trim(v, `"`)) == agentSocket
		}
	}
	return false
}

func tilde(p string) string {
	if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(p, home+"/") {
		return "~" + strings.TrimPrefix(p, home)
	}
	return p
}

func expandTilde(p string) string {
	if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:])
	}
	return p
}
