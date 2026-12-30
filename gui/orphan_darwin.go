package main

import (
	"context"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// macOS judges the agent's local network connections by the app that started
// it - this window. Once that window has quit, the agent runs on but is kept
// from the local network whatever Settings say (no route), until a window
// starts it again.

// ownAgent: the pid of the running agent when a window of this very app
// started it and its parent is one of parents (1: that window is gone); 0 for
// one started another way (a terminal, launchd, another copy).
func (u *ui) ownAgent(parents ...int) int {
	if u.agentArgs == nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := dialControl(ctx, u.control)
	if err != nil {
		return 0
	}
	defer c.Close()
	pid, err := peerPID(c)
	if err != nil {
		return 0
	}
	exe, err := os.Executable()
	if err != nil {
		return 0
	}
	out, err := exec.CommandContext(ctx, "/bin/ps", "-ww", "-o", "ppid=,command=", "-p", strconv.Itoa(pid)).Output()
	if err != nil || !startedByUs(string(out), filepath.Join(filepath.Dir(exe), "hem-ssh-agent"), u.agentArgs, parents...) {
		return 0
	}
	return pid
}

// startedByUs: ps's "ppid command" line is an agent as startAgent runs it,
// with one of these parents.
func startedByUs(ps, agent string, args []string, parents ...int) bool {
	ppid, command, ok := strings.Cut(strings.TrimSpace(ps), " ")
	want := strings.Join(append(append([]string{agent}, args...), "--log-file", agentLog()), " ")
	parent, err := strconv.Atoi(ppid)
	return ok && err == nil && slices.Contains(parents, parent) && strings.TrimSpace(command) == want
}

func peerPID(c net.Conn) (int, error) {
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return 0, err
	}
	var pid int
	var opt error
	if err := raw.Control(func(fd uintptr) {
		pid, opt = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	}); err != nil {
		return 0, err
	}
	return pid, opt
}

// replaceOrphan stops an agent left behind and starts one of this window's
// own; false when the running one is not such an agent. Not on the UI
// goroutine.
func (u *ui) replaceOrphan() bool {
	u.replacing.Lock()
	defer u.replacing.Unlock()
	pid := u.ownAgent(1)
	if pid == 0 {
		return false
	}
	log.Printf("hem-ssh-agent-gui: restarting the agent (pid %d): its window is gone, macOS keeps it from the local network", pid)
	if !u.terminate(pid) {
		return false
	}
	u.startAgent()
	return true
}

// stopAgent: Quit ends the agent too (owner, 2026-12-30). Left behind it
// could not reach a HEM on the local network, and the Dock kept showing the
// app as running in the background.
func (u *ui) stopAgent() {
	u.replacing.Lock()
	defer u.replacing.Unlock()
	if pid := u.ownAgent(os.Getpid(), 1); pid != 0 {
		u.terminate(pid)
	}
}

// terminate stops the agent and waits until it is gone.
func (u *ui) terminate(pid int) bool {
	u.mu.Lock()
	u.started = true // follow does not start one too
	u.mu.Unlock()
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return false
	}
	for i := 0; syscall.Kill(pid, 0) == nil; i++ {
		if i == 50 {
			log.Printf("hem-ssh-agent-gui: the agent (pid %d) did not stop", pid)
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
	return true
}
