package main

import (
	"context"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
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

// orphanAgent: the pid of the running agent when an earlier window of this
// very app left it behind; 0 for one with a live parent, or started another
// way (a terminal, launchd, another copy).
func (u *ui) orphanAgent() int {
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
	if err != nil || !leftBehind(string(out), filepath.Join(filepath.Dir(exe), "hem-ssh-agent"), u.agentArgs) {
		return 0
	}
	return pid
}

// leftBehind: ps's "ppid command" line is an agent as startAgent runs it,
// whose window is gone.
func leftBehind(ps, agent string, args []string) bool {
	ppid, command, ok := strings.Cut(strings.TrimSpace(ps), " ")
	want := strings.Join(append(append([]string{agent}, args...), "--log-file", agentLog()), " ")
	return ok && ppid == "1" && strings.TrimSpace(command) == want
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
	pid := u.orphanAgent()
	if pid == 0 {
		return false
	}
	log.Printf("hem-ssh-agent-gui: restarting the agent (pid %d): its window is gone, macOS keeps it from the local network", pid)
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
	u.startAgent()
	return true
}
