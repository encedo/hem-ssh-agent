package main

// Start at login on macOS: the LaunchAgent install.sh writes
// (~/Library/LaunchAgents/com.encedo.hem-ssh-agent.plist), the same label and
// shape, so the toggle in Settings and the installer agree. It starts this
// window at login; the window starts the agent.

import (
	"bytes"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
)

const autostartSupported = true

const launchLabel = "com.encedo.hem-ssh-agent"

func autostartPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", launchLabel+".plist"), nil
}

func autostartOn() bool {
	p, err := autostartPath()
	return err == nil && fileExists(p)
}

// setAutostart writes or removes the LaunchAgent. launchd reads it at the
// next login: written now, it does not start a second window; removed, it
// does not stop this one (launchctl bootout would, when launchd started it).
func setAutostart(on bool) error {
	p, err := autostartPath()
	if err != nil {
		return err
	}
	if !on {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, launchAgentPlist(exe), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// launchAgentPlist: as install.sh writes it - this program at load, in the
// graphical session only.
func launchAgentPlist(exe string) []byte {
	var path bytes.Buffer
	_ = xml.EscapeText(&path, []byte(exe))
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + launchLabel + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + path.String() + `</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>ProcessType</key>
	<string>Interactive</string>
</dict>
</plist>
`)
}
