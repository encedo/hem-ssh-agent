package main

// The agent listens on OpenSSH's own pipe: Windows ssh finds it without a
// line in ~/.ssh/config.
func sshLine() string { return "" }

func sshUsesAgent() bool { return true }
