package main

// What a person reads (owner, 2026-11-24): the window and the notifications
// say what happened in words, never an HTTP status or a URL - after
// encedo-wg-hsm's humanError. The raw error goes to stderr, for whoever runs
// the window from a terminal.

import (
	"errors"
	"log"
	"runtime"
	"syscall"

	hem "github.com/encedo/hem-sdk-go"
)

// errNoPassword: Unlock with an empty password field.
var errNoPassword = errors.New("no password typed")

// controlError: the control channel could not be used - no agent listening,
// or the connection broke.
type controlError struct{ err error }

func (e *controlError) Error() string { return "control channel: " + e.err.Error() }
func (e *controlError) Unwrap() error { return e.err }

// agentRefused: the agent answered ok false (Reply.Kind, Reply.Err), or is
// another build (kind "build").
type agentRefused struct{ kind, msg string }

func (e *agentRefused) Error() string { return "the agent refused: " + e.msg }

// noRouteHelp: macOS answers "no route to host" at once when it keeps an app
// from the local network, and the same for a HEM that is not there; which of
// the two it is cannot be told, so both are named.
const noRouteHelp = "Cannot reach the HEM. Check that it is connected, and that Local Network is on for HEM SSH agent (System Settings > Privacy & Security)."

// noRouteShort: the same for the page's message, which has one line.
const noRouteShort = "No route to the HEM - is Local Network on?"

// noRoute: err is that answer (macOS only).
func noRoute(err error) bool {
	return runtime.GOOS == "darwin" && errors.Is(err, syscall.EHOSTUNREACH)
}

func humanError(err error) string {
	log.Printf("hem-ssh-agent-gui: %v", err)
	var he *hem.HemError
	var ar *agentRefused
	var ce *controlError
	switch {
	case errors.Is(err, errNoPassword):
		return "Type the HEM password."
	case errors.As(err, &ar) && ar.kind == "build":
		return "The window and the agent are different versions - update both."
	case errors.As(err, &ar) && ar.kind == "auth_password_required":
		return "The HEM needs the password again."
	case errors.As(err, &ar):
		return "The agent did not do it."
	case errors.As(err, &ce):
		return "The agent is not running."
	case errors.As(err, &he):
		switch {
		case he.Code == "auth_password_required":
			return "The HEM needs the password again."
		case he.Status == 401:
			return "Wrong password - check it and try again."
		case he.Code == "network" && noRoute(he):
			return noRouteShort
		case he.Code == "network" || he.Code == "timeout" || he.Code == "aborted":
			return "The HEM did not answer. Check the network and the address."
		}
		return "The HEM refused the request."
	}
	return err.Error()
}
