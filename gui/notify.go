package main

import "strings"

// scriptSafe makes a text safe for Fyne's notification on Windows. Fyne
// writes title and body between double quotes into a PowerShell script and
// runs it, so $(...) in them would be executed - and the body can carry text
// from outside: the user name of an SSH login or the namespace of a signature
// (src/note.rs), which a server with a forwarded agent chooses.
//
// PowerShell ends the string at any of its double quotes (the typographic
// ones too) and reads $ and ` in it; nothing else is special there. Go's %q,
// which Fyne uses, would show a backslash twice and a line break as \n.
func scriptSafe(s string) string {
	return scriptReplacer.Replace(s)
}

var scriptReplacer = strings.NewReplacer(
	"$", "?",
	"`", "'",
	`"`, "'", "\u201c", "'", "\u201d", "'", "\u201e", "'",
	`\`, "/",
	"\r\n", " - ", "\n", " - ", "\r", " - ",
)
