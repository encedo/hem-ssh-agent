package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestScriptSafe(t *testing.T) {
	for in, want := range map[string]string{
		"ssh login as chris · work key · PC1": "ssh login as chris · work key · PC1",
		"ssh login as $(calc) · k":            "ssh login as ?(calc) · k",
		"$env:USERNAME ${x}":                  "?env:USERNAME ?{x}",
		`a"; calc; "b`:                        "a'; calc; 'b",
		"a\u201d; calc; \u201cb\u201e":        "a'; calc; 'b'",
		"a`nb":                                "a'nb",
		"one\ntwo":                            "one - two",
		`C:\x`:                                "C:/x",
	} {
		got := scriptSafe(in)
		if got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
		// As Fyne puts it into the script: one string, nothing to expand.
		q := fmt.Sprintf("%q", got)
		if strings.ContainsAny(q[1:len(q)-1], "$`\"\u201c\u201d\u201e\\") {
			t.Errorf("%q: %s still has a character PowerShell reads", in, q)
		}
	}
}
