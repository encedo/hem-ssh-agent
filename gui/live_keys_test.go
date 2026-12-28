package main

// The keys flow against a HEM: a post-quantum pair made as the window makes
// it (descr.go), then found by the search and read. Skipped unless HEM_URL
// and HEM_PASSWORD are set:
//
//	HEM_URL=https://ssh-agent-tester.playground.ence.do HEM_PASSWORD=... go test -tags migrated_fynedo -run LiveKeys -v
//
// The pair is labelled liveLabel and reused when it is there.

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	hem "github.com/encedo/hem-sdk-go"
)

const liveLabel = "hem-ssh-agent-gui live PQC"

func TestLiveKeysPQC(t *testing.T) {
	for _, s := range pqcSchemes {
		t.Run(s.name, func(t *testing.T) { liveKeysPQC(t, s) })
	}
}

func liveKeysPQC(t *testing.T, s *pqcScheme) {
	liveLabel := liveLabel
	if s != pqc44 {
		liveLabel += " " + s.dsaName
	}
	url, pass := os.Getenv("HEM_URL"), os.Getenv("HEM_PASSWORD")
	if url == "" || pass == "" {
		t.Skip("HEM_URL and HEM_PASSWORD not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	ks := newKeySession(url, []byte(pass), false)
	defer ks.close()

	find := func() (hemKey, bool) {
		keys, err := ks.search(ctx)
		if err != nil && err != errNoSSHKeys {
			t.Fatalf("search: %v", err)
		}
		for _, k := range keys {
			if k.Label == liveLabel {
				return k, true
			}
		}
		return hemKey{}, false
	}
	k, ok := find()
	if !ok {
		made, err := ks.create(ctx, liveLabel, "git@example.com:2222", s)
		if err != nil {
			t.Fatalf("create: %v", err)
		}
		t.Logf("made %s + half %s", made.KID, made.KID2)
		if k, ok = find(); !ok {
			t.Fatal("the new pair is not found by the search")
		}
	}
	if !k.pqc() || k.scheme() != s || k.Addr != "git@example.com:2222" {
		t.Fatalf("found %+v", k)
	}
	one := []hemKey{k}
	tok, err := ks.complete(ctx, one)
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	if tok == "" || !one[0].read() {
		t.Fatalf("not read: %+v", one[0])
	}
	// The half links back, and is no SSH key of its own.
	e, err := ks.c.SearchKeysAll(ctx, "", subDescr(k.KID), hem.SearchOpts{Match: hem.MatchPrefix})
	if err != nil || len(e) != 1 || !strings.EqualFold(e[0].KID, k.KID2) {
		t.Fatalf("link back: %v %+v", err, e)
	}
	line, err := opensshLine(one[0])
	if err != nil {
		t.Fatal(err)
	}
	if got, _, _ := parseComposite(line); got != s {
		t.Fatal("line not read back")
	}
	t.Logf("%s  %s ... (%d characters)", k.KID, line[:40], len(line))
}
