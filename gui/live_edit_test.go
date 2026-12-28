package main

// Edit and Delete against a HEM, on keys made for the test only (a classic
// one and a post-quantum pair): label and address changed and found so by the
// search, then the keys deleted and gone - both keys of the pair. Skipped
// unless HEM_URL and HEM_PASSWORD are set:
//
//	HEM_URL=https://ssh-agent-tester.playground.ence.do HEM_PASSWORD=... go test -tags migrated_fynedo -run LiveEdit -v

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	hem "github.com/encedo/hem-sdk-go"
)

func TestLiveEditDelete(t *testing.T) {
	url, pass := os.Getenv("HEM_URL"), os.Getenv("HEM_PASSWORD")
	if url == "" || pass == "" {
		t.Skip("HEM_URL and HEM_PASSWORD not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	ks := newKeySession(url, []byte(pass), false)
	defer ks.close()
	find := func(kid string) (hemKey, bool) {
		keys, err := ks.search(ctx)
		if err != nil && err != errNoSSHKeys {
			t.Fatalf("search: %v", err)
		}
		for _, k := range keys {
			if k.KID == kid {
				return k, true
			}
		}
		return hemKey{}, false
	}
	for _, s := range append([]*pqcScheme{nil}, pqcSchemes...) {
		pqc := s != nil
		made, err := ks.create(ctx, "gui live edit", "", s)
		if err != nil {
			t.Fatalf("create (pqc %v): %v", pqc, err)
		}
		if err := ks.update(ctx, made, "gui live edited", "git@example.com:2222"); err != nil {
			t.Fatalf("update: %v", err)
		}
		k, ok := find(made.KID)
		if !ok || k.Label != "gui live edited" || k.Addr != "git@example.com:2222" || k.KID2 != made.KID2 {
			t.Fatalf("after update: %+v %v", k, ok)
		}
		if pqc { // the half: its label, and still linked back
			e, err := ks.c.SearchKeysAll(ctx, "", subDescr(k.KID), hem.SearchOpts{Match: hem.MatchPrefix})
			if err != nil || len(e) != 1 || !strings.EqualFold(e[0].KID, k.KID2) || e[0].Label != halfLabel("gui live edited", s) {
				t.Fatalf("half after update: %v %+v", err, e)
			}
		}
		if err := ks.remove(ctx, k); err != nil {
			t.Fatalf("remove: %v", err)
		}
		if _, ok := find(made.KID); ok {
			t.Fatal("still listed after delete")
		}
		if pqc {
			e, _ := ks.c.SearchKeysAll(ctx, "", subDescr(k.KID), hem.SearchOpts{Match: hem.MatchPrefix})
			if len(e) != 0 {
				t.Fatal("the half is left")
			}
		}
		t.Logf("%s: made %s, edited, deleted", made.typeName(), made.KID)
	}
}
