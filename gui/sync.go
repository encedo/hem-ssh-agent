package main

// The keys the agent serves that are no longer in the HEM (owner,
// 2026-12-16): found on their own, removed by the person. The status page
// asks the HEM without a token - the searches of the keys flow, by each
// kind's description prefix - each time it is opened and when the served
// keys change. A key counts as missing only when every search was answered
// (a 404 is an answer: no match) and its kid, or a pair's half, is not in
// them; a HEM that cannot be reached or does not search without a token
// (allow_keysearch off) marks nothing. "Remove missing" takes them out of
// chosen.toml and has the agent reload it; keys named in the configuration
// file are only marked.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"fyne.io/fyne/v2"

	hem "github.com/encedo/hem-sdk-go"
)

// servedSig: the HEM and the keys a check was for.
func servedSig(s Status) string {
	var b strings.Builder
	b.WriteString(s.URL)
	for _, k := range s.Keys {
		b.WriteString(" " + strings.ToLower(k.Kid) + "+" + strings.ToLower(k.Kid2))
	}
	return b.String()
}

// hemSSHKids: the kids the HEM lists under each kind - classic, post-quantum
// and the halves; ok false when a search was not answered.
func hemSSHKids(ctx context.Context, url string) (map[byte]map[string]bool, bool) {
	c := hem.NewClient(url, hem.Config{DisableTokenCache: true})
	defer c.ClearKeys()
	out := map[byte]map[string]bool{}
	for _, kind := range []struct {
		prefix, typ string
		kind        byte
	}{{descrClassic, "ED25519", ':'}, {descrPQC, pqc44.dsaType, '/'}, {descrPQC, pqc87.dsaType, '/'},
		{descrSub, pqc44.halfType, 's'}, {descrSub, pqc87.halfType, 's'}} {
		entries, err := c.SearchKeysAll(ctx, "", []byte(kind.prefix), hem.SearchOpts{Match: hem.MatchPrefix, Type: kind.typ})
		var he *hem.HemError
		if errors.As(err, &he) && he.Status == 404 {
			err = nil // no match
		}
		if err != nil {
			log.Printf("hem-ssh-agent-gui: checking the keys in the HEM: %v", err)
			return nil, false
		}
		if out[kind.kind] == nil {
			out[kind.kind] = map[string]bool{}
		}
		for _, e := range entries {
			out[kind.kind][strings.ToLower(e.KID)] = true
		}
	}
	return out, true
}

// missingKids: the served keys the HEM does not list.
func missingKids(keys []KeyInfo, in map[byte]map[string]bool) map[string]bool {
	miss := map[string]bool{}
	for _, k := range keys {
		kid, kid2 := strings.ToLower(k.Kid), strings.ToLower(k.Kid2)
		gone := !in[':'][kid]
		if kid2 != "" {
			gone = !in['/'][kid] || !in['s'][kid2]
		}
		if gone {
			miss[kid] = true
		}
	}
	return miss
}

// checkKeys asks the HEM about the served keys unless it was asked about
// these already.
func (u *ui) checkKeys(s Status) {
	sig := servedSig(s)
	if u.control == "" || s.URL == "" || len(s.Keys) == 0 || sig == u.checkedFor { // no agent (tests): none served
		return
	}
	u.checkedFor = sig
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		in, ok := hemSSHKids(ctx, s.URL)
		fyne.Do(func() {
			if u.checkedFor != sig {
				return // the keys changed meanwhile; another check runs
			}
			miss := map[string]bool{}
			if ok {
				miss = missingKids(s.Keys, in)
			}
			changed := len(miss) != len(u.missing)
			for k := range miss {
				changed = changed || !u.missing[k]
			}
			u.missing = miss
			if changed && u.page == pageStatus {
				u.renderWindow()
			}
		})
	}()
}

// onRemoveMissing takes the missing keys out of chosen.toml and has the
// agent reload it.
func (u *ui) onRemoveMissing() {
	s, _, _ := u.snapshot()
	if len(u.missing) == 0 || !canChoose(s) || u.busy {
		return
	}
	f, err := readChosen(s.Chosen)
	if err != nil {
		u.say("The choice could not be read: " + err.Error())
		return
	}
	var names []string
	for _, k := range s.Keys {
		if u.missing[strings.ToLower(k.Kid)] {
			names = append(names, oneLine(k.Comment))
		}
	}
	n := len(f.Keys)
	f.Keys = slices.DeleteFunc(f.Keys, func(k chosenKey) bool { return u.missing[strings.ToLower(k.KID)] })
	if len(f.Keys) == n {
		u.say("They are not in the window's choice - the configuration file names them.")
		return
	}
	if err := saveChosen(s.Chosen, f); err != nil {
		u.say("The choice could not be saved: " + err.Error())
		return
	}
	u.busy = true
	u.renderWindow()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := ask(ctx, u.control, Request{Op: "reload"})
		fyne.Do(func() {
			u.busy, u.missing, u.checkedFor = false, nil, ""
			if err != nil {
				u.say("Removed, but the agent did not take it: " + humanError(err))
				return
			}
			u.say(fmt.Sprintf("Removed %d key(s) no longer in the HEM: %s.", n-len(f.Keys), strings.Join(names, ", ")))
		})
	}()
}
