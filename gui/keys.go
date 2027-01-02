package main

// Keys...: the HEM's SSH keys (Ed25519 and post-quantum pairs,
// descriptions as descr.go) are listed, the person picks up to
// 8 HEM keys (a pair takes two),
// and the choice goes to chosen.toml beside the agent's configuration - the
// same url / [[key]] shape as the configuration (src/config.rs Chosen). The
// agent reads it on `reload`; what the configuration names always wins. Only
// the address, the kids and the public keys are written: nothing secret.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
	"golang.org/x/crypto/ssh"

	hem "github.com/encedo/hem-sdk-go"
)

// maxKeys: one token holds up to 8 scopes, one keymgmt:use:<kid> per key.
const maxKeys = 8

// sshDescrPrefix: the HEM keys meant for SSH carry this at the start of their
// description (owner, 2026-11-24). Six bytes: the least the device searches
// for without a token (allow_keysearch), and a whole number of base64 groups,
// so the prefix anchor holds on the base64 form the search compares.
const sshDescrPrefix = "ETSSSH"

type hemKey struct {
	KID   string
	Label string
	// PubKey: Ed25519, 32 bytes; the ML-DSA key of a post-quantum pair.
	// nil until read (an anonymous search has none).
	PubKey []byte
	// KID2 / PubKey2: the other half of a post-quantum pair (a P-384 point
	// uncompressed); "" for a classic key.
	KID2    string
	PubKey2 []byte
	Scheme  *pqcScheme // of a pair; nil: ssh-mldsa44-ed25519 (scheme)
	Addr    string     // [login@]host[:port] from the description, "" when none
}

func (k hemKey) pqc() bool { return k.KID2 != "" }

// scheme: which composite key a pair is.
func (k hemKey) scheme() *pqcScheme {
	if k.Scheme == nil {
		return pqc44
	}
	return k.Scheme
}

// typeName: OpenSSH's name of the key's type.
func (k hemKey) typeName() string {
	if k.pqc() {
		return k.scheme().name
	}
	return "ssh-ed25519"
}

// kids: the HEM keys it signs with - one scope each in a token.
func (k hemKey) kids() []string {
	if k.pqc() {
		return []string{k.KID, k.KID2}
	}
	return []string{k.KID}
}

// read: whether its public keys are known.
func (k hemKey) read() bool {
	if k.pqc() {
		return len(k.PubKey) == k.scheme().dsaPK && len(k.PubKey2) == k.scheme().halfPK
	}
	return len(k.PubKey) == ed25519.PublicKeySize
}

// sshKey: the SSH public key.
func (k hemKey) sshKey() (ssh.PublicKey, error) {
	if !k.read() {
		return nil, errors.New("not read yet")
	}
	if !k.pqc() {
		return ssh.NewPublicKey(ed25519.PublicKey(k.PubKey))
	}
	s := k.scheme()
	return compositeKey{name: s.name, key: s.blob(k.PubKey, k.PubKey2)}, nil
}

var (
	errNoSSHKeys      = errors.New("the HEM has no SSH keys")
	errPasswordNeeded = errors.New("the HEM wants a login and no password was typed")
)

// keySession: one visit to Keys..., from the search to the public keys of the
// keys picked. The password (when typed) is kept only until close.
type keySession struct {
	c     *hem.Client
	pass  []byte
	phone bool // the phone may approve (a remote mode)
	// adopt: nobody has said yet how tokens are approved and a phone is paired:
	// keys chosen without the password make it "phone, or the password".
	adopt bool
	// ttl: the lifetime asked of the phone for the token the agent then signs
	// with (complete), seconds; 0: the phone's own.
	ttl int
	// wait: shown while the phone is asked (phonewait.go), its cancel ends
	// the ask, its usePass too but for the password instead; the returned
	// func closes it. nil: nothing shown.
	wait func(cancel, usePass func()) func()
	// askPass: the password typed in the window, put into pass; false: none.
	askPass func(ctx context.Context) bool
}

func newKeySession(url string, pass []byte, phone bool) *keySession {
	return &keySession{c: hem.NewClient(url, hem.Config{DisableTokenCache: true}), pass: pass, phone: phone}
}

// refused: a password the HEM did not take is forgotten, so that it is asked
// for again.
func (k *keySession) refused(err error) {
	var he *hem.HemError
	if errors.As(err, &he) && he.Status == 401 {
		clear(k.pass)
		k.pass = nil
	}
}

func (k *keySession) close() {
	k.c.ClearKeys()
	clear(k.pass)
}

// token: with the password when one was typed, otherwise approved on the
// phone. Check-in first: it sets the HEM clock - required for the phone (the
// broker is needed anyway), tried with the password (an air gap).
func (k *keySession) token(ctx context.Context, scopes []string, what string) (string, error) {
	return k.tokenFor(ctx, scopes, what, 0)
}

// tokenFor: token, with the lifetime the phone is asked for (0: its own).
func (k *keySession) tokenFor(ctx context.Context, scopes []string, what string, ttl int) (string, error) {
	err := k.c.Checkin(ctx)
	switch {
	case len(k.pass) > 0:
		return k.c.AuthPasswordScopes(ctx, k.pass, scopes, 120)
	case !k.phone:
		return "", errPasswordNeeded
	case err != nil:
		return "", err
	}
	return k.byPhone(ctx, func(ask context.Context) (string, error) {
		return k.c.AuthRemoteScopes(ask, scopes, hem.RemoteOpts{PollTimeout: phoneTimeout, Note: phoneNote(what), TTL: time.Duration(ttl) * time.Second})
	}, func() (string, error) {
		return k.c.AuthPasswordScopes(ctx, k.pass, scopes, 120)
	})
}

// byPhone runs phone with the wait shown. Use password there ends it, asks
// for the password and goes on with it: what was begun is not begun again.
func (k *keySession) byPhone(ctx context.Context, phone func(context.Context) (string, error), password func() (string, error)) (string, error) {
	ask, cancel := context.WithCancel(ctx)
	defer cancel()
	var usePass atomic.Bool
	hide := func() {}
	if k.wait != nil {
		hide = k.wait(cancel, func() { usePass.Store(true); cancel() })
	}
	tok, err := phone(ask)
	hide()
	if err == nil || ask.Err() == nil || ctx.Err() != nil {
		return tok, err
	}
	if usePass.Load() && k.askPass != nil {
		if k.askPass(ctx) {
			return password()
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
	}
	return "", errCancelled // the person's Cancel, not the caller's deadline
}

// search finds the HEM's SSH keys: the classic ones (descrClassic, Ed25519)
// and the post-quantum pairs (descrPQC, ML-DSA; the half is read by
// complete). Without a token first (the device answers a prefix search of 6
// bytes or more when allow_keysearch is on); refused, with a keymgmt:search
// token. The private half in the HEM only (PKEY: an imported public key
// cannot sign), by label - as `hem-ssh-agent keys`.
func (k *keySession) search(ctx context.Context) ([]hemKey, error) {
	kinds := []struct {
		prefix, typ string
		kind        byte
		scheme      *pqcScheme
	}{{descrClassic, "ED25519", ':', nil}, {descrPQC, pqc44.dsaType, '/', pqc44}, {descrPQC, pqc87.dsaType, '/', pqc87}}
	var tok string
	var keys []hemKey
	for _, kind := range kinds {
		opts := hem.SearchOpts{Match: hem.MatchPrefix, Type: kind.typ, ReturnPubkey: tok != ""}
		entries, err := k.c.SearchKeysAll(ctx, tok, []byte(kind.prefix), opts)
		var he *hem.HemError
		if tok == "" && errors.As(err, &he) && (he.Status == 401 || he.Status == 403) {
			if tok, err = k.token(ctx, []string{"keymgmt:search"}, "list SSH keys"); err != nil {
				return nil, err
			}
			opts.ReturnPubkey = true
			entries, err = k.c.SearchKeysAll(ctx, tok, []byte(kind.prefix), opts)
		}
		if errors.As(err, &he) && he.Status == 404 {
			continue // a device with no match answers 404
		}
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			d := parseDescr(e.Descr)
			if e.Type != kind.typ || !slices.Contains(e.Flags, "PKEY") || d.kind != kind.kind {
				continue
			}
			key := hemKey{KID: strings.ToLower(e.KID), Label: e.Label, KID2: d.kid2, Addr: d.addr, Scheme: kind.scheme}
			if (d.kind == ':' && len(e.PubKey) == ed25519.PublicKeySize) || (d.kind == '/' && len(e.PubKey) == kind.scheme.dsaPK) {
				key.PubKey = e.PubKey
			}
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil, errNoSSHKeys
	}
	sort.SliceStable(keys, func(i, j int) bool { return keys[i].Label < keys[j].Label })
	return keys, nil
}

// phonePrefix: a phone paired with the HEM is a key in it whose description
// is "EXTAID" and the phone's id (DEV-519) - how Encedo Manager lists the
// paired phones too. Six bytes: the HEM finds them without a token.
const phonePrefix = "EXTAID"

// pairing: whether a phone is paired with the HEM.
type pairing int

const (
	pairUnknown pairing = iota // not asked, or the HEM did not say (allow_keysearch off)
	pairNone
	pairYes
)

// phonePaired asks the HEM at url, without a token, for a paired phone's key;
// names: the paired phones, by their labels.
func phonePaired(ctx context.Context, url string) (p pairing, names string) {
	c := hem.NewClient(url, hem.Config{DisableTokenCache: true})
	entries, err := c.SearchKeysAll(ctx, "", []byte(phonePrefix), hem.SearchOpts{Match: hem.MatchPrefix})
	var he *hem.HemError
	switch {
	case err == nil && len(entries) > 0:
		var labels []string
		for _, e := range entries {
			if e.Label != "" {
				labels = append(labels, e.Label)
			}
		}
		return pairYes, strings.Join(labels, ", ")
	case err == nil, errors.As(err, &he) && he.Status == 404:
		return pairNone, ""
	}
	return pairUnknown, ""
}

var errNoPhone = errors.New("no phone is paired with the HEM")

// phonePID: the broker's id of a paired phone from its key's description -
// the tail of the description's base64 after base64("EXTAID"), as Encedo
// Manager reads it (the id is itself base64, written straight after the
// prefix); "" for a key that is not a phone.
func phonePID(descr []byte) string {
	b := base64.StdEncoding.EncodeToString(descr)
	p := base64.StdEncoding.EncodeToString([]byte(phonePrefix))
	if len(b) > len(p) && strings.HasPrefix(b, p) {
		return b[len(p):]
	}
	return ""
}

// testPhones logs in with the password (auth:ext:pair, check-in first: the
// broker is needed anyway), finds the paired phones and sends each the same
// eight digits. It returns them and how many phones the broker handed them to.
func testPhones(ctx context.Context, url string, pass []byte) (string, int, error) {
	c := hem.NewClient(url, hem.Config{DisableTokenCache: true})
	defer c.ClearKeys()
	if err := c.Checkin(ctx); err != nil {
		return "", 0, err
	}
	tok, err := c.AuthPasswordScopes(ctx, pass, []string{"auth:ext:pair"}, 60)
	if err != nil {
		return "", 0, err
	}
	entries, err := c.SearchKeysAll(ctx, tok, []byte(phonePrefix), hem.SearchOpts{Match: hem.MatchPrefix})
	var he *hem.HemError
	if errors.As(err, &he) && he.Status == 404 {
		err = errNoPhone
	}
	if err != nil {
		return "", 0, err
	}
	code, sent := "", 0
	for _, e := range entries {
		pid := phonePID(e.Descr)
		if pid == "" {
			continue
		}
		var ok bool
		if code, ok, err = c.TestExtAuth(ctx, tok, pid, code); err != nil {
			return "", 0, err
		}
		if ok {
			sent++
		}
	}
	if code == "" {
		return "", 0, errNoPhone
	}
	return code, sent, nil
}

// complete reads the public keys the search left out, with one token for
// the keys picked (keymgmt:use:<kid> reads that key's public half) - the
// scopes the agent's own tokens carry, so the token is returned for the
// agent to sign with ("" when the search gave every public key).
func (k *keySession) complete(ctx context.Context, keys []hemKey) (string, error) {
	var scopes []string
	for _, key := range keys {
		if !key.read() {
			for _, kid := range key.kids() {
				scopes = append(scopes, "keymgmt:use:"+kid)
			}
		}
	}
	if len(scopes) == 0 {
		return "", nil
	}
	tok, err := k.tokenFor(ctx, scopes, "use SSH keys", k.ttl)
	if err != nil {
		return "", err
	}
	for i := range keys {
		if keys[i].read() {
			continue
		}
		size := ed25519.PublicKeySize
		if keys[i].pqc() {
			size = keys[i].scheme().dsaPK
		}
		if keys[i].PubKey, err = k.pubKey(ctx, tok, keys[i].KID, size); err != nil {
			return "", err
		}
		if keys[i].pqc() {
			if keys[i].PubKey2, err = k.halfPubKey(ctx, tok, keys[i]); err != nil {
				return "", fmt.Errorf("the %s half of %q: %w", keys[i].scheme().halfName, keys[i].Label, err)
			}
		}
	}
	return tok, nil
}

// halfPubKey: the public key of a pair's half as SSH carries it - a P-384
// one comes compressed from the HEM.
func (k *keySession) halfPubKey(ctx context.Context, tok string, key hemKey) ([]byte, error) {
	if key.scheme() != pqc87 {
		return k.pubKey(ctx, tok, key.KID2, key.scheme().halfPK)
	}
	b, err := k.pubKey(ctx, tok, key.KID2, 49)
	if err != nil {
		return nil, err
	}
	return expandP384(b)
}

func (k *keySession) pubKey(ctx context.Context, tok, kid string, size int) ([]byte, error) {
	info, err := k.c.GetPubKey(ctx, tok, kid)
	if err != nil {
		return nil, err
	}
	if len(info.PubKey) != size {
		return nil, fmt.Errorf("key %s: no %d-byte public key", kid, size)
	}
	return info.PubKey, nil
}

// create makes an SSH key in the HEM, its description one the search finds
// (descr.go); the public keys are read by complete. Classic: one Ed25519 key,
// a keymgmt:gen token. Post-quantum (s, nil for classic): the half first
// (descrSub, not listed as a key of its own), then the ML-DSA key linking to
// it, then the half's link back (keymgmt:upd). Without the link back the pair
// still works: the ML-DSA key names its half.
func (k *keySession) create(ctx context.Context, label, addr string, s *pqcScheme) (hemKey, error) {
	if s == nil {
		tok, err := k.token(ctx, []string{"keymgmt:gen"}, "new key · "+label)
		if err != nil {
			return hemKey{}, err
		}
		kid, err := k.c.CreateKey(ctx, tok, label, "ED25519", classicDescr(label, addr), "")
		if err != nil {
			return hemKey{}, err
		}
		return hemKey{KID: strings.ToLower(kid), Label: label, Addr: addr}, nil
	}
	tok, err := k.token(ctx, []string{"keymgmt:gen", "keymgmt:upd"}, "new post-quantum key · "+label)
	if err != nil {
		return hemKey{}, err
	}
	half, err := k.c.CreateKey(ctx, tok, halfLabel(label, s), s.halfType, []byte(descrSub), s.halfMode)
	if err != nil {
		return hemKey{}, err
	}
	half = strings.ToLower(half)
	kid, err := k.c.CreateKey(ctx, tok, label, s.dsaType, pqcDescr(half, label, addr), "")
	if err != nil {
		return hemKey{}, fmt.Errorf("the %s key (its %s half %s is made): %w", s.dsaName, s.halfName, half, err)
	}
	kid = strings.ToLower(kid)
	key := hemKey{KID: kid, Label: label, KID2: half, Addr: addr, Scheme: s}
	if err := k.c.UpdateKey(ctx, tok, half, "", subDescr(kid)); err != nil {
		return key, fmt.Errorf("%w: %v", errNoLinkBack, err)
	}
	return key, nil
}

// update sets a key's label and address (its description, descr.go), with
// a keymgmt:upd token; a pair's half takes the new label too (as Encedo
// Manager lists it - not needed for signing, so only logged when refused).
func (k *keySession) update(ctx context.Context, key hemKey, label, addr string) error {
	tok, err := k.token(ctx, []string{"keymgmt:upd"}, "edit key · "+key.Label)
	if err != nil {
		return err
	}
	descr := classicDescr(label, addr)
	if key.pqc() {
		descr = pqcDescr(key.KID2, label, addr)
	}
	if err := k.c.UpdateKey(ctx, tok, key.KID, label, descr); err != nil {
		return err
	}
	if key.pqc() && label != key.Label {
		if err := k.c.UpdateKey(ctx, tok, key.KID2, halfLabel(label, key.scheme()), nil); err != nil {
			log.Printf("hem-ssh-agent-gui: the label of %s's half: %v", key.KID, err)
		}
	}
	return nil
}

// remove deletes a key from the HEM, a pair's ML-DSA key first (a half
// left alone is no SSH key), with a keymgmt:del token.
func (k *keySession) remove(ctx context.Context, key hemKey) error {
	tok, err := k.token(ctx, []string{"keymgmt:del"}, "delete key · "+key.Label)
	if err != nil {
		return err
	}
	for _, kid := range key.kids() {
		if err := k.c.DeleteKey(ctx, tok, kid); err != nil {
			return err
		}
	}
	return nil
}

// phoneNote: what the phone shows with the window's request - who asks,
// what for, from which computer (owner, 2026-12-16; the agent's notes are
// alike, src/note.rs) - cut to the 128 bytes the HEM takes, on a character.
func phoneNote(what string) string {
	n := "SSH Agent · " + oneLine(what)
	if h, err := os.Hostname(); err == nil && h != "" {
		n += " · " + strings.Split(h, ".")[0] // Macmini.localdomain: Macmini
	}
	for len(n) > 128 {
		_, size := utf8.DecodeLastRuneInString(n)
		n = n[:len(n)-size]
	}
	return n
}

// errNoLinkBack: the pair is made and works; its half does not name it.
var errNoLinkBack = errors.New("the pair is made, but its second half was not linked back")

// halfLabel: the label of a pair's other half, as Encedo Manager lists it.
func halfLabel(label string, s *pqcScheme) string {
	tail := " (" + s.halfName + " half)"
	if len(label)+len(tail) > maxLabel {
		return label
	}
	return label + tail
}

// maxLabel: a key label is 1..64 printable ASCII characters (keymgmt/create,
// HEM API reference 1.3.x).
const maxLabel = 64

func validLabel(s string) bool {
	if len(s) == 0 || len(s) > maxLabel {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// source: how this session's tokens were obtained, as the agent reports it.
func (k *keySession) source() string {
	if len(k.pass) > 0 {
		return "password"
	}
	return "phone"
}

// choiceLabel: what the list shows for a key - its label and the start of
// its kid (two keys may share a label).
func choiceLabel(k hemKey) string {
	label := oneLine(k.Label)
	if label == "" {
		label = "(no label)"
	}
	return label + "  ·  " + k.KID[:min(8, len(k.KID))]
}

// opensshLine: the key as an OpenSSH public key line with its label as the
// comment - what `hem-ssh-agent pubkey` prints.
func opensshLine(k hemKey) (string, error) {
	pub, err := k.sshKey()
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if c := strings.TrimSpace(oneLine(k.Label)); c != "" {
		line += " " + c
	}
	return line, nil
}

// oneLine: control characters replaced, as the agent does for the phone.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

type chosenFile struct {
	URL string `toml:"url,omitempty"`
	// Settings: how tokens are approved (password | remote |
	// remote+password) and their lifetime with the password, seconds.
	Auth string      `toml:"auth,omitempty"`
	TTL  int         `toml:"ttl,omitzero"`
	Keys []chosenKey `toml:"key"`
}

type chosenKey struct {
	KID    string `toml:"kid"`
	KID2   string `toml:"kid2,omitempty"` // the Ed25519 half of a post-quantum pair
	PubKey string `toml:"pubkey"`
}

const chosenHeader = "# Written by the HEM SSH agent window (Keys..., Settings): the HEM, the\n" +
	"# keys, how tokens are approved and their lifetime, where the agent's\n" +
	"# configuration file does not name them.\n\n"

// readChosen: the choice written before; none yet when the file is not there.
func readChosen(path string) (chosenFile, error) {
	var f chosenFile
	_, err := toml.DecodeFile(path, &f)
	if errors.Is(err, os.ErrNotExist) {
		return chosenFile{}, nil
	}
	return f, err
}

// writeChosen sets the HEM and its keys in chosen.toml; the Settings
// choice (auth, ttl) in it stays.
func writeChosen(path, url string, keys []hemKey) error {
	f, err := readChosen(path)
	if err != nil {
		f = chosenFile{} // unreadable: written anew
	}
	f.URL, f.Keys = url, nil
	for _, k := range keys {
		line, err := opensshLine(k)
		if err != nil {
			return err
		}
		f.Keys = append(f.Keys, chosenKey{KID: k.KID, KID2: k.KID2, PubKey: line})
	}
	return saveChosen(path, f)
}

// writeChosenAuth sets how tokens are approved and their lifetime (ttl 0:
// the agent's default); the HEM and the keys in chosen.toml stay.
func writeChosenAuth(path, auth string, ttl int) error {
	f, err := readChosen(path)
	if err != nil {
		return err // the keys in it would be lost
	}
	f.Auth, f.TTL = auth, ttl
	return saveChosen(path, f)
}

// authOpen: how tokens are approved was never chosen - not set up yet, and
// neither the configuration nor Settings names it (the agent then says
// password, its default).
func authOpen(s Status) bool {
	if s.State != "unconfigured" || s.AuthFixed || s.Chosen == "" {
		return false
	}
	f, err := readChosen(s.Chosen)
	return err == nil && f.Auth == ""
}

// saveChosen replaces chosen.toml at path in one step (a reader never sees
// half a file).
func saveChosen(path string, f chosenFile) error {
	var b bytes.Buffer
	b.WriteString(chosenHeader)
	if err := toml.NewEncoder(&b).Encode(f); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// isHTTPS: the agent takes the HEM over https only (DEV-532).
func isHTTPS(url string) bool {
	return len(url) > 8 && strings.EqualFold(url[:8], "https://")
}
