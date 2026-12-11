package main

// Choose keys: the HEM's SSH keys (Ed25519, description prefix
// sshDescrPrefix) are listed, the person picks up to 8,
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
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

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
	KID    string
	Label  string
	PubKey []byte // 32 bytes, Ed25519; nil until read (an anonymous search has none)
}

var (
	errNoSSHKeys      = errors.New("the HEM has no SSH keys")
	errPasswordNeeded = errors.New("the HEM wants a login and no password was typed")
)

// keySession: one Choose keys, from the search to the public keys of the
// keys picked. The password (when typed) is kept only until close.
type keySession struct {
	c     *hem.Client
	pass  []byte
	phone bool // the phone may approve (a remote mode)
}

func newKeySession(url string, pass []byte, phone bool) *keySession {
	return &keySession{c: hem.NewClient(url, hem.Config{DisableTokenCache: true}), pass: pass, phone: phone}
}

func (k *keySession) close() {
	k.c.ClearKeys()
	clear(k.pass)
}

// token: with the password when one was typed, otherwise approved on the
// phone. Check-in first: it sets the HEM clock - required for the phone (the
// broker is needed anyway), tried with the password (an air gap).
func (k *keySession) token(ctx context.Context, scopes []string) (string, error) {
	err := k.c.Checkin(ctx)
	switch {
	case len(k.pass) > 0:
		return k.c.AuthPasswordScopes(ctx, k.pass, scopes, 120)
	case !k.phone:
		return "", errPasswordNeeded
	case err != nil:
		return "", err
	}
	return k.c.AuthRemoteScopes(ctx, scopes, hem.RemoteOpts{PollTimeout: 90 * time.Second})
}

// search finds the HEM's SSH keys: without a token first (the device answers
// a 6-byte prefix search when allow_keysearch is on); refused, with a
// keymgmt:search token. Ed25519 with the private half in the HEM only (PKEY:
// an imported public key cannot sign), by label - as `hem-ssh-agent keys`.
func (k *keySession) search(ctx context.Context) ([]hemKey, error) {
	prefix := []byte(sshDescrPrefix)
	opts := hem.SearchOpts{Match: hem.MatchPrefix, Type: "ED25519"}
	entries, err := k.c.SearchKeysAll(ctx, "", prefix, opts)
	var he *hem.HemError
	if errors.As(err, &he) && (he.Status == 401 || he.Status == 403) {
		var tok string
		if tok, err = k.token(ctx, []string{"keymgmt:search"}); err != nil {
			return nil, err
		}
		opts.ReturnPubkey = true
		entries, err = k.c.SearchKeysAll(ctx, tok, prefix, opts)
	}
	if errors.As(err, &he) && he.Status == 404 {
		err = errNoSSHKeys // a device with no match answers 404
	}
	if err != nil {
		return nil, err
	}
	var keys []hemKey
	for _, e := range entries {
		if e.Type != "ED25519" || !slices.Contains(e.Flags, "PKEY") {
			continue
		}
		var pk []byte
		if len(e.PubKey) == ed25519.PublicKeySize {
			pk = e.PubKey
		}
		keys = append(keys, hemKey{KID: strings.ToLower(e.KID), Label: e.Label, PubKey: pk})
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

// phonePaired asks the HEM at url, without a token, for a paired phone's key.
func phonePaired(ctx context.Context, url string) pairing {
	c := hem.NewClient(url, hem.Config{DisableTokenCache: true})
	entries, err := c.SearchKeysAll(ctx, "", []byte(phonePrefix), hem.SearchOpts{Match: hem.MatchPrefix})
	var he *hem.HemError
	switch {
	case err == nil && len(entries) > 0:
		return pairYes
	case err == nil, errors.As(err, &he) && he.Status == 404:
		return pairNone
	}
	return pairUnknown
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
		if key.PubKey == nil {
			scopes = append(scopes, "keymgmt:use:"+key.KID)
		}
	}
	if len(scopes) == 0 {
		return "", nil
	}
	tok, err := k.token(ctx, scopes)
	if err != nil {
		return "", err
	}
	for i := range keys {
		if keys[i].PubKey != nil {
			continue
		}
		info, err := k.c.GetPubKey(ctx, tok, keys[i].KID)
		if err != nil {
			return "", err
		}
		if len(info.PubKey) != ed25519.PublicKeySize {
			return "", fmt.Errorf("key %s: no 32-byte public key", keys[i].KID)
		}
		keys[i].PubKey = info.PubKey
	}
	return tok, nil
}

// create makes an Ed25519 key in the HEM with a keymgmt:gen token; its
// description starts with the prefix the search looks for (newKeyDescr), so
// the new key is listed as an SSH key. The public key is read by complete.
func (k *keySession) create(ctx context.Context, label string) (hemKey, error) {
	tok, err := k.token(ctx, []string{"keymgmt:gen"})
	if err != nil {
		return hemKey{}, err
	}
	kid, err := k.c.CreateKey(ctx, tok, label, "ED25519", newKeyDescr(label), "")
	if err != nil {
		return hemKey{}, err
	}
	return hemKey{KID: strings.ToLower(kid), Label: label}, nil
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

// newKeyDescr: the description of a key made in the window - the SSH prefix,
// a colon and the label (owner, 2026-11-26): "ETSSSH:<label>", at most 71 B
// of the 128 the HEM takes.
func newKeyDescr(label string) []byte {
	return []byte(sshDescrPrefix + ":" + label)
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
	pub, err := ssh.NewPublicKey(ed25519.PublicKey(k.PubKey))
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
	PubKey string `toml:"pubkey"`
}

const chosenHeader = "# Written by the HEM SSH agent window (Choose keys, Settings): the HEM, the\n" +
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
		f.Keys = append(f.Keys, chosenKey{KID: k.KID, PubKey: line})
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
