package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
	"golang.org/x/crypto/ssh"
)

func testKey(label string, seed byte) hemKey {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	return hemKey{KID: strings.Repeat(string('a'+rune(seed%6)), 32), Label: label, PubKey: priv.Public().(ed25519.PublicKey)}
}

// chosen.toml: the shape the agent reads (src/config.rs Chosen: url and
// [[key]] kid / pubkey, nothing else), and lines ssh itself parses back.
func TestWriteChosen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "chosen.toml")
	keys := []hemKey{testKey("laptop key", 1), testKey("with \"quotes\" and\nnewline", 2)}
	if err := writeChosen(path, "https://my.ence.do", keys); err != nil {
		t.Fatal(err)
	}
	var got chosenFile
	md, err := toml.DecodeFile(path, &got)
	if err != nil {
		t.Fatal(err)
	}
	if u := md.Undecoded(); len(u) != 0 {
		t.Fatalf("fields the agent would refuse: %v", u)
	}
	if got.URL != "https://my.ence.do" || len(got.Keys) != 2 {
		t.Fatalf("read back %+v", got)
	}
	for i, k := range got.Keys {
		if k.KID != keys[i].KID {
			t.Errorf("key %d kid %q", i, k.KID)
		}
		pub, comment, _, rest, err := ssh.ParseAuthorizedKey([]byte(k.PubKey))
		if err != nil || len(rest) != 0 {
			t.Fatalf("key %d line %q: %v", i, k.PubKey, err)
		}
		if pub.Type() != ssh.KeyAlgoED25519 || !bytes.Equal(pub.(ssh.CryptoPublicKey).CryptoPublicKey().(ed25519.PublicKey), keys[i].PubKey) {
			t.Errorf("key %d: another public key", i)
		}
		if strings.ContainsAny(comment, "\n\r") {
			t.Errorf("key %d comment spans lines: %q", i, comment)
		}
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Error("the temporary file was left")
	}
}

func TestChoiceLabelAndAddress(t *testing.T) {
	k := testKey("", 3)
	if got := choiceLabel(k); !strings.HasPrefix(got, "(no label)") || !strings.HasSuffix(got, k.KID[:8]) {
		t.Errorf("choiceLabel = %q", got)
	}
	for url, want := range map[string]bool{"https://my.ence.do": true, "HTTPS://x": true, "http://192.168.7.1": false, "https://": false, "": false} {
		if isHTTPS(url) != want {
			t.Errorf("isHTTPS(%q) != %v", url, want)
		}
	}
}

func TestNewKeyDescrAndLabel(t *testing.T) {
	if got := string(newKeyDescr("laptop 2026")); got != "ETSSSH:laptop 2026" {
		t.Errorf("descr %q", got)
	}
	if !strings.HasPrefix(string(newKeyDescr("x")), sshDescrPrefix) {
		t.Error("the search prefix is lost")
	}
	for s, ok := range map[string]bool{"laptop 2026": true, "": false, "zażółć": false, "a\tb": false, strings.Repeat("a", 64): true, strings.Repeat("a", 65): false} {
		if validLabel(s) != ok {
			t.Errorf("validLabel(%q) = %v", s, !ok)
		}
	}
}

func TestChosenKeepsSettingsAndKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chosen.toml")
	if err := writeChosenAuth(path, "remote+password", 900); err != nil {
		t.Fatal(err)
	}
	k := hemKey{KID: "9904cd6be703202a186dd8a2d1bfdb74", Label: "k", PubKey: make([]byte, 32)}
	if err := writeChosen(path, "https://h", []hemKey{k}); err != nil {
		t.Fatal(err)
	}
	f, err := readChosen(path)
	if err != nil || f.Auth != "remote+password" || f.TTL != 900 || f.URL != "https://h" || len(f.Keys) != 1 {
		t.Fatalf("after writeChosen: %+v, %v", f, err)
	}
	if err := writeChosenAuth(path, "password", 0); err != nil {
		t.Fatal(err)
	}
	f, _ = readChosen(path)
	if f.Auth != "password" || f.TTL != 0 || f.URL != "https://h" || len(f.Keys) != 1 {
		t.Fatalf("after writeChosenAuth: %+v", f)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "ttl =") {
		t.Errorf("ttl 0 written:\n%s", b)
	}
}

func TestLifetimeLabels(t *testing.T) {
	for _, secs := range []int{60, 300, 3600, 43200, 1234} {
		if got := lifetimeSeconds(lifetimeLabel(secs)); got != secs {
			t.Errorf("%d -> %q -> %d", secs, lifetimeLabel(secs), got)
		}
	}
	if !slices.Contains(lifetimeOptions(1234), "1234 seconds") {
		t.Error("the configured lifetime is not offered")
	}
	for _, a := range []string{"password", "remote", "remote+password"} {
		if approvalName(approvalLabel(a)) != a {
			t.Errorf("approval %q", a)
		}
	}
}

// The pid is the tail of the description's base64, as Encedo Manager reads
// it: "RVhUQUlE" (base64 of EXTAID) and the broker's pid straight after.
func TestPhonePID(t *testing.T) {
	descr, err := base64.StdEncoding.DecodeString("RVhUQUlEc29tZVBpZA==")
	if err != nil {
		t.Fatal(err)
	}
	if got := phonePID(descr); got != "c29tZVBpZA==" {
		t.Errorf("phonePID = %q", got)
	}
	if got := phonePID([]byte("ETSSSH:laptop")); got != "" {
		t.Errorf("an SSH key read as a phone: %q", got)
	}
	if got := phonePID([]byte("EXTAID")); got != "" {
		t.Errorf("the prefix alone read as a phone: %q", got)
	}
}
