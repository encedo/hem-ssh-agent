package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

const (
	tKid  = "39697d0882ee3ce50c9c0380f97aef8d"
	tKid2 = "af6c0dc2ccf97d2f691561620496cd1c"
)

func TestDescrFormat(t *testing.T) {
	for _, c := range []struct {
		got, want string
	}{
		{string(classicDescr("laptop", "")), "ETSSSH:laptop"},
		{string(classicDescr("laptop", "git@example.com")), "ETSSSH:laptop,git@example.com"},
		{string(pqcDescr(tKid2, "laptop", "me@[::1]:2222")), "ETSSSH/" + tKid2 + ":laptop,me@[::1]:2222"},
		{string(subDescr(tKid)), "ETSSSHsub:" + tKid},
	} {
		if c.got != c.want {
			t.Errorf("%q, want %q", c.got, c.want)
		}
	}
}

func TestParseDescr(t *testing.T) {
	for in, want := range map[string]parsedDescr{
		"ETSSSH:laptop":                            {kind: ':', label: "laptop"},
		"ETSSSH:laptop,git@example.com:22":         {kind: ':', label: "laptop", addr: "git@example.com:22"},
		"ETSSSH:a, b":                              {kind: ':', label: "a, b"}, // " b" is no address
		"ETSSSH/" + tKid2 + ":pq,10.0.0.5":         {kind: '/', kid2: tKid2, label: "pq", addr: "10.0.0.5"},
		"ETSSSH/" + strings.ToUpper(tKid2) + ":pq": {kind: '/', kid2: tKid2, label: "pq"},
		"ETSSSHsub:" + tKid:                        {kind: 's', kid2: tKid},
		"ETSSSH/short:pq":                          {},
		"ETSSSHsub:":                               {}, // a half not linked back yet
		"ETSSSH":                                   {}, // the old format: no longer an SSH key
		"ETSSSH hem-ssh-agent choose-keys test":    {},
		"ETSSSHsubx":                               {},
		"EXTAIDxyz":                                {},
	} {
		if got := parseDescr([]byte(in)); got != want {
			t.Errorf("parseDescr(%q) = %+v, want %+v", in, got, want)
		}
	}
	// The seventh byte tells the kinds apart: no prefix finds another kind.
	for _, a := range []string{descrClassic, descrPQC, descrSub} {
		for _, b := range []string{descrClassic, descrPQC, descrSub} {
			if a != b && strings.HasPrefix(b, a) {
				t.Errorf("%q finds %q", a, b)
			}
		}
	}
}

func TestCheckNewKey(t *testing.T) {
	ok := []struct {
		label, addr string
		pqc         bool
	}{
		{"laptop", "", false}, {"laptop", "git@github.com", true}, {"x", "h:65535", false},
		{"x", "[2001:db8::1]:22", true}, {strings.Repeat("a", 64), strings.Repeat("h", 23), true},
	}
	for _, c := range ok {
		if err := checkNewKey(c.label, c.addr, c.pqc); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	bad := []struct {
		label, addr string
		pqc         bool
	}{
		{"a,b", "", false}, {"x", "h:0", false}, {"x", "h:70000", false}, {"x", "a b", false},
		{"x", "2001:db8::1", false}, {strings.Repeat("a", 64), strings.Repeat("h", 24), true},
	}
	for _, c := range bad {
		if checkNewKey(c.label, c.addr, c.pqc) == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}

func TestOpenSSHVersion(t *testing.T) {
	for in, want := range map[string][2]int{
		"OpenSSH_10.5p1, LibreSSL 3.3.6":         {10, 5},
		"OpenSSH_10.6p1 Ubuntu-1, OpenSSL 3.5.0": {10, 6},
		"OpenSSH_for_Windows_9.5p1, LibreSSL":    {9, 5},
	} {
		if a, b, ok := opensshVersion(in); !ok || a != want[0] || b != want[1] {
			t.Errorf("%q: %d.%d %v", in, a, b, ok)
		}
	}
	if _, _, ok := opensshVersion("ssh: not found"); ok {
		t.Error("no version read from nothing")
	}
}

func TestSSHCommand(t *testing.T) {
	for in, want := range map[string]string{
		"":                   "",
		"example.com":        "ssh example.com",
		"git@example.com:22": "ssh git@example.com",
		"me@[::1]:2222":      "ssh -p 2222 me@::1",
	} {
		if got := sshCommand(in); got != want {
			t.Errorf("sshCommand(%q) = %q, want %q", in, got, want)
		}
	}
}

// A post-quantum pair: the OpenSSH line under both names (string name,
// string mldsa_pk || ed25519_pk - ssh-mldsa-eddsa.c), read back by
// parseComposite, and the classic key as before.
func TestCompositeKey(t *testing.T) {
	mldsa := bytes.Repeat([]byte{7}, mldsa44PK)
	ed := ed25519.PublicKey(bytes.Repeat([]byte{9}, 32))
	k := hemKey{KID: tKid, Label: "pq", PubKey: mldsa, KID2: tKid2, PubKey2: ed}
	for _, old := range []bool{false, true} {
		line, err := opensshLineAs(k, old)
		if err != nil {
			t.Fatal(err)
		}
		name := pqcName
		if old {
			name = pqcNameOld
		}
		f := strings.Fields(line)
		if len(f) != 3 || f[0] != name || f[2] != "pq" {
			t.Fatalf("line %q", line)
		}
		blob, _ := base64.StdEncoding.DecodeString(f[1])
		want := ssh.Marshal(struct {
			N string
			K []byte
		}{name, append(append([]byte{}, mldsa...), ed...)})
		if !bytes.Equal(blob, want) {
			t.Error("blob differs")
		}
		s, m, e := parseComposite(line)
		if s != pqc44 || !bytes.Equal(m, mldsa) || !bytes.Equal(e, ed) {
			t.Error("not read back")
		}
	}
	if _, err := fingerprint(k); err != nil {
		t.Error(err)
	}
	if got := len(k.kids()); got != 2 {
		t.Errorf("kids %d", got)
	}
	if s, _, _ := parseComposite("ssh-ed25519 AAAA x"); s != nil {
		t.Error("ed25519 taken for composite")
	}
	half := hemKey{KID: tKid, PubKey: mldsa, KID2: tKid2}
	if half.read() {
		t.Error("a pair without its half's public key is read")
	}
	if _, err := opensshLine(hemKey{KID: tKid, Label: "c", PubKey: ed}); err != nil {
		t.Error(err)
	}
}

// ssh-mldsa87-p384 (ssh-mldsa-ecdsa.c): the ML-DSA-87 key, then the P-384
// point as an SSH string; one name; the HEM's compressed point expanded.
func TestCompositeKeyP384(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := priv.PublicKey.ECDH()
	point, err := expandP384(elliptic.MarshalCompressed(elliptic.P384(), priv.X, priv.Y))
	if err != nil || !bytes.Equal(point, pub.Bytes()) || len(point) != p384Point {
		t.Fatalf("expanded: %v, %d bytes", err, len(point))
	}
	if _, err := expandP384(bytes.Repeat([]byte{5}, 49)); err == nil {
		t.Error("garbage taken for a point")
	}
	mldsa := bytes.Repeat([]byte{7}, mldsa87PK)
	k := hemKey{KID: tKid, Label: "pq", PubKey: mldsa, KID2: tKid2, PubKey2: point, Scheme: pqc87}
	line, err := opensshLine(k)
	if err != nil {
		t.Fatal(err)
	}
	if old, _ := opensshLineAs(k, true); old != line {
		t.Error("another name for 10.4 / 10.5")
	}
	f := strings.Fields(line)
	blob, _ := base64.StdEncoding.DecodeString(f[1])
	want := ssh.Marshal(struct {
		N string
		K []byte
	}{pqc87Name, append(append([]byte{}, mldsa...), ssh.Marshal(struct{ P []byte }{point})...)})
	if f[0] != pqc87Name || !bytes.Equal(blob, want) {
		t.Error("blob differs")
	}
	hk, ok := servedKey(KeyInfo{Kid: tKid, Kid2: tKid2, Comment: "pq", Public: line})
	if !ok || !hk.read() || hk.scheme() != pqc87 || hk.typeName() != pqc87Name || !bytes.Equal(hk.PubKey2, point) {
		t.Errorf("not read back: %v", ok)
	}
	// Another kind's sizes are no key.
	short := compositeKey{name: pqc87Name, key: pqc44.blob(bytes.Repeat([]byte{7}, mldsa44PK), point[:32])}
	if s, _, _ := parseComposite(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(short)))); s != nil {
		t.Error("wrong sizes accepted")
	}
}

func TestServedComposite(t *testing.T) {
	k := hemKey{KID: tKid, Label: "pq", PubKey: bytes.Repeat([]byte{1}, mldsa44PK), KID2: tKid2, PubKey2: bytes.Repeat([]byte{2}, 32)}
	line, _ := opensshLine(k)
	hk, ok := servedKey(KeyInfo{Kid: tKid, Kid2: tKid2, Comment: "pq", Public: line})
	if !ok || !hk.pqc() || !hk.read() || hk.KID2 != tKid2 {
		t.Errorf("%+v %v", hk, ok)
	}
}

func TestPhoneNote(t *testing.T) {
	n := phoneNote("delete key · test3")
	if !strings.HasPrefix(n, "SSH Agent · delete key · test3") {
		t.Errorf("%q", n)
	}
	long := phoneNote(strings.Repeat("ż", 100))
	if len(long) > 128 || !utf8.ValidString(long) {
		t.Errorf("%d bytes, valid %v", len(long), utf8.ValidString(long))
	}
}
