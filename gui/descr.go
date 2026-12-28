package main

// The description of the HEM's SSH keys (owner, 2026-12-16). The seventh byte
// tells the kind, so a prefix search finds one kind only (the HEM decodes the
// pattern and compares bytes):
//
//	classic, Ed25519:            ETSSSH:<label>[,<address>]
//	post-quantum, ML-DSA:        ETSSSH/<kid of its half>:<label>[,<address>]
//	its half:                    ETSSSHsub:<kid of the ML-DSA key>
//
// The type of the HEM's ML-DSA key says which pair it is: ML-DSA-44 with an
// Ed25519 half, ML-DSA-87 with a P-384 one. The two keys of a post-quantum pair link to each other. <address> is the
// optional rest of an ssh address, [login@]host[:port] (IPv6 as [::1]); the
// label takes no comma. The whole description is at most 128 bytes.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

const (
	descrClassic = sshDescrPrefix + ":"
	descrPQC     = sshDescrPrefix + "/"
	descrSub     = sshDescrPrefix + "sub:"
	// maxDescr: keymgmt/create takes at most 128 decoded bytes.
	maxDescr = 128
	kidHex   = 32
)

// classicDescr / pqcDescr / subDescr: the descriptions of a new key.
func classicDescr(label, addr string) []byte {
	return []byte(descrClassic + labelAddr(label, addr))
}

func pqcDescr(kid2, label, addr string) []byte {
	return []byte(descrPQC + kid2 + ":" + labelAddr(label, addr))
}

func subDescr(kid string) []byte {
	return []byte(descrSub + kid)
}

func labelAddr(label, addr string) string {
	if addr == "" {
		return label
	}
	return label + "," + addr
}

// parsedDescr: what a description says. kind is 0 for a description of none
// of the three kinds.
type parsedDescr struct {
	kind  byte   // ':' classic, '/' post-quantum, 's' the half
	kid2  string // post-quantum: the half; the half: its ML-DSA key
	label string
	addr  string
}

func parseDescr(d []byte) parsedDescr {
	s := string(d)
	switch {
	case strings.HasPrefix(s, descrSub):
		if kid := strings.ToLower(s[len(descrSub):]); isKid(kid) {
			return parsedDescr{kind: 's', kid2: kid}
		}
	case strings.HasPrefix(s, descrClassic):
		l, a := splitAddr(s[len(descrClassic):])
		return parsedDescr{kind: ':', label: l, addr: a}
	case strings.HasPrefix(s, descrPQC):
		rest := s[len(descrPQC):]
		if len(rest) > kidHex && rest[kidHex] == ':' && isKid(strings.ToLower(rest[:kidHex])) {
			l, a := splitAddr(rest[kidHex+1:])
			return parsedDescr{kind: '/', kid2: strings.ToLower(rest[:kidHex]), label: l, addr: a}
		}
	}
	return parsedDescr{}
}

// splitAddr: the label and the address after its last comma; a tail that is
// no address stays in the label (a key made before the address existed).
func splitAddr(s string) (string, string) {
	i := strings.LastIndexByte(s, ',')
	if i < 0 || validAddr(s[i+1:]) != nil {
		return s, ""
	}
	return s[:i], s[i+1:]
}

func isKid(s string) bool {
	if len(s) != kidHex {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !(s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'f') {
			return false
		}
	}
	return true
}

var addrRe = regexp.MustCompile(`^(?:([A-Za-z0-9._-]+)@)?([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::([0-9]{1,5}))?$`)

// validAddr: [login@]host[:port], host a name, an IPv4 address or an IPv6
// one in brackets.
func validAddr(a string) error {
	m := addrRe.FindStringSubmatch(a)
	if m == nil {
		return errors.New("the address is [login@]host[:port], e.g. git@example.com or me@10.0.0.5:2222")
	}
	if m[3] != "" {
		if p, _ := strconv.Atoi(m[3]); p < 1 || p > 65535 {
			return errors.New("the port is 1..65535")
		}
	}
	return nil
}

// checkNewKey: the label (no comma: it ends at the address) and the address
// of a new key, and whether its description fits.
func checkNewKey(label, addr string, pqc bool) error {
	if !validLabel(label) || strings.ContainsRune(label, ',') {
		return fmt.Errorf("the label: up to %d characters, plain letters, digits and punctuation (no accents, no comma)", maxLabel)
	}
	if addr != "" {
		if err := validAddr(addr); err != nil {
			return err
		}
	}
	d := classicDescr(label, addr)
	if pqc {
		d = pqcDescr(strings.Repeat("0", kidHex), label, addr)
	}
	if len(d) > maxDescr {
		return fmt.Errorf("the label and the address together: %d characters too long", len(d)-maxDescr)
	}
	return nil
}

// sshCommand: how to log in with the address; "" when the key has none.
func sshCommand(addr string) string {
	m := addrRe.FindStringSubmatch(addr)
	if m == nil {
		return ""
	}
	host := strings.Trim(m[2], "[]")
	if m[1] != "" {
		host = m[1] + "@" + host
	}
	if m[3] != "" && m[3] != "22" {
		return "ssh -p " + m[3] + " " + host
	}
	return "ssh " + host
}

// The post-quantum composite keys of OpenSSH: an ML-DSA public key and a
// classic one in one blob, two HEM keys (src/composite.rs).
//
//   - ssh-mldsa44-ed25519 (ssh-mldsa-eddsa.c): OpenSSH 10.6 calls it pqcName,
//     10.4 / 10.5 pqcNameOld - the same format.
//   - ssh-mldsa87-p384 (ssh-mldsa-ecdsa.c): since OpenSSH 10.7, one name.
const (
	pqcName    = "ssh-mldsa44-ed25519"
	pqcNameOld = "ssh-mldsa44-ed25519@openssh.com"
	mldsa44PK  = 1312
	pqc87Name  = "ssh-mldsa87-p384"
	mldsa87PK  = 2592
	p384Point  = 97 // uncompressed; the HEM gives the 49-byte compressed one
)

// pqcScheme: one kind of composite key, and the HEM keys it is made of.
type pqcScheme struct {
	name, oldName string // OpenSSH's; oldName "" when there is one name only
	dsaType       string // the HEM's type of the ML-DSA key
	dsaName       string
	dsaPK         int
	halfType      string // and of the other half
	halfMode      string // keymgmt/create mode (NIST curves need one)
	halfName      string
	halfPK        int // as SSH carries it
}

var (
	pqc44 = &pqcScheme{name: pqcName, oldName: pqcNameOld, dsaType: "MLDSA44", dsaName: "ML-DSA-44", dsaPK: mldsa44PK,
		halfType: "ED25519", halfName: "Ed25519", halfPK: ed25519.PublicKeySize}
	pqc87 = &pqcScheme{name: pqc87Name, dsaType: "MLDSA87", dsaName: "ML-DSA-87", dsaPK: mldsa87PK,
		halfType: "SECP384R1", halfMode: "ExDSA", halfName: "P-384", halfPK: p384Point}
	pqcSchemes = []*pqcScheme{pqc44, pqc87}
	// keyTypes: what New SSH key offers, OpenSSH's names.
	keyTypes = []string{"ssh-ed25519", pqcName, pqc87Name}
)

// schemeOf: the composite kind of an OpenSSH key type; nil for another type.
func schemeOf(name string) *pqcScheme {
	for _, s := range pqcSchemes {
		if name == s.name || (s.oldName != "" && name == s.oldName) {
			return s
		}
	}
	return nil
}

// blob: the key part of the public key - the two halves; an EC point is an
// SSH string of its own.
func (s *pqcScheme) blob(mldsa, half []byte) []byte {
	b := slices.Clone(mldsa)
	if s == pqc87 {
		b = binary.BigEndian.AppendUint32(b, uint32(len(half)))
	}
	return append(b, half...)
}

// split: blob taken apart; ok false when it is not one of this kind.
func (s *pqcScheme) split(b []byte) (mldsa, half []byte, ok bool) {
	if len(b) < s.dsaPK {
		return nil, nil, false
	}
	mldsa, half = b[:s.dsaPK], b[s.dsaPK:]
	if s == pqc87 {
		if len(half) != 4+p384Point || binary.BigEndian.Uint32(half) != p384Point {
			return nil, nil, false
		}
		half = half[4:]
	}
	return mldsa, half, len(half) == s.halfPK
}

// expandP384: the whole P-384 point from the HEM's compressed one.
func expandP384(b []byte) ([]byte, error) {
	x, y := elliptic.UnmarshalCompressed(elliptic.P384(), b)
	if x == nil {
		return nil, errors.New("not a compressed P-384 public key")
	}
	pub, err := (&ecdsa.PublicKey{Curve: elliptic.P384(), X: x, Y: y}).ECDH()
	if err != nil {
		return nil, err
	}
	return pub.Bytes(), nil
}

type compositeKey struct {
	name string
	key  []byte // pqcScheme.blob
}

func (c compositeKey) Type() string { return c.name }

func (c compositeKey) Marshal() []byte {
	return ssh.Marshal(struct {
		Name string
		Key  []byte
	}{c.name, c.key})
}

func (c compositeKey) Verify([]byte, *ssh.Signature) error {
	return errors.New("composite signatures are not verified here")
}

// parseComposite: a composite key from its public key line, under any of
// its names; nil for another key type.
func parseComposite(line string) (s *pqcScheme, mldsa, half []byte) {
	f := strings.Fields(line)
	if len(f) < 2 || schemeOf(f[0]) == nil {
		return nil, nil, nil
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return nil, nil, nil
	}
	var w struct {
		Name string
		Key  []byte
	}
	if ssh.Unmarshal(blob, &w) != nil || w.Name != f[0] {
		return nil, nil, nil
	}
	s = schemeOf(f[0])
	mldsa, half, ok := s.split(w.Key)
	if !ok {
		return nil, nil, nil
	}
	return s, mldsa, half
}

// upperFirst: a message from an error, as a sentence.
func upperFirst(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return s
	}
	return string(s[0]-'a'+'A') + s[1:]
}

// localOldName: the OpenSSH on this computer (ssh -V) is older than 10.6, so
// it knows an ML-DSA-44 key under pqcNameOld only. The lines used here -
// git's allowed_signers, a .pub file, the fingerprint - take that name; the
// public key copied for servers offers both. No ssh, or no version read: the
// 10.6 name.
var localOldName = sync.OnceValue(func() bool {
	out, err := exec.Command("ssh", "-V").CombinedOutput()
	if err != nil {
		return false
	}
	major, minor, ok := opensshVersion(string(out))
	return ok && (major < 10 || major == 10 && minor < 6)
})

// opensshVersion: from ssh -V, "OpenSSH_10.5p1, LibreSSL 3.3.6" (Windows:
// "OpenSSH_for_Windows_9.5p1, ...").
func opensshVersion(v string) (major, minor int, ok bool) {
	m := regexp.MustCompile(`OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)`).FindStringSubmatch(v)
	if m == nil {
		return 0, 0, false
	}
	major, _ = strconv.Atoi(m[1])
	minor, _ = strconv.Atoi(m[2])
	return major, minor, true
}
