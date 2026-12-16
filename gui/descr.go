package main

// The description of the HEM's SSH keys (owner, 2026-12-16). The seventh byte
// tells the kind, so a prefix search finds one kind only (the HEM decodes the
// pattern and compares bytes):
//
//	classic, Ed25519:            ETSSSH:<label>[,<address>]
//	post-quantum, ML-DSA-44:     ETSSSH/<kid of the Ed25519 half>:<label>[,<address>]
//	its Ed25519 half:            ETSSSHsub:<kid of the ML-DSA-44 key>
//
// The two keys of a post-quantum pair link to each other. <address> is the
// optional rest of an ssh address, [login@]host[:port] (IPv6 as [::1]); the
// label takes no comma. The whole description is at most 128 bytes.

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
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
	kid2  string // post-quantum: the half; the half: its ML-DSA-44 key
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

// The post-quantum composite key of OpenSSH (ssh-mldsa-eddsa.c): the
// ML-DSA-44 public key and the Ed25519 one in one blob. OpenSSH 10.6 calls it
// pqcName, 10.4 / 10.5 pqcNameOld - the same format (src/composite.rs).
const (
	pqcName    = "ssh-mldsa44-ed25519"
	pqcNameOld = "ssh-mldsa44-ed25519@openssh.com"
	mldsa44PK  = 1312
)

type compositeKey struct {
	name string
	key  []byte // mldsa44_pk[1312] || ed25519_pk[32]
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

// parseComposite: a composite key from its public key line, under either
// name; ok false for another key type.
func parseComposite(line string) (mldsa, ed []byte, ok bool) {
	f := strings.Fields(line)
	if len(f) < 2 || (f[0] != pqcName && f[0] != pqcNameOld) {
		return nil, nil, false
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return nil, nil, false
	}
	var w struct {
		Name string
		Key  []byte
	}
	if ssh.Unmarshal(blob, &w) != nil || w.Name != f[0] || len(w.Key) != mldsa44PK+32 {
		return nil, nil, false
	}
	return w.Key[:mldsa44PK], w.Key[mldsa44PK:], true
}

// upperFirst: a message from an error, as a sentence.
func upperFirst(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return s
	}
	return string(s[0]-'a'+'A') + s[1:]
}

// localOldName: the OpenSSH on this computer (ssh -V) is older than 10.6, so
// it knows a post-quantum key under pqcNameOld only. The lines used here -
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
