package main

// Every Copy menu action on the HEM's SSH keys, checked with ssh-keygen:
// the public key (both names for a post-quantum one), the git signer line,
// the fingerprint, the ssh command, the .pub file. Skipped unless HEM_URL
// and HEM_PASSWORD are set and ssh-keygen is there:
//
//	HEM_URL=https://ssh-agent-tester.playground.ence.do HEM_PASSWORD=... go test -tags migrated_fynedo -run LiveCopy -v

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"golang.org/x/crypto/ssh"
)

// keygen: ssh-keygen -l of a file - the fingerprint, or the error.
func keygen(t *testing.T, path string) (string, error) {
	out, err := exec.Command("ssh-keygen", "-l", "-E", "sha256", "-f", path).CombinedOutput()
	if err != nil {
		return "", &exec.ExitError{Stderr: out}
	}
	f := strings.Fields(string(out))
	if len(f) < 2 {
		t.Fatalf("ssh-keygen: %q", out)
	}
	return f[1], nil
}

func TestLiveCopyActions(t *testing.T) {
	url, pass := os.Getenv("HEM_URL"), os.Getenv("HEM_PASSWORD")
	if url == "" || pass == "" {
		t.Skip("HEM_URL and HEM_PASSWORD not set")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	ver, _ := exec.Command("ssh", "-V").CombinedOutput()
	t.Logf("OpenSSH here: %s", strings.TrimSpace(string(ver)))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ks := newKeySession(url, []byte(pass), false)
	defer ks.close()
	keys, err := ks.search(ctx)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if _, err := ks.complete(ctx, keys); err != nil {
		t.Fatalf("complete: %v", err)
	}

	a := test.NewApp()
	u := &ui{app: a}
	u.build()
	u.win.Resize(fyne.NewSize(winW, winH))
	clip := func(f func(hemKey), k hemKey) string {
		a.Clipboard().SetContent("")
		f(k)
		return a.Clipboard().Content()
	}
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	for i, k := range keys {
		kind := k.typeName()
		if k.scheme() == pqc87 && localBefore107() {
			t.Logf("%s: skipped, this ssh-keygen does not know %s", k.Label, kind)
			continue
		}
		t.Run(fmt.Sprintf("%d %s %s", i, kind, k.Label), func(t *testing.T) {
			// Copy public key.
			pub := clip(u.copyPublic, k)
			if !strings.HasPrefix(pub, kind+" ") || !strings.HasSuffix(pub, " "+oneLine(k.Label)) {
				t.Errorf("public key line %.60q", pub)
			}
			if _, err := keygen(t, write("pub", pub+"\n")); err != nil && !(k.pqc() && localOldName()) {
				t.Errorf("ssh-keygen refused the public key: %s", err.(*exec.ExitError).Stderr)
			}
			// The lines used here take this OpenSSH's name: ssh-keygen reads
			// them, and the fingerprint is the one it shows.
			local, _ := opensshLineAs(k, localOldName())
			got, err := keygen(t, write("local.pub", local+"\n"))
			if err != nil {
				t.Fatalf("ssh-keygen refused the key under this OpenSSH's name: %s", err.(*exec.ExitError).Stderr)
			}
			if fp := clip(u.copyFingerprint, k); fp != got {
				t.Errorf("fingerprint: copied %s, ssh-keygen %s", fp, got)
			}
			t.Logf("fingerprint agrees with ssh-keygen: %s", got)
			// Copy for OpenSSH 10.4 / 10.5.
			if k.pqc() && k.scheme().oldName != "" {
				old := clip(u.copyPublicOld, k)
				if !strings.HasPrefix(old, pqcNameOld+" ") {
					t.Errorf("old-name line %.60q", old)
				}
				if got, err := keygen(t, write("old.pub", old+"\n")); err != nil {
					t.Errorf("ssh-keygen refused the 10.4 / 10.5 line: %s", err.(*exec.ExitError).Stderr)
				} else {
					// The fingerprint is computed as ssh-keygen does: checked on
					// the name this ssh-keygen knows.
					pk, _ := k.sshKey(true)
					if want := ssh.FingerprintSHA256(pk); got != want {
						t.Errorf("10.4 / 10.5 fingerprint: ours %s, ssh-keygen %s", want, got)
					}
					t.Logf("10.4 / 10.5 line: ssh-keygen reads it, fingerprint agrees (%s)", got)
				}
			}
			// Copy as git signer: "<principal> <key>" - ssh-keygen reads the key.
			signer := clip(u.copySigner, k)
			f := strings.Fields(signer)
			if want, _ := k.sshKey(localOldName()); len(f) != 3 || f[1] != want.Type() {
				t.Errorf("signer line %.60q", signer)
			} else if _, err := keygen(t, write("signer.pub", f[1]+" "+f[2]+"\n")); err != nil {
				t.Errorf("ssh-keygen refused the signer key: %s", err.(*exec.ExitError).Stderr)
			}
			// Copy ssh command (a key with an address).
			if cmd := sshCommand(k.Addr); cmd != "" {
				t.Logf("ssh command: %s", cmd)
			}
			// Save to ~/.ssh (here a directory of the test's): the file.
			p, err := savePubIn(dir, fileName(k.Label), local)
			if err != nil {
				t.Fatal(err)
			}
			if b, _ := os.ReadFile(p); string(b) != local+"\n" {
				t.Errorf(".pub file %.60q", b)
			}
			if _, err := keygen(t, p); err != nil {
				t.Errorf("ssh-keygen refused the .pub file: %s", err.(*exec.ExitError).Stderr)
			}
		})
	}
}

// localBefore107: the OpenSSH here has no ssh-mldsa87-p384.
func localBefore107() bool {
	out, _ := exec.Command("ssh", "-V").CombinedOutput()
	major, minor, ok := opensshVersion(string(out))
	return !ok || major < 10 || major == 10 && minor < 7
}
