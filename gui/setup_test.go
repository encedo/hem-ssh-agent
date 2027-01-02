package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
)

// The first setup, nothing said yet about how tokens are approved: a phone
// paired with the HEM approves it, without one the password does. What was
// chosen stays as it is (a fresh Mac asked for the password with a phone
// paired, 2027-01-02).
func TestSetupAsksThePairedPhone(t *testing.T) {
	paired := true
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if paired && strings.Contains(string(body), "RVhUQUlE") { // EXTAID
			if !strings.Contains(string(body), `"offset":0`) { // the next page
				_, _ = io.WriteString(w, `{"offset":1,"total":1,"listed":0,"list":[]}`)
				return
			}
			_, _ = io.WriteString(w, `{"offset":0,"total":1,"listed":1,"list":[{"kid":"168942ee608917dc85603058ef1557a6","type":"ECDH,CURVE25519","label":"a phone","descr":"RVhUQUlEn+MiiJOQ2f4FJLy5UGDyQXP1i4TVFGKava/5f9UyGj0="}]}`)
			return
		}
		w.WriteHeader(http.StatusNotFound) // no SSH keys
	}))
	defer s.Close()
	for _, c := range []struct {
		name          string
		paired, fixed bool
		state, chosen string
		auth          string
		phone, adopt  bool
	}{
		{"fresh, a phone", true, false, "unconfigured", "", "password", true, true},
		{"fresh, no phone", false, false, "unconfigured", "", "password", false, false},
		{"the configuration says password", true, true, "unconfigured", "", "password", false, false},
		{"Settings say password", true, false, "unconfigured", "password", "password", false, false},
		{"set up with the password", true, false, "locked", "", "password", false, false},
		{"Settings say phone", true, false, "unconfigured", "remote+password", "remote+password", true, false},
		{"Settings say phone, none paired", false, false, "unconfigured", "remote+password", "remote+password", false, false},
	} {
		paired = c.paired
		u := &ui{app: test.NewApp()}
		u.build()
		st := Status{State: c.state, Auth: c.auth, AuthFixed: c.fixed, Chosen: filepath.Join(t.TempDir(), "chosen.toml")}
		if c.chosen != "" {
			if err := writeChosenAuth(st.Chosen, c.chosen, 900); err != nil {
				t.Fatal(err)
			}
		}
		u.last, u.seen = st, true
		fyne.DoAndWait(func() { u.openKeysAs(s.URL, true, st) })
		listed := false
		for range 100 {
			fyne.DoAndWait(func() { listed = !u.busy })
			if listed {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		fyne.DoAndWait(func() {
			if !listed || u.ks == nil || u.ks.phone != c.phone || u.ks.adopt != c.adopt {
				t.Errorf("%s: listed %v, session %+v", c.name, listed, u.ks)
			}
		})
	}
}
