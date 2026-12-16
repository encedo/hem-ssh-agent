package main

import "testing"

func TestMissingKids(t *testing.T) {
	in := map[byte]map[string]bool{
		':': {"aa": true},
		'/': {"pp": true, "qq": true},
		's': {"hh": true},
	}
	keys := []KeyInfo{
		{Kid: "AA"},             // classic, there
		{Kid: "bb"},             // classic, gone
		{Kid: "pp", Kid2: "hh"}, // pair, there
		{Kid: "qq", Kid2: "gg"}, // pair, its half gone
		{Kid: "rr", Kid2: "hh"}, // pair, its ML-DSA key gone
	}
	got := missingKids(keys, in)
	want := map[string]bool{"bb": true, "qq": true, "rr": true}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for k := range want {
		if !got[k] {
			t.Errorf("%s not missing", k)
		}
	}
	if servedSig(Status{URL: "u", Keys: keys[:1]}) == servedSig(Status{URL: "u", Keys: keys[:2]}) {
		t.Error("the signature ignores the keys")
	}
}
