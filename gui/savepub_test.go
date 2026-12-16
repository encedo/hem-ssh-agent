package main

import (
	"bytes"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
)

// Save as .pub opens its dialog without taking the window down (it did:
// a resize before the dialog was shown).
func TestSavePubDialog(t *testing.T) {
	a := test.NewApp()
	u := &ui{app: a}
	u.build()
	u.win.Resize(fyne.NewSize(winW, winH))
	k := hemKey{KID: tKid, Label: "laptop PQ", PubKey: bytes.Repeat([]byte{7}, mldsa44PK), KID2: tKid2, PubKey2: bytes.Repeat([]byte{9}, 32)}
	u.savePub(k)
}
