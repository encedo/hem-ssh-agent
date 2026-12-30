package main

import (
	_ "embed"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

//go:embed tray-key.svg
var trayKeySVG []byte

//go:embed tray-locked.svg
var trayLockedSVG []byte

// A themed resource is what Fyne hands to macOS as a template image: the
// menu bar draws it white or black, as its other icons.
var (
	trayKey    = theme.NewThemedResource(fyne.NewStaticResource("tray-key.svg", trayKeySVG))
	trayLocked = theme.NewThemedResource(fyne.NewStaticResource("tray-locked.svg", trayLockedSVG))
)

// trayIcon: the key, struck through while locked.
func trayIcon(locked bool, _ fyne.Resource) fyne.Resource {
	if locked {
		return trayLocked
	}
	return trayKey
}
