//go:build !darwin

package main

import "fyne.io/fyne/v2"

// trayIcon: the application's own icon, whatever the state.
func trayIcon(_ bool, app fyne.Resource) fyne.Resource { return app }
