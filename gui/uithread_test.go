package main

import (
	"sync"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
)

// Fyne's test driver runs fyne.Do on the goroutine that calls it, so a test
// whose window works in the background would touch it from two at once. Here
// one goroutine runs them all in turn, as the real driver does.
type uiApp struct {
	fyne.App
	d *uiDriver
}

func (a uiApp) Driver() fyne.Driver { return a.d }

type uiDriver struct {
	fyne.Driver
	mu    sync.Mutex
	queue []func()
	wake  chan struct{}
}

func (d *uiDriver) DoFromGoroutine(f func(), wait bool) {
	done := make(chan struct{})
	d.mu.Lock()
	d.queue = append(d.queue, func() { defer close(done); f() })
	d.mu.Unlock()
	select {
	case d.wake <- struct{}{}:
	default:
	}
	if wait {
		<-done
	}
}

func (d *uiDriver) run(end chan struct{}) {
	for {
		select {
		case <-end:
			return
		case <-d.wake:
		}
		for {
			d.mu.Lock()
			if len(d.queue) == 0 {
				d.mu.Unlock()
				break
			}
			f := d.queue[0]
			d.queue = d.queue[1:]
			d.mu.Unlock()
			f()
		}
	}
}

// newThreadedApp: a test app with a UI goroutine. The test touches the window
// in fyne.DoAndWait only, and never calls t.Fatal there.
func newThreadedApp(t *testing.T) fyne.App {
	a := test.NewApp()
	d := &uiDriver{Driver: a.Driver(), wake: make(chan struct{}, 1)}
	end := make(chan struct{})
	t.Cleanup(func() { close(end) })
	go d.run(end)
	app := uiApp{App: a, d: d}
	fyne.SetCurrentApp(app)
	return app
}
