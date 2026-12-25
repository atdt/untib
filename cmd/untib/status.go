package main

import (
	"bytes"
	"io"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	plainInterval  = 2 * time.Second
	idleInterval   = 500 * time.Millisecond
	redrawInterval = 80 * time.Millisecond
)

// statusLine shows progress on stderr. On a terminal it redraws one line in
// place. The spinner turns every idleInterval and on updates, at most once per
// redrawInterval. Elsewhere it prints a line every plainInterval.
type statusLine struct {
	stderr io.Writer
	width  func() int // columns, or 0 if stderr is not a terminal
	done   chan struct{}

	mu      sync.Mutex
	text    string
	midLine bool // the last output did not end in a newline
	drawn   int  // columns in use by the line on screen
	frame   int
	last    time.Time
}

func spinnerFrames() []string {
	if runtime.GOOS == "windows" {
		// Common console fonts there have no braille.
		return []string{"|", "/", "-", `\`}
	}
	return []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
}

// spin turns the spinner until stop is called.
func (s *statusLine) spin() {
	tick := time.NewTicker(idleInterval)
	defer tick.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-tick.C:
			s.mu.Lock()
			s.frame++
			s.draw()
			s.mu.Unlock()
		}
	}
}

func (s *statusLine) update(now time.Time, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.width() == 0 {
		if s.last.IsZero() {
			s.last = now
		} else if now.Sub(s.last) >= plainInterval {
			s.last = now
			io.WriteString(s.stderr, text+"\n")
		}
		return
	}
	s.text = text
	if now.Sub(s.last) < redrawInterval {
		return // spin or a later update shows it
	}
	s.last = now
	s.frame++
	s.draw()
}

// draw replaces the line on screen. It overwrites with spaces because Windows
// consoles interpret escape sequences only if a program enables them.
func (s *statusLine) draw() {
	if s.text == "" || s.midLine {
		return
	}
	frames := spinnerFrames()
	line := []rune(frames[s.frame%len(frames)] + " " + s.text)
	// Leave room for ^C, and keep out of the last column, where some terminals
	// wrap.
	line = line[:min(len(line), max(0, s.width()-len("^C")-1))]
	io.WriteString(s.stderr, s.blank()+string(line))
	s.drawn = len(line)
}

func (s *statusLine) erase() {
	io.WriteString(s.stderr, s.blank())
	s.drawn = 0
}

// blank returns the output that clears the line on screen, along with the ^C
// that a terminal prints after it for Ctrl-C.
func (s *statusLine) blank() string {
	if s.drawn == 0 {
		return ""
	}
	return "\r" + strings.Repeat(" ", s.drawn+len("^C")) + "\r"
}

func (s *statusLine) stop() {
	close(s.done)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.erase()
	s.text = ""
}

// statusWriter keeps the status line below everything written to w.
type statusWriter struct {
	status *statusLine
	w      io.Writer
}

func (sw statusWriter) Write(p []byte) (int, error) {
	s := sw.status
	s.mu.Lock()
	defer s.mu.Unlock()
	s.erase()
	n, err := sw.w.Write(p)
	s.midLine = !bytes.HasSuffix(p, []byte("\n"))
	s.draw()
	return n, err
}
