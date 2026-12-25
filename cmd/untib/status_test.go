package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// screen returns the lines a terminal shows after printing s.
func screen(s string) []string {
	var lines []string
	for line := range strings.SplitSeq(s, "\n") {
		var cells []rune
		col := 0
		for _, r := range line {
			if r == '\r' {
				col = 0
				continue
			}
			if col == len(cells) {
				cells = append(cells, ' ')
			}
			cells[col] = r
			col++
		}
		lines = append(lines, strings.TrimRight(string(cells), " "))
	}
	return lines
}

func TestStatusLineTerminal(t *testing.T) {
	synctest.Test(t, testStatusLineTerminal)
}

func testStatusLineTerminal(t *testing.T) {
	var term bytes.Buffer
	width := 20
	a := &app{stdout: &term, stderr: &term, termWidth: func() int { return width }}
	status := a.startStatus()
	frames := spinnerFrames()
	update := func(text string) {
		time.Sleep(redrawInterval)
		status.update(time.Now(), text)
	}
	idle := func() {
		time.Sleep(idleInterval)
		synctest.Wait()
	}

	expect := func(want ...string) {
		t.Helper()
		status.mu.Lock()
		defer status.mu.Unlock()
		if got := screen(term.String()); strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("screen shows %q, want %q", got, want)
		}
	}
	update("a longer line")
	expect(frames[1] + " a longer line")
	idle()
	expect(frames[2] + " a longer line")
	update("short")
	expect(frames[3] + " short")
	fmt.Fprintln(a.stderr, "warning: x")
	expect("warning: x", frames[3]+" short")
	// The line returns only after a complete line of output.
	fmt.Fprint(a.stdout, "wrote ")
	expect("warning: x", "wrote")
	idle()
	expect("warning: x", "wrote")
	update("new")
	expect("warning: x", "wrote")
	fmt.Fprintln(a.stdout, "it")
	expect("warning: x", "wrote it", frames[5%len(frames)]+" new")
	update(strings.Repeat("x", 50))
	expect("warning: x", "wrote it", frames[6%len(frames)]+" "+strings.Repeat("x", width-5))
	term.WriteString("^C")
	status.stop()
	expect("warning: x", "wrote it", "")
	fmt.Fprintln(a.stderr, "done")
	expect("warning: x", "wrote it", "done", "")
}

func TestStatusLinePlain(t *testing.T) {
	var out bytes.Buffer
	a := &app{stdout: &out, stderr: &out}
	status := a.startStatus()
	start := time.Now()
	for i := range 50 {
		status.update(start.Add(time.Duration(i)*100*time.Millisecond), fmt.Sprint(i))
	}
	status.stop()
	if got := out.String(); got != "20\n40\n" {
		t.Errorf("got %q, want a line every 2 seconds", got)
	}
}

func TestStatusLineBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var term bytes.Buffer
		a := &app{stderr: &term, termWidth: func() int { return 80 }}
		status := a.startStatus()
		defer status.stop()
		for i := range 100 {
			status.update(time.Now(), fmt.Sprint(i))
		}
		expect := func(want string) {
			t.Helper()
			status.mu.Lock()
			defer status.mu.Unlock()
			if got := screen(term.String())[0]; got != want {
				t.Errorf("screen shows %q, want %q", got, want)
			}
		}
		frames := spinnerFrames()
		expect(frames[1] + " 0")
		time.Sleep(idleInterval)
		synctest.Wait()
		expect(frames[2] + " 99")
	})
}
