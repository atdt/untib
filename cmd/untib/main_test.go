package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixturesDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "..", "testdata", "fixtures")
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("fixtures directory not found at %s: %v", dir, err)
	}
	return dir
}

func runCLI(stdin string, env map[string]string, args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	a := &app{
		stdin:  strings.NewReader(stdin),
		stdout: &out,
		stderr: &errBuf,
		isTTY:  func() bool { return false },
		getenv: func(k string) string { return env[k] },
	}
	code := a.run(context.Background(), args)
	return code, out.String(), errBuf.String()
}

func TestVersionAndUsage(t *testing.T) {
	code, out, _ := runCLI("", nil, "--version")
	if code != 0 || !strings.HasPrefix(out, "untib ") {
		t.Fatalf("version: code=%d out=%q", code, out)
	}
	code, out, _ = runCLI("", nil, "help")
	if code != 0 || !strings.Contains(out, "rebuild") {
		t.Fatalf("help: code=%d out=%q", code, out)
	}
	code, _, errOut := runCLI("", nil, "nope")
	if code != 2 || !strings.Contains(errOut, "unknown command") {
		t.Fatalf("unknown cmd: code=%d err=%q", code, errOut)
	}
}

func TestCLIInfoListExtractVerifyRebuild(t *testing.T) {
	fix := fixturesDir(t)

	// File-level info + interspersed flags on list & extract.
	encVol := filepath.Join(fix, "files-aes256-password-tibpass.tib")

	// Non-TTY info without password prints encryption hint.
	code, out, errOut := runCLI("", nil, "info", encVol)
	if code != 0 {
		t.Fatalf("info failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "encryption: aes256 (pass -password to list entries)") {
		t.Fatalf("unexpected info output:\n%s", out)
	}

	// Interactive TTY info: empty Enter skips cleanly, password unlocks.
	for _, tc := range []struct {
		name        string
		answer      string
		wantCode    int
		wantEntries bool
	}{
		{"skip", "", 0, false},
		{"unlock", "tibpass", 0, true},
		{"wrong", "nope", 1, false},
	} {
		t.Run("tty-info-"+tc.name, func(t *testing.T) {
			var outBuf, errBuf bytes.Buffer
			prompts := 0
			a := &app{
				stdin:  strings.NewReader(""),
				stdout: &outBuf,
				stderr: &errBuf,
				isTTY:  func() bool { return true },
				readPass: func(string) (string, error) {
					prompts++
					return tc.answer, nil
				},
				getenv: func(string) string { return "" },
			}
			gotCode := a.run(context.Background(), []string{"info", encVol})
			if gotCode != tc.wantCode {
				t.Fatalf("code=%d, want %d (err=%s)", gotCode, tc.wantCode, errBuf.String())
			}
			if prompts != 1 {
				t.Fatalf("prompts=%d, want 1", prompts)
			}
			if strings.Count(outBuf.String(), "format:") != 1 {
				t.Fatalf("format header printed more than once:\n%s", outBuf.String())
			}
			if strings.Contains(outBuf.String(), "entries:") != tc.wantEntries {
				t.Fatalf("entries presence mismatch in:\n%s", outBuf.String())
			}
		})
	}

	// Password sources: UNTIB_PASSWORD, -password-file, -password-file -, conflict error.
	code, out, errOut = runCLI("", map[string]string{"UNTIB_PASSWORD": "tibpass"}, "list", "-match", "hello", "-bytes", encVol)
	if code != 0 {
		t.Fatalf("list with UNTIB_PASSWORD failed: %s", errOut)
	}
	if !strings.Contains(out, "HELLO.TXT") {
		t.Fatalf("list missing HELLO.TXT:\n%s", out)
	}

	pwFile := filepath.Join(t.TempDir(), "pw.txt")
	if err := os.WriteFile(pwFile, []byte("tibpass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI("", nil, "list", "-password-file", pwFile, "-limit", "2", encVol)
	if code != 0 {
		t.Fatalf("list -password-file failed: %s", errOut)
	}
	if lines := strings.Split(strings.TrimSpace(out), "\n"); len(lines) != 2 {
		t.Fatalf("list -limit 2 returned %d lines:\n%s", len(lines), out)
	}

	code, out, errOut = runCLI("tibpass\r\n", nil, "list", "-password-file", "-", "-limit", "1", encVol)
	if code != 0 || strings.TrimSpace(out) == "" {
		t.Fatalf("list -password-file - failed: code=%d err=%s", code, errOut)
	}

	code, _, errOut = runCLI("", nil, "list", "-password", "a", "-password-file", pwFile, encVol)
	if code != 1 || !strings.Contains(errOut, "only one") {
		t.Fatalf("expected conflict error, got code=%d err=%s", code, errOut)
	}

	// Extract with -match, -limit, -v.
	dest := filepath.Join(t.TempDir(), "out")
	code, out, errOut = runCLI("", nil, "extract", "-password", "tibpass", "-match", "hello", "-limit", "1", "-v", encVol, dest)
	if code != 0 {
		t.Fatalf("extract failed: %s", errOut)
	}
	if !strings.Contains(out, "extracted files: 1, skipped: 0") {
		t.Fatalf("unexpected extract output:\n%s", out)
	}

	// Verify file-level archive.
	code, out, errOut = runCLI("", nil, "verify", "-password", "tibpass", encVol)
	if code != 0 || !strings.Contains(out, "archive: valid") {
		t.Fatalf("verify failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// Disk image: list is rejected, info -v shows partitions, rebuild writes image.
	diskVol := filepath.Join(fix, "windows-gpt-disk.tib")
	code, _, errOut = runCLI("", nil, "list", diskVol)
	if code != 1 || !strings.Contains(errOut, "disk image") {
		t.Fatalf("list on disk image: code=%d err=%s", code, errOut)
	}

	code, out, errOut = runCLI("", nil, "info", "-v", diskVol)
	if code != 0 || !strings.Contains(out, "partition 1:") || !strings.Contains(out, "header tags:") {
		t.Fatalf("disk info -v: code=%d out=%s err=%s", code, out, errOut)
	}

	imgOut := filepath.Join(t.TempDir(), "disk.img")
	code, out, errOut = runCLI("", nil, "rebuild", "-jobs", "2", diskVol, imgOut)
	if code != 0 || !strings.Contains(out, "wrote ") {
		t.Fatalf("rebuild failed: code=%d out=%s err=%s", code, out, errOut)
	}
	st, err := os.Stat(imgOut)
	if err != nil || st.Size() != 12<<20 {
		t.Fatalf("rebuilt image size = %v, err = %v", st, err)
	}
}
