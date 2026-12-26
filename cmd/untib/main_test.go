package main

import (
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/atdt/untib/internal/tib"
	"golang.org/x/term"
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

func TestRebuildDamagedStatus(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "windows-gpt-disk.tib"))
	if err != nil {
		t.Fatal(err)
	}
	// Partition 1's first chunk, after the 32-byte volume header.
	clear(data[32+1000 : 32+1100])
	dir := t.TempDir()
	vol, img := filepath.Join(dir, "damaged.tib"), filepath.Join(dir, "out.img")
	if err := os.WriteFile(vol, data, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("", nil, "rebuild", vol, img)
	if code != 3 || !strings.Contains(out, "wrote ") ||
		!strings.Contains(errOut, "warning: partition 1, bytes 0-262143: ") ||
		!strings.Contains(errOut, "untib: the image is incomplete; see the warnings above (problems: 1)") {
		t.Errorf("rebuild = %d, %q, %q", code, out, errOut)
	}
	if code, _, _ := runCLI("", nil, "verify", vol); code != 1 {
		t.Errorf("verify = %d, want 1", code)
	}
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
	for _, cmd := range []string{"list", "extract"} {
		code, out, errOut := runCLI("", nil, cmd, "-h")
		if code != 0 || errOut != "" || !strings.HasPrefix(out, "Usage: untib "+cmd+" ") || !strings.Contains(out, "  -snapshot int\n") ||
			strings.Contains(out, "root/") || !strings.Contains(out, "sda1/") {
			t.Errorf("%s -h: code=%d out=%q err=%q", cmd, code, out, errOut)
		}
		if code, helpOut, _ := runCLI("", nil, "help", cmd); code != 0 || helpOut != out {
			t.Errorf("help %s: code=%d out=%q", cmd, code, helpOut)
		}
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"list", "x.tib", "-snapshot", "two"}, "untib: invalid value \"two\" for flag -snapshot: parse error\nRun 'untib list -h' for usage.\n"},
		{[]string{"info", "-nope", "x.tib"}, "untib: flag provided but not defined: -nope\nRun 'untib info -h' for usage.\n"},
	} {
		if code, out, errOut := runCLI("", nil, tc.args...); code != 1 || out != "" || errOut != tc.want {
			t.Errorf("%q: code=%d out=%q err=%q", tc.args, code, out, errOut)
		}
	}

	path := filepath.Join(t.TempDir(), "old pc.tibx")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	want := `untib: "` + path + `" is a file, not a command; try: untib info "` + path + "\"\n"
	if code, out, errOut := runCLI("", nil, path); code != 2 || out != "" || errOut != want {
		t.Errorf("file as command: code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestResolveVersion(t *testing.T) {
	cases := []struct {
		name     string
		injected string
		info     *debug.BuildInfo
		want     string
	}{
		{
			name:     "injected",
			injected: "0.2.0",
			want:     "0.2.0",
		},
		{
			name:     "injected with v prefix",
			injected: "v0.2.0",
			want:     "0.2.0",
		},
		{
			name: "module version from go install",
			info: &debug.BuildInfo{Main: debug.Module{Version: "v0.3.1"}},
			want: "0.3.1",
		},
		{
			name: "devel with vcs revision",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "(devel)"},
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "1234567890abcdef"},
				},
			},
			want: "dev+1234567",
		},
		{
			name: "devel dirty",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "(devel)"},
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "1234567890abcdef"},
					{Key: "vcs.modified", Value: "true"},
				},
			},
			want: "dev+1234567-dirty",
		},
		{
			name: "fallback",
			want: "dev",
		},
	}
	for _, tc := range cases {
		if got := resolveVersion(tc.injected, tc.info); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestCLIInfoListExtractVerifyRebuild(t *testing.T) {
	fix := fixturesDir(t)

	// File-level info, password sources, list, extract, verify, and disk rebuild.
	encVol := filepath.Join(fix, "files-aes256-password-tibpass.tib")

	// Non-TTY info without password prints encryption hint.
	code, out, errOut := runCLI("", nil, "info", encVol)
	if code != 0 {
		t.Fatalf("info failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "encryption: aes256 (pass -password <password> or -password-file <path> to list entries)") {
		t.Fatalf("unexpected info output:\n%s", out)
	}

	// Interactive TTY info: empty Enter skips cleanly, password unlocks without duplicating snapshots,
	// and an explicit -password skips prompting and suppresses hints.
	for _, tc := range []struct {
		name          string
		extraArgs     []string
		answer        string
		readErr       error
		wantCode      int
		wantPrompts   int
		wantSnapshots int
		wantEntries   bool
		wantErr       string
	}{
		{"skip", nil, "", nil, 0, 1, 1, false, ""},
		{"eof", nil, "", io.EOF, 1, 1, 0, false, "untib: EOF\n"},
		{"cancel", nil, "", context.Canceled, 1, 1, 0, false, "untib: interrupted\n"},
		{"unlock", nil, "tibpass", nil, 0, 1, 1, true, ""},
		{"wrong", nil, "nope", nil, 1, 1, 0, false, "untib: wrong password\n"},
		{"explicit-password", []string{"-password", "tibpass"}, "", nil, 0, 0, 1, true, ""},
	} {
		t.Run("tty-info-"+tc.name, func(t *testing.T) {
			var outBuf, errBuf bytes.Buffer
			prompts := 0
			a := &app{
				stdin:  strings.NewReader(""),
				stdout: &outBuf,
				stderr: &errBuf,
				isTTY:  func() bool { return true },
				readPass: func(context.Context, string) (string, error) {
					prompts++
					return tc.answer, tc.readErr
				},
				getenv: func(string) string { return "" },
			}
			args := append([]string{"info"}, tc.extraArgs...)
			args = append(args, encVol)
			gotCode := a.run(context.Background(), args)
			if gotCode != tc.wantCode {
				t.Fatalf("code=%d, want %d (err=%s)", gotCode, tc.wantCode, errBuf.String())
			}
			if prompts != tc.wantPrompts {
				t.Fatalf("prompts=%d, want %d", prompts, tc.wantPrompts)
			}
			if strings.Count(outBuf.String(), "format:") != 1 {
				t.Fatalf("format header printed more than once:\n%s", outBuf.String())
			}
			if got := strings.Count(outBuf.String(), "snapshot 1:"); got != tc.wantSnapshots {
				t.Fatalf("snapshot 1 printed %d times, want %d:\n%s", got, tc.wantSnapshots, outBuf.String())
			}
			if strings.Contains(outBuf.String(), "entries:") != tc.wantEntries {
				t.Fatalf("entries presence mismatch in:\n%s", outBuf.String())
			}
			if strings.Contains(outBuf.String(), "pass -password") {
				t.Fatalf("unexpected password hint in TTY info output:\n%s", outBuf.String())
			}
			if errBuf.String() != tc.wantErr {
				t.Fatalf("stderr = %q, want %q", errBuf.String(), tc.wantErr)
			}
		})
	}

	// Password sources: UNTIB_PASSWORD, -password-file, -password-file -, conflict error.
	code, out, errOut = runCLI("", map[string]string{"UNTIB_PASSWORD": "tibpass"}, "list", "-bytes", encVol, "hello.txt")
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

	// Extract with pattern, -limit, -v.
	dest := filepath.Join(t.TempDir(), "out")
	code, out, errOut = runCLI("", nil, "extract", "-password", "tibpass", "-limit", "1", "-v", "-d", dest, encVol, "hello.txt")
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

	// Disk image: list needs a partition, info -v shows partitions, rebuild writes image.
	diskVol := filepath.Join(fix, "windows-gpt-disk.tib")
	code, _, errOut = runCLI("", nil, "list", diskVol)
	if code != 1 || !strings.Contains(errOut, "pass -partition:\n  partition 1: ") {
		t.Fatalf("list on disk image: code=%d err=%s", code, errOut)
	}
	code, out, errOut = runCLI("", nil, "list", "-partition", "1", diskVol, "hello.txt")
	if code != 0 || !strings.HasSuffix(out, " HELLO.TXT\n") || strings.Count(out, "\n") != 1 {
		t.Fatalf("list -partition 1: code=%d out=%s err=%s", code, out, errOut)
	}
	partDest := t.TempDir()
	code, out, errOut = runCLI("", nil, "extract", "-partition", "1", "-d", partDest, diskVol)
	if code != 0 || !strings.Contains(out, "skipped: 0 (in ") || !strings.Contains(errOut, "2 alternate data streams") {
		t.Fatalf("extract -partition 1: code=%d out=%s err=%s", code, out, errOut)
	}

	code, out, errOut = runCLI("", nil, "info", "-v", diskVol)
	if code != 0 || !strings.Contains(out, "partition 1:") || !strings.Contains(out, "header tags:") {
		t.Fatalf("disk info -v: code=%d out=%s err=%s", code, out, errOut)
	}

	imgOut := filepath.Join(t.TempDir(), "disk.img")
	code, out, errOut = runCLI("", nil, "rebuild", "-jobs", "2", diskVol, imgOut)
	if code != 0 || !strings.Contains(out, "wrote ") || !strings.Contains(out, "logical)") {
		t.Fatalf("rebuild failed: code=%d out=%s err=%s", code, out, errOut)
	}
	st, err := os.Stat(imgOut)
	if err != nil || st.Size() != 12<<20 {
		t.Fatalf("rebuilt image size = %v, err = %v", st, err)
	}
}

type failReader struct {
	called bool
}

func (r *failReader) Read([]byte) (int, error) {
	r.called = true
	return 0, errors.New("stdin should not be read")
}

func TestInterspersedFlagsAndValidation(t *testing.T) {
	fix := fixturesDir(t)
	vol := filepath.Join(fix, "files.tib")

	// Flags after positional arguments.
	code, out, errOut := runCLI("", nil, "list", vol, "hello.txt", "-bytes")
	if code != 0 || !strings.Contains(out, "HELLO.TXT") {
		t.Fatalf("interspersed list: code=%d out=%q err=%q", code, out, errOut)
	}

	dest := filepath.Join(t.TempDir(), "out")
	code, out, errOut = runCLI("", nil, "extract", vol, "hello.txt", "-d", dest, "-limit", "1", "-v")
	if code != 0 || !strings.Contains(out, "extracted files: 1, skipped: 0") {
		t.Fatalf("interspersed extract: code=%d out=%q err=%q", code, out, errOut)
	}

	// "--" terminates flag parsing even when the next argument starts with "-".
	code, _, errOut = runCLI("", nil, "info", "--", "-no-such-file.tib")
	if code != 1 || strings.Contains(errOut, "flag provided") {
		t.Fatalf("double-dash terminator failed: code=%d err=%q", code, errOut)
	}

	// "-jobs 0" is rejected.
	code, _, errOut = runCLI("", nil, "verify", vol, "-jobs", "0")
	if code != 1 || !strings.Contains(errOut, "-jobs must be >= 1") {
		t.Fatalf("-jobs 0: code=%d err=%q", code, errOut)
	}

	// "-password-file -" must not read stdin when the archive cannot be opened.
	fr := &failReader{}
	var outBuf, errBuf bytes.Buffer
	a := &app{
		stdin:  fr,
		stdout: &outBuf,
		stderr: &errBuf,
		isTTY:  func() bool { return false },
		getenv: func(string) string { return "" },
	}
	code = a.run(context.Background(), []string{"list", "-password-file", "-", filepath.Join(t.TempDir(), "missing.tib")})
	if code != 1 || fr.called {
		t.Fatalf("expected open failure without reading stdin: code=%d called=%v err=%q", code, fr.called, errBuf.String())
	}
}

func TestInfoTrailer4468Archive(t *testing.T) {
	vol := filepath.Join(fixturesDir(t), "files-4468-v3-aes128-password-tibpass.tib")

	code, out, errOut := runCLI("", nil, "info", vol)
	if code != 0 {
		t.Fatalf("info (no pw) failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "encryption: aes128 (pass -password <password> or -password-file <path> to list entries)") {
		t.Fatalf("expected trailer-archive encryption hint, got:\n%s", out)
	}
	if strings.Contains(out, "catalog volume") {
		t.Fatalf("trailer 0x44686eb4 archive was misformatted as sequential archive:\n%s", out)
	}

	code, out, errOut = runCLI("", nil, "info", "-password", "tibpass", vol)
	if code != 0 {
		t.Fatalf("info (with pw) failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "entries: ") {
		t.Fatalf("expected decrypted entries count, got:\n%s", out)
	}
}

func TestPartitionFlag(t *testing.T) {
	for _, tc := range []struct {
		in      string
		wantNum int
		wantDrv string
		wantErr bool
	}{
		{"1", 1, "", false},
		{"12", 12, "", false},
		{"C:", 0, "C:", false},
		{"c:", 0, "C:", false},
		{"D", 0, "D:", false},
		{"d", 0, "D:", false},
		{"0", 0, "", true},
		{"-1", 0, "", true},
		{"C:/", 0, "", true},
		{"CD:", 0, "", true},
		{"", 0, "", true},
	} {
		var f partitionFlag
		err := f.Set(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("Set(%q) err = %v, wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if err == nil && (!f.set || f.num != tc.wantNum || f.drive != tc.wantDrv) {
			t.Errorf("Set(%q) = %+v, want num=%d drive=%q", tc.in, f, tc.wantNum, tc.wantDrv)
		}
	}

	dup := []tib.DiskDescriptor{
		{Kind: "partition", Partition: 1, Drive: "C:", FSType: "NTFS"},
		{Kind: "partition", Partition: 2, Drive: "D:", FSType: "FAT32"},
		{Kind: "partition", Partition: 3, Drive: "C:", FSType: "NTFS"},
	}
	if got, err := (partitionFlag{drive: "D:", set: true}).resolveFrom(dup, true); err != nil || got != 2 {
		t.Errorf("resolve D: = (%d, %v), want (2, nil)", got, err)
	}
	if _, err := (partitionFlag{drive: "C:", set: true}).resolveFrom(dup, true); err == nil ||
		!strings.Contains(err.Error(), "multiple partitions have drive letter C:") ||
		!strings.Contains(err.Error(), "partition 1:") ||
		!strings.Contains(err.Error(), "partition 3:") {
		t.Errorf("resolve duplicate C: = %v", err)
	}
	if _, err := (partitionFlag{num: 9, set: true}).resolveFrom(dup, true); err == nil ||
		!strings.Contains(err.Error(), "no partition 9; available partitions:") ||
		!strings.Contains(err.Error(), "partition 1:") {
		t.Errorf("resolve missing 9 = %v", err)
	}
}

func TestNumFlagParsing(t *testing.T) {
	for _, tc := range []struct {
		input   string
		want    int64
		wantErr bool
	}{
		{"0", 0, false},
		{"0100", 100, false}, // leading zero is decimal, not octal
		{"0x10", 16, false},
		{"0X2a", 42, false},
		{"0o10", 0, true},
		{"0b10", 0, true},
		{"1_000", 0, true},
		{"0x-1", 0, true},
		{"0x+1", 0, true},
	} {
		var f numFlag
		err := f.Set(tc.input)
		if tc.wantErr {
			if err == nil {
				t.Errorf("numFlag.Set(%q) = %d, want error", tc.input, f.val)
			}
			continue
		}
		if err != nil || !f.set || f.val != tc.want {
			t.Errorf("numFlag.Set(%q) = (%d, %v, %v), want (%d, true, nil)", tc.input, f.val, f.set, err, tc.want)
		}
	}
}

func TestCLIServe(t *testing.T) {
	fix := fixturesDir(t)

	// File-level archive is rejected with a hint.
	code, _, errOut := runCLI("", nil, "serve", filepath.Join(fix, "files.tib"))
	if code != 1 || !strings.Contains(errOut, "not a disk image; use untib list or untib extract") {
		t.Fatalf("serve on file-level archive: code=%d err=%q", code, errOut)
	}

	// Serve a real GPT disk image on an ephemeral loopback port and read LBA 1
	// (primary GPT header) over NBD.
	pr, pw := io.Pipe()
	var outBuf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	a := &app{
		stdin:  strings.NewReader(""),
		stdout: &outBuf,
		stderr: pw,
		isTTY:  func() bool { return false },
		getenv: func(string) string { return "" },
	}
	done := make(chan int, 1)
	go func() {
		defer pw.Close()
		done <- a.run(ctx, []string{"serve", "-listen", "127.0.0.1:0", filepath.Join(fix, "windows-gpt-disk.tib")})
	}()

	// Parse bound address from the startup status line.
	br := bufio.NewReader(pr)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("reading serve status line: %v", err)
	}
	go io.Copy(io.Discard, pr)
	_, addr, ok := strings.Cut(strings.TrimSpace(line), " on ")
	if !ok {
		t.Fatalf("unexpected serve status line: %q", line)
	}

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()

	// Fixed-newstyle handshake + OPT_GO + READ of primary GPT header at LBA 1.
	var greet [18]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte{0, 0, 0, 3}); err != nil { // FIXED_NEWSTYLE | NO_ZEROES
		t.Fatal(err)
	}
	var optGo [22]byte
	binary.BigEndian.PutUint64(optGo[0:8], 0x49484156454f5054) // IHAVEOPT
	binary.BigEndian.PutUint32(optGo[8:12], 7)                 // NBD_OPT_GO
	binary.BigEndian.PutUint32(optGo[12:16], 6)                // nameLen=0, reqCount=0
	if _, err := conn.Write(optGo[:]); err != nil {
		t.Fatal(err)
	}
	// Read INFO_EXPORT reply (20+12 bytes) + ACK reply (20 bytes).
	var goReplies [52]byte
	if _, err := io.ReadFull(conn, goReplies[:]); err != nil {
		t.Fatal(err)
	}
	if gotSize := binary.BigEndian.Uint64(goReplies[22:30]); gotSize != 12<<20 {
		t.Fatalf("NBD export size = %d, want %d", gotSize, 12<<20)
	}

	var req [28]byte
	binary.BigEndian.PutUint32(req[0:4], 0x25609513) // NBD_REQUEST_MAGIC
	binary.BigEndian.PutUint16(req[6:8], 0)          // NBD_CMD_READ
	binary.BigEndian.PutUint64(req[8:16], 1)         // cookie
	binary.BigEndian.PutUint64(req[16:24], 512)      // LBA 1
	binary.BigEndian.PutUint32(req[24:28], 8)        // "EFI PART"
	if _, err := conn.Write(req[:]); err != nil {
		t.Fatal(err)
	}
	var reply [24]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		t.Fatal(err)
	}
	if string(reply[16:24]) != "EFI PART" {
		t.Fatalf("LBA 1 signature = %q, want EFI PART", reply[16:24])
	}

	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("serve exit code = %d, want 0", code)
	}
}

func TestCLIRebuildErrors(t *testing.T) {
	fix := fixturesDir(t)
	dir := t.TempDir()

	// Missing parent directory must fail without creating it.
	missingDir := filepath.Join(dir, "missing", "sub")
	code, out, errOut := runCLI("", nil, "rebuild", filepath.Join(fix, "whole-disk.tib"), filepath.Join(missingDir, "out.img"))
	if code != 1 || out != "" || errOut == "" {
		t.Fatalf("missing parent dir: code=%d out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing parent directory was created, err=%v", err)
	}

	// Existing output file must fail with non-zero exit and leave file untouched.
	existing := filepath.Join(dir, "existing.img")
	if err := os.WriteFile(existing, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI("", nil, "rebuild", filepath.Join(fix, "whole-disk.tib"), existing)
	if code != 1 || out != "" || !strings.Contains(errOut, "refusing to overwrite") {
		t.Fatalf("existing output: code=%d out=%q err=%q", code, out, errOut)
	}
	got, err := os.ReadFile(existing)
	if err != nil || string(got) != "keep" {
		t.Fatalf("existing output modified: got=%q err=%v", got, err)
	}

	// Wrong password must fail with non-zero exit and create no output file.
	encOut := filepath.Join(dir, "enc.img")
	code, out, errOut = runCLI("", nil, "rebuild", "-password", "wrong", filepath.Join(fix, "whole-disk-aes256-password-tibpass.tib"), encOut)
	if code != 1 || out != "" || !strings.Contains(errOut, "wrong password") {
		t.Fatalf("wrong password: code=%d out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Stat(encOut); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s not to exist, err=%v", encOut, err)
	}

	// Out-of-range partition must fail with available partitions and create no output file.
	partOut := filepath.Join(dir, "part9.img")
	code, out, errOut = runCLI("", nil, "rebuild", "-partition", "9", filepath.Join(fix, "whole-disk.tib"), partOut)
	if code != 1 || out != "" || !strings.Contains(errOut, "no partition 9; available partitions:") || !strings.Contains(errOut, "partition 1:") {
		t.Fatalf("bad partition: code=%d out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Stat(partOut); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s not to exist, err=%v", partOut, err)
	}

	// Raw map error must also propagate cleanly.
	rawOut := filepath.Join(dir, "raw.img")
	code, out, errOut = runCLI("", nil, "rebuild", "-map-offset", "0", "-map-end", "4", "-size", "512", filepath.Join(fix, "whole-disk.tib"), rawOut)
	if code != 1 || out != "" || errOut == "" {
		t.Fatalf("bad raw map: code=%d out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Stat(rawOut); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s not to exist, err=%v", rawOut, err)
	}
}

func TestCLIFormatLabels(t *testing.T) {
	fix := fixturesDir(t)

	code, out, errOut := runCLI("", nil, "info", filepath.Join(fix, "whole-disk.tib"))
	if code != 0 {
		t.Fatalf("info whole-disk: code=%d err=%s", code, errOut)
	}
	if !strings.HasPrefix(out, "format: disk image\n") {
		t.Fatalf("expected plain disk image format, got:\n%s", out)
	}

	code, out, errOut = runCLI("", nil, "info", "-v", filepath.Join(fix, "whole-disk.tib"))
	if code != 0 {
		t.Fatalf("info -v whole-disk: code=%d err=%s", code, errOut)
	}
	if !strings.HasPrefix(out, "format: disk image, magic 0x44686EB4\n") {
		t.Fatalf("expected magic in verbose info, got:\n%s", out)
	}

	code, out, errOut = runCLI("", nil, "info", filepath.Join(fix, "files.tib"))
	if code != 0 {
		t.Fatalf("info files: code=%d err=%s", code, errOut)
	}
	if !strings.HasPrefix(out, "format: file-level\n") {
		t.Fatalf("expected plain file-level format, got:\n%s", out)
	}
}

func TestCLIInfoSectorBySector(t *testing.T) {
	fix := fixturesDir(t)
	for _, tc := range []struct {
		file string
		want int
	}{
		{"windows-whole-disk-sector-by-sector.tib", 2},
		{"tibx-gpt-disk-sector-by-sector.tibx", 2},
		{"whole-disk.tib", 0},
		{"tibx-two-disks.tibx", 0},
	} {
		code, out, errOut := runCLI("", nil, "info", filepath.Join(fix, tc.file))
		if code != 0 {
			t.Fatalf("info %s: code=%d err=%s", tc.file, code, errOut)
		}
		if got := strings.Count(out, ", sector-by-sector)\n"); got != tc.want {
			t.Errorf("info %s: %d partitions marked sector-by-sector, want %d:\n%s", tc.file, got, tc.want, out)
		}
	}
}

func TestCLIExtractNamedStreamsSummary(t *testing.T) {
	vol := filepath.Join(fixturesDir(t), "files-v5-aes256-password-tibpass.tib")

	// Default mode summarizes skipped alternate data streams without per-stream warnings.
	dest1 := filepath.Join(t.TempDir(), "out1")
	code, _, errOut := runCLI("", nil, "extract", "-password", "tibpass", "-d", dest1, vol)
	if code != 0 {
		t.Fatalf("extract: code=%d err=%s", code, errOut)
	}
	if !strings.Contains(errOut, "2 alternate data streams not extracted (pass -v to list)") {
		t.Fatalf("expected ADS summary, got stderr:\n%s", errOut)
	}
	if strings.Contains(errOut, "warning: named stream") {
		t.Fatalf("did not expect per-stream warnings without -v:\n%s", errOut)
	}

	// Verbose mode lists each named stream and summarizes without the -v hint.
	dest2 := filepath.Join(t.TempDir(), "out2")
	code, _, errOut = runCLI("", nil, "extract", "-v", "-password", "tibpass", "-d", dest2, vol)
	if code != 0 {
		t.Fatalf("extract -v: code=%d err=%s", code, errOut)
	}
	if strings.Count(errOut, "warning: named stream") != 2 {
		t.Fatalf("expected 2 per-stream warnings with -v, got stderr:\n%s", errOut)
	}
	if !strings.Contains(errOut, "2 alternate data streams not extracted\n") {
		t.Fatalf("expected ADS summary without -v hint, got stderr:\n%s", errOut)
	}
}

func TestFormatProgress(t *testing.T) {
	cases := []struct {
		name       string
		done       int
		total      int
		doneBytes  int64
		totalBytes int64
		elapsed    time.Duration
		want       string
	}{
		{
			name:       "mid-run",
			done:       120,
			total:      400,
			doneBytes:  300 << 20,
			totalBytes: 1000 << 20,
			elapsed:    10 * time.Second,
			want:       "chunk 120/400 (30%, 30 MiB/s, ETA 23s)",
		},
		{
			name:       "large archive no overflow",
			done:       5000,
			total:      20000,
			doneBytes:  100 << 30,
			totalBytes: 400 << 30,
			elapsed:    10 * time.Minute,
			want:       "chunk 5000/20000 (25%, 171 MiB/s, ETA 30m0s)",
		},
		{
			name:       "sub-second eta",
			done:       999,
			total:      1000,
			doneBytes:  999 << 20,
			totalBytes: 1000 << 20,
			elapsed:    10 * time.Second,
			want:       "chunk 999/1000 (100%, 100 MiB/s, ETA <1s)",
		},
		{
			name:       "complete",
			done:       400,
			total:      400,
			doneBytes:  400 << 20,
			totalBytes: 400 << 20,
			elapsed:    4 * time.Second,
			want:       "chunk 400/400 (100%, 100 MiB/s)",
		},
		{
			name:       "zero bytes done",
			done:       0,
			total:      400,
			doneBytes:  0,
			totalBytes: 400 << 20,
			elapsed:    2 * time.Second,
			want:       "chunk 0/400 (0%, 0 MiB/s)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatProgress(tc.done, tc.total, tc.doneBytes, tc.totalBytes, tc.elapsed); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFormatRebuildSummary(t *testing.T) {
	if got, want := formatRebuildSummary(tib.RebuildSummary{
		Output:  "disk.img",
		Size:    500 << 30,
		Written: 10 << 30,
	}), "wrote disk.img (10.0 GiB written, 500.0 GiB logical)"; got != want {
		t.Errorf("sparse: got %q, want %q", got, want)
	}
	if got, want := formatRebuildSummary(tib.RebuildSummary{
		Output:  "disk.img",
		Size:    16 << 20,
		Written: 16 << 20,
	}), "wrote disk.img (16.0 MiB)"; got != want {
		t.Errorf("full: got %q, want %q", got, want)
	}
}

func TestCLIContainerInfoAndExtract(t *testing.T) {
	fix := fixturesDir(t)

	// 1. Encrypted container info without password reports "container" and
	// suggests passing -password to list entries (not partitions).
	encPath := filepath.Join(fix, "mac-files-aes256-password-tibpass.tib")
	code, out, errOut := runCLI("", nil, "info", encPath)
	if code != 0 {
		t.Fatalf("info(enc) failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "format: container") || !strings.Contains(out, "encryption: aes256 (pass -password <password> or -password-file <path> to list entries)") {
		t.Fatalf("unexpected encrypted container info:\n%s", out)
	}
	if strings.Contains(out, "partitions") {
		t.Fatalf("encrypted file container info should not mention partitions:\n%s", out)
	}

	// Archive-wide encryption on an unlocked multi-snapshot container must appear
	// above snapshot 1 rather than indented under the last snapshot.
	encIncPath := filepath.Join(fix, "mac-files-aes256-incremental-password-tibpass.tib")
	code, out, errOut = runCLI("", nil, "info", "-password", "tibpass", encIncPath)
	if code != 0 {
		t.Fatalf("info(enc-inc) failed (%d): %s", code, errOut)
	}
	encPos := strings.Index(out, "\nencryption: aes256\n")
	snap1Pos := strings.Index(out, "\nsnapshot 1:")
	if encPos < 0 || snap1Pos < 0 || encPos > snap1Pos {
		t.Fatalf("archive encryption must appear before snapshot 1:\n%s", out)
	}

	// 2. Disk-backed container info renders disk/partition descriptors without
	// claiming reconstructible -map-offset chunk maps.
	diskPath := filepath.Join(fix, "mac-disk.tib")
	code, out, errOut = runCLI("", nil, "info", "-v", diskPath)
	if code != 0 {
		t.Fatalf("info(disk) failed (%d): %s", code, errOut)
	}
	for _, want := range []string{"format: container", "snapshot 1: full", "entries:", "disk: 1.0 GiB", "QEMU HARDDISK", "partition 1:", "Source"} {
		if !strings.Contains(out, want) {
			t.Fatalf("disk container info missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "-map-offset") {
		t.Fatalf("disk container info should not print -map-offset:\n%s", out)
	}

	// 3. Extract reports skipped extended attributes on stderr.
	filesPath := filepath.Join(fix, "mac-files.tib")
	dest := filepath.Join(t.TempDir(), "out")
	code, out, errOut = runCLI("", nil, "extract", "-v", "-d", dest, filesPath)
	if code != 0 {
		t.Fatalf("extract failed (%d): %s", code, errOut)
	}
	if !strings.Contains(errOut, "extended attribute") {
		t.Fatalf("expected skipped extended attribute warning on stderr, got:\n%s", errOut)
	}
	if !strings.Contains(out, "extracted files: 12") {
		t.Fatalf("unexpected extract stdout:\n%s", out)
	}
}

func TestCLIListLimitStopsBeforeNextEntry(t *testing.T) {
	packPath := func(name string, kind byte, depth uint32) []byte {
		var payload []byte
		payload = binary.LittleEndian.AppendUint32(payload, uint32(len(name)))
		for i := range len(name) {
			payload = binary.LittleEndian.AppendUint16(payload, uint16(name[i]))
		}
		payload = append(payload, kind)
		payload = binary.LittleEndian.AppendUint32(payload, depth)

		var comp bytes.Buffer
		fw, err := flate.NewWriter(&comp, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := fw.Close(); err != nil {
			t.Fatal(err)
		}
		out := append([]byte{0x66}, comp.Bytes()...)
		return binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(payload))
	}

	var vol []byte
	vol = binary.LittleEndian.AppendUint32(vol, 0x44686EB4)
	vol = binary.LittleEndian.AppendUint32(vol, 0x12345678)
	vol = binary.LittleEndian.AppendUint32(vol, 1)
	vol = append(vol, packPath(`C:\`, 1, 0)...)
	// Second record jumps depth from 0 to 5; listing 1 entry must stop before reading it.
	vol = append(vol, packPath("bad.txt", 0, 5)...)

	path := filepath.Join(t.TempDir(), "sequential.tib")
	if err := os.WriteFile(path, vol, 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runCLI("", nil, "list", "-snapshot", "1", "-limit", "1", path)
	if code != 0 {
		t.Fatalf("list -snapshot 1 -limit 1 failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "C:") {
		t.Fatalf("unexpected list stdout:\n%s", out)
	}
	if code, _, _ := runCLI("", nil, "list", "-snapshot", "1", "-limit", "2", path); code == 0 {
		t.Fatalf("expected list -snapshot 1 -limit 2 to fail on bad second entry")
	}
}

func TestCLITibxCommands(t *testing.T) {
	fix := fixturesDir(t)

	// Info without password on encrypted .tibx shows cipher name, snapshots, and hint.
	encDisk := filepath.Join(fix, "tibx-gpt-disk-aes256-gcm-password-tibpass.tibx")
	code, out, errOut := runCLI("", nil, "info", encDisk)
	if code != 0 {
		t.Fatalf("info locked failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "encryption: aes256-gcm (pass -password <password> or -password-file <path> to list partitions)") || !strings.Contains(out, "snapshot 1: full") {
		t.Fatalf("unexpected locked info:\n%s", out)
	}

	// Info with password unlocks and shows numbered disks and partitions.
	code, out, errOut = runCLI("", nil, "info", "-password", "tibpass", encDisk)
	if code != 0 {
		t.Fatalf("info unlocked failed (%d): %s", code, errOut)
	}
	if !strings.Contains(out, "disk 1:") || !strings.Contains(out, "partition 1:") {
		t.Fatalf("unexpected unlocked info:\n%s", out)
	}

	// Verify prints chunk count for disk .tibx.
	code, out, errOut = runCLI("", nil, "verify", "-password", "tibpass", encDisk)
	if code != 0 || !strings.Contains(out, "archive: valid") || !strings.Contains(out, "chunks: 47") {
		t.Fatalf("verify disk .tibx: code=%d out=%q err=%q", code, out, errOut)
	}

	// Multi-disk rebuild requires -disk or -partition, rejects combining both, succeeds with -disk 2.
	twoDisks := filepath.Join(fix, "tibx-two-disks.tibx")
	code, _, errOut = runCLI("", nil, "rebuild", twoDisks, filepath.Join(t.TempDir(), "a.img"))
	if code == 0 || !strings.Contains(errOut, "pass -disk 1..2 (or -partition):\n  disk 1: 16.0 MiB") || strings.Contains(errOut, " bytes") {
		t.Fatalf("expected formatted multi-disk error, got code=%d err=%q", code, errOut)
	}
	code, _, errOut = runCLI("", nil, "serve", twoDisks)
	if code == 0 || !strings.Contains(errOut, "pass -disk 1..2 (or -partition):\n  disk 1: 16.0 MiB") {
		t.Fatalf("expected formatted multi-disk serve error, got code=%d err=%q", code, errOut)
	}
	code, _, errOut = runCLI("", nil, "rebuild", "-disk", "1", "-partition", "1", twoDisks, filepath.Join(t.TempDir(), "b.img"))
	if code == 0 || !strings.Contains(errOut, "cannot combine") {
		t.Fatalf("expected combine error, got code=%d err=%q", code, errOut)
	}
	outImg := filepath.Join(t.TempDir(), "disk2.img")
	code, out, errOut = runCLI("", nil, "rebuild", "-disk", "2", twoDisks, outImg)
	if code != 0 || !strings.Contains(out, "wrote ") {
		t.Fatalf("rebuild -disk 2 failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// Extracting multiple partitions into the same -d folder puts each in its own subfolder.
	multiDest := t.TempDir()
	code, out, errOut = runCLI("", nil, "extract", "-partition", "C:", twoDisks, "-d", multiDest)
	if code != 0 || !strings.Contains(out, "(in "+filepath.Join(multiDest, "C")+")") {
		t.Fatalf("extract partition C:: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runCLI("", nil, "extract", "-partition", "d", twoDisks, "-d", multiDest)
	if code != 0 || !strings.Contains(out, "skipped: 0 (in "+filepath.Join(multiDest, "D")+")") {
		t.Fatalf("extract partition d: code=%d out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(multiDest, "C", "BIG", "LINES.TXT")); err != nil {
		t.Fatalf("partition 1 file missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(multiDest, "D", "BIG", "LINES.TXT")); err != nil {
		t.Fatalf("partition 2 file missing: %v", err)
	}
	if code, out, errOut := runCLI("", nil, "list", "-partition", "c:", twoDisks, "HELLO.TXT"); code != 0 || !strings.Contains(out, "HELLO.TXT") {
		t.Fatalf("list -partition c:: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut := runCLI("", nil, "rebuild", "-partition", "D:", twoDisks, filepath.Join(t.TempDir(), "d.img")); code != 0 || !strings.Contains(out, "wrote ") {
		t.Fatalf("rebuild -partition D:: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, _, errOut := runCLI("", nil, "list", "-partition", "Z:", twoDisks); code != 1 ||
		!strings.Contains(errOut, "no partition Z:; available partitions:") ||
		!strings.Contains(errOut, "partition 1:") {
		t.Fatalf("list -partition Z:: code=%d err=%q", code, errOut)
	}

	// Unsupported partitions are marked in the partition chooser and print a concrete rebuild command.
	code, _, errOut = runCLI("", nil, "list", twoDisks)
	if code != 1 || !strings.Contains(errOut, "partition 4: 4.0 MiB (1.8 MiB used, ext4, ti14ext4) [use rebuild or serve]") ||
		strings.Contains(errOut, "TI80NTFS) [use rebuild") {
		t.Fatalf("list partition chooser: code=%d err=%q", code, errOut)
	}
	code, _, errOut = runCLI("", nil, "extract", "-snapshot", "1", "-partition", "4", twoDisks, "-d", t.TempDir())
	wantCmd := "untib rebuild -snapshot 1 -partition 4 " + twoDisks + " partition-4.img"
	if code != 1 || !strings.Contains(errOut, wantCmd) {
		t.Fatalf("extract unsupported partition: code=%d err=%q, want %q", code, errOut, wantCmd)
	}

	// Missing final split volume lists uncommitted sibling volume, names the missing file, and exits 1.
	splitDir := t.TempDir()
	const splitStem = "tibx-gpt-disk-aes256-uncompressed-split-2mb-password-tibpass"
	for _, suffix := range []string{"", "-0001"} {
		data, err := os.ReadFile(filepath.Join(fix, splitStem+suffix+".tibx"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(splitDir, "laptop"+suffix+".tibx"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, out, errOut = runCLI("", nil, "info", filepath.Join(splitDir, "laptop.tibx"))
	if code != 1 || !strings.Contains(out, "volumes: 2\n") || !strings.Contains(out, "laptop-0001.tibx (uncommitted)") ||
		!strings.Contains(errOut, "laptop-0002.tibx") {
		t.Fatalf("info missing final split: code=%d out=%q err=%q", code, out, errOut)
	}

	// -map-offset/-map-end rejected cleanly on .tibx.
	code, _, errOut = runCLI("", nil, "info", "-map-offset", "0", "-map-end", "16", twoDisks)
	if code == 0 || !strings.Contains(errOut, ".tibx") {
		t.Fatalf("expected -map-offset error on .tibx, got code=%d err=%q", code, errOut)
	}

	// File-level list and extract on .tibx.
	linuxFiles := filepath.Join(fix, "tibx-linux-files.tibx")
	code, out, errOut = runCLI("", nil, "list", "-snapshot", "1", linuxFiles, `back\slash.txt`)
	if code != 0 || !strings.Contains(out, `sda1/tree/back\slash.txt`) {
		t.Fatalf("list .tibx failed: code=%d out=%q err=%q", code, out, errOut)
	}
	dest := t.TempDir()
	code, out, errOut = runCLI("", nil, "extract", "-snapshot", "1", linuxFiles, "hello.txt", "-d", dest)
	if code != 0 || !strings.Contains(out, "extracted files: 1") {
		t.Fatalf("extract .tibx failed: code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestCLIPaths(t *testing.T) {
	fix := fixturesDir(t)
	disk := []string{"-partition", "1", filepath.Join(fix, "windows-gpt-disk.tib")}
	files := []string{filepath.Join(fix, "files.tib")}
	seq := []string{filepath.Join(fix, "files-4468-ntfs.tib")}
	tibx := []string{"-snapshot", "1", filepath.Join(fix, "tibx-linux-files.tibx")}
	for _, tc := range []struct {
		archive []string
		paths   []string
		want    []string // files and folders below the destination
		missing string
	}{
		{disk, []string{"BIG/LINES.TXT"}, []string{"C", "C/BIG", "C/BIG/LINES.TXT"}, ""},
		{disk, []string{"DEEP/A/B/", "HELLO.TXT"}, []string{"C", "C/DEEP", "C/DEEP/A", "C/DEEP/A/B", "C/DEEP/A/B/C", "C/DEEP/A/B/C/BOTTOM.TXT", "C/HELLO.TXT"}, ""},
		{disk, []string{"BIG/LINES"}, nil, "BIG/LINES"},
		{disk, []string{"HELLO.TXT", "out/"}, []string{"C", "C/HELLO.TXT"}, "out/"},
		{files, []string{"C:/BIG/TEXT.TXT"}, []string{"C", "C/BIG", "C/BIG/TEXT.TXT"}, ""},
		{files, []string{"C:/big"}, []string{"C", "C/BIG", "C/BIG/LINES.TXT", "C/BIG/TEXT.TXT"}, ""},
		{seq, []string{"C:/BIG"}, []string{"C", "C/BIG", "C/BIG/LINES.TXT"}, ""},
		{seq, []string{"C:/DEEP/A/B/C/BOTTOM.TXT", "C:/nope"}, []string{"C", "C/DEEP", "C/DEEP/A", "C/DEEP/A/B", "C/DEEP/A/B/C", "C/DEEP/A/B/C/BOTTOM.TXT"}, "C:/nope"},
		{tibx, []string{`sda1/tree/back\slash.txt`}, nil, ""},
	} {
		wantCode := 0
		if tc.missing != "" {
			wantCode = 1
		}
		dest := t.TempDir()
		args := append(append([]string{"extract", "-d", dest}, tc.archive...), tc.paths...)
		code, out, errOut := runCLI("", nil, args...)
		wantMissing := `untib: no paths match "` + tc.missing + `"`
		if code != wantCode || tc.missing != "" && !strings.Contains(errOut, wantMissing) {
			t.Errorf("%q: code=%d out=%s err=%s", args, code, out, errOut)
		}
		if tc.want != nil || tc.missing != "" {
			var got []string
			filepath.WalkDir(dest, func(p string, _ os.DirEntry, _ error) error {
				if rel, _ := filepath.Rel(dest, p); rel != "." {
					got = append(got, filepath.ToSlash(rel))
				}
				return nil
			})
			if !slices.Equal(got, tc.want) {
				t.Errorf("%q extracted %q, want %q", args, got, tc.want)
			}
		} else if !strings.Contains(out, "extracted files: 1,") {
			t.Errorf("%q: %s", args, out)
		}
		args = append(append([]string{"list"}, tc.archive...), tc.paths...)
		code, out, errOut = runCLI("", nil, args...)
		if code != wantCode || tc.missing != "" && !strings.Contains(errOut, wantMissing) {
			t.Errorf("%q: code=%d out=%s err=%s", args, code, out, errOut)
		}
	}

	// Patterns skipped because -limit stopped early are not reported as unmatched.
	for _, args := range [][]string{
		{"list", files[0], "C:/HELLO.TXT", "D:/BIG", "-limit", "1"},
		{"extract", "-d", t.TempDir(), files[0], "C:/HELLO.TXT", "D:/BIG", "-limit", "1"},
	} {
		if code, _, errOut := runCLI("", nil, args...); code != 0 {
			t.Errorf("%q: code=%d err=%s", args, code, errOut)
		}
	}
}

func TestCLIListPatterns(t *testing.T) {
	fix := fixturesDir(t)
	mbr := filepath.Join(fix, "tibx-mbr-disk-incremental.tibx")
	txt := []string{
		"BIG/LINES.TXT", "BIG/TEXT.TXT", "DEEP/A/B/C/BOTTOM.TXT", "EMPTY.TXT", "HELLO.TXT",
		"SIZES/R4095.TXT", "SIZES/R4097.TXT", "names/Long Name With Spaces.txt", "names/עברית.txt",
	}
	for _, tc := range []struct {
		patterns []string
		want     []string
		missing  string
	}{
		{[]string{"*.txt", "hello.txt"}, txt, ""},
		{[]string{"/*.txt"}, []string{"EMPTY.TXT", "HELLO.TXT"}, ""},
		{[]string{"deep/**/*.txt"}, []string{"DEEP/A/B/C/BOTTOM.TXT"}, ""},
		{[]string{"big/**/*.txt"}, []string{"BIG/LINES.TXT", "BIG/TEXT.TXT"}, ""},
		{[]string{"*.txt", "nosuch"}, txt, "nosuch"},
	} {
		args := append([]string{"list", "-partition", "1", mbr}, tc.patterns...)
		code, out, errOut := runCLI("", nil, args...)
		wantCode := 0
		if tc.missing != "" {
			wantCode = 1
		}
		if code != wantCode || tc.missing != "" && !strings.Contains(errOut, `untib: no paths match "`+tc.missing+`"`) {
			t.Errorf("%q: code=%d err=%s", args, code, errOut)
		}
		lines := strings.FieldsFunc(out, func(r rune) bool { return r == '\n' })
		if !slices.EqualFunc(lines, tc.want, func(line, path string) bool {
			return strings.HasSuffix(line, " "+path)
		}) {
			t.Errorf("%q: got %q, want %q", args, lines, tc.want)
		}
	}

	for pat, hint := range map[string]string{
		"C:/DEEP": `Paths in a disk image have no drive letter; try "/DEEP".`,
		`deep\a`:  `Use / as the path separator; try "deep/a".`,
	} {
		code, _, errOut := runCLI("", nil, "list", "-partition", "1", mbr, pat)
		want := `untib: no paths match "` + pat + "\"\n  " + hint + "\n"
		if code != 1 || !strings.Contains(errOut, want) {
			t.Errorf("%q: code=%d err=%q", pat, code, errOut)
		}
	}

	macFiles := filepath.Join(fix, "tibx-macos-files.tibx")
	if code, out, errOut := runCLI("", nil, "list", "-snapshot", "1", macFiles, "café.txt"); code != 0 || !strings.Contains(out, "cafe\u0301.txt") {
		t.Errorf("mac NFC match: code=%d out=%q err=%q", code, out, errOut)
	}

	// Listing output must flush before unmatched-pattern errors on stderr.
	var combined bytes.Buffer
	sharedApp := &app{
		stdin:  strings.NewReader(""),
		stdout: &combined,
		stderr: &combined,
		isTTY:  func() bool { return false },
		getenv: func(string) string { return "" },
	}
	if code := sharedApp.run(context.Background(), []string{"list", "-partition", "1", mbr, "/*.txt", "nosuch"}); code != 1 {
		t.Fatalf("combined list: code=%d out=%q", code, combined.String())
	}
	all := combined.String()
	helloPos := strings.Index(all, "HELLO.TXT")
	noMatchPos := strings.Index(all, `untib: no paths match "nosuch"`)
	if helloPos < 0 || noMatchPos < 0 || noMatchPos < helloPos {
		t.Errorf("unmatched message appeared before listing:\n%s", all)
	}
}

func TestCLIListDepthAndRoot(t *testing.T) {
	fix := fixturesDir(t)
	mbr := filepath.Join(fix, "tibx-mbr-disk-incremental.tibx")
	listPaths := func(t *testing.T, args ...string) []string {
		t.Helper()
		code, out, errOut := runCLI("", nil, append([]string{"list"}, args...)...)
		if code != 0 {
			t.Fatalf("list %q: code=%d err=%s", args, code, errOut)
		}
		var paths []string
		for line := range strings.Lines(out) {
			line = strings.TrimSuffix(line, "\n")
			kind, _, ok := strings.Cut(line, " ")
			col := max(4, len(kind)) + 1 + 10 + 1 + 20 + 1
			if !ok || len(line) <= col {
				t.Fatalf("unexpected list line %q", line)
			}
			paths = append(paths, line[col:])
		}
		return paths
	}

	top := []string{"BIG", "DEEP", "EMPTY.TXT", "HELLO.TXT", "SIZES", "names"}
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"-partition", "1", "-depth", "1", mbr}, top},
		{[]string{"-partition", "1", "-depth", "1", mbr, "/"}, top},
		{[]string{"-partition", "1", "-depth", "1", mbr, "/*"}, top},
		{[]string{"-partition", "1", "-depth", "1", mbr, "*.txt"}, []string{"EMPTY.TXT", "HELLO.TXT"}},
		{[]string{"-partition", "1", "-depth", "2", mbr, "*.txt"}, []string{
			"BIG/LINES.TXT", "BIG/TEXT.TXT", "EMPTY.TXT", "HELLO.TXT",
			"SIZES/R4095.TXT", "SIZES/R4097.TXT", "names/Long Name With Spaces.txt", "names/עברית.txt",
		}},
		{[]string{"-partition", "1", "-depth", "1", mbr, "/DEEP"}, []string{"DEEP", "DEEP/A"}},
		{[]string{"-partition", "1", "-depth", "1", mbr, "/DEEP/*"}, []string{"DEEP/A"}},
		{[]string{"-partition", "1", "-depth", "1", mbr, "/DEEP/A"}, []string{"DEEP/A", "DEEP/A/B"}},
		{[]string{"-partition", "1", "-depth", "2", mbr, "/DEEP"}, []string{"DEEP", "DEEP/A", "DEEP/A/B"}},
		{[]string{"-partition", "1", "-depth", "1", mbr, "DEEP"}, []string{"DEEP"}},
		{[]string{"-partition", "1", "-depth", "1", mbr, "/BIG", "/DEEP"}, []string{"BIG", "BIG/LINES.TXT", "BIG/TEXT.TXT", "DEEP", "DEEP/A"}},
		{[]string{"-depth", "1", filepath.Join(fix, "files.tib")}, []string{"C:", "D:"}},
		{[]string{"-depth", "1", filepath.Join(fix, "files.tib"), "/C:/DEEP"}, []string{"C:/DEEP", "C:/DEEP/A"}},
		{[]string{"-depth", "1", filepath.Join(fix, "files-4468-ntfs.tib")}, []string{"C:"}},
		{[]string{"-depth", "1", filepath.Join(fix, "mac-files.tib")}, []string{"Users"}},
		{[]string{"-depth", "1", filepath.Join(fix, "mac-files.tib"), "/Users"}, []string{"Users", "Users/test"}},
		{[]string{"-depth", "1", filepath.Join(fix, "tibx-windows-files.tibx")}, []string{"S:"}},
		{[]string{"-depth", "1", filepath.Join(fix, "tibx-windows-files.tibx"), "/"}, []string{"S:"}},
		{[]string{"-depth", "1", filepath.Join(fix, "tibx-windows-files.tibx"), "/S:"}, []string{"S:", "S:/tree"}},
		{[]string{"-depth", "1", filepath.Join(fix, "tibx-linux-files.tibx")}, []string{"sda1"}},
		{[]string{"-depth", "1", filepath.Join(fix, "tibx-linux-files.tibx"), "/sda1"}, []string{"sda1", "sda1/tree"}},
		{[]string{"-depth", "1", filepath.Join(fix, "tibx-macos-files.tibx")}, []string{"Users"}},
		{[]string{"-depth", "1", filepath.Join(fix, "tibx-macos-files.tibx"), "/"}, []string{"Users"}},
		{[]string{"-depth", "1", filepath.Join(fix, "tibx-macos-files.tibx"), "/Users"}, []string{"Users", "Users/test"}},
		{[]string{"-depth", "1", filepath.Join(fix, "tibx-macos-files.tibx"), "/Users/test"}, []string{"Users/test", "Users/test/tibxsrc"}},
		{[]string{"-depth", "1", filepath.Join(fix, "tibx-macos-files.tibx"), "/Users/test/tibxsrc/acl"}, []string{"Users/test/tibxsrc/acl", "Users/test/tibxsrc/acl/mac-acl.txt"}},
	} {
		if got := listPaths(t, tc.args...); !slices.Equal(got, tc.want) {
			t.Errorf("list %q = %q, want %q", tc.args, got, tc.want)
		}
	}

	// "/" without -depth matches every entry (same as omitting patterns), and works with extract.
	if got, all := listPaths(t, "-partition", "1", mbr, "/"), listPaths(t, "-partition", "1", mbr); !slices.Equal(got, all) {
		t.Errorf("list /: got %d items, want %d", len(got), len(all))
	}
	if code, out, errOut := runCLI("", nil, "extract", "-partition", "1", mbr, "/", "-d", t.TempDir()); code != 0 || !strings.Contains(out, "extracted files: 9") {
		t.Errorf("extract /: code=%d out=%q err=%q", code, out, errOut)
	}
	// Implicit macOS ancestor directories are distinguished from nonexistent paths, and extract drops root/.
	macTibx := filepath.Join(fix, "tibx-macos-files.tibx")
	if code, _, errOut := runCLI("", nil, "list", "-depth", "1", macTibx, "/Users/nosuch"); code != 1 || !strings.Contains(errOut, `untib: no paths match "/Users/nosuch"`) {
		t.Errorf("mac list /Users/nosuch: code=%d err=%q", code, errOut)
	}
	macDest := t.TempDir()
	if code, out, errOut := runCLI("", nil, "extract", macTibx, "/Users/test/tibxsrc/acl", "-d", macDest); code != 0 || !strings.Contains(out, "extracted files: 1") {
		t.Errorf("mac extract /Users/test/tibxsrc/acl: code=%d out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(macDest, "Users", "test", "tibxsrc", "acl", "mac-acl.txt")); err != nil {
		t.Errorf("mac extracted file missing: %v", err)
	}
}

func TestCLIDestination(t *testing.T) {
	mbr := filepath.Join(fixturesDir(t), "tibx-mbr-disk-incremental.tibx")
	noFolder := filepath.Join(t.TempDir(), "should-not-exist")
	if code, _, errOut := runCLI("", nil, "extract", "-partition", "1", mbr, "nosuch", "-d", noFolder); code != 1 || !strings.Contains(errOut, `untib: no paths match "nosuch"`) {
		t.Errorf("extract nosuch: code=%d err=%s", code, errOut)
	}
	if _, err := os.Stat(noFolder); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("extract nosuch created destination folder: %v", err)
	}

	// Missing -d, empty -d, non-dir -d, and empty patterns fail before opening the archive.
	nonexistent := filepath.Join(t.TempDir(), "does-not-exist.tibx")
	if code, _, errOut := runCLI("", nil, "extract", nonexistent, "*.txt"); code != 1 ||
		errOut != "untib: choose where to put the files with -d, for example: -d recovered\n" {
		t.Errorf("missing -d: code=%d err=%q", code, errOut)
	}
	if code, _, errOut := runCLI("", nil, "extract", nonexistent, "-d", ""); code != 1 || !strings.Contains(errOut, "-d cannot be empty") {
		t.Errorf("empty -d: code=%d err=%q", code, errOut)
	}
	fileDest := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(fileDest, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI("", nil, "extract", nonexistent, "-d", fileDest); code != 1 || !strings.Contains(errOut, "not a directory") {
		t.Errorf("file -d: code=%d err=%q", code, errOut)
	}
	if code, _, errOut := runCLI("", nil, "extract", nonexistent, "-d", fileDest+string(os.PathSeparator)+"sub"); code != 1 || strings.Contains(errOut, "does-not-exist") {
		t.Errorf("file/sub -d should fail before opening archive: code=%d err=%q", code, errOut)
	}
	if code, _, errOut := runCLI("", nil, "list", nonexistent, ""); code != 1 || !strings.Contains(errOut, "empty pattern") {
		t.Errorf("empty pattern: code=%d err=%q", code, errOut)
	}
	if code, _, errOut := runCLI("", nil, "list", nonexistent, "-depth", "0"); code != 1 || !strings.Contains(errOut, "-depth must be >= 1") {
		t.Errorf("zero depth: code=%d err=%q", code, errOut)
	}

	if code, _, errOut := runCLI("", nil, "extract", "-partition", "1", mbr, "-d", noFolder, "--", "-notes.txt"); code != 1 ||
		!strings.Contains(errOut, `untib: no paths match "-notes.txt"`) {
		t.Errorf("-- -notes.txt: code=%d err=%q", code, errOut)
	}
}

func TestCLIExistingFiles(t *testing.T) {
	archive := filepath.Join(fixturesDir(t), "tibx-windows-files.tibx")
	dest := t.TempDir()
	if code, _, errOut := runCLI("", nil, "extract", archive, "-d", dest); code != 0 {
		t.Fatalf("first extract: code=%d err=%s", code, errOut)
	}
	for _, tc := range []struct {
		args     []string
		wantCode int
		want     string
		wantNot  string
	}{
		{nil, 0, "23 files already exist and were kept (pass -v to list)\n", "differ"},
		{[]string{"-snapshot", "1"}, 1, "error: 9 of these files differ in size or date from the backup and were not replaced; ", "evolving.txt"},
		{[]string{"-snapshot", "1", "-v"}, 1, "skip S:/tree/evolving.txt: already exists (different size or date)\n", "pass -v"},
	} {
		code, _, errOut := runCLI("", nil, append([]string{"extract", archive, "-d", dest}, tc.args...)...)
		if code != tc.wantCode || !strings.Contains(errOut, tc.want) || strings.Contains(errOut, tc.wantNot) {
			t.Errorf("%q: code=%d (want %d) err=%s", tc.args, code, tc.wantCode, errOut)
		}
	}
}

func TestCLIDefaultSnapshot(t *testing.T) {
	fix := fixturesDir(t)
	const (
		latest2 = "reading snapshot 2 (latest)\n"
		latest3 = "reading snapshot 3 (latest)\n"
	)
	for _, tc := range []struct {
		archive string
		args    []string
		want    string
	}{
		{"tibx-windows-files.tibx", []string{"list"}, latest3},
		{"tibx-windows-files.tibx", []string{"extract", "-d", t.TempDir()}, latest3},
		{"tibx-windows-files.tibx", []string{"list", "-snapshot", "3"}, ""},
		{"tibx-windows-files.tibx", []string{"verify"}, ""},
		{"tibx-mbr-disk-incremental.tibx", []string{"rebuild", filepath.Join(t.TempDir(), "tibx.img")}, latest3},
		{"mac-files-chain-3slices.tib", []string{"list"}, latest3},
		{"files-incremental.tib", []string{"list"}, latest2},
		{"files-incremental.tib", []string{"extract", "-d", t.TempDir()}, latest2},
		{"files-4468-incremental.tib", []string{"list"}, latest2},
		{"whole-disk-incremental.tib", []string{"rebuild", filepath.Join(t.TempDir(), "tib.img")}, latest2},
		{"files.tib", []string{"list"}, ""},
	} {
		// The archive precedes the other operands, such as rebuild's image path.
		args := append([]string{tc.args[0], filepath.Join(fix, tc.archive)}, tc.args[1:]...)
		code, _, errOut := runCLI("", nil, args...)
		var got string
		for line := range strings.Lines(errOut) {
			if strings.HasPrefix(line, "reading snapshot ") {
				got += line
			}
		}
		if code != 0 || got != tc.want {
			t.Errorf("%s %q: code=%d, snapshot message %q, want %q\n%s", tc.archive, tc.args, code, got, tc.want, errOut)
		}
	}

	// serve on a multi-snapshot archive prints the default snapshot line once.
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"default", []string{"serve", "-listen", "127.0.0.1:0", filepath.Join(fix, "whole-disk-incremental.tib")}, latest2},
		{"explicit", []string{"serve", "-listen", "127.0.0.1:0", "-snapshot", "2", filepath.Join(fix, "whole-disk-incremental.tib")}, ""},
	} {
		t.Run("serve-"+tc.name, func(t *testing.T) {
			pr, pw := io.Pipe()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a := &app{
				stdin:  strings.NewReader(""),
				stdout: io.Discard,
				stderr: pw,
				isTTY:  func() bool { return false },
				getenv: func(string) string { return "" },
			}
			done := make(chan int, 1)
			go func() {
				defer pw.Close()
				done <- a.run(ctx, tc.args)
			}()
			var got string
			br := bufio.NewReader(pr)
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					t.Fatalf("reading serve stderr: %v", err)
				}
				if strings.HasPrefix(line, "reading snapshot ") {
					got += line
				}
				if strings.HasPrefix(line, "serving ") {
					cancel()
					break
				}
			}
			rest, _ := io.ReadAll(br)
			for line := range strings.Lines(string(rest)) {
				if strings.HasPrefix(line, "reading snapshot ") {
					got += line
				}
			}
			if code := <-done; code != 0 {
				t.Fatalf("serve exit code = %d, want 0", code)
			}
			if got != tc.want {
				t.Errorf("serve snapshot message = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCLIIncompatibleOpsRejectBeforePassword(t *testing.T) {
	fix := fixturesDir(t)
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"list-partition-on-enc-files", []string{"list", "-partition", "1", filepath.Join(fix, "files-aes256-password-tibpass.tib")}, "file-level backup"},
		{"list-drive-on-enc-files", []string{"list", "-partition", "C:", filepath.Join(fix, "files-aes256-password-tibpass.tib")}, "file-level backup"},
		{"extract-partition-on-enc-mac", []string{"extract", "-d", t.TempDir(), "-partition", "1", filepath.Join(fix, "mac-files-aes256-password-tibpass.tib")}, "file-level backup"},
		{"rebuild-on-enc-files", []string{"rebuild", filepath.Join(fix, "files-aes256-password-tibpass.tib"), filepath.Join(t.TempDir(), "out.img")}, "not a disk image; use untib list or untib extract"},
		{"rebuild-on-enc-mac", []string{"rebuild", filepath.Join(fix, "mac-files-aes256-password-tibpass.tib"), filepath.Join(t.TempDir(), "out.img")}, "not a disk image; use untib list or untib extract"},
		{"serve-on-enc-tibx-files", []string{"serve", filepath.Join(fix, "tibx-windows-files-aes256-password-tibpass.tibx")}, "not a disk image; use untib list or untib extract"},
		{"rebuild-disk-on-enc-tib", []string{"rebuild", "-disk", "1", filepath.Join(fix, "whole-disk-aes256-password-tibpass.tib"), filepath.Join(t.TempDir(), "out.img")}, ".tibx"},
		{"serve-disk-on-enc-tib", []string{"serve", "-disk", "1", filepath.Join(fix, "whole-disk-aes256-password-tibpass.tib")}, ".tibx"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, errOut := runCLI("", nil, tc.args...)
			if code != 1 || !strings.Contains(errOut, tc.want) {
				t.Fatalf("code=%d err=%q, want substring %q", code, errOut, tc.want)
			}
		})
	}
}

// TestCLIDamagedImage checks the summary and exit status after a partial
// recovery.
func TestCLIDamagedImage(t *testing.T) {
	fixture := filepath.Join(fixturesDir(t), "fat16-partition-no-compression.tib")
	healthy := t.TempDir()
	if code, _, errOut := runCLI("", nil, "extract", "-d", healthy, fixture, "LINES.TXT"); code != 0 {
		t.Fatal(errOut)
	}
	lines, err := os.ReadFile(filepath.Join(healthy, "E", "BIG", "LINES.TXT"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	// The archive stores this uncompressed, in a chunk that also holds folders.
	raw[bytes.LastIndex(raw, lines[len(lines)-512:])] ^= 1
	path := filepath.Join(t.TempDir(), "damaged.tib")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Anchoring to a healthy file avoids reading the damaged folder.
	if code, out, errOut := runCLI("", nil, "extract", "-d", t.TempDir(), path, "/BIG/TEXT.TXT"); code != 0 {
		t.Errorf("healthy file: code=%d out=%s err=%s", code, out, errOut)
	}
	// Listing with -depth 1 skips reading the damaged DEEP subfolder.
	if code, out, errOut := runCLI("", nil, "list", "-depth", "1", path, "/"); code != 0 || !strings.Contains(out, " DEEP\n") || strings.Contains(out, "DEEP/A") {
		t.Errorf("damaged list -depth 1: code=%d out=%s err=%s", code, out, errOut)
	}
	// Unmatched pattern when a folder could not be read adds the qualification.
	if code, _, errOut := runCLI("", nil, "list", path, "nosuch"); code != 1 ||
		!strings.Contains(errOut, `untib: no paths match "nosuch" (some folders could not be read)`) {
		t.Errorf("damaged list nosuch: code=%d err=%s", code, errOut)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"list", path}, " BIG/TEXT.TXT\n"},
		{[]string{"extract", "-d", t.TempDir(), path}, ", skipped: 0, failed: "},
	} {
		code, out, errOut := runCLI("", nil, tc.args...)
		if code != 1 || !strings.Contains(out, tc.want) || !strings.Contains(errOut, "error: DEEP: ") ||
			!strings.Contains(errOut, "could not be processed completely") {
			t.Errorf("%s: code=%d out=%s err=%s", tc.args[0], code, out, errOut)
		}
	}

	// Verify on the damaged disk image reports the damaged chunk and suggests recovery.
	code, out, errOut := runCLI("", nil, "verify", path)
	if code != 1 || !strings.Contains(out, "archive: 1 problem found\n") ||
		!strings.Contains(out, "(1 damaged)") ||
		!strings.Contains(errOut, "error: snapshot 1") ||
		!strings.Contains(errOut, "untib rebuild") {
		t.Errorf("verify damaged disk: code=%d out=%q err=%q", code, out, errOut)
	}

	// Verify on a damaged file-level .tibx reports affected snapshots, file path, and suggests extract.
	tibxOrig, err := os.ReadFile(filepath.Join(fixturesDir(t), "tibx-windows-files.tibx"))
	if err != nil {
		t.Fatal(err)
	}
	// Flip a byte in a data segment page (page 20 is in the file data region).
	tibxBad := bytes.Clone(tibxOrig)
	var badPath string
	for page := 10; page < len(tibxBad)/4096-4; page++ {
		if tibxBad[page*4096+1] == 0xff {
			tibxBad[page*4096+100] ^= 0xa5
			badPath = filepath.Join(t.TempDir(), "docs-bad.tibx")
			if err := os.WriteFile(badPath, tibxBad, 0o600); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	code, out, errOut = runCLI("", nil, "verify", badPath)
	if code != 1 || !strings.Contains(out, "problem") || !strings.Contains(out, "affected file") ||
		!strings.Contains(out, "(1 damaged)") ||
		!strings.Contains(errOut, "error: snapshot") ||
		!strings.Contains(errOut, "untib extract") {
		t.Errorf("verify damaged tibx: code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestCLIInfoDamagedSnapshot(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(fixturesDir(t), "tibx-mbr-disk-incremental.tibx"))
	if err != nil {
		t.Fatal(err)
	}
	// Page 60 holds disk metadata that only snapshot 1 uses.
	copy(raw[60*4096+100:], bytes.Repeat([]byte{0xa5}, 300))
	path := filepath.Join(t.TempDir(), "damaged.tibx")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("", nil, "info", path)
	if code != 1 || errOut != "untib: 1 snapshot could not be read\n" {
		t.Errorf("code=%d err=%q", code, errOut)
	}
	_, snaps, _ := strings.Cut(out, "snapshot 1: ")
	first, rest, ok := strings.Cut(snaps, "snapshot 2: ")
	if !ok || !strings.Contains(first, "\n  error: disk1: ") || strings.Contains(first, "partition") {
		t.Errorf("snapshot 1 should show only an error:\n%s", out)
	}
	if strings.Contains(rest, "error:") || strings.Count(rest, "\n  partition ") != 4 {
		t.Errorf("snapshots 2 and 3 should each show 2 partitions:\n%s", out)
	}
}

func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"C:/tax\u00e9s \u05e9\U0001f600.txt": "C:/tax\u00e9s \u05e9\U0001f600.txt",
		`C:\new`:                             `C:\new`,
		"tab\there":                          "tab\there",
		"a\x1b[2Jb\nc\rd":                    `a\x1b[2Jb\nc\rd`,
		"\u009b31m\x7f":                      `\u009b31m\x7f`,
		"\x9b31m":                            `\x9b31m`,
	} {
		if got := printable(in); got != want {
			t.Errorf("printable(%q) = %q, want %q", in, got, want)
		}
	}
	if got, want := printableLines("a\x1b\nb"), "a\\x1b\n  b"; got != want {
		t.Errorf("printableLines = %q, want %q", got, want)
	}
}

func TestErrorsArePrintable(t *testing.T) {
	code, _, stderr := runCLI("", nil, "info", "absent\x1b[2J\nfake")
	if code != 1 || strings.Contains(stderr, "\x1b") || strings.Contains(stderr, "\nfake") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}

type funcWriter func([]byte) (int, error)

func (f funcWriter) Write(p []byte) (int, error) { return f(p) }

type blockingReader struct {
	started chan struct{}
	release chan struct{}
}

func (r *blockingReader) Read([]byte) (int, error) {
	close(r.started)
	<-r.release
	return 0, io.EOF
}

func TestReadPassword(t *testing.T) {
	saved := &term.State{}
	getOK := func() (*term.State, error) { return saved, nil }
	restoreOK := func(*term.State) error { return nil }

	t.Run("normal", func(t *testing.T) {
		var stderr bytes.Buffer
		restored := false
		pw, err := readPassword(context.Background(), "Password: ", &stderr, getOK,
			func(*term.State) error { restored = true; return nil },
			func() ([]byte, error) { return []byte("secret"), nil },
		)
		if err != nil || pw != "secret" || restored || stderr.String() != "Password: \n" {
			t.Fatalf("got (%q, %v) restored=%v stderr=%q", pw, err, restored, stderr.String())
		}
	})

	t.Run("already-canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var stderr bytes.Buffer
		readCalled := false
		_, err := readPassword(ctx, "Password: ", &stderr, getOK, restoreOK,
			func() ([]byte, error) { readCalled = true; return nil, nil },
		)
		if !errors.Is(err, context.Canceled) || readCalled || stderr.Len() != 0 {
			t.Fatalf("err=%v readCalled=%v stderr=%q", err, readCalled, stderr.String())
		}
	})

	t.Run("get-state-error", func(t *testing.T) {
		wantErr := errors.New("termios failed")
		var stderr bytes.Buffer
		readCalled := false
		_, err := readPassword(context.Background(), "Password: ", &stderr,
			func() (*term.State, error) { return nil, wantErr },
			restoreOK,
			func() ([]byte, error) { readCalled = true; return nil, nil },
		)
		if !errors.Is(err, wantErr) || readCalled || stderr.Len() != 0 {
			t.Fatalf("err=%v readCalled=%v stderr=%q", err, readCalled, stderr.String())
		}
	})

	t.Run("canceled-during-prompt", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var buf bytes.Buffer
		stderr := funcWriter(func(p []byte) (int, error) {
			n, err := buf.Write(p)
			cancel()
			return n, err
		})
		readCalled, restored := false, false
		_, err := readPassword(ctx, "Password: ", stderr, getOK,
			func(*term.State) error { restored = true; return nil },
			func() ([]byte, error) { readCalled = true; return nil, nil },
		)
		if !errors.Is(err, context.Canceled) || readCalled || restored || buf.String() != "Password: \n" {
			t.Fatalf("err=%v readCalled=%v restored=%v stderr=%q", err, readCalled, restored, buf.String())
		}
	})

	t.Run("canceled-on-return", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var stderr bytes.Buffer
		pw, err := readPassword(ctx, "Password: ", &stderr, getOK, restoreOK,
			func() ([]byte, error) {
				cancel()
				return []byte("partial"), nil
			},
		)
		if pw != "" || !errors.Is(err, context.Canceled) {
			t.Fatalf("got (%q, %v), want (\"\", context.Canceled)", pw, err)
		}
	})

	for _, tc := range []struct {
		name       string
		restoreErr error
	}{
		{"canceled-while-blocked", nil},
		{"restore-error-on-cancel", errors.New("restore failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			var stderr bytes.Buffer
			var restored *term.State
			started := make(chan struct{})
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			go func() {
				<-started
				cancel()
			}()

			_, err := readPassword(ctx, "Password: ", &stderr, getOK,
				func(s *term.State) error { restored = s; return tc.restoreErr },
				func() ([]byte, error) {
					close(started)
					<-release
					return nil, nil
				},
			)
			if !errors.Is(err, context.Canceled) || (tc.restoreErr != nil && !errors.Is(err, tc.restoreErr)) {
				t.Fatalf("err = %v, want context.Canceled and %v", err, tc.restoreErr)
			}
			if restored != saved || stderr.String() != "Password: \n" {
				t.Fatalf("restored=%v stderr=%q", restored == saved, stderr.String())
			}
		})
	}
}

func TestPasswordFileStdinCancel(t *testing.T) {
	encVol := filepath.Join(fixturesDir(t), "files-aes256-password-tibpass.tib")
	r := &blockingReader{started: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(func() { close(r.release) })

	ctx, cancel := context.WithCancel(context.Background())
	var outBuf, errBuf bytes.Buffer
	a := &app{
		stdin:  r,
		stdout: &outBuf,
		stderr: &errBuf,
		isTTY:  func() bool { return false },
		getenv: func(string) string { return "" },
	}

	done := make(chan int, 1)
	go func() {
		done <- a.run(ctx, []string{"list", "-password-file", "-", encVol})
	}()

	select {
	case <-r.started:
	case code := <-done:
		t.Fatalf("exited before reading stdin: code=%d err=%q", code, errBuf.String())
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stdin read")
	}

	cancel()
	select {
	case code := <-done:
		if code != 1 || errBuf.String() != "untib: interrupted\n" {
			t.Fatalf("code=%d err=%q, want code 1 and %q", code, errBuf.String(), "untib: interrupted\n")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("list -password-file - did not exit when ctx was canceled")
	}
}

func TestCLIListTimestamps(t *testing.T) {
	fix := fixturesDir(t)
	for _, tc := range []struct {
		name    string
		archive string
		pattern string
		want    string
	}{
		{
			name:    "FAT16 omits Z",
			archive: filepath.Join(fix, "fat16-partition-no-compression.tib"),
			pattern: "BIG/LINES.TXT",
			want:    "file  300.0 KiB 2004-12-31T19:00:00  BIG/LINES.TXT\n",
		},
		{
			name:    "exFAT with UTC offset keeps Z",
			archive: filepath.Join(fix, "tibx-exfat-partition.tibx"),
			pattern: "dir/Mixed Case.TXT",
			want:    "file        4 B 2021-03-04T05:06:08Z dir/Mixed Case.TXT\n",
		},
		{
			name:    "NTFS keeps Z",
			archive: filepath.Join(fix, "ntfs-partition.tib"),
			pattern: "BIG/LINES.TXT",
			want:    "file  300.0 KiB 2005-01-01T00:00:00Z BIG/LINES.TXT\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runCLI("", nil, "list", tc.archive, tc.pattern)
			if code != 0 || errOut != "" || out != tc.want {
				t.Fatalf("code=%d err=%q out=%q, want %q", code, errOut, out, tc.want)
			}
		})
	}
}
