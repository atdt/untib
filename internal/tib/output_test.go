package tib

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"
)

func dirEntry(path string, mtime time.Time) extractEntry {
	return extractEntry{components: strings.Split(path, "/"), path: path, kind: "dir", mtime: mtime}
}

func fileEntry(path, contents string) extractEntry {
	return extractEntry{
		components: strings.Split(path, "/"), path: path, kind: "file",
		write: func(f *os.File) error { _, err := f.WriteString(contents); return err },
	}
}

func TestExtractKeepsTimesOfExistingFolders(t *testing.T) {
	dest := t.TempDir()
	before := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	stored := time.Date(2010, 2, 3, 4, 5, 6, 0, time.UTC)
	old := filepath.Join(dest, "old")
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(old, before, before); err != nil {
		t.Fatal(err)
	}
	x, err := newExtractor(ExtractOptions{Dest: dest}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer x.close()
	entries := []extractEntry{
		dirEntry("old", stored),
		// Extracting the file creates its folder before the folder's own entry.
		fileEntry("new/sub/file", "x"),
		dirEntry("new", stored),
		dirEntry("new/sub", stored),
	}
	if _, err := x.extractEntries(t.Context(), slices.Values(entries)); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]time.Time{"old": before, "new": stored, "new/sub": stored} {
		info, err := os.Stat(filepath.Join(dest, name))
		if err != nil {
			t.Fatal(err)
		}
		if !info.ModTime().Equal(want) {
			t.Errorf("%s has time %v, want %v", name, info.ModTime().UTC(), want)
		}
	}
}

func TestExtractKeepsExecutableFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no execute permission")
	}
	posixFiles := map[string]bool{
		"setuid.sh": true, "setgid.sh": true, "root-owned.txt": false, "acl.txt": false,
	}
	manifestFiles := func(name string) map[string]bool {
		files := make(map[string]bool)
		for _, e := range loadTibxManifest(t, name).Entries {
			if e.Type != "file" {
				continue
			}
			mode, err := strconv.ParseUint(e.Mode, 8, 32)
			if err != nil {
				t.Fatal(err)
			}
			files[e.Path] = mode&0o100 != 0
		}
		return files
	}
	for _, tc := range []struct {
		archive, root string
		files         map[string]bool // whether each file is executable
	}{
		{"mac-posix.tib", "Users/test/Posix", posixFiles},
		{"tibx-linux-files.tibx", "sda1/tree", manifestFiles("tibx-linux-files-slice3.manifest.json")},
		{"tibx-macos-files.tibx", "Users/test/tibxsrc", manifestFiles("tibx-macos-files-slice3.manifest.json")},
	} {
		dest := t.TempDir()
		s := openSlice(t, openArchive(t, filepath.Join(fixturesDir(t), tc.archive)), SnapshotOptions{})
		if _, err := s.Extract(t.Context(), ExtractOptions{Dest: dest}); err != nil {
			t.Fatal(err)
		}
		executables := 0
		for name, executable := range tc.files {
			info, err := os.Stat(filepath.Join(dest, tc.root, name))
			if err != nil {
				t.Error(err)
				continue
			}
			want := fs.FileMode(0o600)
			if executable {
				want = 0o700
				executables++
			}
			if info.Mode() != want {
				t.Errorf("%s: %s has mode %v, want %v", tc.archive, name, info.Mode(), want)
			}
		}
		if executables == 0 {
			t.Errorf("%s: no executable files checked", tc.archive)
		}
	}
}

func TestExtractExistingFiles(t *testing.T) {
	mtime := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	tooOld := time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC)
	dest := t.TempDir()
	if err := os.WriteFile(filepath.Join(dest, "f"), []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(dest, "f"), mtime, mtime); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dest, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		size  int64
		mtime time.Time
		want  ExtractSummary
	}{
		{"f", 3, mtime, ExtractSummary{Skipped: 1, Existing: 1}},
		{"f", 3, mtime.Add(2 * time.Second), ExtractSummary{Skipped: 1, Existing: 1}},
		{"f", 3, mtime.Add(-3 * time.Second), ExtractSummary{Skipped: 1, Existing: 1, Differing: 1}},
		{"f", 4, mtime, ExtractSummary{Skipped: 1, Existing: 1, Differing: 1}},
		{"f", -1, time.Time{}, ExtractSummary{Skipped: 1, Existing: 1}},
		{"f", 3, tooOld, ExtractSummary{Skipped: 1, Existing: 1}},
		{"d", 3, mtime, ExtractSummary{Skipped: 1}},
	} {
		x, err := newExtractor(ExtractOptions{Dest: dest}, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		e := fileEntry(tc.name, "")
		e.size, e.mtime = tc.size, tc.mtime
		sum, err := x.extractEntries(t.Context(), slices.Values([]extractEntry{e}))
		x.close()
		if err != nil || sum != tc.want {
			t.Errorf("%s, size %d, time %v: got %+v, %v; want %+v", tc.name, tc.size, tc.mtime, sum, err, tc.want)
		}
	}

	// A path repeated within one run is not a file that existed before it.
	var reasons []string
	x, err := newExtractor(ExtractOptions{Dest: dest, OnSkip: func(_, reason string) {
		reasons = append(reasons, reason)
	}}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer x.close()
	sum, err := x.extractEntries(t.Context(), slices.Values([]extractEntry{fileEntry("new", "a"), fileEntry("new", "b")}))
	if err != nil || sum != (ExtractSummary{Extracted: 1, Skipped: 1}) || len(reasons) != 1 || reasons[0] != "name conflict" {
		t.Errorf("repeated path: got %+v, %v, reasons %q", sum, err, reasons)
	}
}

func TestExtractDoesNotFollowLinks(t *testing.T) {
	dest := t.TempDir()
	real := filepath.Join(dest, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(dest, "link")); err != nil {
		t.Skipf("cannot create a symbolic link: %v", err)
	}
	var skipped []string
	x, err := newExtractor(ExtractOptions{Dest: dest, OnSkip: func(path, reason string) {
		skipped = append(skipped, path)
		if !strings.Contains(reason, "not an ordinary file") {
			t.Errorf("%s skipped because %q", path, reason)
		}
	}}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer x.close()
	entries := []extractEntry{
		dirEntry("link", time.Time{}),
		dirEntry("link/dir", time.Time{}),
		fileEntry("link/file", "x"),
		fileEntry("other/file", "x"),
	}
	sum, err := x.extractEntries(t.Context(), slices.Values(entries))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(skipped, " "); got != "link link/dir link/file" || sum.Extracted != 1 {
		t.Errorf("skipped %q and extracted %d files", got, sum.Extracted)
	}
	if left, err := os.ReadDir(real); err != nil || len(left) != 0 {
		t.Errorf("the link's target holds %v, %v; want nothing", left, err)
	}
}

func TestExtractLazyDest(t *testing.T) {
	if _, err := newExtractor(ExtractOptions{}, false, nil); err == nil {
		t.Fatal("newExtractor with empty Dest succeeded, want error")
	}

	fileDest := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(fileDest, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newExtractor(ExtractOptions{Dest: fileDest}, false, nil); err == nil {
		t.Fatal("newExtractor with file Dest succeeded, want error")
	}

	fsys := fstest.MapFS{"a.txt": {}, "link": {Mode: fs.ModeSymlink}}
	for _, tc := range []struct {
		pattern string
		skipped int
	}{
		{"nosuch", 0},
		{"link", 1},
	} {
		dest := filepath.Join(t.TempDir(), "out")
		sum, err := extractImage(t.Context(), fsys, "C:", "C", ExtractOptions{Dest: dest, Patterns: mustPatterns(t, "C:/"+tc.pattern)}, nil)
		if err != nil || sum.Skipped != tc.skipped {
			t.Errorf("%s: sum=%+v err=%v", tc.pattern, sum, err)
		}
		if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stat %s: got %v, want not found", dest, err)
		}
	}
}

func TestExtractDestinationSymlink(t *testing.T) {
	realDir := t.TempDir()
	linkDir := filepath.Join(t.TempDir(), "link-dir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("cannot create a symbolic link: %v", err)
	}
	x, err := newExtractor(ExtractOptions{Dest: linkDir}, false, nil)
	if err != nil {
		t.Fatalf("newExtractor(symlink dir): %v", err)
	}
	if _, err := x.extractEntries(t.Context(), slices.Values([]extractEntry{fileEntry("ok.txt", "hi")})); err != nil {
		t.Fatal(err)
	}
	if err := x.close(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(realDir, "ok.txt")); err != nil || string(got) != "hi" {
		t.Errorf("symlink dest file = (%q, %v), want %q", got, err, "hi")
	}

	broken := filepath.Join(t.TempDir(), "broken-link")
	if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), broken); err != nil {
		t.Fatal(err)
	}
	if _, err := newExtractor(ExtractOptions{Dest: broken}, false, nil); err == nil || !strings.Contains(err.Error(), "broken symbolic link") {
		t.Errorf("newExtractor(broken symlink) = %v, want broken symbolic link error", err)
	}
}

func TestIsLink(t *testing.T) {
	for mode, want := range map[fs.FileMode]bool{
		fs.ModeSymlink:                true,
		fs.ModeIrregular:              true,  // a Windows junction
		fs.ModeDir | fs.ModeIrregular: false, // a OneDrive folder
		fs.ModeDir:                    false,
		0o644:                         false,
	} {
		if got := isLink(mode); got != want {
			t.Errorf("isLink(%v) = %v, want %v", mode, got, want)
		}
	}
}

func TestPublishByRename(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for round := range 50 {
		dst := fmt.Sprintf("file%d", round)
		start := make(chan struct{})
		var wins, winner atomic.Int32
		var wg sync.WaitGroup
		for id := range 8 {
			tmp := fmt.Sprintf("tmp%d-%d", round, id)
			if err := root.WriteFile(tmp, []byte{byte(id)}, 0o600); err != nil {
				t.Fatal(err)
			}
			wg.Go(func() {
				<-start
				err := publishByRename(root, tmp, dst)
				if err == nil {
					wins.Add(1)
					winner.Store(int32(id))
				} else if !errors.Is(err, os.ErrExist) {
					t.Errorf("publishByRename: %v", err)
				}
			})
		}
		close(start)
		wg.Wait()
		b, err := root.ReadFile(dst)
		if wins.Load() != 1 || err != nil || len(b) != 1 || int32(b[0]) != winner.Load() {
			t.Fatalf("round %d: %d writers succeeded; file holds %v, %v", round, wins.Load(), b, err)
		}
	}
	if err := publishByRename(root, "absent", "new"); err == nil {
		t.Error("publishByRename of an absent file succeeded")
	}
	assertNotExist(t, filepath.Join(dir, "new"))
}

func TestCheckDestinationAncestors(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		filepath.Join(file, "sub"),
		filepath.Join(file, "a", "b"),
	} {
		if _, err := CheckDestination(p); err == nil {
			t.Errorf("CheckDestination(%q) succeeded, want error", p)
		}
	}
	exists, err := CheckDestination(filepath.Join(dir, "new", "nested"))
	if err != nil || exists {
		t.Errorf("CheckDestination(new/nested) = (%v, %v), want (false, nil)", exists, err)
	}
	broken := filepath.Join(dir, "broken")
	if err := os.Symlink(filepath.Join(dir, "missing"), broken); err == nil {
		if _, err := CheckDestination(filepath.Join(broken, "sub")); err == nil {
			t.Errorf("CheckDestination(broken/sub) succeeded, want error")
		}
	}
}
