package tib

import (
	"slices"
	"strings"
	"testing"
)

func mustPatterns(t *testing.T, raw ...string) *Patterns {
	t.Helper()
	p, err := ParsePatterns(raw)
	if err != nil {
		t.Fatalf("ParsePatterns(%q): %v", raw, err)
	}
	return p
}

func TestParsePatterns(t *testing.T) {
	p := mustPatterns(t)
	if p != nil || !p.Match("a/b/c.txt") || !p.Reaches("a/b") || len(p.Unmatched()) != 0 {
		t.Error("expected nil patterns to select every path")
	}
	for _, raw := range [][]string{{""}, {"/"}, {"///"}, {"*.txt", "//"}} {
		if _, err := ParsePatterns(raw); err == nil {
			t.Errorf("ParsePatterns(%q) succeeded", raw)
		}
	}
}

func TestPatternsMatching(t *testing.T) {
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		// Whole-component boundaries.
		{"doc", "Users/me/doc/file.txt", true},
		{"doc", "documents/file.txt", false},
		{"doc", "my_doc.txt", false},
		{"C:/Users/me/doc", "C:/Users/me/documents/a.txt", false},
		{"report.txt", "report.txt.bak", false},

		// Case-insensitivity, slash normalization, and single-component wildcards.
		{"DEEP/A/", "deep/a/b", true},
		{"deep//a///b", "DEEP/A/B/C", true},
		{"*.txt", "BIG/LINES.TXT", true},
		{"*.txt", "BIG/LINES.TXT.BAK", false},
		{"dee?", "DEEPS/A", false},
		{"deep/*/*.txt", "DEEP/A/BOTTOM.TXT", true},
		{"a*b", "a/b", false},
		{"a?b", "a/b", false},
		{"*a*b?", "aaaabbc", true},

		// ** and backtracking.
		{"**/a/b", "a/a/b", true},
		{"a/**/**", "a", true},
		{"a/**/**/b", "x/a/m/n/b/c", true},
		{"**", "anything/at/all", true},
		{"**.txt", "BIG/LINES.TXT", true},

		// Anchoring with leading '/'.
		{"/deep", "X/DEEP/A", false},
		{"/Users/alice/**/*.jpg", "Users/alice/photo.jpg", true},
		{"/Users/alice/**/*.jpg", "root/Users/alice/photo.jpg", false},
		{"Users/alice/**/*.jpg", "root/Users/alice/photo.jpg", true},

		// Literal brackets and backslashes.
		{"Photo [2024].jpg", "dir/Photo [2024].jpg", true},
		{"Photo [2024].jpg", "dir/Photo 2.jpg", false},
		{"file[*].txt", "file[abc].txt", true},
		{"file[*].txt", "filea.txt", false},
		{`back\*.txt`, `sda1/tree/back\slash.txt`, true},
		{`trailing\`, `dir/trailing\`, true},

		// Unicode NFC/NFD normalization and case folding.
		{"café.txt", "root/Users/test/cafe\u0301.txt", true},
		{"CAFE\u0301.TXT", "root/Users/test/caf\u00e9.txt", true},
		{"café*", "root/Users/test/cafe\u0301.txt", true},
		{"İstanbul", "I\u0307stanbul", true},
		{"I\u0307stanbul", "İstanbul", true},
		{"\u01f0.txt", "J\u030c.txt", true},
		{"ΦΑΚΕΛΟΣ", "φακελος", true},
		{"φακελος", "ΦΑΚΕΛΟΣ", true},
		{"stra?e", "STRAẞE", true},
		{"stra?e", "straße", true},

		// Multi-byte UTF-8 runes are never split by * backtracking.
		{"*日*?.txt", "unicode-naïve-日本.txt", true},
		{"*日*??.txt", "unicode-naïve-日本.txt", false},

		// Invalid UTF-8 matches byte for byte, including with wildcards.
		{"a\xe9", "A\xe9", true},
		{"a\xe9", "a\xe8", false},
		{"a\xe9*", "a\xe8", false},
		{"a\xe9*", "a\xe9x", true},
		{"a\ufffd*", "a\xe8", false},
		{"a?", "a\xe8", true},
	}

	for _, tc := range cases {
		p := mustPatterns(t, tc.pattern)
		if got := p.Match(tc.path); got != tc.want {
			t.Errorf("Match(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}

func TestPatternsManyDoubleStarsFast(t *testing.T) {
	pat := "a/" + strings.Repeat("**/a/", 12) + "nope"
	path := strings.Repeat("a/", 30) + "end"
	if mustPatterns(t, pat).Match(path) {
		t.Fatal("expected non-match")
	}
}

func TestPatternsMultipleAndUnmatched(t *testing.T) {
	p := mustPatterns(t, "*.txt", "hello.txt", "nosuch")
	if !p.Match("HELLO.TXT") || p.Match("BIG") {
		t.Fatal("unexpected Match result")
	}
	if got := p.Unmatched(); !slices.Equal(got, []string{"nosuch"}) {
		t.Errorf("Unmatched() = %q, want [nosuch]", got)
	}
}

func TestPatternsReaches(t *testing.T) {
	cases := []struct {
		patterns []string
		dir      string
		want     bool
	}{
		{[]string{"/deep"}, "BIG", false},
		{[]string{"/deep"}, "DEEP/A/B", true},
		{[]string{"/deep/a/b"}, "DEEP/A", true},
		{[]string{"/deep/a/b"}, "DEEP/X", false},
		{[]string{"/users/alice/**/*.jpg"}, "Users/bob", false},
		{[]string{"/users/alice/**/*.jpg"}, "Users/alice/2024/jan", true},
		{[]string{"/*.txt"}, "BIG", false},
		{[]string{"/*.txt"}, "notes.txt", true},
		{[]string{"/**/*.txt"}, "Windows", true},
		{[]string{"/deep", "*.txt"}, "BIG", true},
		{[]string{"/deep", "/big"}, "SIZES", false},
		{[]string{"/deep", "/big"}, "BIG", true},
		{[]string{"/café/sub"}, "cafe\u0301", true},
	}

	for _, tc := range cases {
		p := mustPatterns(t, tc.patterns...)
		if got := p.Reaches(tc.dir); got != tc.want {
			t.Errorf("%q: Reaches(%q) = %v, want %v", tc.patterns, tc.dir, got, tc.want)
		}
	}
}

func TestPatternsHints(t *testing.T) {
	cases := []struct {
		diskImage bool
		pattern   string
		want      string
	}{
		{true, "/C:/Users/alice/Documents", `Paths in a disk image have no drive letter; try "/Users/alice/Documents".`},
		{true, `C:\Users\alice\Documents`, `Paths in a disk image have no drive letter; try "/Users/alice/Documents".`},
		{true, "C:/", "Paths in a disk image have no drive letter."},
		{true, `deep\a`, `Use / as the path separator; try "deep/a".`},
		{true, `\`, "Use / as the path separator."},
		{true, "a:b", ""},
		{false, "C:/Users/alice/Documents", ""},
		{false, `C:\Users\alice`, `Use / as the path separator; try "C:/Users/alice".`},
	}

	for _, tc := range cases {
		p := &Patterns{diskImage: tc.diskImage}
		if got := p.Hint(tc.pattern); got != tc.want {
			t.Errorf("Hint(%q, disk=%v) = %q, want %q", tc.pattern, tc.diskImage, got, tc.want)
		}
	}
}
