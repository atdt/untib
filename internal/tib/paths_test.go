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
	if p != nil || !p.Match("a/b/c.txt") || !p.reachesExtract("a/b") || len(p.Misses()) != 0 {
		t.Error("expected nil patterns to select every path for extract")
	}
	if !p.matchList("a") || p.matchList("a/b") || p.reachesList("a") {
		t.Error("expected nil patterns to select only top-level paths for list")
	}
	for _, root := range []string{"/", "///"} {
		rp := mustPatterns(t, root)
		if len(rp.Misses()) != 0 {
			t.Errorf("ParsePatterns(%q) unmatched before visiting any entries: %q", root, rp.Misses())
		}
		if !rp.Match("a") || !rp.Match("a/b/c.txt") || !rp.reachesExtract("a/b") {
			t.Errorf("ParsePatterns(%q) did not match root for extract", root)
		}
		if !rp.matchList("a") || rp.matchList("a/b") || rp.reachesList("a") {
			t.Errorf("ParsePatterns(%q) did not match top level only for list", root)
		}
	}
	for _, raw := range [][]string{{""}, {"*.txt", ""}} {
		if _, err := ParsePatterns(raw); err == nil {
			t.Errorf("ParsePatterns(%q) succeeded", raw)
		}
	}
}

func TestPatternsExtractMatching(t *testing.T) {
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		// Path from the top, optional leading '/'.
		{"S:/tree", "S:/tree", true},
		{"S:/tree", "S:/tree/a.txt", true},
		{"S:/tree", "S:/tree/sub/b.txt", true},
		{"/S:/tree", "S:/tree/a.txt", true},
		{"S:/tree/", "S:/tree/a.txt", true},
		{"tree", "S:/tree/a.txt", false},
		{"*.txt", "S:/tree/a.txt", false},
		{"*.txt", "a.txt", true},
		{"S:/tree/*.txt", "S:/tree/a.txt", true},
		{"S:/tree/*.txt", "S:/tree/dir.txt/inside", true},
		{"S:/tree/*.txt", "S:/tree/sub/a.txt", false},

		// Whole-component boundaries.
		{"C:/Users/me/doc", "C:/Users/me/doc/file.txt", true},
		{"C:/Users/me/doc", "C:/Users/me/documents/a.txt", false},
		{"report.txt", "report.txt.bak", false},

		// Case-insensitivity, slash normalization, and single-component wildcards.
		{"DEEP/A/", "deep/a/b", true},
		{"deep//a///b", "DEEP/A/B/C", true},
		{"BIG/*.txt", "BIG/LINES.TXT", true},
		{"BIG/*.txt", "BIG/LINES.TXT.BAK", false},
		{"dee?", "DEEPS/A", false},
		{"deep/*/*.txt", "DEEP/A/BOTTOM.TXT", true},
		{"a*b", "a/b", false},
		{"a?b", "a/b", false},
		{"*a*b?", "aaaabbc", true},

		// ** and backtracking.
		{"**/a/b", "a/a/b", true},
		{"**/a/b", "a/b", true},
		{"**/*.txt", "HELLO.TXT", true},
		{"**/*.txt", "BIG/LINES.TXT", true},
		{"**/*.txt", "DEEP/A/B/C/BOTTOM.TXT", true},
		{"**/*.txt", "BIG/LINES.JPG", false},
		{"a/**/**", "a", true},
		{"**/a/**/**/b", "x/a/m/n/b/c", true},
		{"**", "anything/at/all", true},
		{"S:/tree/**", "S:/tree", true},
		{"S:/tree/**", "S:/tree/a/b", true},
		{"S:/tree/**", "S:/other/a", false},
		{"Users/alice/**/*.jpg", "Users/alice/photo.jpg", true},
		{"Users/alice/**/*.jpg", "root/Users/alice/photo.jpg", false},

		// Literal brackets and backslashes.
		{"dir/Photo [2024].jpg", "dir/Photo [2024].jpg", true},
		{"dir/Photo [2024].jpg", "dir/Photo 2.jpg", false},
		{"file[*].txt", "file[abc].txt", true},
		{"file[*].txt", "filea.txt", false},
		{`sda1/tree/back\*.txt`, `sda1/tree/back\slash.txt`, true},
		{`dir/trailing\`, `dir/trailing\`, true},

		// Unicode NFC/NFD normalization and case folding.
		{"**/café.txt", "root/Users/test/cafe\u0301.txt", true},
		{"**/CAFE\u0301.TXT", "root/Users/test/caf\u00e9.txt", true},
		{"**/café*", "root/Users/test/cafe\u0301.txt", true},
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

func TestPatternsListMatching(t *testing.T) {
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		// Exact folder opens one level only.
		{"S:/tree", "S:", false},
		{"S:/tree", "S:/tree", true},
		{"S:/tree", "S:/tree/a.txt", true},
		{"S:/tree", "S:/tree/sub", true},
		{"S:/tree", "S:/tree/sub/b.txt", false},
		{"/S:/tree", "S:/tree/a.txt", true},
		{"S:/tree/", "S:/tree/sub/b.txt", false},

		// Wildcard prints only what it matches (does not open matched folders).
		{"S:/tree/*", "S:/tree", false},
		{"S:/tree/*", "S:/tree/sub", true},
		{"S:/tree/*", "S:/tree/sub/b.txt", false},
		{"S:/tree/*.txt", "S:/tree/a.txt", true},
		{"S:/tree/*.txt", "S:/tree/dir.txt", true},
		{"S:/tree/*.txt", "S:/tree/dir.txt/inside", false},
		{"S:/tree/*.txt", "S:/tree/sub/a.txt", false},
		{"*/tree", "S:/tree", true},
		{"*/tree", "S:/tree/a.txt", false},

		// ** crosses folders.
		{"**/*.txt", "a.txt", true},
		{"**/*.txt", "S:/tree/a.txt", true},
		{"**/*.txt", "S:/dir.txt/child.txt", true},
		{"**/*.txt", "S:/dir.txt/child.jpg", false},
		{"S:/tree/**", "S:", false},
		{"S:/tree/**", "S:/tree", true},
		{"S:/tree/**", "S:/tree/a.txt", true},
		{"S:/tree/**", "S:/tree/sub/b.txt", true},
		{"**", "S:", true},
		{"**", "S:/tree/sub/b.txt", true},
	}
	for _, tc := range cases {
		p := mustPatterns(t, tc.pattern)
		if got := p.matchList(tc.path); got != tc.want {
			t.Errorf("matchList(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}

func TestPatternsManyDoubleStarsFast(t *testing.T) {
	pat := "a/" + strings.Repeat("**/a/", 12) + "nope"
	path := strings.Repeat("a/", 30) + "end"
	if mustPatterns(t, pat).Match(path) {
		t.Fatal("expected non-match for extract")
	}
	if mustPatterns(t, pat).matchList(path) {
		t.Fatal("expected non-match for list")
	}
}

func TestPatternsMultipleAndUnmatched(t *testing.T) {
	p := mustPatterns(t, "*.txt", "hello.txt", "nosuch")
	if !p.Match("HELLO.TXT") || p.Match("BIG") {
		t.Fatal("unexpected Match result")
	}
	if got := p.Misses(); len(got) != 1 || !strings.Contains(got[0], `"nosuch"`) {
		t.Errorf("Misses() = %q, want 1 miss for nosuch", got)
	}
}

func TestPatternsReaches(t *testing.T) {
	extractCases := []struct {
		patterns []string
		dir      string
		want     bool
	}{
		{[]string{"deep"}, "BIG", false},
		{[]string{"deep"}, "DEEP/A/B", true},
		{[]string{"/deep/a/b"}, "DEEP/A", true},
		{[]string{"/deep/a/b"}, "DEEP/X", false},
		{[]string{"users/alice/**/*.jpg"}, "Users/bob", false},
		{[]string{"users/alice/**/*.jpg"}, "Users/alice/2024/jan", true},
		{[]string{"*.txt"}, "BIG", false},
		{[]string{"*.txt"}, "dir.txt", true},
		{[]string{"**/*.txt"}, "Windows", true},
		{[]string{"deep", "**/*.txt"}, "BIG", true},
		{[]string{"deep", "big"}, "SIZES", false},
		{[]string{"deep", "big"}, "BIG", true},
		{[]string{"café/sub"}, "cafe\u0301", true},
	}
	for _, tc := range extractCases {
		p := mustPatterns(t, tc.patterns...)
		if got := p.reachesExtract(tc.dir); got != tc.want {
			t.Errorf("reachesExtract(%q, %q) = %v, want %v", tc.patterns, tc.dir, got, tc.want)
		}
	}

	listCases := []struct {
		patterns []string
		dir      string
		want     bool
	}{
		{nil, "C:", false},
		{[]string{"/"}, "C:", false},
		{[]string{"*"}, "C:", false},
		{[]string{"*.txt"}, "C:", false},
		{[]string{"C:"}, "C:", true},
		{[]string{"C:"}, "C:/BIG", false},
		{[]string{"C:"}, "D:", false},
		{[]string{"C:/DEEP"}, "C:", true},
		{[]string{"C:/DEEP"}, "C:/DEEP", true},
		{[]string{"C:/DEEP"}, "C:/DEEP/A", false},
		{[]string{"C:/DEEP/*"}, "C:/DEEP", true},
		{[]string{"C:/DEEP/*"}, "C:/DEEP/A", false},
		{[]string{"*/DEEP"}, "C:", true},
		{[]string{"*/DEEP"}, "C:/DEEP", false},
		{[]string{"C:/DEEP/**"}, "D:", false},
		{[]string{"C:/DEEP/**"}, "C:", true},
		{[]string{"C:/DEEP/**"}, "C:/DEEP", true},
		{[]string{"C:/DEEP/**"}, "C:/DEEP/A", true},
		{[]string{"**/*.txt"}, "C:", true},
		{[]string{"**/*.txt"}, "C:/DEEP/A", true},
	}
	for _, tc := range listCases {
		p := mustPatterns(t, tc.patterns...)
		if got := p.reachesList(tc.dir); got != tc.want {
			t.Errorf("reachesList(%q, %q) = %v, want %v", tc.patterns, tc.dir, got, tc.want)
		}
	}
}

func TestPatternsNamesTop(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		top     string
		want    bool
	}{
		{"partition-4", "partition-4", true},
		{"/partition-4/etc", "partition-4", true},
		{"PARTITION-4/**", "partition-4", true},
		{"partition-4/*.txt", "partition-4", true},
		{"**", "partition-4", false},
		{"**/*.txt", "partition-4", false},
		{"*", "partition-4", false},
		{"partition-*", "partition-4", false},
		{"/", "partition-4", false},
		{"C:/foo", "partition-4", false},
	} {
		if got := mustPatterns(t, tc.pattern).namesTop(tc.top); got != tc.want {
			t.Errorf("namesTop(%q, %q) = %v, want %v", tc.pattern, tc.top, got, tc.want)
		}
	}
	var nilPat *Patterns
	if nilPat.namesTop("partition-4") {
		t.Error("nil.namesTop should be false")
	}
}

func TestPatternsMisses(t *testing.T) {
	cases := []struct {
		name     string
		pattern  string
		observed []string
		want     string
	}{
		{
			name:     "top-level wildcard",
			pattern:  "*.jpg",
			observed: []string{"C:", "D:"},
			want:     `no "*.jpg" at the top level, which has: C:, D:; to search all folders, use "**/*.jpg"`,
		},
		{
			name:     "top-level literal",
			pattern:  "hello.txt",
			observed: []string{"S:", "S:/tree/hello.txt"},
			want:     `no "hello.txt" at the top level, which has: S:; to search all folders, use "**/hello.txt"`,
		},
		{
			name:     "wrong drive letter",
			pattern:  "Z:/foo",
			observed: []string{"C:", "D:"},
			want:     `no "Z:" at the top level, which has: C:, D:`,
		},
		{
			name:     "literal inside folder",
			pattern:  "S:/tree/hello",
			observed: []string{"S:", "S:/tree", "S:/tree/hello.txt"},
			want:     `no "hello" in S:/tree; names must match in full, try "S:/tree/*hello*"`,
		},
		{
			name:     "implicit ancestor inside folder",
			pattern:  "Users/test/nosuch",
			observed: []string{"Users/test/tibxsrc/a.txt"},
			want:     `no "nosuch" in Users/test; names must match in full, try "Users/test/*nosuch*"`,
		},
		{
			name:     "wildcard inside folder",
			pattern:  "S:/tree/*.jpg",
			observed: []string{"S:", "S:/tree", "S:/tree/sub/a.jpg"},
			want:     `no "*.jpg" in S:/tree; to search subfolders, use "S:/tree/**/*.jpg"`,
		},
		{
			name:     "missing intermediate folder",
			pattern:  "S:/tree/sub/a.txt",
			observed: []string{"S:", "S:/tree", "S:/tree/other"},
			want:     `no "sub" in S:/tree; to search subfolders, use "S:/tree/**/sub/a.txt"`,
		},
		{
			name:     "double-star literal",
			pattern:  "**/hello",
			observed: []string{"S:/tree/hello.txt"},
			want:     `no "hello" found; names must match in full, try "**/*hello*"`,
		},
		{
			name:     "double-star wildcard",
			pattern:  "**/*.jpg",
			observed: []string{"S:/tree/hello.txt"},
			want:     `no "*.jpg" found`,
		},
		{
			name:     "scoped double-star wildcard",
			pattern:  "S:/tree/**/*.jpg",
			observed: []string{"S:", "S:/tree", "S:/tree/hello.txt"},
			want:     `no "*.jpg" under S:/tree; to search all folders, use "**/*.jpg"`,
		},
		{
			name:     "scoped double-star literal",
			pattern:  "S:/tree/**/hello",
			observed: []string{"S:", "S:/tree", "S:/tree/hello.txt"},
			want:     `no "hello" under S:/tree; names must match in full, try "S:/tree/**/*hello*"`,
		},
		{
			name:     "backslash separator",
			pattern:  `C:\DEEP\A`,
			observed: []string{"C:", "D:"},
			want:     `no "C:\DEEP\A" at the top level, which has: C:, D:; use / as the path separator, try "C:/DEEP/A"`,
		},
		{
			name:     "only backslash",
			pattern:  `\`,
			observed: []string{"C:"},
			want:     `no "\" at the top level, which has: C:; use / as the path separator`,
		},
		{
			name:     "top-level list truncated",
			pattern:  "nope",
			observed: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"},
			want:     `no "nope" at the top level, which has: a, b, c, d, e, f, g, h, ...; to search all folders, use "**/nope"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := mustPatterns(t, tc.pattern)
			for _, obs := range tc.observed {
				p.matchList(obs)
			}
			got := p.Misses()
			if !slices.Equal(got, []string{tc.want}) {
				t.Errorf("Misses() = %q, want [%q]", got, tc.want)
			}
		})
	}
}
