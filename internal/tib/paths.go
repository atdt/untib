package tib

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Patterns selects archive paths for List and Extract. A nil Patterns selects all paths.
type Patterns struct {
	list      []pattern
	diskImage bool
	dirErrors bool
	scanAll   bool
}

type pattern struct {
	raw     string
	parts   []string
	base    int // leading literal components if anchored, else 0
	matched bool
}

func ParsePatterns(raw []string) (*Patterns, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	p := &Patterns{list: make([]pattern, len(raw))}
	for i, s := range raw {
		parts := splitNonEmpty(normalizePath(s))
		base := 0
		if strings.HasPrefix(s, "/") {
			for base < len(parts) && !strings.ContainsAny(parts[base], "*?") {
				base++
			}
		} else if len(parts) == 0 {
			return nil, fmt.Errorf("empty pattern %q", s)
		} else {
			// An unanchored pattern can start at any depth.
			parts = append([]string{"**"}, parts...)
		}
		if len(parts) == 0 || parts[0] == "**" {
			p.scanAll = true
		}
		p.list[i] = pattern{raw: s, parts: parts, base: base, matched: len(parts) == 0}
	}
	return p, nil
}

func (o ListOptions) match(path string) bool {
	return o.Patterns.match(path, o.Depth, 0)
}

// Match records every matching pattern, even when several select the same path.
func (p *Patterns) Match(path string) bool {
	return p.match(path, 0, 0)
}

func (p *Patterns) match(path string, maxDepth, missingAncestors int) bool {
	if p == nil {
		return maxDepth <= 0 || pathDepth(path)-missingAncestors <= maxDepth
	}
	names := splitNonEmpty(normalizePath(path))
	found := false
	for i, pat := range p.list {
		if maxDepth > 0 && len(names)-max(pat.base, missingAncestors) > maxDepth {
			continue
		}
		if matchParts(pat.parts, names, false) {
			p.list[i].matched = true
			found = true
		}
	}
	return found
}

// Reaches reports whether dir is selected or may contain selected paths.
func (p *Patterns) Reaches(dir string) bool {
	return p.reaches(dir, 0)
}

func (p *Patterns) reaches(dir string, maxDepth int) bool {
	if p == nil {
		return maxDepth <= 0 || pathDepth(dir) < maxDepth
	}
	if p.scanAll && maxDepth <= 0 {
		return true
	}
	names := splitNonEmpty(normalizePath(dir))
	for _, pat := range p.list {
		if maxDepth > 0 && len(names) >= pat.base+maxDepth {
			continue
		}
		if matchParts(pat.parts, names, true) {
			return true
		}
	}
	return false
}

// Matching an ancestor selects its descendants. For pruning we only need
// a partial match up to the first ** or the end of the directory path.
func matchParts(parts, names []string, partial bool) bool {
	var retry, rest []string
	for len(parts) > 0 {
		if partial && (len(names) == 0 || parts[0] == "**") {
			return true
		}
		switch {
		case parts[0] == "**":
			parts = parts[1:]
			retry, rest = parts, names
		case len(names) > 0 && matchName(parts[0], names[0]):
			parts, names = parts[1:], names[1:]
		case len(rest) > 0:
			// Let the last ** consume one more component.
			rest = rest[1:]
			parts, names = retry, rest
		default:
			return false
		}
	}
	return true
}

func matchName(pat, name string) bool {
	if !strings.ContainsAny(pat, "*?") {
		return pat == name
	}
	var retry, rest string
	for name != "" {
		_, n := utf8.DecodeRuneInString(name)
		switch {
		case strings.HasPrefix(pat, "*"):
			pat = pat[1:]
			retry, rest = pat, name
		case strings.HasPrefix(pat, "?"):
			pat, name = pat[1:], name[n:]
		case strings.HasPrefix(pat, name[:n]):
			pat, name = pat[n:], name[n:]
		case rest != "":
			_, size := utf8.DecodeRuneInString(rest)
			rest = rest[size:]
			pat, name = retry, rest
		default:
			return false
		}
	}
	return strings.TrimLeft(pat, "*") == ""
}

func (p *Patterns) Unmatched() []string {
	if p == nil {
		return nil
	}
	var missing []string
	for _, pat := range p.list {
		if !pat.matched {
			missing = append(missing, pat.raw)
		}
	}
	return missing
}

func (p *Patterns) DirErrors() bool {
	return p != nil && p.dirErrors
}

// Hint returns a suggested correction for an unmatched pattern, or "".
func (p *Patterns) Hint(pattern string) string {
	fixed := strings.ReplaceAll(pattern, `\`, "/")
	parts := splitNonEmpty(fixed)
	if p != nil && p.diskImage && len(parts) > 0 && isDrive(parts[0]) {
		if len(parts) == 1 {
			return "Paths in a disk image have no drive letter."
		}
		return fmt.Sprintf("Paths in a disk image have no drive letter; try %q.", "/"+strings.Join(parts[1:], "/"))
	}
	if fixed == pattern {
		return ""
	}
	if len(parts) == 0 {
		return "Use / as the path separator."
	}
	return fmt.Sprintf("Use / as the path separator; try %q.", fixed)
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// normalizePath returns s in a form that is equal for names that differ only in
// case or Unicode normalization.
func normalizePath(s string) string {
	if isASCII(s) {
		return strings.ToLower(s)
	}
	s = norm.NFC.String(s)
	var b strings.Builder
	b.Grow(len(s))
	for len(s) > 0 {
		r, n := utf8.DecodeRuneInString(s)
		if r == utf8.RuneError && n == 1 {
			// Names that differ only in invalid bytes must stay distinct.
			b.WriteByte(s[0])
		} else {
			b.WriteRune(foldRune(r))
		}
		s = s[n:]
	}
	// Folding can produce a letter that composes with the mark after it.
	return norm.NFC.String(b.String())
}

// foldRune maps all case variants of r to one rune. unicode.ToLower alone keeps
// ς and σ distinct. Full case folding would turn ß into two characters, which ?
// would not match.
func foldRune(r rune) rune {
	first := r
	for v := unicode.SimpleFold(r); v != r; v = unicode.SimpleFold(v) {
		first = min(first, v)
	}
	return unicode.ToLower(first)
}

func splitNonEmpty(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == '/' })
}

func pathDepth(s string) int {
	n := 0
	inPart := false
	for i := range len(s) {
		if s[i] == '/' {
			inPart = false
		} else if !inPart {
			n++
			inPart = true
		}
	}
	return n
}
