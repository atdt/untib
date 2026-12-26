package tib

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const maxTopLevelHints = 8

// Patterns selects archive paths for List and Extract.
// A nil Patterns selects top-level paths in List and all paths in Extract.
type Patterns struct {
	list      []pattern
	topLevel  []string
	topKeys   []string
	dirErrors bool
}

type pattern struct {
	raw     string
	orig    []string // original-case non-empty components from raw
	parts   []string // normalized components
	tree    []string // parts with a trailing "**", for extract subtree matching
	hasWild bool     // true if any component contains * or ?
	matched bool
	deepest int // longest prefix of parts (before any **) observed in the archive
}

func ParsePatterns(raw []string) (*Patterns, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	p := &Patterns{list: make([]pattern, len(raw))}
	for i, s := range raw {
		if s == "" {
			return nil, fmt.Errorf("empty pattern %q", s)
		}
		orig := splitNonEmpty(s)
		parts := splitNonEmpty(normalizePath(s))
		tree := parts
		if len(tree) == 0 || tree[len(tree)-1] != "**" {
			tree = append(slices.Clone(parts), "**")
		}
		p.list[i] = pattern{
			raw:     s,
			orig:    orig,
			parts:   parts,
			tree:    tree,
			hasWild: strings.ContainsAny(s, "*?"),
			matched: len(parts) == 0,
		}
	}
	return p, nil
}

// emitMissingAncestors synthesizes dir items for ancestor components of comps
// that did not appear in *last, updating *last. It returns false if yield stops.
func emitMissingAncestors(last *[]string, comps []string, opts ListOptions, yield func(ListItem, error) bool) bool {
	if len(comps) == 0 {
		return true
	}
	common := 0
	for common < len(*last) && common < len(comps) && (*last)[common] == comps[common] {
		common++
	}
	for k := common + 1; k < len(comps); k++ {
		anc := displayPath(comps[:k])
		if opts.match(anc) && !yield(ListItem{Kind: "dir", Size: -1, Path: anc}, nil) {
			return false
		}
	}
	*last = comps
	return true
}

func (o ListOptions) match(path string) bool {
	return o.Patterns.matchList(path)
}

// Match reports whether path is selected for extraction (matching a folder
// selects everything inside it) and records every matching pattern.
func (p *Patterns) Match(path string) bool {
	if p == nil {
		return true
	}
	names := splitNonEmpty(normalizePath(path))
	p.observe(path, names)
	found := false
	for i := range p.list {
		if matchExact(p.list[i].tree, names) {
			p.list[i].matched = true
			found = true
		}
	}
	return found
}

// matchList reports whether path is selected for listing and records every
// matching pattern. A nil Patterns or "/" selects top-level entries; an exact
// pattern opens the named folder one level; a wildcard prints only what it
// matches.
func (p *Patterns) matchList(path string) bool {
	if p == nil {
		trimmed := strings.Trim(path, "/")
		return trimmed != "" && !strings.ContainsRune(trimmed, '/')
	}
	names := splitNonEmpty(normalizePath(path))
	if len(names) == 0 {
		return false
	}
	p.observe(path, names)
	found := false
	for i := range p.list {
		pat := &p.list[i]
		var ok bool
		if !pat.hasWild {
			ok = (len(names) == len(pat.parts) || len(names) == len(pat.parts)+1) &&
				slices.Equal(pat.parts, names[:len(pat.parts)])
		} else {
			ok = matchExact(pat.parts, names)
		}
		if ok {
			pat.matched = true
			found = true
		}
	}
	return found
}

func (p *Patterns) reachesExtract(dir string) bool {
	if p == nil {
		return true
	}
	names := splitNonEmpty(normalizePath(dir))
	for i := range p.list {
		if reachesPrefix(p.list[i].tree, names) {
			return true
		}
	}
	return false
}

// reachesList reports whether strict descendants of dir may be selected for listing.
func (p *Patterns) reachesList(dir string) bool {
	if p == nil {
		return false
	}
	names := splitNonEmpty(normalizePath(dir))
	for i := range p.list {
		pat := &p.list[i]
		if !pat.hasWild {
			if len(names) <= len(pat.parts) && slices.Equal(pat.parts[:len(names)], names) {
				return true
			}
		} else if reachesPrefix(pat.parts, names) {
			return true
		}
	}
	return false
}

// namesTop reports whether any pattern names top literally as its first component.
func (p *Patterns) namesTop(top string) bool {
	if p == nil {
		return false
	}
	normTop := normalizePath(top)
	for i := range p.list {
		parts := p.list[i].parts
		if len(parts) > 0 && !strings.ContainsAny(parts[0], "*?") && parts[0] == normTop {
			return true
		}
	}
	return false
}

func (p *Patterns) observe(path string, names []string) {
	if len(names) == 0 {
		return
	}
	if len(p.topLevel) <= maxTopLevelHints && !slices.Contains(p.topKeys, names[0]) {
		p.topKeys = append(p.topKeys, names[0])
		p.topLevel = append(p.topLevel, firstComponent(path))
	}
	for i := range p.list {
		pat := &p.list[i]
		if pat.matched {
			continue
		}
		j := 0
		for j < min(len(names), len(pat.parts)-1) && pat.parts[j] != "**" && matchName(pat.parts[j], names[j]) {
			j++
		}
		pat.deepest = max(pat.deepest, j)
	}
}

func firstComponent(path string) string {
	path = strings.TrimLeft(path, "/")
	if i := strings.IndexByte(path, '/'); i >= 0 {
		return path[:i]
	}
	return path
}

// matchExact reports whether all of parts matches all of names.
func matchExact(parts, names []string) bool {
	var retry, rest []string
	for len(parts) > 0 || len(names) > 0 {
		switch {
		case len(parts) > 0 && parts[0] == "**":
			parts = parts[1:]
			retry, rest = parts, names
		case len(parts) > 0 && len(names) > 0 && matchName(parts[0], names[0]):
			parts, names = parts[1:], names[1:]
		case len(rest) > 0:
			rest = rest[1:]
			parts, names = retry, rest
		default:
			return false
		}
	}
	return true
}

// reachesPrefix reports whether names can be extended by one or more components
// to match parts.
func reachesPrefix(parts, names []string) bool {
	for len(parts) > 0 && len(names) > 0 {
		if parts[0] == "**" {
			return true
		}
		if !matchName(parts[0], names[0]) {
			return false
		}
		parts, names = parts[1:], names[1:]
	}
	return len(names) == 0 && len(parts) > 0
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

// Misses returns an error message with a hint for each unmatched pattern.
func (p *Patterns) Misses() []string {
	if p == nil {
		return nil
	}
	var msgs []string
	for i := range p.list {
		if !p.list[i].matched {
			msgs = append(msgs, p.formatMiss(&p.list[i]))
		}
	}
	return msgs
}

func (p *Patterns) formatMiss(pat *pattern) string {
	orig := pat.orig
	d := pat.deepest

	// Check for backslashes first when the pattern failed to match.
	if strings.ContainsRune(pat.raw, '\\') {
		var where string
		if pat.parts[d] != "**" {
			where = p.formatWhere(orig, d)
		} else {
			where = fmt.Sprintf(`no paths match "%s"`, pat.raw)
		}
		fixed := strings.Join(splitNonEmpty(strings.ReplaceAll(pat.raw, `\`, "/")), "/")
		if fixed == "" {
			return where + "; use / as the path separator"
		}
		return fmt.Sprintf(`%s; use / as the path separator, try "%s"`, where, fixed)
	}

	if pat.parts[d] == "**" {
		tail := orig[d+1:]
		for len(tail) > 0 && tail[0] == "**" {
			tail = tail[1:]
		}
		if len(tail) == 0 {
			return fmt.Sprintf(`no paths match "%s"`, pat.raw)
		}
		tailStr := strings.Join(tail, "/")
		var where string
		if d == 0 {
			where = fmt.Sprintf(`no "%s" found`, tailStr)
		} else {
			where = fmt.Sprintf(`no "%s" under %s`, tailStr, strings.Join(orig[:d], "/"))
		}
		if len(tail) == 1 && !strings.ContainsAny(tail[0], "*?") {
			prefix := strings.Join(orig[:d+1], "/")
			return fmt.Sprintf(`%s; names must match in full, try "%s/*%s*"`, where, prefix, tail[0])
		}
		if d > 0 {
			return fmt.Sprintf(`%s; to search all folders, use "**/%s"`, where, tailStr)
		}
		return where
	}

	where := p.formatWhere(orig, d)
	if d == 0 {
		if isDrive(orig[0]) {
			return where
		}
		return fmt.Sprintf(`%s; to search all folders, use "**/%s"`, where, strings.Join(orig, "/"))
	}
	parent := strings.Join(orig[:d], "/")
	if d == len(orig)-1 && !strings.ContainsAny(orig[d], "*?") {
		return fmt.Sprintf(`%s; names must match in full, try "%s/*%s*"`, where, parent, orig[d])
	}
	return fmt.Sprintf(`%s; to search subfolders, use "%s/**/%s"`, where, parent, strings.Join(orig[d:], "/"))
}

func (p *Patterns) formatWhere(orig []string, d int) string {
	if d == 0 {
		if len(p.topLevel) == 0 {
			return fmt.Sprintf(`no "%s" at the top level`, orig[0])
		}
		return fmt.Sprintf(`no "%s" at the top level, which has: %s`, orig[0], joinTopLevel(p.topLevel))
	}
	return fmt.Sprintf(`no "%s" in %s`, orig[d], strings.Join(orig[:d], "/"))
}

func joinTopLevel(names []string) string {
	if len(names) > maxTopLevelHints {
		return strings.Join(names[:maxTopLevelHints], ", ") + ", ..."
	}
	return strings.Join(names, ", ")
}

func (p *Patterns) DirErrors() bool {
	return p != nil && p.dirErrors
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
