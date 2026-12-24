package tib

import (
	"slices"
	"strings"
)

// PathSet selects files and folders by the paths that List gives them. A
// folder's path also selects everything in it. A nil PathSet selects all paths.
type PathSet struct {
	paths []string
	found []bool
}

// NewPathSet returns nil if paths is empty.
func NewPathSet(paths []string) *PathSet {
	if len(paths) == 0 {
		return nil
	}
	return &PathSet{paths: slices.Clone(paths), found: make([]bool, len(paths))}
}

// Missing returns the paths that List or Extract did not come across. Both can
// stop early, because of an error or a limit.
func (s *PathSet) Missing() []string {
	var missing []string
	if s != nil {
		for i, p := range s.paths {
			if !s.found[i] {
				missing = append(missing, p)
			}
		}
	}
	return missing
}

func (s *PathSet) contains(p string) bool {
	if s == nil {
		return true
	}
	ok := false
	for i, want := range s.paths {
		if isWithin(p, strings.TrimRight(want, "/")) {
			s.found[i] = true
			ok = true
		}
	}
	return ok
}

// reaches reports whether the folder dir is selected or can hold selected
// paths.
func (s *PathSet) reaches(dir string) bool {
	return s.contains(dir) || slices.ContainsFunc(s.paths, func(want string) bool { return isWithin(want, dir) })
}

func isWithin(p, dir string) bool {
	rest, ok := strings.CutPrefix(p, dir)
	return ok && (rest == "" || rest[0] == '/')
}

// pathMatcher returns a filter for paths that are in the set and contain
// match, ignoring case.
func pathMatcher(match string, paths *PathSet) func(path string) bool {
	match = strings.ToLower(match)
	return func(p string) bool {
		return paths.contains(p) && strings.Contains(strings.ToLower(p), match)
	}
}
