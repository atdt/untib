package tib

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const partialSuffix = ".untib-partial"

// FormatSize formats a byte count in binary units (B, KiB, MiB, GiB, TiB).
func FormatSize(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	value := float64(n)
	for _, unit := range []string{"B", "KiB", "MiB", "GiB"} {
		if value < 1024 {
			return fmt.Sprintf("%.1f %s", value, unit)
		}
		value /= 1024
	}
	return fmt.Sprintf("%.1f TiB", value)
}

// FormatTimestamp formats t as an RFC3339 UTC second timestamp.
func FormatTimestamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func isDrive(component string) bool {
	if len(component) != 2 && len(component) != 3 {
		return false
	}
	c := component[0]
	if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
		return false
	}
	return component[1:] == ":" || component[1:] == `:\`
}

func displayPath(components []string) string {
	if len(components) == 0 {
		return ""
	}
	parts := slices.Clone(components)
	if isDrive(parts[0]) {
		parts[0] = parts[0][:2]
	}
	return strings.Join(parts, "/")
}

func safeRelPath(components []string, windows bool) (string, error) {
	if len(components) == 0 {
		return "", errors.New("archive entry has no path")
	}
	parts := slices.Clone(components)
	if windows && isDrive(parts[0]) {
		parts[0] = parts[0][:1]
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." ||
			strings.ContainsAny(p, "/\\\x00") ||
			strings.ContainsRune(p, os.PathSeparator) {
			return "", fmt.Errorf("unsafe archive path component %q in %q", p, components)
		}
	}
	return strings.Join(parts, "/"), nil
}

// atomicFile writes to a temporary sibling file and renames it into place on
// commit, refusing to overwrite an existing destination.
type atomicFile struct {
	path      string
	partial   string
	file      *os.File
	committed bool
}

func createAtomicFile(target string) (*atomicFile, error) {
	if dir := filepath.Dir(target); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	partial := target + partialSuffix
	if err := os.Remove(partial); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(partial, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	return &atomicFile{path: target, partial: partial, file: f}, nil
}

func (a *atomicFile) commit() error {
	f := a.file
	a.file = nil
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if _, err := os.Lstat(a.path); err == nil {
		return fmt.Errorf("refusing to overwrite %s: %w", a.path, os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(a.partial, a.path); err != nil {
		return err
	}
	a.committed = true
	return nil
}

func (a *atomicFile) close() error {
	if a.committed {
		return nil
	}
	var errs []error
	if a.file != nil {
		f := a.file
		a.file = nil
		if err := f.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := os.Remove(a.partial); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// extractor writes extracted archive files confined within an os.Root.
type extractor struct {
	root       *os.Root
	windows    bool
	matchLower string
	limit      int
	onExtract  func(path string)
	onSkip     func(path, reason string)
	warn       WarnFunc

	extracted int
	skipped   int
}

func newExtractor(opts ExtractOptions, windows bool) (*extractor, error) {
	dest, err := filepath.Abs(opts.Dest)
	if err != nil {
		return nil, err
	}
	if info, err := os.Lstat(dest); err == nil {
		if !info.IsDir() {
			return nil, fmt.Errorf("destination is not a directory: %s", dest)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dest, 0o700); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return nil, err
	}
	return &extractor{
		root:       root,
		windows:    windows,
		matchLower: strings.ToLower(opts.Match),
		limit:      opts.Limit,
		onExtract:  opts.OnExtract,
		onSkip:     opts.OnSkip,
		warn:       opts.Warn,
	}, nil
}

func (x *extractor) close() error { return x.root.Close() }

func (x *extractor) wants(p string) bool {
	if x.matchLower == "" {
		return true
	}
	return strings.Contains(strings.ToLower(p), x.matchLower)
}

func (x *extractor) full() bool {
	return x.limit > 0 && x.extracted >= x.limit
}

func (x *extractor) summary() ExtractSummary {
	return ExtractSummary{Extracted: x.extracted, Skipped: x.skipped}
}

func (x *extractor) skip(p, reason string) {
	x.skipped++
	if x.onSkip != nil {
		x.onSkip(p, reason)
	}
}

func (x *extractor) mkdirAll(components []string) error {
	rel, err := safeRelPath(components, x.windows)
	if err != nil {
		return err
	}
	return x.root.MkdirAll(rel, 0o700)
}

func (x *extractor) chtimes(components []string, atime, mtime time.Time) error {
	rel, err := safeRelPath(components, x.windows)
	if err != nil {
		return err
	}
	return x.root.Chtimes(rel, atime, mtime)
}

type rootAtomicFile struct {
	root      *os.Root
	rel       string
	partial   string
	file      *os.File
	committed bool
}

func (x *extractor) skipIfExists(components []string, dispPath string) (bool, error) {
	rel, err := safeRelPath(components, x.windows)
	if err != nil {
		return false, err
	}
	if _, err := x.root.Lstat(rel); err == nil {
		x.skip(dispPath, fmt.Sprintf("%s already exists", rel))
		return true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return false, nil
}

func (x *extractor) createFile(components []string) (*rootAtomicFile, error) {
	rel, err := safeRelPath(components, x.windows)
	if err != nil {
		return nil, err
	}
	if dir := path.Dir(rel); dir != "." && dir != "" {
		if err := x.root.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	partial := rel + partialSuffix
	if err := x.root.Remove(partial); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := x.root.OpenFile(partial, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	return &rootAtomicFile{
		root:    x.root,
		rel:     rel,
		partial: partial,
		file:    f,
	}, nil
}

func (af *rootAtomicFile) close() error {
	if af.committed {
		return nil
	}
	var errs []error
	if af.file != nil {
		f := af.file
		af.file = nil
		if err := f.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := af.root.Remove(af.partial); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (x *extractor) commit(af *rootAtomicFile, dispPath string, mtime, atime time.Time) error {
	f := af.file
	af.file = nil
	if err := f.Close(); err != nil {
		return err
	}
	if _, err := af.root.Lstat(af.rel); err == nil {
		x.skip(dispPath, fmt.Sprintf("%s already exists", af.rel))
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := af.root.Rename(af.partial, af.rel); err != nil {
		return err
	}
	af.committed = true
	if !mtime.IsZero() {
		if atime.IsZero() {
			atime = mtime
		}
		if err := af.root.Chtimes(af.rel, atime, mtime); err != nil {
			warnf(x.warn, "%s: cannot set timestamps: %v", af.rel, err)
		}
	}
	x.extracted++
	if x.onExtract != nil {
		x.onExtract(dispPath)
	}
	return nil
}
