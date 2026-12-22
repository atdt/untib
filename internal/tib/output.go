package tib

import (
	"cmp"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const tempPrefix = ".untib-"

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
		if p == "" || p == "." || p == ".." || strings.ContainsAny(p, "/\\\x00") {
			return "", fmt.Errorf("unsafe archive path component %q in %q", p, components)
		}
	}
	return strings.Join(parts, "/"), nil
}

// atomicFile writes to a uniquely named temporary sibling file inside root and
// publishes it to rel on commit, refusing to overwrite an existing destination.
type atomicFile struct {
	root      *os.Root
	ownRoot   bool
	sync      bool
	rel       string
	display   string
	tmp       string
	file      *os.File
	committed bool
}

func createTempIn(root *os.Root, dir string) (string, *os.File, error) {
	var buf [8]byte
	for range 100 {
		_, _ = rand.Read(buf[:])
		name := fmt.Sprintf("%s%x.tmp", tempPrefix, buf)
		if dir != "." {
			name = path.Join(dir, name)
		}
		f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return name, f, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", nil, err
		}
	}
	return "", nil, errors.New("could not create unique temporary file")
}

// publish atomically publishes tmp at dst inside root without replacing an
// existing file, falling back to an Lstat-guarded Rename on filesystems
// without hard-link support (such as FAT32 and exFAT).
func publish(root *os.Root, tmp, dst string) error {
	err := root.Link(tmp, dst)
	if err == nil {
		// dst is already published. Ignore cleanup errors on the extra link.
		_ = root.Remove(tmp)
		return nil
	}
	if errors.Is(err, os.ErrExist) {
		return err
	}
	if _, statErr := root.Lstat(dst); statErr == nil {
		return os.ErrExist
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	if !isLinkUnsupported(err) {
		return err
	}
	return root.Rename(tmp, dst)
}

func createAtomicFileIn(root *os.Root, rel string) (*atomicFile, error) {
	dir := path.Dir(rel)
	if dir != "." {
		if err := root.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	tmp, f, err := createTempIn(root, dir)
	if err != nil {
		return nil, err
	}
	return &atomicFile{
		root: root,
		rel:  rel,
		tmp:  tmp,
		file: f,
	}, nil
}

func createAtomicFile(target string) (*atomicFile, error) {
	dir := filepath.Dir(target)
	if dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	af, err := createAtomicFileIn(root, filepath.Base(target))
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	af.ownRoot = true
	af.sync = true
	af.display = target
	return af, nil
}

func (a *atomicFile) commit() error {
	f := a.file
	a.file = nil
	if a.sync {
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return err
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := publish(a.root, a.tmp, a.rel); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite %s: %w", cmp.Or(a.display, a.rel), os.ErrExist)
		}
		return err
	}
	a.committed = true
	return nil
}

func (a *atomicFile) close() error {
	var errs []error
	if a.file != nil {
		f := a.file
		a.file = nil
		if err := f.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if !a.committed && a.root != nil {
		if err := a.root.Remove(a.tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if a.ownRoot && a.root != nil {
		r := a.root
		a.root = nil
		if err := r.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// extractor writes extracted archive files confined within an os.Root.
type extractor struct {
	root          *os.Root
	windows       bool
	matchLower    string
	limit         int
	onExtract     func(path string)
	onSkip        func(path, reason string)
	onNamedStream func(path, name string)
	onXattr       func(path, name string)
	warn          WarnFunc

	totals ExtractSummary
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
		root:          root,
		windows:       windows,
		matchLower:    strings.ToLower(opts.Match),
		limit:         opts.Limit,
		onExtract:     opts.OnExtract,
		onSkip:        opts.OnSkip,
		onNamedStream: opts.OnNamedStream,
		onXattr:       opts.OnXattr,
		warn:          opts.Warn,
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
	return x.limit > 0 && x.totals.Extracted >= x.limit
}

func (x *extractor) summary() ExtractSummary {
	return x.totals
}

func (x *extractor) skip(p, reason string) {
	x.totals.Skipped++
	if x.onSkip != nil {
		x.onSkip(p, reason)
	}
}

func (x *extractor) skipNamedStream(p, name string) {
	x.totals.SkippedNamedStreams++
	if x.onNamedStream != nil {
		x.onNamedStream(p, name)
	}
}

func (x *extractor) skipXattr(p, name string) {
	x.totals.SkippedXattrs++
	if x.onXattr != nil {
		x.onXattr(p, name)
	}
}

func (x *extractor) mkdirAll(components []string) error {
	rel, err := safeRelPath(components, x.windows)
	if err != nil {
		return err
	}
	return x.root.MkdirAll(rel, 0o700)
}

// setModTime rejects times that overflow int64 nanoseconds, because
// Root.Chtimes would silently set a different date.
func setModTime(root *os.Root, rel string, mtime time.Time) error {
	if !time.Unix(0, mtime.UnixNano()).Equal(mtime) {
		return fmt.Errorf("%s is outside the supported range (1677 to 2262)", mtime.UTC().Format(time.RFC3339))
	}
	return root.Chtimes(rel, mtime, mtime)
}

func (x *extractor) setModTime(components []string, mtime time.Time) error {
	rel, err := safeRelPath(components, x.windows)
	if err != nil {
		return err
	}
	return setModTime(x.root, rel, mtime)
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

func (x *extractor) createFile(components []string) (*atomicFile, error) {
	rel, err := safeRelPath(components, x.windows)
	if err != nil {
		return nil, err
	}
	return createAtomicFileIn(x.root, rel)
}

func (x *extractor) commit(af *atomicFile, dispPath string, mtime time.Time) error {
	if err := af.commit(); errors.Is(err, os.ErrExist) {
		x.skip(dispPath, fmt.Sprintf("%s already exists", af.rel))
		return nil
	} else if err != nil {
		return err
	}
	if !mtime.IsZero() {
		if err := setModTime(af.root, af.rel, mtime); err != nil {
			warnf(x.warn, "%s: modification time not set: %v", af.rel, err)
		}
	}
	x.totals.Extracted++
	if x.onExtract != nil {
		x.onExtract(dispPath)
	}
	return nil
}
