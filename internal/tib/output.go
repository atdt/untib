package tib

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/maphash"
	"io/fs"
	"iter"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

const tempPrefix = ".untib-"

// FAT stores modification times in 2-second steps.
const modTimeTolerance = 2 * time.Second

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
	bad := "/\x00"
	if windows {
		bad = `/\` + "\x00"
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || strings.ContainsAny(p, bad) {
			return "", fmt.Errorf("unsafe archive path component %q in %q", p, components)
		}
	}
	return strings.Join(parts, "/"), nil
}

func percentByte(s string) (byte, bool) {
	if len(s) < 3 || s[0] != '%' {
		return 0, false
	}
	var b [1]byte
	_, err := hex.Decode(b[:], []byte(s[1:3]))
	return b[0], err == nil
}

// Escape literal %XX sequences too, so they cannot collide with encoded names.
func encodeWindowsComponent(s string) (string, bool) {
	var b strings.Builder
	start := 0
	for i := range len(s) {
		c := s[i]
		_, escape := percentByte(s[i:])
		trailing := i == len(s)-1 && (c == '.' || c == ' ')
		if escape || trailing || c < 0x20 || strings.IndexByte(`\<>:"|?*`, c) >= 0 {
			b.WriteString(s[start:i])
			fmt.Fprintf(&b, "%%%02X", c)
			start = i + 1
		}
	}
	if start != 0 {
		b.WriteString(s[start:])
		s = b.String()
	}
	// Once separators and colons are escaped, IsLocal checks for device names.
	if len(s) > 0 && !filepath.IsLocal(s) {
		return fmt.Sprintf("%%%02X%s", s[0], s[1:]), true
	}
	return s, start != 0
}

func hostSafeRelPath(components []string, windowsBackup bool) (string, bool, error) {
	rel, err := safeRelPath(components, windowsBackup)
	if err != nil {
		return "", false, err
	}
	if runtime.GOOS != "windows" {
		return rel, false, nil
	}
	parts := strings.Split(rel, "/")
	renamed := false
	for i, p := range parts {
		if enc, ok := encodeWindowsComponent(p); ok {
			parts[i] = enc
			renamed = true
		}
	}
	if !renamed {
		return rel, false, nil
	}
	return strings.Join(parts, "/"), true, nil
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
// existing file. Filesystems such as FAT32 and exFAT have no hard links, so it
// falls back to publishByRename there.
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
	return publishByRename(root, tmp, dst)
}

// publishByRename creates dst as an empty file, which fails if dst exists, and
// then replaces that file with tmp.
func publishByRename(root *os.Root, tmp, dst string) error {
	f, err := root.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = f.Close()
	if err == nil {
		err = root.Rename(tmp, dst)
	}
	if err != nil {
		_ = root.Remove(dst)
	}
	return err
}

// createAtomicFileIn requires rel's folder to exist.
func createAtomicFileIn(root *os.Root, rel string) (*atomicFile, error) {
	tmp, f, err := createTempIn(root, path.Dir(rel))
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

// createAtomicFile creates a temporary file in target's directory, which must
// already exist.
func createAtomicFile(target string) (*atomicFile, error) {
	root, err := os.OpenRoot(filepath.Dir(target))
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
	dest          string
	root          *os.Root
	windows       bool
	patterns      *Patterns
	limit         int
	onExtract     func(path string, size int64)
	onSkip        func(path, reason string)
	onExisting    func(path string, differs bool)
	onNamedStream func(path, name string)
	onXattr       func(path, name string)
	onError       ErrorFunc
	warn          WarnFunc

	// keepGoing reports a file that cannot be read or created, and continues.
	keepGoing bool
	// dirs holds the folders known to exist. The value is true for those that
	// this extractor created.
	dirs map[string]bool
	// written holds hashes of the normalized paths of files this run created.
	written map[uint64]struct{}
	seed    maphash.Seed
	totals  ExtractSummary
}

// CheckDestination reports whether dest already exists and rejects non-directories.
func CheckDestination(dest string) (bool, error) {
	info, err := os.Stat(dest)
	if errors.Is(err, os.ErrNotExist) {
		if _, err := os.Lstat(dest); err == nil {
			return false, fmt.Errorf("destination is a broken symbolic link: %s", dest)
		}
		// Walk up to the nearest existing ancestor; on Windows, os.Stat below a
		// regular file returns ERROR_PATH_NOT_FOUND (os.ErrNotExist), not ENOTDIR.
		for prev := filepath.Clean(dest); ; {
			cur := filepath.Dir(prev)
			if cur == prev {
				break
			}
			pinfo, perr := os.Stat(cur)
			if errors.Is(perr, os.ErrNotExist) {
				if _, lerr := os.Lstat(cur); lerr == nil {
					return false, fmt.Errorf("destination is a broken symbolic link: %s", cur)
				}
				prev = cur
				continue
			}
			if perr != nil {
				return false, perr
			}
			if !pinfo.IsDir() {
				return false, fmt.Errorf("destination is not a directory: %s", cur)
			}
			break
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() {
		return false, fmt.Errorf("destination is not a directory: %s", dest)
	}
	return true, nil
}

func newExtractor(opts ExtractOptions, windows bool, warn WarnFunc) (*extractor, error) {
	if opts.Dest == "" {
		return nil, errors.New("destination directory is required")
	}
	dest, err := filepath.Abs(opts.Dest)
	if err != nil {
		return nil, err
	}
	exists, err := CheckDestination(dest)
	if err != nil {
		return nil, err
	}
	var root *os.Root
	if exists {
		root, err = os.OpenRoot(dest)
		if err != nil {
			return nil, err
		}
	}
	return &extractor{
		dest:          dest,
		root:          root,
		windows:       windows,
		patterns:      opts.Patterns,
		limit:         opts.Limit,
		onExtract:     opts.OnExtract,
		onSkip:        opts.OnSkip,
		onExisting:    opts.OnExisting,
		onNamedStream: opts.OnNamedStream,
		onXattr:       opts.OnXattr,
		onError:       opts.OnError,
		warn:          warn,
		dirs:          make(map[string]bool),
		written:       make(map[uint64]struct{}),
		seed:          maphash.MakeSeed(),
	}, nil
}

func (x *extractor) close() error {
	if x.root == nil {
		return nil
	}
	return x.root.Close()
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

func (x *extractor) fail(p string, err error) {
	x.totals.Failed++
	reportError(x.onError, x.warn, p, err)
}

// recoverFrom reports err if it concerns only the path p and the extractor may
// continue. Otherwise it returns err.
func (x *extractor) recoverFrom(p string, err error) error {
	var source sourceError
	fromSource := errors.As(err, &source)
	if err == nil || !x.keepGoing || !fromSource && !isPathProblem(err) {
		return err
	}
	if fromSource {
		err = source.error
	}
	x.fail(p, trimPathError(err))
	return nil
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

func (x *extractor) checkPath(components []string, dispPath string) (string, bool, bool) {
	rel, renamed, err := hostSafeRelPath(components, x.windows)
	if err != nil {
		x.skip(dispPath, err.Error())
		return "", false, false
	}
	if link := x.linkIn(rel); link != "" {
		x.skip(dispPath, fmt.Sprintf("%s already exists and is not an ordinary file or folder", link))
		return "", false, false
	}
	return rel, renamed, true
}

// prefixes yields each leading part of a slash-separated path, shortest first,
// ending with the path itself.
func prefixes(rel string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for i := range len(rel) {
			if rel[i] == '/' && !yield(rel[:i]) {
				return
			}
		}
		yield(rel)
	}
}

// isLink reports whether mode is that of a symbolic link or Windows junction.
// Junctions are irregular, but so are OneDrive folders, which are also folders.
func isLink(mode fs.FileMode) bool {
	return !mode.IsDir() && mode&(fs.ModeSymlink|fs.ModeIrregular) != 0
}

// linkIn returns the first part of rel that exists as a link, or "". Without
// this check, os.Root would follow links that stay inside the destination.
func (x *extractor) linkIn(rel string) string {
	if x.root == nil {
		return ""
	}
	for p := range prefixes(rel) {
		if _, ok := x.dirs[p]; ok {
			continue
		}
		info, err := x.root.Lstat(p)
		if err != nil {
			break
		}
		if isLink(info.Mode()) {
			return p
		}
		if !info.IsDir() {
			break
		}
		x.dirs[p] = false
	}
	return ""
}

func (x *extractor) makeDirs(rel string) error {
	if x.root == nil {
		if err := os.MkdirAll(x.dest, 0o700); err != nil {
			return err
		}
		root, err := os.OpenRoot(x.dest)
		if err != nil {
			return err
		}
		x.root = root
	}
	if rel == "." {
		return nil
	}
	for p := range prefixes(rel) {
		if _, ok := x.dirs[p]; ok {
			continue
		}
		err := x.root.Mkdir(p, 0o700)
		if err != nil {
			info, statErr := x.root.Lstat(p)
			if statErr != nil || !info.IsDir() {
				return err
			}
		}
		x.dirs[p] = err == nil
	}
	return nil
}

func (x *extractor) createAt(rel string) (*atomicFile, error) {
	if err := x.makeDirs(path.Dir(rel)); err != nil {
		return nil, err
	}
	return createAtomicFileIn(x.root, rel)
}

func (x *extractor) mkdirAll(components []string) error {
	rel, renamed, err := hostSafeRelPath(components, x.windows)
	if err != nil {
		return err
	}
	if err := x.makeDirs(rel); err != nil {
		return err
	}
	if renamed {
		warnf(x.warn, "%s: extracted as %s", displayPath(components), rel)
	}
	return nil
}

func canSetModTime(mtime time.Time) bool {
	return time.Unix(0, mtime.UnixNano()).Equal(mtime)
}

// setModTime rejects times that overflow int64 nanoseconds, because
// Root.Chtimes would silently set a different date.
func setModTime(root *os.Root, rel string, mtime time.Time) error {
	if !canSetModTime(mtime) {
		return fmt.Errorf("%s is outside the supported range (1677 to 2262)", mtime.UTC().Format(time.RFC3339))
	}
	return root.Chtimes(rel, mtime, mtime)
}

// setModTime sets a folder's time, unless the folder already existed.
func (x *extractor) setModTime(components []string, mtime time.Time) error {
	rel, _, err := hostSafeRelPath(components, x.windows)
	if err != nil {
		return err
	}
	if !x.dirs[rel] {
		return nil
	}
	return setModTime(x.root, rel, mtime)
}

func (x *extractor) pathHash(rel string) uint64 {
	return maphash.String(x.seed, normalizePath(rel))
}

// skipIfExists compares an existing file with the archive's size and mtime. A
// negative size or zero mtime is unknown.
func (x *extractor) skipIfExists(rel, dispPath string, size int64, mtime time.Time) (bool, error) {
	if x.root == nil {
		return false, nil
	}
	info, err := x.root.Lstat(rel)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		x.skip(dispPath, fmt.Sprintf("%s already exists and is not an ordinary file", rel))
		return true, nil
	}
	// Archive paths that differ only in case can name the same file on disk.
	if _, ok := x.written[x.pathHash(rel)]; ok {
		x.skip(dispPath, "name conflict")
		return true, nil
	}
	differs := size >= 0 && info.Size() != size ||
		!mtime.IsZero() && canSetModTime(mtime) && info.ModTime().Sub(mtime).Abs() > modTimeTolerance
	x.totals.Skipped++
	x.totals.Existing++
	if differs {
		x.totals.Differing++
	}
	if x.onExisting != nil {
		x.onExisting(dispPath, differs)
	}
	return true, nil
}

func (x *extractor) createFile(components []string) (*atomicFile, error) {
	rel, _, err := hostSafeRelPath(components, x.windows)
	if err != nil {
		return nil, err
	}
	return x.createAt(rel)
}

func (x *extractor) commit(af *atomicFile, dispPath string, mtime time.Time) error {
	info, err := af.file.Stat()
	if err != nil {
		return err
	}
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
	x.written[x.pathHash(af.rel)] = struct{}{}
	x.totals.Extracted++
	if x.onExtract != nil {
		x.onExtract(dispPath, info.Size())
	}
	return nil
}

type extractEntry struct {
	components []string
	path       string
	kind       string // "dir", "file", or another kind (requires skipReason)
	size       int64  // -1 if unknown; used only for files
	mtime      time.Time
	skipReason string
	write      func(f *os.File) error
	afterMeta  func()
	executable func() bool // nil if the format has no POSIX modes
}

// The caller selects paths before opening files or preparing their contents.
func (x *extractor) extractEntries(ctx context.Context, entries iter.Seq[extractEntry]) (ExtractSummary, error) {
	type dirTime struct {
		rel   string
		path  string
		mtime time.Time
	}
	var dirTimes []dirTime

	extractFile := func(e extractEntry, rel string, renamed bool) error {
		if skipped, err := x.skipIfExists(rel, e.path, e.size, e.mtime); skipped || err != nil {
			return err
		}
		af, err := x.createAt(rel)
		if err != nil {
			return err
		}
		defer af.close()

		if err := e.write(af.file); err != nil {
			if x.keepGoing || ctx.Err() != nil && errors.Is(err, ctx.Err()) {
				return err
			}
			return fmt.Errorf("%s: %w", e.path, err)
		}
		if e.afterMeta != nil {
			e.afterMeta()
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if runtime.GOOS != "windows" && e.executable != nil && e.executable() {
			if err := af.file.Chmod(0o700); err != nil {
				warnf(x.warn, "%s: not made executable: %v", e.path, err)
			}
		}
		if err := x.commit(af, e.path, e.mtime); err != nil {
			return err
		}
		if renamed {
			warnf(x.warn, "%s: extracted as %s", e.path, rel)
		}
		return nil
	}

	for e := range entries {
		if err := ctx.Err(); err != nil {
			return x.summary(), err
		}
		if e.skipReason != "" {
			x.skip(e.path, e.skipReason)
			continue
		}
		rel, renamed, ok := x.checkPath(e.components, e.path)
		if !ok {
			continue
		}
		switch e.kind {
		case "dir":
			if err := x.makeDirs(rel); err != nil {
				if err := x.recoverFrom(e.path, err); err != nil {
					return x.summary(), err
				}
				continue
			}
			if renamed {
				warnf(x.warn, "%s: extracted as %s", e.path, rel)
			}
			if e.afterMeta != nil {
				e.afterMeta()
			}
			if !e.mtime.IsZero() && x.dirs[rel] {
				dirTimes = append(dirTimes, dirTime{rel: rel, path: e.path, mtime: e.mtime})
			}
		case "file":
			if err := x.recoverFrom(e.path, extractFile(e, rel, renamed)); err != nil {
				return x.summary(), err
			}
		default:
			x.skip(e.path, fmt.Sprintf("unsupported item kind %q", e.kind))
		}
		if x.full() {
			break
		}
	}

	if err := ctx.Err(); err != nil {
		return x.summary(), err
	}

	// Apply directory timestamps bottom-up so child writes do not overwrite them.
	for _, dt := range slices.Backward(dirTimes) {
		if err := setModTime(x.root, dt.rel, dt.mtime); err != nil {
			warnf(x.warn, "%s: modification time not set: %v", dt.path, err)
		}
	}
	return x.summary(), nil
}
