package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/atdt/untib/internal/nbd"
	"github.com/atdt/untib/internal/tib"
	"golang.org/x/term"
)

// Set at link time by release builds via -ldflags "-X main.version=...".
var version = ""

func currentVersion() string {
	info, _ := debug.ReadBuildInfo()
	return resolveVersion(version, info)
}

func resolveVersion(injected string, info *debug.BuildInfo) string {
	if injected != "" {
		return strings.TrimPrefix(injected, "v")
	}
	if info != nil {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			return strings.TrimPrefix(v, "v")
		}
		var rev string
		var dirty bool
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				dirty = s.Value == "true"
			}
		}
		if rev != "" {
			if len(rev) > 7 {
				rev = rev[:7]
			}
			if dirty {
				return "dev+" + rev + "-dirty"
			}
			return "dev+" + rev
		}
	}
	return "dev"
}

// numFlag parses a decimal or 0x-prefixed int64 and records whether it was set.
type numFlag struct {
	val int64
	set bool
}

func (n *numFlag) String() string {
	if !n.set {
		return ""
	}
	return strconv.FormatInt(n.val, 10)
}

func (n *numFlag) Set(s string) error {
	base := 10
	digits := s
	if rest, ok := strings.CutPrefix(s, "0x"); ok {
		base, digits = 16, rest
	} else if rest, ok := strings.CutPrefix(s, "0X"); ok {
		base, digits = 16, rest
	}
	if base == 16 && (strings.HasPrefix(digits, "+") || strings.HasPrefix(digits, "-")) {
		return fmt.Errorf("invalid integer %q", s)
	}
	v, err := strconv.ParseInt(digits, base, 64)
	if err != nil {
		return fmt.Errorf("invalid integer %q", s)
	}
	n.val = v
	n.set = true
	return nil
}

// partitionFlag parses a 1-based partition number or drive letter (such as C: or C).
type partitionFlag struct {
	num   int
	drive string // uppercase letter + ":", e.g. "C:"
	set   bool
}

func (p *partitionFlag) String() string {
	if !p.set {
		return ""
	}
	if p.drive != "" {
		return p.drive
	}
	return strconv.Itoa(p.num)
}

func (p *partitionFlag) Set(s string) error {
	if (len(s) == 1 || (len(s) == 2 && s[1] == ':')) &&
		((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) {
		p.num = 0
		p.drive = strings.ToUpper(s[:1]) + ":"
		p.set = true
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return errors.New("expected a number from 1 or a drive letter such as C:")
	}
	if n < 1 {
		return errors.New("must be >= 1")
	}
	p.num = n
	p.drive = ""
	p.set = true
	return nil
}

func formatPartitionLines(parts []tib.DiskDescriptor, markUnsupported bool) string {
	var b strings.Builder
	for _, d := range parts {
		suffix := ""
		if markUnsupported && !d.SupportsFileAccess() {
			suffix = "[use rebuild or serve]"
		}
		b.WriteString("\n" + strings.TrimSpace(formatVolumeLine(d, suffix)))
	}
	return b.String()
}

func (p partitionFlag) resolve(snap tib.Snapshot, markUnsupported bool) (int, error) {
	if !p.set {
		return 0, nil
	}
	ds, ok := snap.(tib.DiskSnapshot)
	if !ok {
		return 0, errors.New("-partition applies only to disk images, and this is a file-level backup")
	}
	return p.resolveFrom(ds.Partitions(), markUnsupported)
}

func (p partitionFlag) resolveFrom(parts []tib.DiskDescriptor, markUnsupported bool) (int, error) {
	if len(parts) == 0 {
		return 0, errors.New("the disk image lists no partitions; use untib rebuild or untib serve")
	}
	if p.drive == "" {
		if slices.ContainsFunc(parts, func(d tib.DiskDescriptor) bool { return d.Partition == p.num }) {
			return p.num, nil
		}
		return 0, fmt.Errorf("no partition %d; available partitions:%s", p.num, formatPartitionLines(parts, markUnsupported))
	}
	var matches []tib.DiskDescriptor
	for _, d := range parts {
		if strings.EqualFold(d.Drive, p.drive) {
			matches = append(matches, d)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0].Partition, nil
	case 0:
		return 0, fmt.Errorf("no partition %s; available partitions:%s", p.drive, formatPartitionLines(parts, markUnsupported))
	default:
		return 0, fmt.Errorf("multiple partitions have drive letter %s; pass -partition with a number:%s", p.drive, formatPartitionLines(matches, markUnsupported))
	}
}

type app struct {
	stdin    io.Reader
	stdout   io.Writer
	stderr   io.Writer
	isTTY    func() bool
	readPass func(ctx context.Context, prompt string) (string, error)
	getenv   func(string) string
	// termWidth returns the columns of stderr, or 0 if it is not a terminal.
	termWidth func() int
}

func defaultApp() *app {
	a := new(app)
	*a = app{
		stdin:  os.Stdin,
		stdout: os.Stdout,
		stderr: os.Stderr,
		isTTY:  func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
		readPass: func(ctx context.Context, prompt string) (string, error) {
			fd := int(os.Stdin.Fd())
			return readPassword(ctx, prompt, a.stderr,
				func() (*term.State, error) { return term.GetState(fd) },
				func(s *term.State) error { return term.Restore(fd, s) },
				func() ([]byte, error) { return term.ReadPassword(fd) },
			)
		},
		getenv: os.Getenv,
		termWidth: func() int {
			if os.Getenv("TERM") == "dumb" {
				return 0
			}
			width, _, err := term.GetSize(int(os.Stderr.Fd()))
			if err != nil {
				return 0
			}
			return width
		},
	}
	return a
}

// readPassword prompts on stderr and reads a password, returning promptly with
// the terminal state restored if ctx is canceled (term.ReadPassword blocks in
// read(2), which SA_RESTART resumes when signal.NotifyContext catches SIGINT).
func readPassword(
	ctx context.Context,
	prompt string,
	stderr io.Writer,
	getState func() (*term.State, error),
	restore func(*term.State) error,
	read func() ([]byte, error),
) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	oldState, err := getState()
	if err != nil {
		return "", err
	}
	if _, err := fmt.Fprint(stderr, prompt); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		fmt.Fprintln(stderr)
		return "", err
	}

	type result struct {
		pass []byte
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		b, err := read()
		ch <- result{b, err}
	}()

	select {
	case res := <-ch:
		fmt.Fprintln(stderr)
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return string(res.pass), res.err
	case <-ctx.Done():
		err := ctx.Err()
		if restoreErr := restore(oldState); restoreErr != nil {
			err = errors.Join(err, restoreErr)
		}
		fmt.Fprintln(stderr)
		return "", err
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	code := defaultApp().run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

func (a *app) run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		a.printUsage(a.stderr)
		return 2
	}
	if args[0] == "help" && len(args) > 1 {
		args = []string{args[1], "-h"}
	}
	switch args[0] {
	case "-h", "-help", "--help", "help":
		a.printUsage(a.stdout)
		return 0
	case "-version", "--version", "version":
		fmt.Fprintf(a.stdout, "untib %s\n", currentVersion())
		return 0
	}

	var err error
	switch args[0] {
	case "info":
		err = a.cmdInfo(ctx, args[1:])
	case "verify":
		err = a.cmdVerify(ctx, args[1:])
	case "list":
		err = a.cmdList(ctx, args[1:])
	case "extract":
		err = a.cmdExtract(ctx, args[1:])
	case "rebuild":
		err = a.cmdRebuild(ctx, args[1:])
	case "serve":
		err = a.cmdServe(ctx, args[1:])
	default:
		if info, err := os.Stat(args[0]); err == nil && info.Mode().IsRegular() {
			name := printable(args[0])
			fmt.Fprintf(a.stderr, "untib: \"%s\" is a file, not a command; try: untib info %s\n", name, quoteArg(args[0]))
			return 2
		}
		fmt.Fprintf(a.stderr, "untib: unknown command %q\n\n", args[0])
		a.printUsage(a.stderr)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		if errors.Is(err, errReported) {
			return 1
		}
		if err == context.Canceled {
			fmt.Fprintln(a.stderr, "untib: interrupted")
			return 1
		}
		fmt.Fprintf(a.stderr, "untib: %s\n", printableLines(err.Error()))
		if errors.Is(err, errPartialRebuild) {
			return 3
		}
		return 1
	}
	return 0
}

func (a *app) printUsage(w io.Writer) {
	fmt.Fprint(w, `Read, extract, and mount Acronis .tib and .tibx archives.

Usage:
  untib <command> [flags] <archive> [...]

Commands:
  info      Describe an archive's volumes, snapshots, and partitions
  verify    Verify an archive's headers, checksums, and streams
  list      List files in a file-level backup or an NTFS, FAT or exFAT partition
  extract   Extract files from either
  rebuild   Rebuild a disk or partition backup as a sparse raw image
  serve     Serve a disk or partition backup read-only over NBD
  version   Print version information

Run 'untib <command> -h' for command-specific flags.
`)
}

func anyFlagSet(fs *flag.FlagSet, names ...string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if slices.Contains(names, f.Name) {
			found = true
		}
	})
	return found
}

type intMinCheck struct {
	name   string
	ptr    *int
	minVal int
}

type commandFlags struct {
	*flag.FlagSet
	app          *app
	name         string
	usage        string
	notes        string
	password     string
	passwordFile string
	minChecks    []intMinCheck
}

func (a *app) newFlagSet(name, posUsage string) *commandFlags {
	usage := fmt.Sprintf("untib %s [flags] %s", name, posUsage)
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	// parsePos prints errors and help itself. FlagSet would print the full
	// help after every error.
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	cf := &commandFlags{
		FlagSet: fs,
		app:     a,
		name:    name,
		usage:   usage,
	}
	fs.StringVar(&cf.password, "password", "", "password for an encrypted archive (or set UNTIB_PASSWORD)")
	fs.StringVar(&cf.passwordFile, "password-file", "", "read password from a file (or '-' for stdin)")
	return cf
}

func (f *commandFlags) printHelp(w io.Writer) {
	fmt.Fprintf(w, "Usage: %s\n", f.usage)
	f.SetOutput(w)
	f.PrintDefaults()
	fmt.Fprint(w, f.notes)
}

func (f *commandFlags) intMinVar(p *int, name string, value, minVal int, usage string) {
	f.IntVar(p, name, value, usage)
	f.minChecks = append(f.minChecks, intMinCheck{name: name, ptr: p, minVal: minVal})
}

func (f *commandFlags) parse(args []string, wantPos int) ([]string, error) {
	return f.parsePos(args, wantPos, wantPos)
}

func (f *commandFlags) parseAtLeast(args []string, minPos int) ([]string, error) {
	return f.parsePos(args, minPos, -1)
}

func (f *commandFlags) parsePos(args []string, minPos, maxPos int) ([]string, error) {
	pos, err := parseInterspersed(f.FlagSet, args)
	if errors.Is(err, flag.ErrHelp) {
		f.printHelp(f.app.stdout)
		return nil, err
	}
	if err != nil {
		fmt.Fprintf(f.app.stderr, "untib: %s\nRun 'untib %s -h' for usage.\n", printable(err.Error()), f.name)
		return nil, errReported
	}
	if len(pos) < minPos || (maxPos >= 0 && len(pos) > maxPos) {
		return nil, fmt.Errorf("usage: %s", f.usage)
	}
	if anyFlagSet(f.FlagSet, "password") && anyFlagSet(f.FlagSet, "password-file") {
		return nil, errors.New("pass only one of -password and -password-file")
	}
	var errs []error
	for _, c := range f.minChecks {
		if anyFlagSet(f.FlagSet, c.name) && *c.ptr < c.minVal {
			errs = append(errs, fmt.Errorf("-%s must be >= %d (got %d)", c.name, c.minVal, *c.ptr))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return pos, nil
}

func readLine(ctx context.Context, r io.Reader) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := bufio.NewReader(r).ReadString('\n')
		ch <- result{line, err}
	}()
	select {
	case res := <-ch:
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return res.line, res.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (f *commandFlags) explicitPassword(ctx context.Context) (tib.PasswordFunc, error) {
	if anyFlagSet(f.FlagSet, "password") {
		return tib.StaticPassword(f.password), nil
	}
	if anyFlagSet(f.FlagSet, "password-file") {
		var raw string
		if f.passwordFile == "-" {
			line, err := readLine(ctx, f.app.stdin)
			if err != nil && !errors.Is(err, io.EOF) {
				return nil, err
			}
			raw = line
		} else {
			b, err := os.ReadFile(f.passwordFile)
			if err != nil {
				return nil, err
			}
			raw = string(b)
		}
		pw := strings.TrimSuffix(strings.TrimSuffix(raw, "\n"), "\r")
		return tib.StaticPassword(pw), nil
	}
	if env := f.app.getenv("UNTIB_PASSWORD"); env != "" {
		return tib.StaticPassword(env), nil
	}
	return nil, nil
}

func (f *commandFlags) resolvePassword(ctx context.Context) (tib.PasswordFunc, error) {
	pw, err := f.explicitPassword(ctx)
	if err != nil || pw != nil {
		return pw, err
	}
	if f.app.isTTY != nil && f.app.isTTY() {
		return func(string) (string, error) { return f.app.readPass(ctx, "Password: ") }, nil
	}
	return nil, nil
}

func (f *commandFlags) openArchive(path string) (tib.Archive, error) {
	arch, err := tib.Open(path)
	if err != nil {
		return nil, err
	}
	if anyFlagSet(f.FlagSet, "password", "password-file") && !tib.SupportsEncryption(arch) {
		arch.Close()
		return nil, errors.New("this archive format does not support encryption")
	}
	return arch, nil
}

func (f *commandFlags) openSnapshotWith(ctx context.Context, path string, snapshotNum int, wantDisk bool, preCheck func(tib.Archive) error) (tib.Archive, tib.Snapshot, error) {
	arch, err := f.openArchive(path)
	if err != nil {
		return nil, nil, err
	}
	if err := preCheck(arch); err != nil {
		arch.Close()
		return nil, nil, err
	}
	pw, err := f.resolvePassword(ctx)
	if err != nil {
		arch.Close()
		return nil, nil, err
	}
	snap, err := arch.OpenSnapshot(ctx, tib.SnapshotOptions{
		Number:   snapshotNum,
		Password: pw,
		Warn:     f.app.warnFunc(),
	})
	if err != nil {
		arch.Close()
		return nil, nil, err
	}
	if wantDisk {
		if _, ok := snap.(tib.DiskSnapshot); !ok {
			arch.Close()
			return nil, nil, errors.New("not a disk image; use untib list or untib extract")
		}
	}
	if snapshotNum == 0 && snap.Number() > 1 {
		fmt.Fprintf(f.app.stderr, "reading snapshot %d (latest)\n", snap.Number())
	}
	return arch, snap, nil
}

func (f *commandFlags) openSnapshot(ctx context.Context, path string, snapshotNum int, hasPart bool) (tib.Archive, tib.Snapshot, error) {
	return f.openSnapshotWith(ctx, path, snapshotNum, false, func(arch tib.Archive) error {
		if hasPart && tib.IsFileSnapshot(arch, snapshotNum) {
			return errors.New("-partition applies only to disk images, and this is a file-level backup")
		}
		return nil
	})
}

func (f *commandFlags) openDiskSnapshot(ctx context.Context, path string, snapshotNum, diskNum int) (tib.Archive, tib.DiskSnapshot, error) {
	arch, snap, err := f.openSnapshotWith(ctx, path, snapshotNum, true, func(arch tib.Archive) error {
		if tib.IsFileSnapshot(arch, snapshotNum) {
			return errors.New("not a disk image; use untib list or untib extract")
		}
		if diskNum != 0 && !tib.SupportsDiskSelection(arch) {
			return errors.New("-disk is only supported for .tibx archives")
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return arch, snap.(tib.DiskSnapshot), nil
}

func (a *app) warnFunc() tib.WarnFunc {
	return func(msg string) {
		fmt.Fprintf(a.stderr, "warning: %s\n", printableLines(msg))
	}
}

// startStatus sends later output through the status line, so that they do not
// overwrite each other. The caller must stop it.
func (a *app) startStatus() *statusLine {
	s := &statusLine{stderr: a.stderr, width: a.termWidth, done: make(chan struct{})}
	if s.width == nil {
		s.width = func() int { return 0 }
	}
	a.stdout = statusWriter{s, a.stdout}
	a.stderr = statusWriter{s, a.stderr}
	if s.width() > 0 {
		go s.spin()
	}
	return s
}

func progressFunc(status *statusLine) tib.ProgressFunc {
	return func(done, total int, doneBytes, totalBytes int64, elapsed time.Duration) {
		status.update(time.Now(), formatProgress(done, total, doneBytes, totalBytes, elapsed))
	}
}

// readErrors prints and counts the paths that could not be read.
type readErrors struct {
	app   *app
	count int
}

func (r *readErrors) report(path string, err error) {
	r.count++
	fmt.Fprintf(r.app.stderr, "error: %s: %s\n", printable(path), printableLines(err.Error()))
}

func (r *readErrors) err() error {
	switch r.count {
	case 0:
		return nil
	case 1:
		return errors.New("1 file or folder could not be processed completely")
	}
	return fmt.Errorf("%d files or folders could not be processed completely", r.count)
}

var errPartialRebuild = errors.New("the image is incomplete")

// errReported indicates the command already printed its error lines to stderr.
var errReported = errors.New("")

func (a *app) finishMatched(patterns *tib.Patterns, failed *readErrors) error {
	unmatched := patterns.Unmatched()
	if len(unmatched) == 0 {
		return failed.err()
	}
	suffix := ""
	if patterns.DirErrors() {
		suffix = " (some folders could not be read)"
	}
	for _, pat := range unmatched {
		fmt.Fprintf(a.stderr, "untib: no paths match \"%s\"%s\n", printable(pat), suffix)
		if hint := patterns.Hint(pat); hint != "" {
			fmt.Fprintf(a.stderr, "  %s\n", printable(hint))
		}
	}
	if err := failed.err(); err != nil {
		return err
	}
	return errReported
}

func quoteArg(s string) string {
	s = printable(s)
	if strings.ContainsAny(s, " \t") {
		return `"` + s + `"`
	}
	return s
}

// describeChoices adds the disks or partitions to an error that asks for one.
func describeChoices(err error) error {
	var choosePart *tib.ErrNoPartitionChosen
	var chooseDisk *tib.ErrNoDiskChosen
	switch {
	case errors.As(err, &choosePart):
		return fmt.Errorf("%w:%s", err, formatPartitionLines(choosePart.Partitions, true))
	case errors.As(err, &chooseDisk):
		var b strings.Builder
		for _, d := range chooseDisk.Disks {
			b.WriteString("\n" + strings.TrimSpace(formatVolumeLine(d, "")))
		}
		return fmt.Errorf("%w:%s", err, b.String())
	default:
		return err
	}
}

func describePartitionError(err error, archive string, snapshotNum int) error {
	var unsup *tib.ErrUnsupportedPartitionFS
	if !errors.As(err, &unsup) {
		return describeChoices(err)
	}
	label := ""
	if unsup.FSType != "" {
		label = " (" + unsup.FSType + ")"
	}
	var flags []string
	if snapshotNum != 0 {
		flags = append(flags, fmt.Sprintf("-snapshot %d", snapshotNum))
	}
	flags = append(flags, fmt.Sprintf("-partition %d", unsup.Partition))
	flagStr := strings.Join(flags, " ")
	archArg := quoteArg(archive)
	return fmt.Errorf("partition %d%s is not NTFS, FAT or exFAT; to extract a raw image, run:\nuntib rebuild %s %s partition-%d.img\n(or use untib serve %s %s)",
		unsup.Partition, label, flagStr, archArg, unsup.Partition, flagStr, archArg)
}

const partitionUsage = "partition number from 1 or drive letter (e.g. C:), for a disk image (default: the only one)"

const patternHelp = `
Patterns match whole path components, ignoring case, with / as the separator.
* and ? match within one name; ** matches zero or more folders. Quote wildcards
so the shell does not expand them. A folder matches everything inside it, and /
means the root. A leading / anchors to the path as 'untib list' prints it (Linux
.tibx backups start with a device such as sda1/ and Windows file-level backups
with a drive letter such as C:/; omit the leading / to match at any depth).
`

type boolFlag interface {
	IsBoolFlag() bool
}

// parseInterspersed parses flags anywhere in args (honoring "--" to end flag
// parsing) and returns the remaining positional arguments in order.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var flagArgs, pos []string
	for len(args) > 0 {
		arg := args[0]
		if arg == "--" {
			pos = append(pos, args[1:]...)
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			pos = append(pos, arg)
			args = args[1:]
			continue
		}
		name := strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-")
		name, _, hasEq := strings.Cut(name, "=")
		n := 1
		if !hasEq {
			if fl := fs.Lookup(name); fl != nil {
				if bf, ok := fl.Value.(boolFlag); !ok || !bf.IsBoolFlag() {
					n = min(2, len(args))
				}
			}
		}
		flagArgs = append(flagArgs, args[:n]...)
		args = args[n:]
	}
	if err := fs.Parse(flagArgs); err != nil {
		return nil, err
	}
	return pos, nil
}

func (a *app) cmdInfo(ctx context.Context, args []string) error {
	fs := a.newFlagSet("info", "<archive>")
	var verbose bool
	var mapOff, mapEnd numFlag
	fs.BoolVar(&verbose, "v", false, "show detailed metadata, config XML, and chunk map geometry")
	fs.Var(&mapOff, "map-offset", "advanced: stream offset of a raw chunk map for damaged-archive recovery (decimal or 0x hex; see TIB_FORMAT.md)")
	fs.Var(&mapEnd, "map-end", "advanced: stream offset where the raw chunk map ends (damaged-archive recovery; see TIB_FORMAT.md)")

	pos, err := fs.parse(args, 1)
	if err != nil {
		return err
	}
	if mapOff.set != mapEnd.set {
		return errors.New("pass both -map-offset and -map-end")
	}
	if mapOff.set {
		pwFunc, err := fs.resolvePassword(ctx)
		if err != nil {
			return err
		}
		m, err := tib.InspectRawMap(pos[0], tib.MapRange{Offset: mapOff.val, End: mapEnd.val}, pwFunc)
		if err != nil {
			return err
		}
		printChunkMapDetails(a.stdout, m, "")
		return nil
	}

	arch, err := fs.openArchive(pos[0])
	if err != nil {
		return err
	}
	defer arch.Close()

	pwFunc, err := fs.explicitPassword(ctx)
	if err != nil {
		return err
	}
	opts := tib.InfoOptions{
		Verbose:  verbose,
		Password: pwFunc,
		Warn:     a.warnFunc(),
	}
	rep, err := arch.Info(opts)
	if err != nil {
		return err
	}
	printInfoHeader(a.stdout, rep, verbose)
	showPassHint := pwFunc == nil
	if method := rep.SkippedEncryption(); showPassHint && method != "" && a.isTTY != nil && a.isTTY() {
		showPassHint = false
		pw, err := a.readPass(ctx, fmt.Sprintf("Password (%s, enter to skip): ", method))
		if err != nil {
			return err
		}
		if pw == "" {
			printInfoSnapshots(a.stdout, rep, verbose, false)
			return nil
		}
		opts.Password = tib.StaticPassword(pw)
		rep, err = arch.Info(opts)
		if err != nil {
			return err
		}
	}
	printInfoSnapshots(a.stdout, rep, verbose, showPassHint)
	if rep.Err != nil {
		return rep.Err
	}
	return snapshotErrors(rep)
}

// snapshotErrors counts the snapshots whose errors the report has already shown.
func snapshotErrors(rep *tib.InfoReport) error {
	count := 0
	for _, s := range rep.Snapshots {
		if s.Err != nil {
			count++
		}
	}
	switch count {
	case 0:
		return nil
	case 1:
		return errors.New("1 snapshot could not be read")
	}
	return fmt.Errorf("%d snapshots could not be read", count)
}

func (a *app) cmdVerify(ctx context.Context, args []string) error {
	fs := a.newFlagSet("verify", "<archive>")
	var snapshotNum, jobs int
	fs.intMinVar(&snapshotNum, "snapshot", 0, 1, "snapshot number from 1 (default: all)")
	fs.intMinVar(&jobs, "jobs", runtime.GOMAXPROCS(0), 1, "parallel workers for disk chunk verification")

	pos, err := fs.parse(args, 1)
	if err != nil {
		return err
	}

	arch, err := fs.openArchive(pos[0])
	if err != nil {
		return err
	}
	defer arch.Close()
	pwFunc, err := fs.resolvePassword(ctx)
	if err != nil {
		return err
	}

	status := a.startStatus()
	rep, err := arch.Verify(ctx, tib.VerifyOptions{
		Snapshot: snapshotNum,
		Jobs:     jobs,
		Password: pwFunc,
		Warn:     a.warnFunc(),
		Progress: progressFunc(status),
	})
	status.stop()
	if err != nil && len(rep.Problems) == 0 {
		return err
	}
	for _, p := range rep.Problems {
		fmt.Fprintf(a.stderr, "error: %s\n", printableLines(p.Error()))
	}
	printVerifyReport(a.stdout, rep)
	if len(rep.Problems) > 0 {
		if rep.HasFiles {
			fmt.Fprintln(a.stderr, "Other files may still be readable with 'untib extract'.")
		} else {
			fmt.Fprintln(a.stderr, "Undamaged data may still be readable with 'untib extract' or 'untib rebuild'.")
		}
		return errReported
	}
	return nil
}

func (a *app) cmdList(ctx context.Context, args []string) (err error) {
	fs := a.newFlagSet("list", "<archive> [pattern...]")
	fs.notes = patternHelp
	var snapshotNum, depth, limit int
	var part partitionFlag
	var exactBytes bool
	fs.intMinVar(&snapshotNum, "snapshot", 0, 1, "snapshot number from 1 (default: latest)")
	fs.Var(&part, "partition", partitionUsage)
	fs.intMinVar(&depth, "depth", 0, 1, "list at most this many levels below each anchored folder, or below / (default: no limit)")
	fs.intMinVar(&limit, "limit", 0, 0, "stop after this many entries (0 = no limit)")
	fs.BoolVar(&exactBytes, "bytes", false, "show exact file sizes in bytes")

	pos, err := fs.parseAtLeast(args, 1)
	if err != nil {
		return err
	}
	patterns, err := tib.ParsePatterns(pos[1:])
	if err != nil {
		return err
	}

	arch, snap, err := fs.openSnapshot(ctx, pos[0], snapshotNum, part.set)
	if err != nil {
		return err
	}
	defer arch.Close()

	partNum, err := part.resolve(snap, true)
	if err != nil {
		return err
	}

	width := 10
	if exactBytes {
		width = 14
	}
	out := bufio.NewWriter(a.stdout)
	defer func() {
		if flushErr := out.Flush(); err == nil {
			err = flushErr
		}
	}()
	count := 0
	failed := readErrors{app: a}
	for item, err := range snap.List(ctx, tib.ListOptions{
		Partition: partNum,
		Patterns:  patterns,
		Depth:     depth,
		OnError:   failed.report,
	}) {
		if err != nil {
			return describePartitionError(err, pos[0], snapshotNum)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		sizeStr := "-"
		if item.Size >= 0 {
			if exactBytes {
				sizeStr = strconv.FormatInt(item.Size, 10)
			} else {
				sizeStr = formatSize(item.Size)
			}
		}
		fmt.Fprintf(out, "%-4s %*s %s %s\n", item.Kind, width, sizeStr, formatListTimestamp(item.Time, item.TimeNoZone), printable(item.Path))
		count++
		if limit > 0 && count >= limit {
			return failed.err()
		}
	}
	if err := out.Flush(); err != nil {
		return err
	}
	return a.finishMatched(patterns, &failed)
}

func (a *app) cmdExtract(ctx context.Context, args []string) error {
	fs := a.newFlagSet("extract", "<archive> [pattern...] -d <folder>")
	fs.notes = patternHelp
	var snapshotNum, limit int
	var part partitionFlag
	var dest string
	fs.StringVar(&dest, "d", "", "extract into this `folder`, creating it if needed (required)")
	var verbose bool
	fs.intMinVar(&snapshotNum, "snapshot", 0, 1, "snapshot number from 1 (default: latest)")
	fs.Var(&part, "partition", partitionUsage)
	fs.intMinVar(&limit, "limit", 0, 0, "stop after extracting this many files (0 = no limit)")
	fs.BoolVar(&verbose, "v", false, "print each extracted path, existing file, skipped alternate data stream, and skipped extended attribute")

	pos, err := fs.parseAtLeast(args, 1)
	if err != nil {
		return err
	}
	if !anyFlagSet(fs.FlagSet, "d") {
		return errors.New("choose where to put the files with -d, for example: -d recovered")
	}
	if dest == "" {
		return errors.New("-d cannot be empty")
	}
	if _, err := tib.CheckDestination(dest); err != nil {
		return err
	}
	patterns, err := tib.ParsePatterns(pos[1:])
	if err != nil {
		return err
	}

	arch, snap, err := fs.openSnapshot(ctx, pos[0], snapshotNum, part.set)
	if err != nil {
		return err
	}
	defer arch.Close()

	partNum, err := part.resolve(snap, true)
	if err != nil {
		return err
	}

	failed := readErrors{app: a}
	opts := tib.ExtractOptions{
		Dest:      dest,
		Partition: partNum,
		Patterns:  patterns,
		Limit:     limit,
		OnError:   failed.report,
		OnSkip: func(path, reason string) {
			fmt.Fprintf(a.stderr, "skip %s: %s\n", printable(path), printable(reason))
		},
	}
	status := a.startStatus()
	var extracted int
	var written int64
	showCount := func() {
		status.update(time.Now(), fmt.Sprintf("extracted files: %d, %s", extracted, formatSize(written)))
	}
	opts.OnExtract = func(path string, size int64) {
		if verbose {
			fmt.Fprintf(a.stdout, "extract %s\n", printable(path))
		}
		extracted++
		written += size
		showCount()
	}
	if verbose {
		opts.OnExisting = func(path string, differs bool) {
			reason := "already exists"
			if differs {
				reason += " (different size or date)"
			}
			fmt.Fprintf(a.stderr, "skip %s: %s\n", printable(path), reason)
		}
		opts.OnNamedStream = func(path, name string) {
			fmt.Fprintf(a.stderr, "warning: named stream %q of %s is not extracted\n", name, printable(path))
		}
		opts.OnXattr = func(path, name string) {
			fmt.Fprintf(a.stderr, "warning: extended attribute %q of %s is not extracted\n", name, printable(path))
		}
	}
	showCount()
	sum, err := snap.Extract(ctx, opts)
	status.stop()
	if err != nil && sum == (tib.ExtractSummary{Subdir: sum.Subdir}) {
		return describePartitionError(err, pos[0], snapshotNum)
	}
	report := func(count int, singular, plural string) {
		if count == 0 {
			return
		}
		what := plural
		if count == 1 {
			what = singular
		}
		if verbose {
			fmt.Fprintf(a.stderr, "%d %s\n", count, what)
		} else {
			fmt.Fprintf(a.stderr, "%d %s (pass -v to list)\n", count, what)
		}
	}
	report(sum.SkippedNamedStreams, "alternate data stream not extracted", "alternate data streams not extracted")
	report(sum.SkippedXattrs, "extended attribute not extracted", "extended attributes not extracted")
	report(sum.Existing, "file already exists and was kept", "files already exist and were kept")
	if sum.Differing > 0 {
		differ, were := "differ", "were"
		if sum.Differing == 1 {
			differ, were = "differs", "was"
		}
		fmt.Fprintf(a.stderr, "error: %d of these files %s in size or date from the backup and %s not replaced; to get the backup's versions, extract to an empty folder\n", sum.Differing, differ, were)
	}
	fmt.Fprintf(a.stdout, "extracted files: %d, skipped: %d", sum.Extracted, sum.Skipped)
	if sum.Failed > 0 {
		fmt.Fprintf(a.stdout, ", failed: %d", sum.Failed)
	}
	if sum.Subdir != "" && (sum.Extracted > 0 || sum.Existing > 0) {
		fmt.Fprintf(a.stdout, " (in %s)", printable(filepath.Join(dest, sum.Subdir)))
	}
	fmt.Fprintln(a.stdout)
	if err != nil {
		return err
	}
	if limit > 0 && sum.Extracted >= limit {
		if err := failed.err(); err != nil {
			return err
		}
	} else if err := a.finishMatched(patterns, &failed); err != nil {
		return err
	}
	if sum.Differing > 0 {
		return errReported
	}
	return nil
}

func (a *app) cmdRebuild(ctx context.Context, args []string) error {
	fs := a.newFlagSet("rebuild", "<archive> <image>")
	var snapshotNum, diskNum, jobs int
	var part partitionFlag
	var mapOff, mapEnd, sizeFlag numFlag
	fs.intMinVar(&snapshotNum, "snapshot", 0, 1, "snapshot number from 1 (default: latest)")
	fs.intMinVar(&diskNum, "disk", 0, 1, "rebuild only disk N from 'untib info' (.tibx only)")
	fs.Var(&part, "partition", "rebuild only this partition: a number or drive letter (e.g. C:) from 'untib info'")
	fs.Var(&mapOff, "map-offset", "advanced: stream offset of a raw chunk map for damaged-archive recovery (decimal or 0x hex; see TIB_FORMAT.md)")
	fs.Var(&mapEnd, "map-end", "advanced: stream offset where the raw chunk map ends (damaged-archive recovery; see TIB_FORMAT.md)")
	fs.Var(&sizeFlag, "size", "advanced: image size in bytes (for raw-map recovery or archives without size metadata; disables GPT reconstruction)")
	fs.intMinVar(&jobs, "jobs", runtime.GOMAXPROCS(0), 1, "parallel workers for chunk decoding")

	pos, err := fs.parse(args, 2)
	if err != nil {
		return err
	}
	if diskNum != 0 && part.set {
		return errors.New("cannot combine -disk and -partition")
	}
	if mapOff.set != mapEnd.set {
		return errors.New("pass both -map-offset and -map-end")
	}
	if mapOff.set && (snapshotNum != 0 || diskNum != 0 || part.set) {
		return errors.New("cannot combine -map-offset/-map-end with -snapshot, -disk, or -partition")
	}

	status := a.startStatus()
	defer status.stop()
	opts := tib.RebuildOptions{
		Output:   pos[1],
		Disk:     diskNum,
		Jobs:     jobs,
		Progress: progressFunc(status),
	}
	if sizeFlag.set {
		opts.Size = new(sizeFlag.val)
	}

	var sum tib.RebuildSummary
	if mapOff.set {
		pwFunc, err := fs.resolvePassword(ctx)
		if err != nil {
			return err
		}
		mr := tib.MapRange{Offset: mapOff.val, End: mapEnd.val}
		sum, err = tib.RebuildRawDisk(ctx, pos[0], mr, pwFunc, a.warnFunc(), opts)
		if err != nil {
			return err
		}
	} else {
		arch, ds, err := fs.openDiskSnapshot(ctx, pos[0], snapshotNum, diskNum)
		if err != nil {
			return err
		}
		defer arch.Close()
		partNum, err := part.resolve(ds, false)
		if err != nil {
			return err
		}
		opts.Partition = partNum
		sum, err = ds.Rebuild(ctx, opts)
		if err != nil {
			return describeChoices(err)
		}
	}
	fmt.Fprintln(a.stdout, formatRebuildSummary(sum))
	if sum.Problems > 0 {
		return fmt.Errorf("%w; see the warnings above (problems: %d)", errPartialRebuild, sum.Problems)
	}
	return nil
}

func (a *app) cmdServe(ctx context.Context, args []string) error {
	fs := a.newFlagSet("serve", "<archive>")
	var listenAddr string
	var snapshotNum, diskNum int
	var part partitionFlag
	fs.StringVar(&listenAddr, "listen", "127.0.0.1:10809", "TCP address to listen on")
	fs.intMinVar(&snapshotNum, "snapshot", 0, 1, "snapshot number from 1 (default: latest)")
	fs.intMinVar(&diskNum, "disk", 0, 1, "serve only disk N from 'untib info' (.tibx only)")
	fs.Var(&part, "partition", "serve only this partition: a number or drive letter (e.g. C:) from 'untib info'")

	pos, err := fs.parse(args, 1)
	if err != nil {
		return err
	}
	if diskNum != 0 && part.set {
		return errors.New("cannot combine -disk and -partition")
	}

	arch, ds, err := fs.openDiskSnapshot(ctx, pos[0], snapshotNum, diskNum)
	if err != nil {
		return err
	}
	defer arch.Close()

	partNum, err := part.resolve(ds, false)
	if err != nil {
		return err
	}

	disk, err := ds.OpenDisk(tib.DiskOptions{
		Disk:      diskNum,
		Partition: partNum,
	})
	if err != nil {
		return describeChoices(err)
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()

	addr := ln.Addr().String()
	fmt.Fprintf(a.stderr, "serving %s (%s, read-only) on %s\n", filepath.Base(pos[0]), formatSize(disk.Size()), addr)
	if host, port, err := net.SplitHostPort(addr); err == nil {
		fmt.Fprintf(a.stderr, "connect: nbd-client -R %s %s /dev/nbd0\n", host, port)
	}
	return nbd.Serve(ctx, ln, disk, func(format string, args ...any) {
		fmt.Fprintf(a.stderr, format+"\n", args...)
	})
}
