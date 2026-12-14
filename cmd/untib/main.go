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

type app struct {
	stdin    io.Reader
	stdout   io.Writer
	stderr   io.Writer
	isTTY    func() bool
	readPass func(prompt string) (string, error)
	getenv   func(string) string
}

func defaultApp() *app {
	return &app{
		stdin:  os.Stdin,
		stdout: os.Stdout,
		stderr: os.Stderr,
		isTTY:  func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
		readPass: func(prompt string) (string, error) {
			fmt.Fprint(os.Stderr, prompt)
			b, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stderr)
			return string(b), err
		},
		getenv: os.Getenv,
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(defaultApp().run(ctx, os.Args[1:]))
}

func (a *app) run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		a.printUsage(a.stderr)
		return 2
	}
	switch args[0] {
	case "-h", "-help", "--help", "help":
		if len(args) > 1 {
			return a.run(ctx, []string{args[1], "-h"})
		}
		a.printUsage(a.stdout)
		return 0
	case "-version", "--version", "version":
		fmt.Fprintf(a.stdout, "untib %s\n", currentVersion())
		return 0
	}

	var err error
	switch args[0] {
	case "info":
		err = a.cmdInfo(args[1:])
	case "verify":
		err = a.cmdVerify(ctx, args[1:])
	case "list":
		err = a.cmdList(args[1:])
	case "extract":
		err = a.cmdExtract(ctx, args[1:])
	case "rebuild":
		err = a.cmdRebuild(ctx, args[1:])
	case "serve":
		err = a.cmdServe(ctx, args[1:])
	default:
		fmt.Fprintf(a.stderr, "untib: unknown command %q\n\n", args[0])
		a.printUsage(a.stderr)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(a.stderr, "untib: %v\n", err)
		return 1
	}
	return 0
}

func (a *app) printUsage(w io.Writer) {
	fmt.Fprint(w, `Read and extract Acronis True Image .tib archives without Acronis software.

Usage:
  untib <command> [flags] <archive> [...]

Commands:
  info      Describe an archive's volumes, slices, and partitions
  verify    Verify an archive's headers, checksums, and streams
  list      List files and directories in a file-level backup
  extract   Extract files from a file-level backup into a directory
  rebuild   Rebuild a disk or partition backup as a sparse raw image
  serve     Serve a disk or partition backup read-only over NBD
  version   Print version information

Run 'untib <command> -h' for command-specific flags.
`)
}

type passwordFlags struct {
	password     string
	passwordFile string
}

func (pf *passwordFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&pf.password, "password", "", "password for an encrypted archive (or set UNTIB_PASSWORD)")
	fs.StringVar(&pf.passwordFile, "password-file", "", "read password from a file (or '-' for stdin)")
}

func (pf *passwordFlags) validate(fs *flag.FlagSet) error {
	if anyFlagSet(fs, "password") && anyFlagSet(fs, "password-file") {
		return errors.New("pass only one of -password and -password-file")
	}
	return nil
}

func (a *app) explicitPassword(fs *flag.FlagSet, pf *passwordFlags) (tib.PasswordFunc, error) {
	if anyFlagSet(fs, "password") {
		return tib.StaticPassword(pf.password), nil
	}
	if anyFlagSet(fs, "password-file") {
		var raw string
		if pf.passwordFile == "-" {
			br := bufio.NewReader(a.stdin)
			line, err := br.ReadString('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				return nil, err
			}
			raw = line
		} else {
			b, err := os.ReadFile(pf.passwordFile)
			if err != nil {
				return nil, err
			}
			raw = string(b)
		}
		pw := strings.TrimSuffix(strings.TrimSuffix(raw, "\n"), "\r")
		return tib.StaticPassword(pw), nil
	}
	if env := a.getenv("UNTIB_PASSWORD"); env != "" {
		return tib.StaticPassword(env), nil
	}
	return nil, nil
}

func (a *app) resolvePassword(fs *flag.FlagSet, pf *passwordFlags) (tib.PasswordFunc, error) {
	pw, err := a.explicitPassword(fs, pf)
	if err != nil || pw != nil {
		return pw, err
	}
	if a.isTTY != nil && a.isTTY() {
		return func(string) (string, error) { return a.readPass("Password: ") }, nil
	}
	return nil, nil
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

func checkMinInt(fs *flag.FlagSet, name string, val, minVal int) error {
	if anyFlagSet(fs, name) && val < minVal {
		return fmt.Errorf("-%s must be >= %d (got %d)", name, minVal, val)
	}
	return nil
}

func (a *app) openArchive(fs *flag.FlagSet, path string) (tib.Archive, error) {
	arch, err := tib.Open(path)
	if err != nil {
		return nil, err
	}
	if anyFlagSet(fs, "password", "password-file") && !tib.SupportsEncryption(arch) {
		arch.Close()
		return nil, errors.New("this archive format does not support encryption")
	}
	return arch, nil
}

func (a *app) openFileArchive(fs *flag.FlagSet, path, cmd string) (tib.FileArchive, error) {
	arch, err := a.openArchive(fs, path)
	if err != nil {
		return nil, err
	}
	fa, ok := arch.(tib.FileArchive)
	if !ok {
		arch.Close()
		return nil, fmt.Errorf("%s does not apply to this archive", cmd)
	}
	return fa, nil
}

func (a *app) warnFunc() tib.WarnFunc {
	return func(msg string) {
		fmt.Fprintf(a.stderr, "warning: %s\n", msg)
	}
}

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

func (a *app) newFlagSet(name, usage string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	fs.Usage = func() {
		fmt.Fprintln(a.stderr, usage)
		fs.PrintDefaults()
	}
	return fs
}

func (a *app) cmdInfo(args []string) error {
	fs := a.newFlagSet("info", "Usage: untib info [flags] <archive>")
	var verbose bool
	var mapOff, mapEnd numFlag
	var pf passwordFlags
	fs.BoolVar(&verbose, "v", false, "show detailed metadata, config XML, and chunk map geometry")
	fs.Var(&mapOff, "map-offset", "advanced: stream offset of a raw chunk map for damaged-archive recovery (decimal or 0x hex; see FORMAT.md)")
	fs.Var(&mapEnd, "map-end", "advanced: stream offset where the raw chunk map ends (damaged-archive recovery; see FORMAT.md)")
	pf.register(fs)

	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: untib info [flags] <archive>")
	}
	if err := pf.validate(fs); err != nil {
		return err
	}

	if mapOff.set || mapEnd.set {
		if !mapOff.set || !mapEnd.set {
			return errors.New("pass both -map-offset and -map-end")
		}
		pwFunc, err := a.resolvePassword(fs, &pf)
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

	arch, err := a.openArchive(fs, pos[0])
	if err != nil {
		return err
	}
	defer arch.Close()

	pwFunc, err := a.explicitPassword(fs, &pf)
	if err != nil {
		return err
	}

	if pwFunc != nil {
		rep, err := arch.Info(tib.InfoOptions{
			Verbose:  verbose,
			Password: pwFunc,
			Warn:     a.warnFunc(),
		})
		if err != nil {
			return err
		}
		printInfoReport(a.stdout, rep, verbose, false)
		return nil
	}

	rep, err := arch.Info(tib.InfoOptions{
		Verbose: verbose,
		Warn:    a.warnFunc(),
	})
	if err != nil {
		return err
	}
	method := rep.SkippedEncryption()
	if method == "" || a.isTTY == nil || !a.isTTY() {
		printInfoReport(a.stdout, rep, verbose, true)
		return nil
	}

	// Interactive TTY with encrypted archive: print header summary, then offer unlock.
	printInfoHeader(a.stdout, rep, verbose)
	pw, err := a.readPass(fmt.Sprintf("Password (%s, enter to skip): ", method))
	if err != nil || pw == "" {
		printInfoSlices(a.stdout, rep, verbose, false)
		return nil
	}
	unlocked, err := arch.Info(tib.InfoOptions{
		Verbose:  verbose,
		Password: tib.StaticPassword(pw),
		Warn:     a.warnFunc(),
	})
	if err != nil {
		return err
	}
	printInfoSlices(a.stdout, unlocked, verbose, false)
	return nil
}

func (a *app) cmdVerify(ctx context.Context, args []string) error {
	fs := a.newFlagSet("verify", "Usage: untib verify [flags] <archive>")
	var sliceNum, jobs int
	var pf passwordFlags
	fs.IntVar(&sliceNum, "slice", 0, "slice number from 1 (default: all)")
	fs.IntVar(&jobs, "jobs", runtime.GOMAXPROCS(0), "parallel workers for disk chunk verification")
	pf.register(fs)

	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: untib verify [flags] <archive>")
	}
	if err := checkMinInt(fs, "slice", sliceNum, 1); err != nil {
		return err
	}
	if err := checkMinInt(fs, "jobs", jobs, 1); err != nil {
		return err
	}
	if err := pf.validate(fs); err != nil {
		return err
	}

	arch, err := a.openArchive(fs, pos[0])
	if err != nil {
		return err
	}
	defer arch.Close()

	pwFunc, err := a.resolvePassword(fs, &pf)
	if err != nil {
		return err
	}

	rep, err := arch.Verify(ctx, tib.VerifyOptions{
		Slice:    sliceNum,
		Jobs:     jobs,
		Password: pwFunc,
		Warn:     a.warnFunc(),
	})
	if err != nil {
		return err
	}
	printVerifyReport(a.stdout, rep)
	return nil
}

func (a *app) cmdList(args []string) error {
	fs := a.newFlagSet("list", "Usage: untib list [flags] <archive>")
	var sliceNum, limit int
	var match string
	var exactBytes bool
	var pf passwordFlags
	fs.IntVar(&sliceNum, "slice", 0, "slice number from 1 (default: last)")
	fs.StringVar(&match, "match", "", "include only paths containing this text (case-insensitive)")
	fs.IntVar(&limit, "limit", 0, "stop after this many entries (0 = no limit)")
	fs.BoolVar(&exactBytes, "bytes", false, "show exact file sizes in bytes")
	pf.register(fs)

	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: untib list [flags] <archive>")
	}
	if err := checkMinInt(fs, "slice", sliceNum, 1); err != nil {
		return err
	}
	if err := checkMinInt(fs, "limit", limit, 0); err != nil {
		return err
	}
	if err := pf.validate(fs); err != nil {
		return err
	}

	fa, err := a.openFileArchive(fs, pos[0], "list")
	if err != nil {
		return err
	}
	defer fa.Close()

	pwFunc, err := a.resolvePassword(fs, &pf)
	if err != nil {
		return err
	}

	needle := strings.ToLower(match)
	width := 10
	if exactBytes {
		width = 14
	}
	count := 0
	for item, err := range fa.List(tib.ListOptions{
		Slice:    sliceNum,
		Password: pwFunc,
		Warn:     a.warnFunc(),
	}) {
		if err != nil {
			return err
		}
		if needle != "" && !strings.Contains(strings.ToLower(item.Path), needle) {
			continue
		}
		if limit > 0 && count >= limit {
			break
		}
		sizeStr := "-"
		if item.Size >= 0 {
			if exactBytes {
				sizeStr = strconv.FormatInt(item.Size, 10)
			} else {
				sizeStr = formatSize(item.Size)
			}
		}
		timeStr := "-"
		if !item.Time.IsZero() {
			timeStr = formatTimestamp(item.Time)
		}
		fmt.Fprintf(a.stdout, "%-4s %*s %20s %s\n", item.Kind, width, sizeStr, timeStr, item.Path)
		count++
	}
	return nil
}

func (a *app) cmdExtract(ctx context.Context, args []string) error {
	fs := a.newFlagSet("extract", "Usage: untib extract [flags] <archive> <destination>")
	var sliceNum, limit int
	var match string
	var verbose bool
	var pf passwordFlags
	fs.IntVar(&sliceNum, "slice", 0, "slice number from 1 (default: last)")
	fs.StringVar(&match, "match", "", "include only paths containing this text (case-insensitive)")
	fs.IntVar(&limit, "limit", 0, "stop after extracting this many files (0 = no limit)")
	fs.BoolVar(&verbose, "v", false, "print each extracted path and skipped alternate data stream")
	pf.register(fs)

	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: untib extract [flags] <archive> <destination>")
	}
	if err := checkMinInt(fs, "slice", sliceNum, 1); err != nil {
		return err
	}
	if err := checkMinInt(fs, "limit", limit, 0); err != nil {
		return err
	}
	if err := pf.validate(fs); err != nil {
		return err
	}

	fa, err := a.openFileArchive(fs, pos[0], "extract")
	if err != nil {
		return err
	}
	defer fa.Close()

	pwFunc, err := a.resolvePassword(fs, &pf)
	if err != nil {
		return err
	}

	opts := tib.ExtractOptions{
		Dest:     pos[1],
		Slice:    sliceNum,
		Match:    match,
		Limit:    limit,
		Password: pwFunc,
		Warn:     a.warnFunc(),
		OnSkip: func(path, reason string) {
			fmt.Fprintf(a.stderr, "skip %s: %s\n", path, reason)
		},
	}
	if verbose {
		opts.OnExtract = func(path string) {
			fmt.Fprintf(a.stdout, "extract %s\n", path)
		}
		opts.OnNamedStream = func(path, name string) {
			fmt.Fprintf(a.stderr, "warning: named stream %q of %s is not extracted\n", name, path)
		}
	}
	sum, err := fa.Extract(ctx, opts)
	if err != nil {
		return err
	}
	if sum.SkippedNamedStreams > 0 {
		noun := "alternate data streams"
		if sum.SkippedNamedStreams == 1 {
			noun = "alternate data stream"
		}
		if verbose {
			fmt.Fprintf(a.stderr, "%d %s not extracted\n", sum.SkippedNamedStreams, noun)
		} else {
			fmt.Fprintf(a.stderr, "%d %s not extracted (pass -v to list)\n", sum.SkippedNamedStreams, noun)
		}
	}
	fmt.Fprintf(a.stdout, "extracted files: %d, skipped: %d\n", sum.Extracted, sum.Skipped)
	return nil
}

func (a *app) cmdRebuild(ctx context.Context, args []string) error {
	fs := a.newFlagSet("rebuild", "Usage: untib rebuild [flags] <archive> <image>")
	var sliceNum, partNum, jobs int
	var mapOff, mapEnd, sizeFlag numFlag
	var pf passwordFlags
	fs.IntVar(&sliceNum, "slice", 0, "slice number from 1 (default: last)")
	fs.IntVar(&partNum, "partition", 0, "rebuild only partition N from 'untib info'")
	fs.Var(&mapOff, "map-offset", "advanced: stream offset of a raw chunk map for damaged-archive recovery (decimal or 0x hex; see FORMAT.md)")
	fs.Var(&mapEnd, "map-end", "advanced: stream offset where the raw chunk map ends (damaged-archive recovery; see FORMAT.md)")
	fs.Var(&sizeFlag, "size", "advanced: image size in bytes (for raw-map recovery or archives without size metadata; disables GPT reconstruction)")
	fs.IntVar(&jobs, "jobs", runtime.GOMAXPROCS(0), "parallel workers for chunk decoding")
	pf.register(fs)

	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return errors.New("usage: untib rebuild [flags] <archive> <image>")
	}
	if err := checkMinInt(fs, "slice", sliceNum, 1); err != nil {
		return err
	}
	if err := checkMinInt(fs, "partition", partNum, 1); err != nil {
		return err
	}
	if err := checkMinInt(fs, "jobs", jobs, 1); err != nil {
		return err
	}
	if mapOff.set != mapEnd.set {
		return errors.New("pass both -map-offset and -map-end")
	}
	if mapOff.set && (sliceNum != 0 || partNum != 0) {
		return errors.New("cannot combine -map-offset/-map-end with -slice or -partition")
	}
	if err := pf.validate(fs); err != nil {
		return err
	}

	opts := tib.RebuildOptions{
		Output:    pos[1],
		Slice:     sliceNum,
		Partition: partNum,
		Jobs:      jobs,
		Warn:      a.warnFunc(),
		Progress: func(done, total int, doneBytes, totalBytes int64, elapsed time.Duration) {
			fmt.Fprintln(a.stderr, formatRebuildProgress(done, total, doneBytes, totalBytes, elapsed))
		},
	}
	if sizeFlag.set {
		opts.Size = new(sizeFlag.val)
	}

	var sum tib.RebuildSummary
	if mapOff.set {
		pwFunc, err := a.resolvePassword(fs, &pf)
		if err != nil {
			return err
		}
		opts.Password = pwFunc
		mr := tib.MapRange{Offset: mapOff.val, End: mapEnd.val}
		sum, err = tib.RebuildRawDisk(ctx, pos[0], mr, opts)
		if err != nil {
			return err
		}
	} else {
		arch, err := a.openArchive(fs, pos[0])
		if err != nil {
			return err
		}
		defer arch.Close()
		da, ok := arch.(tib.DiskArchive)
		if !ok {
			return errors.New("rebuild does not apply to this archive")
		}
		pwFunc, err := a.resolvePassword(fs, &pf)
		if err != nil {
			return err
		}
		opts.Password = pwFunc
		sum, err = da.Rebuild(ctx, opts)
		if err != nil {
			return err
		}
	}
	fmt.Fprintln(a.stdout, formatRebuildSummary(sum))
	return nil
}

func (a *app) cmdServe(ctx context.Context, args []string) error {
	fs := a.newFlagSet("serve", "Usage: untib serve [flags] <archive>")
	var listenAddr string
	var sliceNum, partNum int
	var pf passwordFlags
	fs.StringVar(&listenAddr, "listen", "127.0.0.1:10809", "TCP address to listen on")
	fs.IntVar(&sliceNum, "slice", 0, "slice number from 1 (default: last)")
	fs.IntVar(&partNum, "partition", 0, "serve only partition N from 'untib info'")
	pf.register(fs)

	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: untib serve [flags] <archive>")
	}
	if err := checkMinInt(fs, "slice", sliceNum, 1); err != nil {
		return err
	}
	if err := checkMinInt(fs, "partition", partNum, 1); err != nil {
		return err
	}
	if err := pf.validate(fs); err != nil {
		return err
	}

	arch, err := a.openArchive(fs, pos[0])
	if err != nil {
		return err
	}
	defer arch.Close()

	da, ok := arch.(tib.DiskArchive)
	if !ok {
		return errors.New("serve does not apply to this archive")
	}
	pwFunc, err := a.resolvePassword(fs, &pf)
	if err != nil {
		return err
	}
	disk, err := da.OpenDisk(tib.DiskOptions{
		Slice:     sliceNum,
		Partition: partNum,
		Password:  pwFunc,
		Warn:      a.warnFunc(),
	})
	if err != nil {
		return err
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
