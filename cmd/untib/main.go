package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/atdt/untib/internal/tib"
	"golang.org/x/term"
)

const version = "0.1.0"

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
	v, err := strconv.ParseInt(s, 0, 64)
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
		fmt.Fprintf(a.stdout, "untib %s\n", version)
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

func (a *app) resolvePassword(fs *flag.FlagSet, pf *passwordFlags) (tib.PasswordFunc, bool, error) {
	var hasPw, hasFile bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "password":
			hasPw = true
		case "password-file":
			hasFile = true
		}
	})
	if hasPw && hasFile {
		return nil, false, errors.New("pass only one of -password and -password-file")
	}
	if hasPw {
		pw := pf.password
		return func(string) (string, error) { return pw, nil }, true, nil
	}
	if hasFile {
		var raw string
		if pf.passwordFile == "-" {
			br := bufio.NewReader(a.stdin)
			line, err := br.ReadString('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				return nil, false, err
			}
			raw = line
		} else {
			b, err := os.ReadFile(pf.passwordFile)
			if err != nil {
				return nil, false, err
			}
			raw = string(b)
		}
		pw := strings.TrimSuffix(strings.TrimSuffix(raw, "\n"), "\r")
		return func(string) (string, error) { return pw, nil }, true, nil
	}
	if env := a.getenv("UNTIB_PASSWORD"); env != "" {
		return func(string) (string, error) { return env, nil }, true, nil
	}
	if a.isTTY != nil && a.isTTY() {
		return func(string) (string, error) { return a.readPass("Password: ") }, false, nil
	}
	return nil, false, nil
}

func flagSetContains(fs *flag.FlagSet, names ...string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		for _, name := range names {
			if f.Name == name {
				found = true
			}
		}
	})
	return found
}

func (a *app) checkMinInt(fs *flag.FlagSet, name string, val, minVal int) error {
	if flagSetContains(fs, name) && val < minVal {
		return fmt.Errorf("-%s must be >= %d (got %d)", name, minVal, val)
	}
	return nil
}

func (a *app) openArchive(fs *flag.FlagSet, path string) (tib.Archive, error) {
	arch, err := tib.Open(path)
	if err != nil {
		return nil, err
	}
	if flagSetContains(fs, "password", "password-file") && !tib.SupportsEncryption(arch) {
		arch.Close()
		return nil, errors.New("encryption applies only to trailer-based archives")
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
	var mapOff, mapEnd, maxOut numFlag
	var pf passwordFlags
	fs.BoolVar(&verbose, "v", false, "show detailed metadata, config XML, and chunk map geometry")
	fs.Var(&mapOff, "map-offset", "stream offset of a raw chunk map (decimal or 0x hex)")
	fs.Var(&mapEnd, "map-end", "stream offset where the raw chunk map ends")
	fs.Var(&maxOut, "max-output", "maximum inflated bytes per record or field (0 = format default)")
	pf.register(fs)

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: untib info [flags] <archive>")
	}
	pwFunc, hasExplicitPw, err := a.resolvePassword(fs, &pf)
	if err != nil {
		return err
	}

	if mapOff.set || mapEnd.set {
		if !mapOff.set || !mapEnd.set {
			return errors.New("pass both -map-offset and -map-end")
		}
		m, err := tib.InspectRawMap(fs.Arg(0), tib.MapRange{Offset: mapOff.val, End: mapEnd.val}, pwFunc)
		if err != nil {
			return err
		}
		printChunkMapDetails(a.stdout, m, "")
		return nil
	}

	arch, err := a.openArchive(fs, fs.Arg(0))
	if err != nil {
		return err
	}
	defer arch.Close()

	if hasExplicitPw {
		rep, err := arch.Info(tib.InfoOptions{
			Verbose:   verbose,
			Password:  pwFunc,
			Warn:      a.warnFunc(),
			MaxOutput: maxOut.val,
		})
		if err != nil {
			return err
		}
		printInfoReport(a.stdout, rep, verbose, false)
		return nil
	}

	rep, err := arch.Info(tib.InfoOptions{
		Verbose:   verbose,
		Warn:      a.warnFunc(),
		MaxOutput: maxOut.val,
	})
	if err != nil {
		return err
	}
	method, _ := rep.SkippedEncryption()
	if method == "" || a.isTTY == nil || !a.isTTY() {
		printInfoReport(a.stdout, rep, verbose, true)
		return nil
	}

	// Interactive TTY with skipped encrypted archive: show summary once, then offer unlock.
	printInfoReport(a.stdout, rep, verbose, false)
	pw, err := a.readPass("Password (enter to skip): ")
	if err != nil || pw == "" {
		return nil
	}
	unlocked, err := arch.Info(tib.InfoOptions{
		Verbose:   verbose,
		Password:  func(string) (string, error) { return pw, nil },
		Warn:      a.warnFunc(),
		MaxOutput: maxOut.val,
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
	var maxOut numFlag
	var pf passwordFlags
	fs.IntVar(&sliceNum, "slice", 0, "slice number from 1 (default: all)")
	fs.IntVar(&jobs, "jobs", runtime.GOMAXPROCS(0), "parallel workers for disk chunk verification")
	fs.Var(&maxOut, "max-output", "maximum inflated bytes per record or field (0 = format default)")
	pf.register(fs)

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: untib verify [flags] <archive>")
	}
	if err := a.checkMinInt(fs, "slice", sliceNum, 1); err != nil {
		return err
	}
	pwFunc, _, err := a.resolvePassword(fs, &pf)
	if err != nil {
		return err
	}

	arch, err := a.openArchive(fs, fs.Arg(0))
	if err != nil {
		return err
	}
	defer arch.Close()

	rep, err := arch.Verify(ctx, tib.VerifyOptions{
		Slice:     sliceNum,
		Jobs:      jobs,
		Password:  pwFunc,
		Warn:      a.warnFunc(),
		MaxOutput: maxOut.val,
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
	var maxOut numFlag
	var pf passwordFlags
	fs.IntVar(&sliceNum, "slice", 0, "slice number from 1 (default: last)")
	fs.StringVar(&match, "match", "", "include only paths containing this text (case-insensitive)")
	fs.IntVar(&limit, "limit", 0, "stop after this many entries (0 = no limit)")
	fs.BoolVar(&exactBytes, "bytes", false, "show exact file sizes in bytes")
	fs.Var(&maxOut, "max-output", "maximum inflated bytes per record or field (0 = format default)")
	pf.register(fs)

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: untib list [flags] <archive>")
	}
	if err := a.checkMinInt(fs, "slice", sliceNum, 1); err != nil {
		return err
	}
	if err := a.checkMinInt(fs, "limit", limit, 0); err != nil {
		return err
	}
	pwFunc, _, err := a.resolvePassword(fs, &pf)
	if err != nil {
		return err
	}

	fa, err := a.openFileArchive(fs, fs.Arg(0), "list")
	if err != nil {
		return err
	}
	defer fa.Close()

	needle := strings.ToLower(match)
	width := 10
	if exactBytes {
		width = 14
	}
	count := 0
	for item, err := range fa.List(tib.ListOptions{
		Slice:     sliceNum,
		Password:  pwFunc,
		Warn:      a.warnFunc(),
		MaxOutput: maxOut.val,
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
				sizeStr = fmt.Sprintf("%d", item.Size)
			} else {
				sizeStr = tib.FormatSize(item.Size)
			}
		}
		timeStr := "-"
		if !item.Time.IsZero() {
			timeStr = tib.FormatTimestamp(item.Time)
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
	var maxOut numFlag
	var pf passwordFlags
	fs.IntVar(&sliceNum, "slice", 0, "slice number from 1 (default: last)")
	fs.StringVar(&match, "match", "", "include only paths containing this text (case-insensitive)")
	fs.IntVar(&limit, "limit", 0, "stop after extracting this many files (0 = no limit)")
	fs.BoolVar(&verbose, "v", false, "print each extracted path")
	fs.Var(&maxOut, "max-output", "maximum inflated bytes per record or field (0 = format default)")
	pf.register(fs)

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return errors.New("usage: untib extract [flags] <archive> <destination>")
	}
	if err := a.checkMinInt(fs, "slice", sliceNum, 1); err != nil {
		return err
	}
	if err := a.checkMinInt(fs, "limit", limit, 0); err != nil {
		return err
	}
	pwFunc, _, err := a.resolvePassword(fs, &pf)
	if err != nil {
		return err
	}

	fa, err := a.openFileArchive(fs, fs.Arg(0), "extract")
	if err != nil {
		return err
	}
	defer fa.Close()

	opts := tib.ExtractOptions{
		Dest:      fs.Arg(1),
		Slice:     sliceNum,
		Match:     match,
		Limit:     limit,
		Password:  pwFunc,
		Warn:      a.warnFunc(),
		MaxOutput: maxOut.val,
		OnSkip: func(path, reason string) {
			fmt.Fprintf(a.stderr, "skip %s: %s\n", path, reason)
		},
	}
	if verbose {
		opts.OnExtract = func(path string) {
			fmt.Fprintf(a.stdout, "extract %s\n", path)
		}
	}
	sum, err := fa.Extract(ctx, opts)
	if err != nil {
		return err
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
	fs.Var(&mapOff, "map-offset", "stream offset of a raw chunk map (decimal or 0x hex)")
	fs.Var(&mapEnd, "map-end", "stream offset where the raw chunk map ends")
	fs.Var(&sizeFlag, "size", "image size in bytes (required for a raw map; disables GPT reconstruction)")
	fs.IntVar(&jobs, "jobs", runtime.GOMAXPROCS(0), "parallel workers for chunk decoding")
	pf.register(fs)

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return errors.New("usage: untib rebuild [flags] <archive> <image>")
	}
	if err := a.checkMinInt(fs, "slice", sliceNum, 1); err != nil {
		return err
	}
	if err := a.checkMinInt(fs, "partition", partNum, 1); err != nil {
		return err
	}
	if mapOff.set != mapEnd.set {
		return errors.New("pass both -map-offset and -map-end")
	}
	pwFunc, _, err := a.resolvePassword(fs, &pf)
	if err != nil {
		return err
	}

	opts := tib.RebuildOptions{
		Output:    fs.Arg(1),
		Slice:     sliceNum,
		Partition: partNum,
		Jobs:      jobs,
		Password:  pwFunc,
		Warn:      a.warnFunc(),
		Progress: func(done, total int, doneBytes int64, elapsed time.Duration) {
			secs := max(elapsed.Seconds(), 1e-9)
			rate := float64(doneBytes) / secs / (1 << 20)
			fmt.Fprintf(a.stderr, "chunk %d/%d (%.0f MiB/s)\n", done, total, rate)
		},
	}
	if mapOff.set {
		opts.MapRange = &tib.MapRange{Offset: mapOff.val, End: mapEnd.val}
	}
	if sizeFlag.set {
		sz := sizeFlag.val
		opts.Size = &sz
	}

	var sum tib.RebuildSummary
	if opts.MapRange != nil {
		sum, err = tib.RebuildRawDisk(ctx, fs.Arg(0), opts)
	} else {
		arch, openErr := a.openArchive(fs, fs.Arg(0))
		if openErr != nil {
			return openErr
		}
		defer arch.Close()
		da, ok := arch.(tib.DiskArchive)
		if !ok {
			return errors.New("rebuild does not apply to this archive")
		}
		sum, err = da.Rebuild(ctx, opts)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "wrote %s (%s)\n", sum.Output, tib.FormatSize(sum.Size))
	return nil
}
