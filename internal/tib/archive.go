// Package tib reads Acronis .tib and .tibx archives.
package tib

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"
	"strings"
	"time"
)

// PasswordFunc supplies a password when decrypting an archive or slice.
// Returning ("", nil) indicates no password was supplied.
type PasswordFunc func(method string) (string, error)

// StaticPassword returns a PasswordFunc that always supplies pw.
func StaticPassword(pw string) PasswordFunc {
	return func(string) (string, error) { return pw, nil }
}

// WarnFunc receives non-fatal diagnostic messages.
type WarnFunc func(message string)

// ProgressFunc receives periodic progress updates during a rebuild or
// verification. Chunks are disk chunks or .tibx segments.
type ProgressFunc func(doneChunks, totalChunks int, doneBytes, totalBytes int64, elapsed time.Duration)

// ErrorFunc receives an error that affected one path. Listing or extraction
// then continues.
type ErrorFunc func(path string, err error)

// reportError falls back to warn if fn is nil.
func reportError(fn ErrorFunc, warn WarnFunc, path string, err error) {
	if fn != nil {
		fn(path, err)
	} else {
		warnf(warn, "%s: %v", path, err)
	}
}

func warnf(fn WarnFunc, format string, args ...any) {
	if fn != nil {
		fn(fmt.Sprintf(format, args...))
	}
}

// Stored times before 1970 can be too large by 2^64 ticks of 100 ns, which is
// wrappedMilli in milliseconds.
const (
	wrappedMilli    = (1 << 64) / 10_000
	wrappedMilliMin = wrappedMilli - 11_644_473_600_000 // 1601-01-01, FILETIME 0
)

func unixMilliUTC(ms uint64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	if ms >= wrappedMilliMin && ms <= wrappedMilli {
		ms -= wrappedMilli
	}
	return time.UnixMilli(int64(ms)).UTC()
}

type errPasswordRequired string

func (e errPasswordRequired) Error() string {
	return fmt.Sprintf("the archive is encrypted (%s); pass -password or -password-file", string(e))
}

func requirePassword(fn PasswordFunc, method string) (string, error) {
	if fn == nil {
		return "", errPasswordRequired(method)
	}
	return fn(method)
}

// resolvePassword requests a password for an encrypted archive or stream.
// When required is false, a nil PasswordFunc or empty password returns skipped=true.
func resolvePassword(fn PasswordFunc, method string, required bool) (pw string, skipped bool, err error) {
	if required {
		pw, err = requirePassword(fn, method)
		return pw, false, err
	}
	if fn == nil {
		return "", true, nil
	}
	pw, err = fn(method)
	if err != nil {
		return "", false, err
	}
	if pw == "" {
		return "", true, nil
	}
	return pw, false, nil
}

// cachePassword wraps fn so a prompt or password lookup happens at most once
// across slices or streams.
func cachePassword(fn PasswordFunc) PasswordFunc {
	if fn == nil {
		return nil
	}
	var cached string
	var haveCached bool
	return func(method string) (string, error) {
		if haveCached {
			return cached, nil
		}
		pw, err := fn(method)
		if err != nil {
			return "", err
		}
		cached = pw
		haveCached = true
		return pw, nil
	}
}

// SnapshotOptions controls opening one snapshot of an archive.
type SnapshotOptions struct {
	Number   int // 0 selects the latest snapshot
	Password PasswordFunc
	Warn     WarnFunc
}

// Snapshot reads files from one opened snapshot of an archive.
// It borrows the underlying Archive's files until Archive.Close.
type Snapshot interface {
	Number() int
	List(ctx context.Context, opts ListOptions) iter.Seq2[ListItem, error]
	Extract(ctx context.Context, opts ExtractOptions) (ExtractSummary, error)
}

// DiskSnapshot is implemented by snapshots that hold a disk or partition image.
type DiskSnapshot interface {
	Snapshot
	Partitions() []DiskDescriptor
	OpenDisk(opts DiskOptions) (*Disk, error)
	Rebuild(ctx context.Context, opts RebuildOptions) (RebuildSummary, error)
}

// Archive is the common interface implemented by all archive formats.
type Archive interface {
	Close() error
	Info(opts InfoOptions) (*InfoReport, error)
	Verify(ctx context.Context, opts VerifyOptions) (VerifyReport, error)
	OpenSnapshot(ctx context.Context, opts SnapshotOptions) (Snapshot, error)
}

// SupportsEncryption reports whether a is a format that supports Acronis encryption.
func SupportsEncryption(a Archive) bool {
	switch a.(type) {
	case *trailerArchive, *containerArchive, *tibxArchive:
		return true
	default:
		return false
	}
}

// SupportsDiskSelection reports whether a supports selecting a disk by number.
func SupportsDiskSelection(a Archive) bool {
	_, ok := a.(*tibxArchive)
	return ok
}

// IsFileSnapshot reports whether snapshot number (0 = latest) is known to be
// file-level without decrypting or reading its contents. It does not validate
// the snapshot number.
func IsFileSnapshot(a Archive, number int) bool {
	switch a := a.(type) {
	case *containerArchive, *sequentialArchive:
		return true
	case *tibxArchive:
		return a.store.scheme == "file"
	case *trailerArchive:
		if a.isDiskOnly() {
			return false
		}
		s, err := pickSlice(a.slices, number)
		return err == nil && s.form == formFile
	default:
		return false
	}
}

// Open inspects path, discovers sibling volumes once, and returns the matching Archive.
func Open(path string) (Archive, error) {
	head, err := readHead(path)
	if err != nil {
		return nil, err
	}
	if len(head) == 8 {
		magic := binary.LittleEndian.Uint32(head[0:4])
		variant := binary.LittleEndian.Uint16(head[6:8])
		switch magic {
		case magicA2B9:
			if isContainerVariant(variant) {
				return openContainerArchive(path)
			}
			if variant == variantWindows {
				groups, err := discoverWindows(path, true)
				if err != nil {
					return nil, err
				}
				return openTrailerArchive(groups, magicA2B9)
			}
			return nil, fmt.Errorf("%s: unknown 0xA2B924CE variant %d", path, variant)
		case magic4468, magic8F5C:
			groups, found, err := discover4468(path, true)
			if err != nil {
				return nil, err
			}
			if groups != nil {
				return openTrailerArchive(groups, magic)
			}
			if !isSequentialStream(found) {
				seqs := make([]uint32, len(found))
				for i, v := range found {
					seqs[i] = v.sequence
				}
				return nil, missingTrailerError(path, seqs)
			}
			return openSequentialArchive(found)
		}
		if head[0] == tibxPageMagic && head[2] == 0 && head[3] == 0 && isTibxVolume(path) {
			return openTibxArchive(path)
		}
	}
	return nil, fmt.Errorf("%s: not a .tib or .tibx volume this tool reads (first bytes %x)", path, head)
}

// MapRange identifies an explicit byte range [Offset, End) of a raw chunk map.
type MapRange struct {
	Offset int64
	End    int64
}

// ListItem describes one file or directory entry.
// Size is -1 when the format does not store a logical size.
// Time is the zero time.Time when unavailable.
// TimeNoZone reports that Time has no recorded time zone and stores
// wall-clock time as if it were UTC.
type ListItem struct {
	Kind       string
	Size       int64
	Time       time.Time
	TimeNoZone bool
	Path       string
}

// ListOptions controls file listing.
type ListOptions struct {
	Partition int // disk images only; 0 means the only partition
	Patterns  *Patterns
	Depth     int // maximum levels below each anchored literal prefix, or below / (0 = no limit)
	OnError   ErrorFunc
}

// ExtractOptions controls file extraction.
type ExtractOptions struct {
	Dest          string
	Partition     int // disk images only; 0 means the only partition
	Patterns      *Patterns
	Limit         int // 0 means no limit
	OnExtract     func(path string, size int64)
	OnSkip        func(path, reason string)
	OnExisting    func(path string, differs bool) // files that existed before the run; OnSkip omits them
	OnNamedStream func(path, name string)
	OnXattr       func(path, name string)
	OnError       ErrorFunc
}

// ExtractSummary reports extraction counts.
type ExtractSummary struct {
	Subdir              string // subfolder inside Dest for a disk-image partition, or ""
	Extracted           int
	Skipped             int
	Existing            int // skipped files that existed before the run
	Differing           int // existing files whose size or time differs from the archive
	Failed              int // files and folders passed to OnError
	SkippedNamedStreams int
	SkippedXattrs       int
}

// DiskOptions controls random-access reads over a disk or partition image.
type DiskOptions struct {
	Disk      int
	Partition int
}

// RebuildOptions controls disk or partition image reconstruction.
type RebuildOptions struct {
	Output    string
	Disk      int
	Partition int
	Size      *int64 // non-nil to supply a missing image size (disables GPT reconstruction)
	Jobs      int    // <= 1 runs sequentially
	Progress  ProgressFunc
}

// RebuildSummary reports the rebuilt image's logical size and non-zero bytes written.
type RebuildSummary struct {
	Output   string
	Size     int64
	Written  int64
	Problems int // warnings about missing or wrong data
}

// VerifyOptions controls archive verification.
type VerifyOptions struct {
	Snapshot int
	Jobs     int // <= 1 runs sequentially
	Password PasswordFunc
	Warn     WarnFunc
	Progress ProgressFunc // not called for file-level .tib snapshots; restarts for each .tib snapshot
}

// VerifyProblem describes one verification failure on a snapshot, file, or chunk.
type VerifyProblem struct {
	Snapshots []int  // 1-based affected snapshot numbers, sorted, or nil if archive-wide
	Path      string // file path, disk/partition label, or ""
	Err       error
}

func (p VerifyProblem) Error() string {
	var parts []string
	if len(p.Snapshots) > 0 {
		label := "snapshot "
		if len(p.Snapshots) > 1 {
			label = "snapshots "
		}
		parts = append(parts, label+formatSliceNumbers(p.Snapshots))
	}
	if p.Path != "" {
		parts = append(parts, p.Path)
	}
	if len(parts) == 0 {
		return p.Err.Error()
	}
	return strings.Join(parts, ": ") + ": " + p.Err.Error()
}

func (p VerifyProblem) Unwrap() error { return p.Err }

func formatSliceNumbers(nums []int) string {
	var b strings.Builder
	for i := 0; i < len(nums); {
		if i > 0 {
			b.WriteString(", ")
		}
		start := nums[i]
		end := start
		for i+1 < len(nums) && nums[i+1] == end+1 {
			i++
			end = nums[i]
		}
		if start == end {
			fmt.Fprintf(&b, "%d", start)
		} else {
			fmt.Fprintf(&b, "%d-%d", start, end)
		}
		i++
	}
	return b.String()
}

// VerifyReport holds verification counts across verified snapshots.
type VerifyReport struct {
	SnapshotNumber    int // 0 means whole archive
	SnapshotCount     int
	HasFiles          bool
	Files             int
	Dirs              int
	Blobs             int
	BadBlobs          int
	Chunks            int
	BadChunks         int
	Maps              int
	Blocks            int
	EndVolume         int // non-zero for sequential archives (1..EndVolume)
	BadFiles          int // distinct affected files (when HasFiles is true)
	AffectedSnapshots []int
	Problems          []VerifyProblem
}

type verifyProblemKey struct {
	path string
	msg  string
}

type verifyRecorder struct {
	problems []VerifyProblem
	byKey    map[verifyProblemKey]int
	badFiles map[string]struct{}
	badSlice map[int]struct{}
}

func newVerifyRecorder() *verifyRecorder {
	return &verifyRecorder{
		byKey:    make(map[verifyProblemKey]int),
		badFiles: make(map[string]struct{}),
		badSlice: make(map[int]struct{}),
	}
}

func (r *verifyRecorder) add(sliceNum int, path string, isFile bool, err error) {
	if isFile && path != "" {
		r.badFiles[path] = struct{}{}
	}
	var sls []int
	if sliceNum > 0 {
		sls = []int{sliceNum}
	}
	r.addSlices(sls, path, err)
}

func (r *verifyRecorder) addSlices(sliceNums []int, path string, err error) {
	key := verifyProblemKey{path: path, msg: err.Error()}
	idx, ok := r.byKey[key]
	if !ok {
		idx = len(r.problems)
		r.byKey[key] = idx
		r.problems = append(r.problems, VerifyProblem{Path: path, Err: err})
	}
	p := &r.problems[idx]
	for _, s := range sliceNums {
		if s > 0 {
			r.badSlice[s] = struct{}{}
			if !slices.Contains(p.Snapshots, s) {
				p.Snapshots = append(p.Snapshots, s)
			}
		}
	}
	slices.Sort(p.Snapshots)
}

func (r *verifyRecorder) finish(rep VerifyReport) (VerifyReport, error) {
	rep.Problems = r.problems
	rep.BadFiles = len(r.badFiles)
	rep.AffectedSnapshots = slices.Sorted(maps.Keys(r.badSlice))
	if len(r.problems) == 0 {
		return rep, nil
	}
	errs := make([]error, len(r.problems))
	for i, p := range r.problems {
		errs[i] = p
	}
	return rep, errors.Join(errs...)
}

// InfoOptions controls archive inspection.
// When Password is nil, encrypted snapshots are reported without decrypting them.
type InfoOptions struct {
	Verbose  bool
	Password PasswordFunc
	Warn     WarnFunc
}

// VolumeInfo summarizes one volume file in an InfoReport.
type VolumeInfo struct {
	Sequence    uint32
	Path        string
	Size        int64
	Uncommitted bool
}

// ConfigAttr holds one key/value attribute from a Windows v5.2+ config record.
type ConfigAttr struct {
	Key   string
	Value string
}

// ConfigInfo holds decoded Windows config metadata for verbose info output.
type ConfigInfo struct {
	Major      uint32
	Minor      uint32
	Attributes []ConfigAttr
}

// InfoLayout identifies which format family produced an InfoReport.
type InfoLayout uint8

const (
	LayoutTrailer InfoLayout = iota
	LayoutContainer
	LayoutSequential
	LayoutTibx
)

// ArchiveKind identifies whether an archive holds files, disk images, or
// another (or mixed) backup type.
type ArchiveKind uint8

const (
	KindUnknown ArchiveKind = iota
	KindFile
	KindDisk
)

// MapInfo pairs a slice-directory map entry with its decoded chunk map when verbose.
type MapInfo struct {
	SliceMap
	Detail *ChunkMap
}

// SnapshotInfo summarizes one snapshot in an InfoReport.
type SnapshotInfo struct {
	Number            int
	Kind              string // "", "file-level", "disk image"
	BackupType        string // "", "full", "base", "incremental"
	Timestamp         time.Time
	Volumes           []string
	ID                []byte // Container slice UUID
	CatalogVolume     int    // Sequential archive catalog volume (1-based)
	Encryption        string
	EncryptionSkipped bool
	PasswordOnly      bool

	HasEntries    bool
	EntryCount    int
	FileCount     int
	DirCount      int
	TotalFileSize int64 // -1 if unknown

	MetaOffset  int64
	RecordCount int
	Configs     []ConfigInfo
	XML         string // Container slice metadata XML

	Disks []DiskDescriptor
	Maps  []MapInfo

	Err error // why the disks and partitions could not be read (.tibx only)
}

// InfoReport is the structured result of Archive.Info.
type InfoReport struct {
	Layout            InfoLayout
	Kind              ArchiveKind
	Format            string
	Magic             uint32
	BlockSize         uint32
	HasHeaderCheck    bool
	HeaderChecksumOK  bool
	Volumes           []VolumeInfo
	UnmatchedVolumes  []string
	Encryption        string
	EncryptionSkipped bool
	PasswordOnly      bool
	Snapshots         []SnapshotInfo
	Err               error // non-nil when the archive has no complete snapshots
}

// SkippedEncryption returns the encryption method if Info skipped decrypting at
// least one snapshot or catalog.
func (r *InfoReport) SkippedEncryption() string {
	if r.EncryptionSkipped && r.Encryption != "" {
		return r.Encryption
	}
	for _, s := range r.Snapshots {
		if s.EncryptionSkipped && s.Encryption != "" {
			return s.Encryption
		}
	}
	return ""
}
