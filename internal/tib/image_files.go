package tib

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"os"
	"strings"
	"time"

	"github.com/atdt/untib/internal/fat"
	"github.com/atdt/untib/internal/ntfs"
)

const chunkCacheBytes = 16 << 20

// ErrNoPartitionChosen is returned by List and Extract for a disk image with
// several partitions when the options name none of them.
type ErrNoPartitionChosen struct {
	Partitions []DiskDescriptor
}

func (e *ErrNoPartitionChosen) Error() string {
	return fmt.Sprintf("the disk image has %d partitions; pass -partition", len(e.Partitions))
}

// ErrUnsupportedPartitionFS is returned by List and Extract when a partition's
// filesystem is not NTFS, FAT, or exFAT.
type ErrUnsupportedPartitionFS struct {
	Partition int
	FSType    string
}

func (e *ErrUnsupportedPartitionFS) Error() string {
	label := ""
	if e.FSType != "" {
		label = " (" + e.FSType + ")"
	}
	return fmt.Sprintf("partition %d%s is not NTFS, FAT or exFAT; use untib rebuild or untib serve", e.Partition, label)
}

// SupportsFileAccess reports whether d's recorded filesystem type can be read
// by List and Extract. Unknown or empty types return true because List and
// Extract check the boot sector directly.
func (d DiskDescriptor) SupportsFileAccess() bool {
	switch d.FSType {
	case "", "unrecognized", "NTFS", "FAT12/16", "FAT32", "exFAT":
		return true
	default:
		return false
	}
}

func rejectPartition(number int) error {
	if number != 0 {
		return errors.New("-partition applies only to disk images, and this is a file-level backup")
	}
	return nil
}

// choosePartition returns the partition with the given number, or the only one
// if number is 0. descs can also describe whole disks.
func choosePartition(descs []DiskDescriptor, number int) (DiskDescriptor, error) {
	var parts []DiskDescriptor
	for _, d := range descs {
		if d.Kind != "partition" {
			continue
		}
		if number != 0 && d.Partition == number {
			return d, nil
		}
		parts = append(parts, d)
	}
	switch {
	case len(parts) == 0:
		return DiskDescriptor{}, errors.New("the disk image lists no partitions; use untib rebuild or untib serve")
	case number != 0:
		return DiskDescriptor{}, fmt.Errorf("no partition %d; the archive has %d", number, len(parts))
	case len(parts) > 1:
		return DiskDescriptor{}, &ErrNoPartitionChosen{Partitions: parts}
	}
	return parts[0], nil
}

// partitionSubdir names the folder under Dest for a partition's files: its
// drive letter (such as "C") if unique in the slice, or "partition-N".
func partitionSubdir(descs []DiskDescriptor, chosen DiskDescriptor) string {
	if isDrive(chosen.Drive) {
		count := 0
		for _, d := range descs {
			if d.Kind == "partition" && strings.EqualFold(d.Drive, chosen.Drive) {
				count++
			}
		}
		if count == 1 {
			return strings.ToUpper(chosen.Drive[:1])
		}
	}
	return fmt.Sprintf("partition-%d", chosen.Partition)
}

// openPartitionFS opens the filesystem of the partition that layout covers.
// It goes by the boot sector, because archives label FAT12 volumes as FAT16.
func openPartitionFS(layout diskLayout, desc DiskDescriptor, warn WarnFunc) (fs.FS, error) {
	for _, l := range layout.layers {
		if cml, ok := l.src.(*chunkMapLayer); ok {
			cml.cacheChunks(chunkCacheBytes)
		}
	}
	disk, err := openDiskFromLayout(layout, warn)
	if err != nil {
		return nil, err
	}
	if v, err := ntfs.Open(disk); err == nil {
		return v, nil
	} else if !errors.Is(err, ntfs.ErrNotNTFS) {
		return nil, fmt.Errorf("partition %d: %w", desc.Partition, err)
	}
	if v, err := fat.Open(disk); err == nil {
		return v, nil
	} else if !errors.Is(err, fat.ErrNotFAT) {
		return nil, fmt.Errorf("partition %d: %w", desc.Partition, err)
	}
	return nil, &ErrUnsupportedPartitionFS{Partition: desc.Partition, FSType: desc.FSType}
}

// walkImage calls visit for everything below dir, folders before their
// contents, until visit returns false or ctx is done. It reads only folders that
// patterns reaches. It passes the errors of folders to fail and continues with the
// entries that could be read. Starting with the root's entries, unlike
// fs.WalkDir, avoids needing the root's own metadata.
func walkImage(ctx context.Context, fsys fs.FS, dir string, patterns *Patterns, maxDepth int, fail func(string, error), visit func(string, fs.DirEntry) bool) bool {
	if dir == "." && patterns != nil {
		patterns.diskImage = true
	}
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		if patterns != nil {
			patterns.dirErrors = true
		}
		err = trimPathError(err)
		if len(entries) > 0 {
			err = fmt.Errorf("%w; files may be missing from this folder or belong to another", err)
		}
		fail(dir, err)
	}
	for _, d := range entries {
		p := d.Name()
		if dir != "." {
			p = dir + "/" + p
		}
		if ctx.Err() != nil || !visit(p, d) {
			return false
		}
		if d.IsDir() && patterns.reaches(p, maxDepth) && !walkImage(ctx, fsys, p, patterns, maxDepth, fail, visit) {
			return false
		}
	}
	return true
}

// trimPathError drops the path from an error that is reported with its path.
func trimPathError(err error) error {
	if pe, ok := err.(*fs.PathError); ok {
		return pe.Err
	}
	return err
}

func imageKind(d fs.DirEntry) string {
	switch {
	case d.IsDir():
		return "dir"
	case d.Type()&fs.ModeSymlink != 0:
		return "symlink"
	}
	return "file"
}

func modTimeNoZone(info fs.FileInfo) bool {
	n, ok := info.(interface{ ModTimeNoZone() bool })
	return ok && n.ModTimeNoZone()
}

// extractModTimeIn returns the modification time to apply when extracting a
// file or folder. Timestamps without a recorded time zone (such as FAT) are
// interpreted in loc so extracted files keep their recorded wall-clock time.
func extractModTimeIn(info fs.FileInfo, loc *time.Location) time.Time {
	t := info.ModTime()
	if t.IsZero() || !modTimeNoZone(info) {
		return t
	}
	t = t.UTC()
	y, mo, d := t.Date()
	h, mi, s := t.Clock()
	return time.Date(y, mo, d, h, mi, s, t.Nanosecond(), loc)
}

func listImage(ctx context.Context, fsys fs.FS, opts ListOptions, warn WarnFunc, yield func(ListItem, error) bool) {
	fail := func(p string, err error) { reportError(opts.OnError, warn, p, err) }
	finished := walkImage(ctx, fsys, ".", opts.Patterns, opts.Depth, fail, func(p string, d fs.DirEntry) bool {
		if !opts.match(p) {
			return true
		}
		item := ListItem{Kind: imageKind(d), Size: -1, Path: p}
		if info, err := d.Info(); err != nil {
			fail(p, trimPathError(err))
		} else {
			item.Time = info.ModTime()
			item.TimeNoZone = modTimeNoZone(info)
			if item.Kind == "file" {
				item.Size = info.Size()
			}
		}
		return yield(item, nil)
	})
	if !finished && ctx.Err() != nil {
		yield(ListItem{}, ctx.Err())
	}
}

func extractImage(ctx context.Context, fsys fs.FS, subdir string, opts ExtractOptions, warn WarnFunc) (ExtractSummary, error) {
	// Names have no drive letter, and can contain backslashes.
	x, err := newExtractor(opts, false, warn)
	if err != nil {
		return ExtractSummary{}, err
	}
	defer x.close()
	x.keepGoing = true
	sum, err := x.extractEntries(ctx, imageEntries(ctx, fsys, subdir, x))
	sum.Subdir = subdir
	return sum, err
}

func imageEntries(ctx context.Context, fsys fs.FS, subdir string, x *extractor) iter.Seq[extractEntry] {
	return func(yield func(extractEntry) bool) {
		walkImage(ctx, fsys, ".", x.patterns, 0, x.fail, func(p string, d fs.DirEntry) bool {
			if !x.patterns.Match(p) {
				return true
			}
			parts := strings.Split(p, "/")
			if subdir != "" {
				parts = append([]string{subdir}, parts...)
			}
			e := extractEntry{components: parts, path: p, kind: imageKind(d)}
			if e.kind == "symlink" {
				e.skipReason = "symbolic link"
				return yield(e)
			}
			f, err := fsys.Open(p)
			if err != nil {
				switch {
				case e.kind == "dir":
					// walkImage reports the error when it reads the folder.
					return yield(e)
				case errors.Is(err, errors.ErrUnsupported):
					x.skip(p, trimPathError(err).Error())
				default:
					x.fail(p, trimPathError(err))
				}
				return true
			}
			defer f.Close()
			info, err := f.Stat()
			if err != nil {
				x.fail(p, trimPathError(err))
				return true
			}
			e.size = info.Size()
			e.mtime = extractModTimeIn(info, time.Local)
			e.write = func(dst *os.File) error { return copySparse(ctx, dst, f, info.Size()) }
			if s, ok := f.(interface{ NamedStreams() []string }); ok {
				e.afterMeta = func() {
					for _, name := range s.NamedStreams() {
						x.skipNamedStream(p, name)
					}
				}
			}
			return yield(e)
		})
	}
}

// sourceError marks an error from reading the archive rather than writing the
// output.
type sourceError struct{ error }

func (e sourceError) Unwrap() error { return e.error }

// markSourceError marks an error from copying part of the archive to dst as a
// sourceError, unless ctx is done or writing to dst failed. dst can be nil.
func markSourceError(ctx context.Context, dst *os.File, err error) error {
	if err == nil || ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		return err
	}
	if pe, ok := errors.AsType[*fs.PathError](err); ok && dst != nil && pe.Path == dst.Name() {
		return err
	}
	return sourceError{err}
}

// copySparse copies size bytes from src to the empty file dst, leaving holes
// for blocks of zeros.
func copySparse(ctx context.Context, dst *os.File, src io.Reader, size int64) error {
	const blockSize = 4 << 10
	target := layerWriteTarget{w: dst, size: size, skipZero: true}
	buf := make([]byte, min(size, 256<<10))
	for off := int64(0); off < size; off += int64(len(buf)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		buf = buf[:min(size-off, int64(len(buf)))]
		if _, err := io.ReadFull(src, buf); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return sourceError{err}
		}
		if err := writeSparse(target, off, buf, blockSize); err != nil {
			return err
		}
	}
	return dst.Truncate(size)
}
