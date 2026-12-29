package tib

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/atdt/untib/internal/ext"
	"github.com/atdt/untib/internal/fat"
	"github.com/atdt/untib/internal/ntfs"
)

const chunkCacheBytes = 16 << 20

// ErrUnsupportedPartitionFS is returned by List and Extract when a named
// partition's filesystem is not NTFS, FAT, exFAT, or ext2/3/4.
type ErrUnsupportedPartitionFS struct {
	Partition int
	FSType    string
}

func (e *ErrUnsupportedPartitionFS) Error() string {
	label := ""
	if e.FSType != "" {
		label = " (" + e.FSType + ")"
	}
	return fmt.Sprintf("partition %d%s is not NTFS, FAT, exFAT, or ext2/3/4; use untib rebuild or untib serve", e.Partition, label)
}

func warnUnsupportedPartition(warn WarnFunc, name, fsType string) {
	label := ""
	if fsType != "" {
		label = " (" + fsType + ")"
	}
	warnf(warn, "skipping %s%s: not NTFS, FAT, exFAT, or ext2/3/4; use untib rebuild or untib serve", name, label)
}

// partitionName returns the top-level folder name for a partition: its drive
// letter (such as "C:") if unique in the slice, or "partition-N".
func partitionName(descs []DiskDescriptor, chosen DiskDescriptor) string {
	if isDrive(chosen.Drive) {
		count := 0
		for _, d := range descs {
			if d.Kind == "partition" && isDrive(d.Drive) && strings.EqualFold(d.Drive[:1], chosen.Drive[:1]) {
				count++
			}
		}
		if count == 1 {
			return strings.ToUpper(chosen.Drive[:1]) + ":"
		}
	}
	return fmt.Sprintf("partition-%d", chosen.Partition)
}

func partitionListItem(d DiskDescriptor, name string) ListItem {
	size := int64(-1)
	if d.HasSize {
		size = d.Size
	}
	return ListItem{
		Kind:   "part",
		Size:   size,
		FSType: d.FSType,
		Path:   name,
	}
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
	if v, err := ext.Open(disk); err == nil {
		if v.NeedsRecovery() {
			warnf(warn, "partition %d: the filesystem journal has not been replayed; recently changed files may be missing, out of date, or have wrong contents", desc.Partition)
		}
		return v, nil
	} else if !errors.Is(err, ext.ErrNotExt) {
		return nil, fmt.Errorf("partition %d: %w", desc.Partition, err)
	}
	return nil, &ErrUnsupportedPartitionFS{Partition: desc.Partition, FSType: desc.FSType}
}

func joinPrefix(prefix, p string) string {
	if prefix == "" {
		return p
	}
	if p == "." {
		return prefix
	}
	return prefix + "/" + p
}

// walkImage calls visit for everything below dir, folders before their
// contents, until visit returns false or ctx is done. It reads only folders that
// reaches returns true for. It passes the errors of folders to fail and continues
// with the entries that could be read. Starting with the root's entries, unlike
// fs.WalkDir, avoids needing the root's own metadata.
func walkImage(ctx context.Context, fsys fs.FS, prefix, dir string, patterns *Patterns, reaches func(string) bool, fail func(string, error), visit func(fsPath, fullPath string, d fs.DirEntry) bool) bool {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		if patterns != nil {
			patterns.dirErrors = true
		}
		err = trimPathError(err)
		if len(entries) > 0 {
			err = fmt.Errorf("%w; files may be missing from this folder or belong to another", err)
		}
		fail(joinPrefix(prefix, dir), err)
	}
	for _, d := range entries {
		fsPath := d.Name()
		if dir != "." {
			fsPath = dir + "/" + fsPath
		}
		fullPath := joinPrefix(prefix, fsPath)
		if ctx.Err() != nil || !visit(fsPath, fullPath, d) {
			return false
		}
		if d.IsDir() && reaches(fullPath) && !walkImage(ctx, fsys, prefix, fsPath, patterns, reaches, fail, visit) {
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
	switch t := d.Type(); {
	case t.IsDir():
		return "dir"
	case t&fs.ModeSymlink != 0:
		return "link"
	case t&fs.ModeDevice != 0:
		return "device"
	case t&fs.ModeNamedPipe != 0:
		return "fifo"
	case t&fs.ModeSocket != 0:
		return "socket"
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

func listImage(ctx context.Context, fsys fs.FS, prefix string, opts ListOptions, warn WarnFunc, yield func(ListItem, error) bool) bool {
	fail := func(p string, err error) { reportError(opts.OnError, warn, p, err) }
	stopped := false
	finished := walkImage(ctx, fsys, prefix, ".", opts.Patterns, opts.Patterns.reachesList, fail, func(_, fullPath string, d fs.DirEntry) bool {
		if !opts.match(fullPath) {
			return true
		}
		item := ListItem{Kind: imageKind(d), Size: -1, Path: fullPath}
		if info, err := d.Info(); err != nil {
			fail(fullPath, trimPathError(err))
		} else {
			item.Time = info.ModTime()
			item.TimeNoZone = modTimeNoZone(info)
			if item.Kind == "file" {
				item.Size = info.Size()
			}
		}
		if !yield(item, nil) {
			stopped = true
			return false
		}
		return true
	})
	if !finished && !stopped && ctx.Err() != nil {
		yield(ListItem{}, ctx.Err())
	}
	return finished
}

func yieldImageEntries(ctx context.Context, fsys fs.FS, prefix, subdir string, x *extractor, yield func(extractEntry) bool) bool {
	return walkImage(ctx, fsys, prefix, ".", x.patterns, x.patterns.reachesExtract, x.fail, func(fsPath, fullPath string, d fs.DirEntry) bool {
		if !x.patterns.Match(fullPath) {
			return true
		}
		parts := strings.Split(fsPath, "/")
		if subdir != "" {
			parts = append([]string{subdir}, parts...)
		}
		e := extractEntry{components: parts, path: fullPath, kind: imageKind(d)}
		switch e.kind {
		case "link":
			e.skipReason = "symbolic link"
		case "device":
			e.skipReason = "device node"
		case "fifo", "socket":
			e.skipReason = "special file"
		}
		if e.skipReason != "" {
			return yield(e)
		}
		f, err := fsys.Open(fsPath)
		if err != nil {
			switch {
			case e.kind == "dir":
				// walkImage reports the error when it reads the folder.
				return yield(e)
			case errors.Is(err, errors.ErrUnsupported):
				x.skip(fullPath, trimPathError(err).Error())
			default:
				x.fail(fullPath, trimPathError(err))
			}
			return true
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			x.fail(fullPath, trimPathError(err))
			return true
		}
		e.size = info.Size()
		e.mtime = extractModTimeIn(info, time.Local)
		e.write = func(dst *os.File) error { return copySparse(ctx, dst, f, info.Size()) }
		if ownerExecutable(uint32(info.Mode().Perm())) {
			e.executable = func() bool { return true }
		}
		if s, ok := f.(interface{ NamedStreams() []string }); ok {
			e.afterMeta = func() {
				for _, name := range s.NamedStreams() {
					x.skipNamedStream(fullPath, name)
				}
			}
		} else if xa, ok := f.(interface{ Xattrs() ([]string, error) }); ok {
			e.afterMeta = func() {
				names, err := xa.Xattrs()
				if err != nil {
					warnf(x.warn, "%s: cannot read extended attributes: %v", fullPath, err)
					return
				}
				for _, name := range names {
					x.skipXattr(fullPath, name)
				}
			}
		}
		return yield(e)
	})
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
