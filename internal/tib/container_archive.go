package tib

import (
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

func findContainerMetadataPath(vol1Path string) (string, error) {
	direct := vol1Path + ".metadata"
	if _, err := os.Stat(direct); err == nil {
		return direct, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	// Windows Nonstop backups store numbered .data volumes alongside a single
	// unnumbered sidecar (e.g. cdp1.data -> cdp.metadata).
	ext := filepath.Ext(vol1Path)
	if strings.EqualFold(ext, ".data") {
		stem := strings.TrimSuffix(vol1Path, ext)
		trimmed := strings.TrimRight(stem, "0123456789")
		if trimmed != "" && trimmed != stem {
			alt := trimmed + ".metadata"
			if _, err := os.Stat(alt); err == nil {
				return alt, nil
			} else if !errors.Is(err, os.ErrNotExist) {
				return "", err
			}
		}
	}
	return direct, nil
}

// containerArchive implements Archive for container-based 0xA2B924CE
// (variant bit 0 set) archives.
type containerArchive struct {
	cont       *container
	metaFile   *os.File
	dataStream *unitStream
	metaStream *unitStream

	mu      sync.Mutex
	catalog *containerCatalog
}

func openContainerArchive(path string) (*containerArchive, error) {
	a := &containerArchive{}
	ok := false
	defer func() {
		if !ok {
			_ = a.Close()
		}
	}()

	var err error
	a.cont, err = openContainer(path)
	if err != nil {
		return nil, err
	}
	metaPath, err := findContainerMetadataPath(a.cont.volumes[0].path)
	if err != nil {
		return nil, err
	}
	a.metaFile, err = os.Open(metaPath)
	if err != nil {
		return nil, fmt.Errorf("open metadata %s: %w", metaPath, err)
	}
	minfo, err := a.metaFile.Stat()
	if err != nil {
		return nil, err
	}
	a.dataStream, err = openUnitStream(a.cont)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	a.metaStream, err = openUnitStream(io.NewSectionReader(a.metaFile, 0, minfo.Size()))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", metaPath, err)
	}
	ok = true
	return a, nil
}

func (a *containerArchive) Close() error {
	var errs []error
	if a.metaFile != nil {
		if err := a.metaFile.Close(); err != nil {
			errs = append(errs, err)
		}
		a.metaFile = nil
	}
	if a.cont != nil {
		if err := a.cont.Close(); err != nil {
			errs = append(errs, err)
		}
		a.cont = nil
	}
	return errors.Join(errs...)
}

// unlockStream unlocks us if it is encrypted and still locked. Caller must hold a.mu.
func (a *containerArchive) unlockStream(us *unitStream, pwFn PasswordFunc, optional bool) (bool, error) {
	if !us.encrypted || us.unlocked() {
		return false, nil
	}
	pw, skipped, err := resolvePassword(pwFn, us.method, !optional)
	if err != nil || skipped {
		return skipped, err
	}
	if err := us.unlock(pw); err != nil {
		return false, err
	}
	return false, nil
}

func (a *containerArchive) unlockData(pwFn PasswordFunc) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, err := a.unlockStream(a.dataStream, pwFn, false)
	return err
}

func (a *containerArchive) loadCatalog(pwFn PasswordFunc, optional bool) (*containerCatalog, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if skip, err := a.unlockStream(a.metaStream, pwFn, optional); err != nil || skip {
		return nil, skip, err
	}
	if a.catalog == nil {
		scan, err := a.metaStream.scanMetadataStream()
		if err != nil {
			return nil, false, err
		}
		cat, err := buildContainerCatalog(scan)
		if err != nil {
			return nil, false, err
		}
		a.catalog = cat
	}
	return a.catalog, false, nil
}

func (a *containerArchive) Info(opts InfoOptions) (*InfoReport, error) {
	headerOK := true
	vols := make([]VolumeInfo, len(a.cont.volumes))
	for i, v := range a.cont.volumes {
		if v.headerInvalid {
			headerOK = false
		}
		vols[i] = VolumeInfo{
			Sequence: v.sequence,
			Path:     v.path,
			Size:     v.size,
		}
	}
	var encMethod string
	if a.metaStream.encrypted {
		encMethod = a.metaStream.method
	} else if a.dataStream.encrypted {
		encMethod = a.dataStream.method
	}
	rep := &InfoReport{
		Layout:           LayoutContainer,
		Kind:             KindFile,
		Format:           "container",
		Magic:            magicA2B9,
		BlockSize:        a.cont.blockSize,
		HasHeaderCheck:   true,
		HeaderChecksumOK: headerOK,
		Volumes:          vols,
		Encryption:       encMethod,
		PasswordOnly:     a.metaStream.passwordOnly || a.dataStream.passwordOnly,
	}

	cat, skipped, err := a.loadCatalog(opts.Password, true)
	if err != nil {
		return nil, err
	}
	if skipped {
		rep.EncryptionSkipped = true
		return rep, nil
	}

	for _, sl := range cat.slices {
		si := SnapshotInfo{
			Number:        sl.number,
			Kind:          "file-level",
			BackupType:    sl.kind,
			Timestamp:     sl.timestamp,
			ID:            slices.Clone(sl.uuid),
			HasEntries:    true,
			EntryCount:    len(sl.entries),
			FileCount:     sl.fileCount,
			DirCount:      sl.dirCount,
			TotalFileSize: sl.totalSize,
			XML:           sl.xml,
		}
		if sl.diskParams != nil {
			si.Disks = slices.Clone(sl.diskParams.Entries)
		}
		rep.Snapshots = append(rep.Snapshots, si)
	}
	if cat.incomplete {
		warnf(opts.Warn, "%v", errUnterminatedSession)
	}
	return rep, nil
}

type openedContainerSlice struct {
	archive *containerArchive
	slice   *containerSlice
	pw      PasswordFunc
	warn    WarnFunc
}

func (a *containerArchive) OpenSnapshot(ctx context.Context, opts SnapshotOptions) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pw := cachePassword(opts.Password)
	cat, _, err := a.loadCatalog(pw, false)
	if err != nil {
		return nil, err
	}
	if len(cat.slices) == 0 && cat.incomplete {
		return nil, errUnterminatedSession
	}
	sl, err := pickSlice(cat.slices, opts.Number)
	if err != nil {
		return nil, err
	}
	if opts.Number == 0 && cat.incomplete {
		warnf(opts.Warn, "ignoring %v", errUnterminatedSession)
	}
	return &openedContainerSlice{
		archive: a,
		slice:   sl,
		pw:      pw,
		warn:    opts.Warn,
	}, nil
}

func (s *openedContainerSlice) Number() int { return s.slice.number }

func (s *openedContainerSlice) List(ctx context.Context, opts ListOptions) iter.Seq2[ListItem, error] {
	return func(yield func(ListItem, error) bool) {
		if err := rejectPartition(opts.Partition); err != nil {
			yield(ListItem{}, err)
			return
		}
		for _, e := range s.slice.entries {
			if err := ctx.Err(); err != nil {
				yield(ListItem{}, err)
				return
			}
			size := int64(0)
			if e.info.itemType == itemTypeRegular || e.info.itemType == itemTypeRegularAlt {
				size = int64(e.info.size)
			}
			li := ListItem{
				Kind: itemKindName(e.info.itemType),
				Size: size,
				Time: e.info.mtime,
				Path: e.path,
			}
			if opts.match(e.path) && !yield(li, nil) {
				return
			}
		}
	}
}

func (s *openedContainerSlice) Extract(ctx context.Context, opts ExtractOptions) (ExtractSummary, error) {
	if err := rejectPartition(opts.Partition); err != nil {
		return ExtractSummary{}, err
	}
	if err := ctx.Err(); err != nil {
		return ExtractSummary{}, err
	}
	if err := s.archive.unlockData(s.pw); err != nil {
		return ExtractSummary{}, err
	}
	x, err := newExtractor(opts, s.slice.isWindows, s.warn)
	if err != nil {
		return ExtractSummary{}, err
	}
	defer x.close()
	x.keepGoing = true

	cr := newContentReader(s.archive.dataStream)
	cr.ctx = ctx

	return x.extractEntries(ctx, func(yield func(extractEntry) bool) {
		for _, e := range s.slice.entries {
			if ctx.Err() != nil {
				return
			}
			if !x.patterns.Match(e.path) {
				continue
			}
			ee := extractEntry{
				afterMeta: func() {
					names, err := cr.xattrNames(e.node)
					if err != nil {
						if !errors.Is(err, cr.ctx.Err()) {
							warnf(x.warn, "%s: cannot read extended attributes: %v", e.path, err)
						}
						return
					}
					for _, name := range names {
						x.skipXattr(e.path, name)
					}
				},
				components: e.components,
				path:       e.path,
				size:       int64(e.info.size),
				mtime:      e.info.mtime,
				executable: func() bool {
					ok, err := cr.executable(e.node)
					if err != nil && ctx.Err() == nil {
						warnf(x.warn, "%s: cannot read permissions: %v", e.path, err)
					}
					return ok
				},
			}
			switch e.info.itemType {
			case itemTypeDir:
				ee.kind = "dir"
			case itemTypeRegular, itemTypeRegularAlt:
				ee.kind = "file"
				ee.write = func(f *os.File) error {
					onNamed := func(name string) { x.skipNamedStream(e.path, name) }
					return markSourceError(ctx, f, cr.extractFile(s.slice, e, f, onNamed))
				}
			case itemTypeSymlink:
				ee.skipReason = "symbolic link"
			case itemTypeBlockDev, itemTypeCharDev:
				ee.skipReason = "device node"
			case itemTypeFIFO, itemTypeSocket:
				ee.skipReason = "special file"
			default:
				ee.skipReason = fmt.Sprintf("unsupported item type %d", e.info.itemType)
			}
			if !yield(ee) {
				return
			}
		}
	})
}

func (a *containerArchive) Verify(ctx context.Context, opts VerifyOptions) (VerifyReport, error) {
	for _, v := range a.cont.volumes {
		if v.headerInvalid {
			return VerifyReport{}, fmt.Errorf("volume %d (%s): invalid volume header checksum", v.sequence, filepath.Base(v.path))
		}
	}

	pw := cachePassword(opts.Password)
	cat, _, err := a.loadCatalog(pw, false)
	if err != nil {
		return VerifyReport{}, err
	}
	if err := a.unlockData(pw); err != nil {
		return VerifyReport{}, err
	}
	if cat.incomplete && (opts.Snapshot == 0 || len(cat.slices) == 0) {
		return VerifyReport{}, errUnterminatedSession
	}
	selected, err := selectSlices(cat.slices, opts.Snapshot)
	if err != nil {
		return VerifyReport{}, err
	}

	rep := VerifyReport{
		SnapshotNumber: opts.Snapshot,
		SnapshotCount:  len(selected),
		HasFiles:       true,
	}
	rec := newVerifyRecorder()

	cr := newContentVerifier(a.dataStream)
	cr.ctx = ctx

	for _, sl := range selected {
		if err := ctx.Err(); err != nil {
			return VerifyReport{}, err
		}
		nParts, err := cr.verifyNode(sl.rootNode)
		if err != nil {
			if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
				return VerifyReport{}, err
			}
			rec.add(sl.number, "", false, err)
		} else {
			rep.Blobs += nParts
		}

		for _, e := range sl.entries {
			if err := ctx.Err(); err != nil {
				return VerifyReport{}, err
			}
			isDir := e.info.itemType == itemTypeDir
			if isDir {
				rep.Dirs++
			} else {
				rep.Files++
			}
			nParts, err := cr.verifyEntry(sl, e)
			if err != nil {
				if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
					return VerifyReport{}, err
				}
				rec.add(sl.number, e.path, !isDir, err)
				continue
			}
			rep.Blobs += nParts
		}
	}

	// Cross-check every traversed unit against the 0x70 data unit index; when
	// verifying the full archive with no invalidated items, also verify any
	// remaining indexed units.
	sortedOffs := make([]uint64, 0, len(cat.unitIndex))
	for off := range cat.unitIndex {
		sortedOffs = append(sortedOffs, off)
	}
	slices.Sort(sortedOffs)
	for _, off := range sortedOffs {
		if err := ctx.Err(); err != nil {
			return VerifyReport{}, err
		}
		_, referenced := cr.unitSeen[off]
		if !referenced && (opts.Snapshot != 0 || cat.hasInvalidated) {
			continue
		}
		entry := cat.unitIndex[off]
		cr.unitSeen[off] = struct{}{}
		u, err := a.dataStream.readUnit(int64(off))
		if err != nil {
			if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
				return VerifyReport{}, err
			}
			rep.BadChunks++
			rec.add(0, fmt.Sprintf("indexed data unit at 0x%x", off), false, err)
			continue
		}
		if u.shortWord != entry.headerWord {
			rep.BadChunks++
			rec.add(0, fmt.Sprintf("indexed data unit at 0x%x", off), false,
				fmt.Errorf("header 0x%08x != indexed 0x%08x", u.shortWord, entry.headerWord))
			continue
		}
		if uint32(len(u.payload)) != entry.unpackedLen {
			rep.BadChunks++
			rec.add(0, fmt.Sprintf("indexed data unit at 0x%x", off), false,
				fmt.Errorf("unpacked len %d != indexed %d", len(u.payload), entry.unpackedLen))
			continue
		}
	}

	rep.Chunks = len(cr.unitSeen)
	return rec.finish(rep)
}
