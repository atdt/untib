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
	"time"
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

// containerArchive implements FileArchive for container-based 0xA2B924CE
// (variant bit 0 set) archives.
type containerArchive struct {
	path       string
	cont       *container
	metaFile   *os.File
	dataStream *unitStream
	metaStream *unitStream

	mu      sync.Mutex
	catalog *containerCatalog
}

func openContainerArchive(path string) (*containerArchive, error) {
	cont, err := openContainer(path)
	if err != nil {
		return nil, err
	}
	metaPath, err := findContainerMetadataPath(cont.volumes[0].path)
	if err != nil {
		_ = cont.Close()
		return nil, err
	}
	mf, err := os.Open(metaPath)
	if err != nil {
		_ = cont.Close()
		return nil, fmt.Errorf("open metadata %s: %w", metaPath, err)
	}
	minfo, err := mf.Stat()
	if err != nil {
		_ = mf.Close()
		_ = cont.Close()
		return nil, err
	}
	dataStream, err := openUnitStream(cont)
	if err != nil {
		_ = mf.Close()
		_ = cont.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	metaStream, err := openUnitStream(io.NewSectionReader(mf, 0, minfo.Size()))
	if err != nil {
		_ = mf.Close()
		_ = cont.Close()
		return nil, fmt.Errorf("%s: %w", metaPath, err)
	}
	return &containerArchive{
		path:       path,
		cont:       cont,
		metaFile:   mf,
		dataStream: dataStream,
		metaStream: metaStream,
	}, nil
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

func (a *containerArchive) encryptionMethod() string {
	if a.metaStream.encrypted {
		return a.metaStream.method
	}
	if a.dataStream.encrypted {
		return a.dataStream.method
	}
	return ""
}

func (a *containerArchive) isPasswordOnly() bool {
	return a.metaStream.passwordOnly || a.dataStream.passwordOnly
}

func (a *containerArchive) unlock(pwFn PasswordFunc, needData, optional bool) (skipped bool, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	cached := cachePassword(pwFn)
	unlockOne := func(us *unitStream) (bool, error) {
		if !us.encrypted || us.unlocked() {
			return false, nil
		}
		if optional && cached == nil {
			return true, nil
		}
		pw, err := requirePassword(cached, us.method)
		if err != nil {
			return false, err
		}
		if pw == "" {
			if optional {
				return true, nil
			}
			return false, ErrWrongPassword
		}
		if err := us.unlock(pw); err != nil {
			return false, err
		}
		return false, nil
	}

	if skip, err := unlockOne(a.metaStream); err != nil || skip {
		return skip, err
	}
	if needData {
		if skip, err := unlockOne(a.dataStream); err != nil || skip {
			return skip, err
		}
	}
	return false, nil
}

func (a *containerArchive) loadCatalog(pwFn PasswordFunc, optional bool) (*containerCatalog, bool, error) {
	skip, err := a.unlock(pwFn, false, optional)
	if err != nil || skip {
		return nil, skip, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.catalog != nil {
		return a.catalog, false, nil
	}
	scan, err := a.metaStream.scanMetadataStream()
	if err != nil {
		return nil, false, err
	}
	cat, err := buildContainerCatalog(scan)
	if err != nil {
		return nil, false, err
	}
	a.catalog = cat
	return cat, false, nil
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
	rep := &InfoReport{
		Layout:           LayoutContainer,
		Format:           "container",
		Magic:            magicA2B9,
		BlockSize:        a.cont.blockSize,
		HasHeaderCheck:   true,
		HeaderChecksumOK: headerOK,
		Volumes:          vols,
		Encryption:       a.encryptionMethod(),
		PasswordOnly:     a.isPasswordOnly(),
	}

	cat, skipped, err := a.loadCatalog(opts.Password, true)
	if err != nil {
		return nil, err
	}
	if skipped {
		return rep, nil
	}

	for _, sl := range cat.slices {
		si := SliceInfo{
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
		rep.Slices = append(rep.Slices, si)
	}
	if cat.incomplete {
		warnf(opts.Warn, "%v", errUnterminatedSession)
	}
	return rep, nil
}

func (a *containerArchive) List(opts ListOptions) iter.Seq2[ListItem, error] {
	return func(yield func(ListItem, error) bool) {
		cat, _, err := a.loadCatalog(opts.Password, false)
		if err != nil {
			yield(ListItem{}, err)
			return
		}
		if len(cat.slices) == 0 && cat.incomplete {
			yield(ListItem{}, errUnterminatedSession)
			return
		}
		sl, err := pickSlice(cat.slices, opts.Slice)
		if err != nil {
			yield(ListItem{}, err)
			return
		}
		if opts.Slice == 0 && cat.incomplete {
			warnf(opts.Warn, "ignoring %v", errUnterminatedSession)
		}
		for _, e := range sl.entries {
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
			if !yield(li, nil) {
				return
			}
		}
	}
}

func (a *containerArchive) Extract(ctx context.Context, opts ExtractOptions) (ExtractSummary, error) {
	pwFn := cachePassword(opts.Password)
	cat, _, err := a.loadCatalog(pwFn, false)
	if err != nil {
		return ExtractSummary{}, err
	}
	if len(cat.slices) == 0 && cat.incomplete {
		return ExtractSummary{}, errUnterminatedSession
	}
	if _, err := a.unlock(pwFn, true, false); err != nil {
		return ExtractSummary{}, err
	}
	sl, err := pickSlice(cat.slices, opts.Slice)
	if err != nil {
		return ExtractSummary{}, err
	}
	if opts.Slice == 0 && cat.incomplete {
		warnf(opts.Warn, "ignoring %v", errUnterminatedSession)
	}

	isWindows := false
	for _, e := range sl.entries {
		if e.isWindows {
			isWindows = true
			break
		}
	}
	x, err := newExtractor(opts, isWindows)
	if err != nil {
		return ExtractSummary{}, err
	}
	defer x.close()

	cr := newContentReader(a.dataStream)

	type dirTime struct {
		components []string
		mtime      time.Time
	}
	var dirTimes []dirTime

	for _, e := range sl.entries {
		if err := ctx.Err(); err != nil {
			return x.summary(), err
		}
		if x.full() {
			break
		}
		if !x.wants(e.path) {
			continue
		}

		switch e.info.itemType {
		case itemTypeDir:
			if err := x.mkdirAll(e.components); err != nil {
				return x.summary(), err
			}
			reportSkippedXattrs(cr, x, e, opts.Warn)
			if !e.info.mtime.IsZero() {
				dirTimes = append(dirTimes, dirTime{components: e.components, mtime: e.info.mtime})
			}

		case itemTypeRegular, itemTypeRegularAlt:
			skip, err := x.skipIfExists(e.components, e.path)
			if err != nil {
				return x.summary(), err
			}
			if skip {
				continue
			}

			af, err := x.createFile(e.components)
			if err != nil {
				return x.summary(), err
			}
			onNamed := func(name string) { x.skipNamedStream(e.path, name) }
			if err := cr.extractFile(sl, e, af.file, onNamed); err != nil {
				_ = af.close()
				return x.summary(), fmt.Errorf("%s: %w", e.path, err)
			}
			reportSkippedXattrs(cr, x, e, opts.Warn)
			if err := x.commit(af, e.path, time.Time{}, e.info.mtime); err != nil {
				_ = af.close()
				return x.summary(), err
			}
			_ = af.close()

		case itemTypeSymlink:
			x.skip(e.path, "symbolic links are not extracted")
		case itemTypeBlockDev, itemTypeCharDev:
			x.skip(e.path, "device nodes are not extracted")
		case itemTypeFIFO, itemTypeSocket:
			x.skip(e.path, "special files are not extracted")
		default:
			x.skip(e.path, fmt.Sprintf("unsupported item type %d", e.info.itemType))
		}
	}

	// Apply directory timestamps bottom-up so child writes do not overwrite them.
	for i := len(dirTimes) - 1; i >= 0; i-- {
		dt := dirTimes[i]
		if err := x.chtimes(dt.components, dt.mtime, dt.mtime); err != nil {
			warnf(opts.Warn, "%s: cannot set directory timestamp: %v", displayPath(dt.components), err)
		}
	}

	return x.summary(), nil
}

func reportSkippedXattrs(cr *contentReader, x *extractor, e resolvedEntry, warn WarnFunc) {
	names, err := cr.xattrNames(e.node)
	if err != nil {
		warnf(warn, "%s: cannot read extended attributes: %v", e.path, err)
		return
	}
	for _, name := range names {
		x.skipXattr(e.path, name)
	}
}

func (a *containerArchive) Verify(ctx context.Context, opts VerifyOptions) (VerifyReport, error) {
	for _, v := range a.cont.volumes {
		if v.headerInvalid {
			return VerifyReport{}, fmt.Errorf("volume %d (%s): invalid volume header checksum", v.sequence, filepath.Base(v.path))
		}
	}

	pwFn := cachePassword(opts.Password)
	cat, _, err := a.loadCatalog(pwFn, false)
	if err != nil {
		return VerifyReport{}, err
	}
	if cat.incomplete && (opts.Slice == 0 || len(cat.slices) == 0) {
		return VerifyReport{}, errUnterminatedSession
	}
	if _, err := a.unlock(pwFn, true, false); err != nil {
		return VerifyReport{}, err
	}
	selected, err := selectSlices(cat.slices, opts.Slice)
	if err != nil {
		return VerifyReport{}, err
	}

	rep := VerifyReport{
		SliceNumber: opts.Slice,
		SliceCount:  len(selected),
		HasFiles:    true,
	}

	cr := newContentVerifier(a.dataStream)

	for _, sl := range selected {
		if err := ctx.Err(); err != nil {
			return VerifyReport{}, err
		}
		nParts, err := cr.verifyNode(sl.rootNode)
		if err != nil {
			return VerifyReport{}, fmt.Errorf("slice %d: %w", sl.number, err)
		}
		rep.Blobs += nParts

		for _, e := range sl.entries {
			if err := ctx.Err(); err != nil {
				return VerifyReport{}, err
			}
			if e.info.itemType == itemTypeDir {
				rep.Dirs++
			} else {
				rep.Files++
			}
			nParts, err := cr.verifyEntry(sl, e)
			if err != nil {
				return VerifyReport{}, fmt.Errorf("slice %d (%s): %w", sl.number, e.path, err)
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
		if !referenced && (opts.Slice != 0 || cat.hasInvalidated) {
			continue
		}
		entry := cat.unitIndex[off]
		u, err := a.dataStream.readUnit(int64(off))
		if err != nil {
			return VerifyReport{}, fmt.Errorf("indexed data unit at 0x%x: %w", off, err)
		}
		if u.shortWord != entry.headerWord {
			return VerifyReport{}, fmt.Errorf("indexed data unit at 0x%x header 0x%08x != indexed 0x%08x", off, u.shortWord, entry.headerWord)
		}
		if uint32(len(u.payload)) != entry.unpackedLen {
			return VerifyReport{}, fmt.Errorf("indexed data unit at 0x%x unpacked len %d != indexed %d", off, len(u.payload), entry.unpackedLen)
		}
		cr.unitSeen[off] = struct{}{}
	}

	rep.Chunks = len(cr.unitSeen)
	return rep, nil
}
