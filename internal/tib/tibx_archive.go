package tib

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

type tibxArchive struct {
	store  *tibxStore
	slices func() ([]tibxSlice, error)

	mu          sync.Mutex
	itemsCache  []tibxItemEntry
	itemsDone   bool
	hashWarning sync.Once
}

func openTibxArchive(path string) (*tibxArchive, error) {
	st, err := openTibxStore(path)
	if err != nil {
		return nil, err
	}
	return &tibxArchive{
		store:  st,
		slices: sync.OnceValues(func() ([]tibxSlice, error) { return loadTibxSlices(st) }),
	}, nil
}

func (a *tibxArchive) Close() error {
	if a.store != nil {
		return a.store.Close()
	}
	return nil
}

func (a *tibxArchive) items() ([]tibxItemEntry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.itemsDone {
		return a.itemsCache, nil
	}
	it, err := loadTibxItems(a.store)
	if err != nil {
		return nil, err
	}
	a.itemsCache = it
	a.itemsDone = true
	return it, nil
}

func (a *tibxArchive) trailingDataWarning() string {
	st := a.store
	if st.trailingBytes <= 0 {
		return ""
	}
	prefix := fmt.Sprintf("newer snapshots may be missing: %d bytes follow the last valid commit record", st.trailingBytes)
	if len(st.tailVolumes) > 0 {
		names := make([]string, len(st.tailVolumes))
		for i, v := range st.tailVolumes {
			names[i] = filepath.Base(v.path)
		}
		prefix += fmt.Sprintf(" (including %s)", strings.Join(names, ", "))
		if st.nextVolumeName != "" {
			return fmt.Sprintf("%s; this looks like part of a split archive missing %s, or a backup was interrupted", prefix, st.nextVolumeName)
		}
		return prefix + ", because a split volume is missing or a backup was interrupted"
	}
	if st.nextVolumeName != "" {
		return fmt.Sprintf("%s, because a split volume (such as %s) is missing, a backup was interrupted, or the archive is damaged", prefix, st.nextVolumeName)
	}
	return prefix + ", because a split volume is missing, a backup was interrupted, or the archive is damaged"
}

func (a *tibxArchive) warnArchive(warn WarnFunc) {
	if alg := a.store.header.SegmentHashAlg; alg != tibxHashSHA1 && warn != nil {
		a.hashWarning.Do(func() {
			warnf(warn, "unknown segment hash algorithm %d, segment digests will not be checked", alg)
		})
	}
	if msg := a.trailingDataWarning(); msg != "" {
		warnf(warn, "%s", msg)
	}
	if a.store.header.InProgressSlice != 0 {
		warnf(warn, "ignoring in-progress snapshot %d", a.store.header.InProgressSlice)
	}
}

func (a *tibxArchive) incompleteArchiveError() error {
	st := a.store
	if st.nextVolumeName == "" {
		return nil
	}
	if len(st.tailVolumes) > 0 {
		return fmt.Errorf("archive has no complete snapshots; this looks like part of a split archive missing %s", st.nextVolumeName)
	}
	if st.trailingBytes > 0 {
		return fmt.Errorf("archive has no complete snapshots; a later split volume (such as %s) may be missing, or the backup was interrupted", st.nextVolumeName)
	}
	return nil
}

func (a *tibxArchive) loadUnlockedSlices(pw PasswordFunc, warn WarnFunc) ([]tibxSlice, error) {
	a.warnArchive(warn)
	sls, err := a.slices()
	if err != nil {
		return nil, err
	}
	if len(sls) == 0 {
		if err := a.incompleteArchiveError(); err != nil {
			return nil, err
		}
	}
	if _, err := a.store.ensureUnlocked(pw, true); err != nil {
		return nil, err
	}
	return sls, nil
}

func (a *tibxArchive) Info(opts InfoOptions) (*InfoReport, error) {
	a.warnArchive(opts.Warn)

	vols := make([]VolumeInfo, 0, len(a.store.volumes)+len(a.store.tailVolumes))
	for _, v := range a.store.volumes {
		vols = append(vols, VolumeInfo{
			Sequence: v.index,
			Path:     v.path,
			Size:     v.size,
		})
	}
	for _, v := range a.store.tailVolumes {
		vols = append(vols, VolumeInfo{
			Sequence:    v.index,
			Path:        v.path,
			Size:        v.size,
			Uncommitted: true,
		})
	}

	var kind ArchiveKind
	format, sliceKind := "tibx", a.store.scheme
	switch a.store.scheme {
	case "disk":
		kind, format, sliceKind = KindDisk, "tibx disk image", "disk image"
	case "file":
		kind, format, sliceKind = KindFile, "tibx file-level", "file-level"
	case "":
	default:
		format = fmt.Sprintf("tibx (%s)", a.store.scheme)
	}
	rep := &InfoReport{
		Layout:     LayoutTibx,
		Kind:       kind,
		Format:     format,
		Volumes:    vols,
		Encryption: a.store.encryptionMethod(),
	}

	sls, err := a.slices()
	if err != nil {
		return nil, err
	}
	if len(sls) == 0 {
		rep.Err = a.incompleteArchiveError()
		return rep, nil
	}

	skipped, err := a.store.ensureUnlocked(opts.Password, false)
	if err != nil {
		return nil, err
	}

	var allItems []tibxItemEntry
	if !skipped {
		allItems, err = a.items()
		if errors.Is(err, errStreamLocked) {
			skipped = true
		} else if err != nil {
			return nil, err
		}
	}
	rep.EncryptionSkipped = skipped

	for _, sl := range sls {
		si := SnapshotInfo{
			Number:        sl.number,
			Kind:          sliceKind,
			BackupType:    sl.backupType(),
			Timestamp:     sl.timestamp(),
			ID:            slices.Clone(sl.UUID[:]),
			TotalFileSize: -1,
		}
		if !skipped {
			live := resolveTibxSliceItems(allItems, sl)
			switch a.store.scheme {
			case "disk":
				disks, err := resolveTibxDisks(a.store, live, sl.id)
				if err != nil {
					si.Err = err
				}
				for _, d := range disks {
					if d.hasDisk {
						si.Disks = append(si.Disks, d.desc)
					}
					for _, p := range d.parts {
						si.Disks = append(si.Disks, p.desc)
					}
				}
				if opts.Verbose {
					si.XML, err = readTibxMetaXML(a.store, live, sl.id)
					if err != nil {
						warnf(opts.Warn, "snapshot %d: metadata XML could not be read: %v", sl.number, err)
					}
				}
			case "file":
				files, _ := resolveTibxFileItems(live)
				si.HasEntries = true
				si.EntryCount = len(files)
				var total int64
				for _, f := range files {
					if f.entry.subtype == tibxSubtypeDir {
						si.DirCount++
					} else {
						si.FileCount++
						if f.entry.subtype == tibxSubtypeRegular {
							if next, ok := checkedAddInt64(uint64(total), uint64(f.size)); ok {
								total = next
							}
						}
					}
				}
				si.TotalFileSize = total
			default:
				count := 0
				for _, e := range live {
					if !isTibxMetaPath(e.rawPath) {
						count++
					}
				}
				si.HasEntries = true
				si.EntryCount = count
				si.FileCount = count
			}
		}
		rep.Snapshots = append(rep.Snapshots, si)
	}
	return rep, nil
}

type tibxFileSlice struct {
	store     *tibxStore
	number    int
	sliceID   uint32
	files     []tibxFileItem
	isWindows bool
	warn      WarnFunc
}

func (s *tibxFileSlice) Number() int { return s.number }

func (a *tibxArchive) OpenSnapshot(ctx context.Context, opts SnapshotOptions) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if a.store.scheme != "disk" && a.store.scheme != "file" {
		return nil, fmt.Errorf("scheme %q is not a file-level or disk backup", a.store.scheme)
	}
	sls, err := a.loadUnlockedSlices(opts.Password, opts.Warn)
	if err != nil {
		return nil, err
	}
	sl, err := pickSlice(sls, opts.Number)
	if err != nil {
		return nil, err
	}
	allItems, err := a.items()
	if err != nil {
		return nil, err
	}
	live := resolveTibxSliceItems(allItems, sl)
	if a.store.scheme == "disk" {
		disks, err := resolveTibxDisks(a.store, live, sl.id)
		if err != nil {
			return nil, err
		}
		return &diskSlice{
			number: sl.number,
			warn:   opts.Warn,
			image: &tibxDiskImage{
				store:   a.store,
				sliceID: sl.id,
				disks:   disks,
			},
		}, nil
	}
	files, isWindows := resolveTibxFileItems(live)
	return &tibxFileSlice{
		store:     a.store,
		number:    sl.number,
		sliceID:   sl.id,
		files:     files,
		isWindows: isWindows,
		warn:      opts.Warn,
	}, nil
}

func (s *tibxFileSlice) List(ctx context.Context, opts ListOptions) iter.Seq2[ListItem, error] {
	return func(yield func(ListItem, error) bool) {
		if err := rejectPartition(opts.Partition); err != nil {
			yield(ListItem{}, err)
			return
		}
		var last []string
		for _, f := range s.files {
			if err := ctx.Err(); err != nil {
				yield(ListItem{}, err)
				return
			}
			common := 0
			for common < len(last) && common < len(f.components) && last[common] == f.components[common] {
				common++
			}
			for k := common + 1; k < len(f.components); k++ {
				anc := displayPath(f.components[:k])
				if opts.match(anc) && !yield(ListItem{Kind: "dir", Size: -1, Path: anc}, nil) {
					return
				}
			}
			last = f.components
			li := ListItem{
				Kind: tibxItemKindName(f.entry.subtype),
				Size: f.size,
				Time: f.mtime,
				Path: f.path,
			}
			if opts.match(f.path) && !yield(li, nil) {
				return
			}
		}
	}
}

func (s *tibxFileSlice) reportSkippedFileMeta(x *extractor, f tibxFileItem) {
	if s1, ok := f.entry.stream(1); ok && s1.Size > 0 {
		x.skipXattr(f.path, "com.apple.ResourceFork")
	}
	if s2, ok := f.entry.stream(2); ok && s2.Size > 0 {
		if xattrs, err := readTibxXattrs(s.store, s2, s.sliceID); err != nil {
			warnf(x.warn, "%s: cannot read extended attributes: %v", f.path, err)
		} else {
			for _, xa := range xattrs {
				x.skipXattr(f.path, xa.name)
			}
		}
	}
	var seenNamed map[string]struct{}
	for _, sid := range []uint8{4, 5} {
		sd, ok := f.entry.stream(sid)
		if !ok || sd.Size == 0 {
			continue
		}
		sm, err := s.store.openStream(sd, s.sliceID)
		if err != nil {
			warnf(x.warn, "%s: cannot read alternate data streams: %v", f.path, err)
			continue
		}
		names, err := feedStreamToNTFS(sm, true)
		if err != nil {
			warnf(x.warn, "%s: cannot parse alternate data streams: %v", f.path, err)
			continue
		}
		for _, name := range names {
			if seenNamed == nil {
				seenNamed = make(map[string]struct{}, len(names))
			}
			if _, dup := seenNamed[name]; dup {
				continue
			}
			seenNamed[name] = struct{}{}
			x.skipNamedStream(f.path, name)
		}
	}
}

func (s *tibxFileSlice) Extract(ctx context.Context, opts ExtractOptions) (ExtractSummary, error) {
	if err := rejectPartition(opts.Partition); err != nil {
		return ExtractSummary{}, err
	}
	if err := ctx.Err(); err != nil {
		return ExtractSummary{}, err
	}
	x, err := newExtractor(opts, s.isWindows, s.warn)
	if err != nil {
		return ExtractSummary{}, err
	}
	defer x.close()
	x.keepGoing = true

	return x.extractEntries(ctx, func(yield func(extractEntry) bool) {
		for _, f := range s.files {
			if ctx.Err() != nil {
				return
			}
			if !x.patterns.Match(f.path) {
				continue
			}
			ee := extractEntry{
				afterMeta:  func() { s.reportSkippedFileMeta(x, f) },
				components: f.components,
				path:       f.path,
				size:       f.size,
				mtime:      f.mtime,
				executable: f.entry.executable,
			}
			switch f.entry.subtype {
			case tibxSubtypeDir:
				ee.kind = "dir"
			case tibxSubtypeRegular:
				ee.kind = "file"
				ee.write = func(dst *os.File) error {
					s0, ok := f.entry.stream(0)
					if !ok {
						return dst.Truncate(0)
					}
					sm, err := s.store.openStream(s0, s.sliceID)
					if err != nil {
						return sourceError{err}
					}
					return sm.writeToFile(ctx, dst)
				}
			case tibxSubtypeSymlink, tibxSubtypeReparse:
				ee.skipReason = "symbolic link"
			case tibxSubtypeCharDev, tibxSubtypeBlockDev:
				ee.skipReason = "device node"
			case tibxSubtypeFIFO, tibxSubtypeSocket:
				ee.skipReason = "special file"
			default:
				ee.skipReason = fmt.Sprintf("unsupported item type 0x%02x", f.entry.subtype)
			}
			if !yield(ee) {
				return
			}
		}
	})
}

func (a *tibxArchive) Verify(ctx context.Context, opts VerifyOptions) (VerifyReport, error) {
	sls, err := a.loadUnlockedSlices(opts.Password, opts.Warn)
	if err != nil {
		return VerifyReport{}, err
	}
	selected, err := selectSlices(sls, opts.Snapshot)
	if err != nil {
		return VerifyReport{}, err
	}
	allItems, err := a.items()
	if err != nil {
		return VerifyReport{}, err
	}

	rep := VerifyReport{
		SnapshotNumber: opts.Snapshot,
		SnapshotCount:  len(selected),
		HasFiles:       a.store.scheme == "file",
	}
	rec := newVerifyRecorder()

	type segRef struct {
		slice  int
		path   string
		isDisk bool // true when path is a "disk N" or "partition M" label
		isFile bool
	}
	type segCheck struct {
		segID     uint64
		maxNeeded int64
		idx       tibxSegIndexEntry
		lookupErr error
		refs      []segRef
	}
	type metaStreamKey struct {
		sliceID uint32
		rawPath string
		stream  uint8
	}
	segMap := make(map[uint64]*segCheck)
	var segOrder []*segCheck
	metaStreamSegs := make(map[metaStreamKey][]uint64)
	sliceDiskLabels := make(map[uint32]map[string]string)
	sliceStripRoot := make(map[uint32]bool)

	itemDisplay := func(sliceID uint32, item tibxItemEntry) (dispPath string, isDisk, isRegularFile bool) {
		if a.store.scheme == "file" && !isTibxMetaPath(item.rawPath) && item.subtype != tibxSubtypeContainer {
			comps := decodeTibxPathComponents(item.rawPath)
			if sliceStripRoot[sliceID] && len(comps) > 1 && comps[0] == "root" {
				comps = comps[1:]
			}
			return displayPath(comps), false, item.subtype != tibxSubtypeDir
		}
		if lbl, ok := sliceDiskLabels[sliceID][item.rawPath]; ok {
			return lbl, true, false
		}
		return item.rawPath, false, false
	}

	for _, sl := range selected {
		if err := ctx.Err(); err != nil {
			return VerifyReport{}, err
		}
		live := resolveTibxSliceItems(allItems, sl)
		if a.store.scheme == "disk" {
			sliceDiskLabels[sl.id] = tibxDiskLabels(live)
		} else if a.store.scheme == "file" {
			sliceStripRoot[sl.id] = tibxStripMacRoot(live)
		}
		for _, item := range live {
			if err := ctx.Err(); err != nil {
				return VerifyReport{}, err
			}
			dispPath, isDisk, isRegularFile := itemDisplay(sl.id, item)
			if a.store.scheme == "file" && !isTibxMetaPath(item.rawPath) && item.subtype != tibxSubtypeContainer {
				if item.subtype == tibxSubtypeDir {
					rep.Dirs++
				} else {
					rep.Files++
				}
			}
			for _, sd := range item.streams {
				sm, err := a.store.openStream(sd, sl.id)
				if err != nil {
					rec.add(sl.number, dispPath, isRegularFile, fmt.Errorf("stream %d: %w", sd.ID, err))
					continue
				}
				var key metaStreamKey
				if sd.ID > 0 {
					key = metaStreamKey{sliceID: sl.id, rawPath: item.rawPath, stream: sd.ID}
				}
				for _, r := range sm.runs {
					if sd.ID > 0 {
						metaStreamSegs[key] = append(metaStreamSegs[key], r.segID)
					}
					end := r.segOffset + r.length
					sc, ok := segMap[r.segID]
					if !ok {
						idx, err := a.store.lookupSegment(r.segID)
						sc = &segCheck{segID: r.segID, maxNeeded: end, idx: idx, lookupErr: err}
						segMap[r.segID] = sc
						segOrder = append(segOrder, sc)
					} else if end > sc.maxNeeded {
						sc.maxNeeded = end
					}
					sc.refs = append(sc.refs, segRef{slice: sl.number, path: dispPath, isDisk: isDisk, isFile: isRegularFile})
				}
			}
		}
	}

	var totalBytes int64
	for _, sc := range segOrder {
		if sc.lookupErr == nil {
			totalBytes += int64(sc.idx.pageCount) * tibxPagePayload
		}
	}
	prog := newRebuildProgress(opts.Progress, len(segOrder), totalBytes)

	// Verify each unique referenced segment once (page CRCs, decryption, decompression, SHA-1).
	segErrs := make([]error, len(segOrder))
	err = parallelDo(ctx, len(segOrder), opts.Jobs, func(i int) error {
		sc := segOrder[i]
		if sc.lookupErr != nil {
			segErrs[i] = sc.lookupErr
			prog.record(0)
			return nil
		}
		bufs := decodeBufPool.Get().(*decodeBuffers)
		defer decodeBufPool.Put(bufs)
		data, err := a.store.decodeSegment(sc.segID, sc.idx, bufs)
		if err != nil {
			if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
				return err
			}
			segErrs[i] = err
		} else if sc.maxNeeded > int64(len(data)) {
			segErrs[i] = fmt.Errorf("segment %d: extent requires %d bytes, decompressed length is %d", sc.segID, sc.maxNeeded, len(data))
		}
		prog.record(int(sc.idx.pageCount) * tibxPagePayload)
		return nil
	})
	if err != nil {
		return VerifyReport{}, err
	}

	badSegs := make(map[uint64]bool)
	for i, sc := range segOrder {
		if segErrs[i] == nil {
			continue
		}
		rep.BadChunks++
		badSegs[sc.segID] = true
		if a.store.scheme == "file" {
			for _, ref := range sc.refs {
				rec.add(ref.slice, ref.path, ref.isFile, segErrs[i])
			}
			continue
		}
		// Disk images report one line per damaged segment using info's disk/partition labels.
		sls := make([]int, len(sc.refs))
		var diskLabels, otherPaths []string
		for j, ref := range sc.refs {
			sls[j] = ref.slice
			dst := &otherPaths
			if ref.isDisk {
				dst = &diskLabels
			}
			if ref.path != "" && !slices.Contains(*dst, ref.path) {
				*dst = append(*dst, ref.path)
			}
		}
		labels := diskLabels
		if len(labels) == 0 {
			labels = otherPaths
		}
		rec.addSlices(sls, strings.Join(labels, ", "), segErrs[i])
	}

	streamDamaged := func(sliceID uint32, rawPath string, sid uint8) bool {
		return slices.ContainsFunc(metaStreamSegs[metaStreamKey{sliceID: sliceID, rawPath: rawPath, stream: sid}], func(id uint64) bool {
			return badSegs[id]
		})
	}

	// Validate structured metadata streams (disk tags, xattrs, WIN32_STREAM_ID).
	for _, sl := range selected {
		if err := ctx.Err(); err != nil {
			return VerifyReport{}, err
		}
		live := resolveTibxSliceItems(allItems, sl)
		for _, item := range live {
			if err := ctx.Err(); err != nil {
				return VerifyReport{}, err
			}
			dispPath, _, isRegularFile := itemDisplay(sl.id, item)
			switch a.store.scheme {
			case "disk":
				if _, pIdx, ok := parseTibxDiskPath(item.rawPath); ok && !streamDamaged(sl.id, item.rawPath, 1) {
					kind := "disk"
					if pIdx > 0 {
						kind = "partition"
					}
					if _, err := decodeTibxItemTags(a.store, item, sl.id, kind); err != nil {
						rec.add(sl.number, dispPath, false, err)
					}
				}
			case "file":
				if isTibxMetaPath(item.rawPath) || item.subtype == tibxSubtypeContainer {
					continue
				}
				if s2, ok := item.stream(2); ok && s2.Size > 0 && !streamDamaged(sl.id, item.rawPath, 2) {
					if _, err := readTibxXattrs(a.store, s2, sl.id); err != nil {
						rec.add(sl.number, dispPath, isRegularFile, fmt.Errorf("xattrs: %w", err))
					}
				}
				for _, sid := range []uint8{4, 5} {
					if sd, ok := item.stream(sid); ok && sd.Size > 0 && !streamDamaged(sl.id, item.rawPath, sid) {
						sm, err := a.store.openStream(sd, sl.id)
						if err != nil {
							rec.add(sl.number, dispPath, isRegularFile, fmt.Errorf("stream %d: %w", sid, err))
							continue
						}
						if _, err := feedStreamToNTFS(sm, false); err != nil {
							rec.add(sl.number, dispPath, isRegularFile, fmt.Errorf("stream %d: %w", sid, err))
						}
					}
				}
			}
		}
	}

	rep.Chunks = len(segOrder)
	return rec.finish(rep)
}
