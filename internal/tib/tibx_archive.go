package tib

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"os"
	"slices"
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

func (a *tibxArchive) warnArchive(warn WarnFunc) {
	if alg := a.store.header.SegmentHashAlg; alg != tibxHashSHA1 && warn != nil {
		a.hashWarning.Do(func() {
			warnf(warn, "unknown segment hash algorithm %d, segment digests will not be checked", alg)
		})
	}
	if a.store.trailingBytes > 0 {
		warnf(warn, "newer slices may be missing: %d bytes follow the last valid commit record, because a backup was interrupted or the archive is damaged", a.store.trailingBytes)
	}
	if a.store.header.InProgressSlice != 0 {
		warnf(warn, "ignoring in-progress slice %d", a.store.header.InProgressSlice)
	}
}

func (a *tibxArchive) formatLabel() string {
	switch a.store.scheme {
	case "disk":
		return "tibx disk image"
	case "file":
		return "tibx file-level"
	case "":
		return "tibx"
	default:
		return fmt.Sprintf("tibx (%s)", a.store.scheme)
	}
}

func (a *tibxArchive) sliceKindLabel() string {
	switch a.store.scheme {
	case "disk":
		return "disk image"
	case "file":
		return "file-level"
	default:
		return a.store.scheme
	}
}

func (a *tibxArchive) Info(opts InfoOptions) (*InfoReport, error) {
	a.warnArchive(opts.Warn)

	vols := make([]VolumeInfo, len(a.store.volumes))
	for i, v := range a.store.volumes {
		vols[i] = VolumeInfo{
			Sequence: v.index,
			Path:     v.path,
			Size:     v.size,
		}
	}

	var kind ArchiveKind
	switch a.store.scheme {
	case "file":
		kind = KindFile
	case "disk":
		kind = KindDisk
	}
	rep := &InfoReport{
		Layout:     LayoutTibx,
		Kind:       kind,
		Format:     a.formatLabel(),
		Volumes:    vols,
		Encryption: a.store.encryptionMethod(),
	}

	sls, err := a.slices()
	if err != nil {
		return nil, err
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
		si := SliceInfo{
			Number:        sl.number,
			Kind:          a.sliceKindLabel(),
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
						warnf(opts.Warn, "slice %d: metadata XML could not be read: %v", sl.number, err)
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
		rep.Slices = append(rep.Slices, si)
	}
	return rep, nil
}

func (a *tibxArchive) resolveSlice(sliceNum int, pwFunc PasswordFunc, warn WarnFunc, onDefault SliceFunc) ([]tibxItemEntry, uint32, error) {
	if _, err := a.store.ensureUnlocked(pwFunc, true); err != nil {
		return nil, 0, err
	}
	a.warnArchive(warn)
	sls, err := a.slices()
	if err != nil {
		return nil, 0, err
	}
	sl, err := pickSlice(sls, sliceNum)
	if err != nil {
		return nil, 0, err
	}
	allItems, err := a.items()
	if err != nil {
		return nil, 0, err
	}
	reportDefaultSlice(onDefault, sliceNum, len(sls))
	return resolveTibxSliceItems(allItems, sl), sl.id, nil
}

func (a *tibxArchive) checkFileScheme(partition int) error {
	if a.store.scheme != "file" {
		return fmt.Errorf("scheme %q is not a file-level backup", a.store.scheme)
	}
	return rejectPartition(partition)
}

func (a *tibxArchive) openPartition(slice, partition int, pw PasswordFunc, warn WarnFunc, onDefault SliceFunc) (fs.FS, error) {
	disks, sliceID, err := a.resolveDisks(slice, pw, warn, onDefault)
	if err != nil {
		return nil, err
	}
	var descs []DiskDescriptor
	for _, d := range disks {
		for _, p := range d.parts {
			descs = append(descs, p.desc)
		}
	}
	desc, err := choosePartition(descs, partition)
	if err != nil {
		return nil, err
	}
	layout, err := planTibxDisk(a.store, disks, sliceID, 0, desc.Partition, nil)
	if err != nil {
		return nil, err
	}
	return openPartitionFS(layout, desc, warn)
}

func (a *tibxArchive) List(ctx context.Context, opts ListOptions) iter.Seq2[ListItem, error] {
	return func(yield func(ListItem, error) bool) {
		if a.store.scheme == "disk" {
			fsys, err := a.openPartition(opts.Slice, opts.Partition, opts.Password, opts.Warn, opts.OnDefaultSlice)
			if err != nil {
				yield(ListItem{}, err)
				return
			}
			listImage(ctx, fsys, opts, yield)
			return
		}
		if err := a.checkFileScheme(opts.Partition); err != nil {
			yield(ListItem{}, err)
			return
		}
		live, _, err := a.resolveSlice(opts.Slice, opts.Password, opts.Warn, opts.OnDefaultSlice)
		if err != nil {
			yield(ListItem{}, err)
			return
		}
		files, _ := resolveTibxFileItems(live)
		for _, f := range files {
			li := ListItem{
				Kind: tibxItemKindName(f.entry.subtype),
				Size: f.size,
				Time: f.meta.mtime(),
				Path: f.path,
			}
			if opts.Patterns.Match(f.path) && !yield(li, nil) {
				return
			}
		}
	}
}

func (a *tibxArchive) reportSkippedFileMeta(x *extractor, f tibxFileItem, sliceID uint32) {
	if s1, ok := f.entry.stream(1); ok && s1.Size > 0 {
		x.skipXattr(f.path, "com.apple.ResourceFork")
	}
	if s2, ok := f.entry.stream(2); ok && s2.Size > 0 {
		if xattrs, err := readTibxXattrs(a.store, s2, sliceID); err != nil {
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
		sm, err := a.store.openStream(sd, sliceID)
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

func (a *tibxArchive) Extract(ctx context.Context, opts ExtractOptions) (ExtractSummary, error) {
	if a.store.scheme == "disk" {
		fsys, err := a.openPartition(opts.Slice, opts.Partition, opts.Password, opts.Warn, opts.OnDefaultSlice)
		if err != nil {
			return ExtractSummary{}, err
		}
		return extractImage(ctx, fsys, opts)
	}
	if err := a.checkFileScheme(opts.Partition); err != nil {
		return ExtractSummary{}, err
	}
	live, sliceID, err := a.resolveSlice(opts.Slice, opts.Password, opts.Warn, opts.OnDefaultSlice)
	if err != nil {
		return ExtractSummary{}, err
	}
	files, isWindows := resolveTibxFileItems(live)

	x, err := newExtractor(opts, isWindows)
	if err != nil {
		return ExtractSummary{}, err
	}
	defer x.close()
	x.keepGoing = true

	return x.extractEntries(ctx, func(yield func(extractEntry) bool) {
		for _, f := range files {
			if ctx.Err() != nil {
				return
			}
			if !x.patterns.Match(f.path) {
				continue
			}
			ee := extractEntry{
				afterMeta:  func() { a.reportSkippedFileMeta(x, f, sliceID) },
				components: f.components,
				path:       f.path,
				size:       f.size,
				mtime:      f.meta.mtime(),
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
					sm, err := a.store.openStream(s0, sliceID)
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

func (a *tibxArchive) prepareDiskLayout(sliceNum, diskNum, partNum int, sizeOverride *int64, pwFunc PasswordFunc, warn WarnFunc, onDefault SliceFunc) (diskLayout, error) {
	disks, sliceID, err := a.resolveDisks(sliceNum, pwFunc, warn, onDefault)
	if err != nil {
		return diskLayout{}, err
	}
	return planTibxDisk(a.store, disks, sliceID, diskNum, partNum, sizeOverride)
}

func (a *tibxArchive) resolveDisks(sliceNum int, pwFunc PasswordFunc, warn WarnFunc, onDefault SliceFunc) (disks []tibxDiskItem, sliceID uint32, err error) {
	if a.store.scheme != "disk" {
		return nil, 0, errors.New("not a disk image")
	}
	live, sliceID, err := a.resolveSlice(sliceNum, pwFunc, warn, onDefault)
	if err != nil {
		return nil, 0, err
	}
	disks, err = resolveTibxDisks(a.store, live, sliceID)
	return disks, sliceID, err
}

func (a *tibxArchive) Rebuild(ctx context.Context, opts RebuildOptions) (RebuildSummary, error) {
	layout, err := a.prepareDiskLayout(opts.Slice, opts.Disk, opts.Partition, opts.Size, opts.Password, opts.Warn, opts.OnDefaultSlice)
	if err != nil {
		return RebuildSummary{}, err
	}
	return rebuildDiskLayout(ctx, layout, opts)
}

func (a *tibxArchive) OpenDisk(opts DiskOptions) (*Disk, error) {
	layout, err := a.prepareDiskLayout(opts.Slice, opts.Disk, opts.Partition, nil, opts.Password, opts.Warn, opts.OnDefaultSlice)
	if err != nil {
		return nil, err
	}
	return openDiskFromLayout(layout, opts.Warn)
}

func (a *tibxArchive) Verify(ctx context.Context, opts VerifyOptions) (VerifyReport, error) {
	if _, err := a.store.ensureUnlocked(opts.Password, true); err != nil {
		return VerifyReport{}, err
	}
	a.warnArchive(opts.Warn)

	sls, err := a.slices()
	if err != nil {
		return VerifyReport{}, err
	}
	selected, err := selectSlices(sls, opts.Slice)
	if err != nil {
		return VerifyReport{}, err
	}
	allItems, err := a.items()
	if err != nil {
		return VerifyReport{}, err
	}

	rep := VerifyReport{
		SliceNumber: opts.Slice,
		SliceCount:  len(selected),
		HasFiles:    a.store.scheme == "file",
	}

	type segCheck struct {
		segID     uint64
		maxNeeded int64
		idx       tibxSegIndexEntry
	}
	segMap := make(map[uint64]*segCheck)
	var segOrder []*segCheck

	for _, sl := range selected {
		if err := ctx.Err(); err != nil {
			return VerifyReport{}, err
		}
		live := resolveTibxSliceItems(allItems, sl)
		for _, item := range live {
			if err := ctx.Err(); err != nil {
				return VerifyReport{}, err
			}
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
					return VerifyReport{}, fmt.Errorf("slice %d (%s stream %d): %w", sl.number, item.rawPath, sd.ID, err)
				}
				for _, r := range sm.runs {
					end := r.segOffset + r.length
					sc, ok := segMap[r.segID]
					if !ok {
						idx, err := a.store.lookupSegment(r.segID)
						if err != nil {
							return VerifyReport{}, fmt.Errorf("slice %d (%s): %w", sl.number, item.rawPath, err)
						}
						sc = &segCheck{segID: r.segID, maxNeeded: end, idx: idx}
						segMap[r.segID] = sc
						segOrder = append(segOrder, sc)
					} else if end > sc.maxNeeded {
						sc.maxNeeded = end
					}
				}
			}
		}
	}

	var totalBytes int64
	for _, sc := range segOrder {
		totalBytes += int64(sc.idx.pageCount) * tibxPagePayload
	}
	prog := newRebuildProgress(opts.Progress, len(segOrder), totalBytes)

	// Verify each unique referenced segment once (page CRCs, decryption, decompression, SHA-1).
	err = parallelDo(ctx, len(segOrder), opts.Jobs, func(i int) error {
		sc := segOrder[i]
		bufs := decodeBufPool.Get().(*decodeBuffers)
		defer decodeBufPool.Put(bufs)
		data, err := a.store.decodeSegment(sc.segID, sc.idx, bufs)
		if err != nil {
			return err
		}
		if sc.maxNeeded > int64(len(data)) {
			return fmt.Errorf("segment %d: extent requires %d bytes, decompressed length is %d", sc.segID, sc.maxNeeded, len(data))
		}
		prog.record(int(sc.idx.pageCount) * tibxPagePayload)
		return nil
	})
	if err != nil {
		return VerifyReport{}, err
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
			switch a.store.scheme {
			case "disk":
				if _, pIdx, ok := parseTibxDiskPath(item.rawPath); ok {
					kind := "disk"
					if pIdx > 0 {
						kind = "partition"
					}
					if _, err := decodeTibxItemTags(a.store, item, sl.id, kind); err != nil {
						return VerifyReport{}, fmt.Errorf("slice %d (%s): %w", sl.number, item.rawPath, err)
					}
				}
			case "file":
				if isTibxMetaPath(item.rawPath) || item.subtype == tibxSubtypeContainer {
					continue
				}
				if s2, ok := item.stream(2); ok && s2.Size > 0 {
					if _, err := readTibxXattrs(a.store, s2, sl.id); err != nil {
						return VerifyReport{}, fmt.Errorf("slice %d (%s xattrs): %w", sl.number, item.rawPath, err)
					}
				}
				for _, sid := range []uint8{4, 5} {
					if sd, ok := item.stream(sid); ok && sd.Size > 0 {
						sm, err := a.store.openStream(sd, sl.id)
						if err != nil {
							return VerifyReport{}, fmt.Errorf("slice %d (%s stream %d): %w", sl.number, item.rawPath, sid, err)
						}
						if _, err := feedStreamToNTFS(sm, false); err != nil {
							return VerifyReport{}, fmt.Errorf("slice %d (%s stream %d): %w", sl.number, item.rawPath, sid, err)
						}
					}
				}
			}
		}
	}

	rep.Chunks = len(segOrder)
	return rep, nil
}
