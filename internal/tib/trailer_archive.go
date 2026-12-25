package tib

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"maps"
	"os"
	"slices"
	"time"
)

var (
	trailerSector = [4]byte{0x2b, 0x8a, 0xe1, 0x94}
	trailerFile   = [4]byte{0x2c, 0x8a, 0xe1, 0x94}
)

type sliceForm uint8

const (
	formFile sliceForm = iota
	formSector
)

type trailerSlice struct {
	volumes    []string
	form       sliceForm
	start      int64
	end        int64
	metaOffset int64
}

// trailerArchive reads trailer-based .tib archives (0xA2B924CE variant 0 and
// 0x44686EB4 with a 0x179631B4 volume trailer): file-level, disk-image, and mixed.
type trailerArchive struct {
	segs          *fileRanges
	slices        []trailerSlice
	magic         uint32
	invalidHeader string // first volume path with an invalid header checksum, if any
}

func openTrailerArchive(groups [][]volume, headerMagic uint32) (*trailerArchive, error) {
	segs := newFileRanges()
	ok := false
	defer func() {
		if !ok {
			segs.Close()
		}
	}()
	var invalidHeader string
	found := make([]trailerSlice, 0, len(groups))
	for _, vols := range groups {
		start := segs.Size()
		paths := make([]string, len(vols))
		for i, v := range vols {
			segs.append(v.path, v.payloadOffset, v.size)
			paths[i] = v.path
			if v.headerInvalid && invalidHeader == "" {
				invalidHeader = v.path
			}
		}
		if segs.Size()-start < 4 {
			return nil, fmt.Errorf("slice ending in %s is truncated", paths[len(paths)-1])
		}
		var trailer [4]byte
		if err := readFullAt(segs, trailer[:], segs.Size()-4); err != nil {
			return nil, err
		}
		switch trailer {
		case trailerSector:
			found = append(found, trailerSlice{
				volumes: paths,
				form:    formSector,
				start:   start,
				end:     segs.Size(),
			})
		case trailerFile:
			if segs.Size()-start < fileTrailerSize {
				return nil, fmt.Errorf("slice ending in %s is truncated", paths[len(paths)-1])
			}
			var rawMeta [8]byte
			if err := readFullAt(segs, rawMeta[:], segs.Size()-fileTrailerSize); err != nil {
				return nil, fmt.Errorf("slice ending in %s: %w", paths[len(paths)-1], err)
			}
			c := newCursor(rawMeta[:])
			meta := int64(c.u64Low48())
			found = append(found, trailerSlice{
				volumes:    paths,
				form:       formFile,
				start:      start,
				end:        segs.Size(),
				metaOffset: meta,
			})
		default:
			return nil, fmt.Errorf("slice ending in %s: unknown trailer %x", paths[len(paths)-1], trailer)
		}
	}
	ok = true
	return &trailerArchive{
		segs:          segs,
		slices:        found,
		magic:         headerMagic,
		invalidHeader: invalidHeader,
	}, nil
}

func (a *trailerArchive) Close() error { return a.segs.Close() }

func (a *trailerArchive) isDiskOnly() bool {
	if len(a.slices) == 0 {
		return false
	}
	for _, s := range a.slices {
		if s.form != formSector {
			return false
		}
	}
	return true
}

// fileSlice returns the numbered slice, or false if it is a disk image.
func (a *trailerArchive) fileSlice(number int) (trailerSlice, bool, error) {
	// A disk-only archive can hold more slices than a.slices.
	if a.isDiskOnly() {
		return trailerSlice{}, false, nil
	}
	s, err := pickSlice(a.slices, number)
	return s, s.form == formFile, err
}

func (a *trailerArchive) openPartition(slice, partition int, pw PasswordFunc, warn WarnFunc, onDefault SliceFunc) (fs.FS, error) {
	loaded, target, err := a.loadDiskSlicesFor(slice, 0, partition, pw, onDefault)
	if err != nil {
		return nil, err
	}
	if len(loaded.slices) == 0 {
		return nil, errors.New("the archive lists no partitions; use untib rebuild")
	}
	sl, err := pickSlice(loaded.slices, target)
	if err != nil {
		return nil, err
	}
	descs := make([]DiskDescriptor, len(sl.maps))
	for i, m := range sl.maps {
		descs[i] = m.DiskDescriptor
	}
	desc, err := choosePartition(descs, partition)
	if err != nil {
		return nil, err
	}
	layout, err := planDisk(loaded.reader, loaded.slices, diskPlanOpts{slice: target, partition: desc.Partition})
	if err != nil {
		return nil, err
	}
	return openPartitionFS(layout, desc, warn)
}

func (a *trailerArchive) sliceBounds() []sliceBounds {
	bounds := make([]sliceBounds, len(a.slices))
	for i, s := range a.slices {
		bounds[i] = sliceBounds{start: s.start, end: s.end}
	}
	return bounds
}

var errStopListing = errors.New("stop listing")

type winFileSlice struct {
	reader           sizedReaderAt
	listingOffset    int64
	listingValidated bool
	cfg              *winConfig
}

func (fs winFileSlice) validateListing(ctx context.Context) error {
	if fs.listingValidated {
		return nil
	}
	return streamWinListing(ctx, fs.reader, fs.listingOffset, fs.cfg, nil)
}

func (fs winFileSlice) forEachEntry(ctx context.Context, fn func(winEntry) error) error {
	err := streamWinListing(ctx, fs.reader, fs.listingOffset, fs.cfg, func(e winEntry) error {
		if e.state == winStateDeleted || e.state == winStateDeletedPrior {
			return nil
		}
		return fn(e)
	})
	if errors.Is(err, errStopListing) {
		return nil
	}
	return err
}

func (a *trailerArchive) openFileSlice(ctx context.Context, s trailerSlice, pwFunc PasswordFunc) (winFileSlice, error) {
	records, err := readWinMetadata(ctx, a.segs, s)
	if err != nil {
		return winFileSlice{}, err
	}
	configs, err := sliceConfigs(records)
	if err != nil {
		return winFileSlice{}, err
	}
	method, cfg := sliceEncryption(records, configs)
	return a.resolveFileSlice(records, method, cfg, pwFunc)
}

func (a *trailerArchive) resolveFileSlice(records []winRecord, method string, cfg *winConfig, pwFunc PasswordFunc) (winFileSlice, error) {
	if method != "" {
		if cfg == nil || len(cfg.keyBlob) == 0 {
			return winFileSlice{}, fmt.Errorf("the archive is encrypted (%s), but has no encryption key header", method)
		}
		if cfg.listingOffset == 0 {
			return winFileSlice{}, fmt.Errorf("the archive is encrypted (%s), but has no encrypted listing offset", method)
		}
		pw, err := requirePassword(pwFunc, method)
		if err != nil {
			return winFileSlice{}, err
		}
		dk, err := unwrapKey(cfg.keyBlob, pw)
		if err != nil {
			return winFileSlice{}, err
		}
		dr, err := newDecryptReader(a.segs, dk)
		if err != nil {
			return winFileSlice{}, err
		}
		return winFileSlice{
			reader:        dr,
			listingOffset: cfg.listingOffset,
			cfg:           cfg,
		}, nil
	}

	var listingOffsets []int64
	for _, rec := range records {
		if rec.typ == recListing {
			listingOffsets = append(listingOffsets, rec.start)
		}
	}
	validated := len(listingOffsets) > 0
	if len(listingOffsets) == 0 && cfg != nil && cfg.listingOffset != 0 {
		listingOffsets = append(listingOffsets, cfg.listingOffset)
	}
	if len(listingOffsets) != 1 {
		return winFileSlice{}, fmt.Errorf("slice has %d listing records", len(listingOffsets))
	}
	return winFileSlice{
		reader:           a.segs,
		listingOffset:    listingOffsets[0],
		listingValidated: validated,
		cfg:              cfg,
	}, nil
}

func buildMapInfos(r io.ReaderAt, sliceMaps []SliceMap, verbose bool) ([]MapInfo, error) {
	out := make([]MapInfo, len(sliceMaps))
	for i, sm := range sliceMaps {
		out[i].SliceMap = sm
		if verbose {
			cm, err := loadChunkMap(r, sm.MapOffset, sm.MapEnd)
			if err != nil {
				return nil, err
			}
			out[i].Detail = cm
		}
	}
	return out, nil
}

func (a *trailerArchive) Info(opts InfoOptions) (*InfoReport, error) {
	if a.isDiskOnly() {
		return a.diskOnlyInfo(opts)
	}

	hasSector := slices.ContainsFunc(a.slices, func(s trailerSlice) bool {
		return s.form == formSector
	})
	format := "file-level"
	kind := KindFile
	if hasSector {
		format = "file-level and disk image"
		kind = KindUnknown
	}

	report := &InfoReport{
		Layout: LayoutTrailer,
		Kind:   kind,
		Format: format,
		Magic:  a.magic,
	}
	pwFunc := cachePassword(opts.Password)

	for i, s := range a.slices {
		si := SliceInfo{
			Number:        i + 1,
			Volumes:       s.volumes,
			TotalFileSize: -1,
		}
		if s.form == formSector {
			si.Kind = "disk image"
			loaded, err := loadSectorSlices(a.segs, []sliceBounds{{start: s.start, end: s.end}}, pwFunc, false)
			if err != nil {
				return nil, err
			}
			si.Encryption = loaded.method
			si.PasswordOnly = loaded.protected
			if loaded.method != "" && len(loaded.slices) == 0 {
				si.EncryptionSkipped = true
			}
			if len(loaded.slices) > 0 {
				mapsInfo, err := buildMapInfos(loaded.reader, loaded.slices[len(loaded.slices)-1].maps, opts.Verbose)
				if err != nil {
					return nil, err
				}
				si.Maps = mapsInfo
			}
			report.Slices = append(report.Slices, si)
			continue
		}

		if hasSector {
			si.Kind = "file-level"
		}
		records, err := readWinMetadata(context.Background(), a.segs, s)
		if err != nil {
			return nil, err
		}
		configs, err := sliceConfigs(records)
		if err != nil {
			return nil, err
		}
		if len(configs) > 0 && configs[0].timestampMs > 0 && configs[0].timestampMs < 1e14 {
			si.Timestamp = time.UnixMilli(int64(configs[0].timestampMs)).UTC()
		}
		method, cfg := sliceEncryption(records, configs)
		si.Encryption = method
		if cfg != nil && cfg.passwordProtected {
			si.PasswordOnly = true
		}
		var pwForSlice string
		if method != "" {
			var skipped bool
			pwForSlice, skipped, err = resolvePassword(pwFunc, method, false)
			if err != nil {
				return nil, err
			}
			si.EncryptionSkipped = skipped
		}
		if method == "" || pwForSlice != "" {
			var slicePw PasswordFunc
			if pwForSlice != "" {
				slicePw = StaticPassword(pwForSlice)
			}
			fs, err := a.resolveFileSlice(records, method, cfg, slicePw)
			if err != nil {
				return nil, err
			}
			si.HasEntries = true
			var total int64
			allSized := true
			err = fs.forEachEntry(context.Background(), func(e winEntry) error {
				si.EntryCount++
				if e.flags&listingDirectoryFlag != 0 {
					si.DirCount++
				} else {
					si.FileCount++
					if e.size < 0 {
						allSized = false
					} else {
						total += e.size
					}
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
			if si.FileCount > 0 && allSized {
				si.TotalFileSize = total
			}
		}
		if opts.Verbose {
			si.MetaOffset = s.metaOffset
			si.RecordCount = len(records)
			for _, c := range configs {
				si.Configs = append(si.Configs, ConfigInfo{
					Major:      c.version.major,
					Minor:      c.version.minor,
					Attributes: c.attributes,
				})
			}
		}
		report.Slices = append(report.Slices, si)
	}
	return report, nil
}

func (a *trailerArchive) diskOnlyInfo(opts InfoOptions) (*InfoReport, error) {
	report := &InfoReport{
		Layout: LayoutTrailer,
		Kind:   KindDisk,
		Format: "disk image",
		Magic:  a.magic,
	}
	loaded, err := loadSectorSlices(a.segs, a.sliceBounds(), opts.Password, false)
	if err != nil {
		return nil, err
	}
	if len(loaded.slices) == 0 {
		for i, s := range a.slices {
			report.Slices = append(report.Slices, SliceInfo{
				Number:        i + 1,
				Volumes:       s.volumes,
				TotalFileSize: -1,
			})
		}
		report.Encryption = loaded.method
		report.EncryptionSkipped = loaded.method != ""
		report.PasswordOnly = loaded.protected
		return report, nil
	}

	matched := len(loaded.slices) == len(a.slices)
	if !matched {
		for _, s := range a.slices {
			report.UnmatchedVolumes = append(report.UnmatchedVolumes, s.volumes...)
		}
		report.Encryption = loaded.method
		report.PasswordOnly = loaded.protected
	}
	for i, sl := range loaded.slices {
		mapsInfo, err := buildMapInfos(loaded.reader, sl.maps, opts.Verbose)
		if err != nil {
			return nil, err
		}
		si := SliceInfo{
			Number:        i + 1,
			Timestamp:     sl.timestamp,
			Maps:          mapsInfo,
			TotalFileSize: -1,
		}
		if matched {
			si.Volumes = a.slices[i].volumes
			if i == 0 {
				si.Encryption = loaded.method
				si.PasswordOnly = loaded.protected
			}
		}
		report.Slices = append(report.Slices, si)
	}
	return report, nil
}

func (a *trailerArchive) Verify(ctx context.Context, opts VerifyOptions) (VerifyReport, error) {
	if a.invalidHeader != "" {
		return VerifyReport{}, fmt.Errorf("%s: invalid volume header checksum", a.invalidHeader)
	}
	if a.isDiskOnly() {
		loaded, err := loadSectorSlices(a.segs, a.sliceBounds(), opts.Password, true)
		if err != nil {
			return VerifyReport{}, err
		}
		if len(loaded.slices) == 0 {
			return VerifyReport{}, errors.New("no slice directory found to verify")
		}
		chosen, err := selectSlices(loaded.slices, opts.Slice)
		if err != nil {
			return VerifyReport{}, err
		}
		v := newChunkVerifier()
		rep := VerifyReport{SliceNumber: opts.Slice, SliceCount: len(chosen)}
		for _, sl := range chosen {
			counts, err := v.verifyMaps(ctx, loaded.reader, sl.maps, opts.Jobs, opts.Progress)
			if err != nil {
				return VerifyReport{}, err
			}
			rep.Maps += counts.maps
			rep.Chunks += counts.chunks
			rep.Blocks += counts.blocks
		}
		return rep, nil
	}

	chosen, err := selectSlices(a.slices, opts.Slice)
	if err != nil {
		return VerifyReport{}, err
	}
	pwFunc := cachePassword(opts.Password)

	type verifiedBlob struct {
		md5    [16]byte
		length int
	}
	verifiedBlobs := make(map[int64]verifiedBlob)
	cv := newChunkVerifier()
	rep := VerifyReport{SliceNumber: opts.Slice, SliceCount: len(chosen)}

	for _, s := range chosen {
		if err := ctx.Err(); err != nil {
			return VerifyReport{}, err
		}
		if s.form == formSector {
			loaded, err := loadSectorSlices(a.segs, []sliceBounds{{start: s.start, end: s.end}}, pwFunc, true)
			if err != nil {
				return VerifyReport{}, err
			}
			if len(loaded.slices) == 0 {
				return VerifyReport{}, errors.New("no slice directory found to verify")
			}
			counts, err := cv.verifyMaps(ctx, loaded.reader, loaded.slices[len(loaded.slices)-1].maps, opts.Jobs, opts.Progress)
			if err != nil {
				return VerifyReport{}, err
			}
			rep.Maps += counts.maps
			rep.Chunks += counts.chunks
			rep.Blocks += counts.blocks
			continue
		}

		rep.HasFiles = true
		fs, err := a.openFileSlice(ctx, s, pwFunc)
		if err != nil {
			return VerifyReport{}, err
		}
		err = fs.forEachEntry(ctx, func(e winEntry) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			wrapErr := func(err error) error {
				if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
					return err
				}
				return fmt.Errorf("%s: %w", e.displayPath(), err)
			}
			item, err := scanWinItem(ctx, fs.reader, e, false, nil)
			if err != nil {
				return wrapErr(err)
			}
			resolved, err := resolveWinItem(e, item)
			if err != nil {
				return wrapErr(err)
			}
			if resolved.isDir {
				rep.Dirs++
				return nil
			}
			rep.Files++
			for _, name := range slices.Sorted(maps.Keys(item.streams)) {
				st := item.streams[name]
				for _, ob := range orderedWinBlobs(st.blobs) {
					if err := ctx.Err(); err != nil {
						return err
					}
					if cached, ok := verifiedBlobs[ob.blob.recordOffset]; ok {
						if err := checkWinBlob(ob.off, ob.blob, cached.md5, cached.length, st.size); err != nil {
							return wrapErr(err)
						}
						continue
					}
					data, sum, err := readWinBlob(fs.reader, ob.off, ob.blob, st.size)
					if err != nil {
						return wrapErr(err)
					}
					verifiedBlobs[ob.blob.recordOffset] = verifiedBlob{md5: sum, length: len(data)}
				}
			}
			return nil
		})
		if err != nil {
			return VerifyReport{}, err
		}
	}
	rep.Blobs = len(verifiedBlobs)
	return rep, nil
}

func (a *trailerArchive) List(ctx context.Context, opts ListOptions) iter.Seq2[ListItem, error] {
	return func(yield func(ListItem, error) bool) {
		s, isFile, err := a.fileSlice(opts.Slice)
		if err != nil {
			yield(ListItem{}, err)
			return
		}
		if !isFile {
			fsys, err := a.openPartition(opts.Slice, opts.Partition, opts.Password, opts.Warn, opts.OnDefaultSlice)
			if err != nil {
				yield(ListItem{}, err)
				return
			}
			listImage(ctx, fsys, opts, yield)
			return
		}
		if err := rejectPartition(opts.Partition); err != nil {
			yield(ListItem{}, err)
			return
		}
		fs, err := a.openFileSlice(ctx, s, opts.Password)
		if err != nil {
			yield(ListItem{}, err)
			return
		}
		reportDefaultSlice(opts.OnDefaultSlice, opts.Slice, len(a.slices))
		stopped := false
		err = fs.forEachEntry(ctx, func(e winEntry) error {
			isDir := e.flags&listingDirectoryFlag != 0
			item := ListItem{
				Kind: "file",
				Size: e.size,
				Time: e.timestamp(),
				Path: e.displayPath(),
			}
			if isDir {
				item.Kind = "dir"
				item.Size = -1
			}
			if opts.Patterns.Match(item.Path) && !yield(item, nil) {
				stopped = true
				return errStopListing
			}
			return nil
		})
		if err != nil && !stopped {
			yield(ListItem{}, err)
		}
	}
}

func (a *trailerArchive) Extract(ctx context.Context, opts ExtractOptions) (ExtractSummary, error) {
	s, isFile, err := a.fileSlice(opts.Slice)
	if err != nil {
		return ExtractSummary{}, err
	}
	if !isFile {
		fsys, err := a.openPartition(opts.Slice, opts.Partition, opts.Password, opts.Warn, opts.OnDefaultSlice)
		if err != nil {
			return ExtractSummary{}, err
		}
		return extractImage(ctx, fsys, opts)
	}
	if err := rejectPartition(opts.Partition); err != nil {
		return ExtractSummary{}, err
	}
	fs, err := a.openFileSlice(ctx, s, opts.Password)
	if err != nil {
		return ExtractSummary{}, err
	}
	reportDefaultSlice(opts.OnDefaultSlice, opts.Slice, len(a.slices))
	if err := fs.validateListing(ctx); err != nil {
		return ExtractSummary{}, err
	}
	x, err := newExtractor(opts, true)
	if err != nil {
		return ExtractSummary{}, err
	}
	defer x.close()
	x.keepGoing = true

	err = fs.forEachEntry(ctx, func(e winEntry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if x.full() {
			return errStopListing
		}
		comps := e.components()
		path := displayPath(comps)
		if !x.patterns.Match(path) {
			return nil
		}
		return x.recoverFrom(path, extractWinEntry(ctx, fs.reader, e, comps, path, x))
	})
	return x.summary(), err
}

type resolvedWinItem struct {
	isDir        bool
	defStream    *winStream
	size         int64
	namedStreams []string
}

func resolveWinItem(e winEntry, item winItem) (resolvedWinItem, error) {
	isDir, err := isWinDirectory(item.fileAttrs)
	if err != nil {
		return resolvedWinItem{}, err
	}
	listingDir := e.flags&listingDirectoryFlag != 0
	if isDir != listingDir {
		if listingDir {
			return resolvedWinItem{}, errors.New("listing marks directory, attributes mark file")
		}
		return resolvedWinItem{}, errors.New("listing marks file, attributes mark directory")
	}
	if isDir {
		return resolvedWinItem{isDir: true}, nil
	}

	var named []string
	for _, name := range slices.Sorted(maps.Keys(item.streams)) {
		if name != "" {
			named = append(named, decodeUTF16LE([]byte(name)))
		}
	}

	if st, ok := item.streams[""]; ok {
		return resolvedWinItem{
			defStream:    &st,
			size:         st.size,
			namedStreams: named,
		}, nil
	}
	if item.hasRaw {
		return resolvedWinItem{
			size:         item.rawSize,
			namedStreams: named,
		}, nil
	}
	if item.hasNTFS {
		for _, name := range item.ntfsNamed {
			named = append(named, decodeUTF16LE(name))
		}
		if item.ntfsHasDefault {
			return resolvedWinItem{
				size:         item.ntfsSize,
				namedStreams: named,
			}, nil
		}
		return resolvedWinItem{
			size:         0,
			namedStreams: named,
		}, nil
	}
	if e.size == 0 {
		return resolvedWinItem{
			size:         0,
			namedStreams: named,
		}, nil
	}
	return resolvedWinItem{}, errors.New("no file data found")
}

type orderedWinBlob struct {
	off  int64
	blob winBlob
}

func orderedWinBlobs(blobs map[int64]winBlob) []orderedWinBlob {
	out := make([]orderedWinBlob, 0, len(blobs))
	for off, b := range blobs {
		out = append(out, orderedWinBlob{off: off, blob: b})
	}
	slices.SortFunc(out, func(a, b orderedWinBlob) int {
		return cmp.Or(
			cmp.Compare(a.blob.recordOffset, b.blob.recordOffset),
			cmp.Compare(a.off, b.off),
		)
	})
	return out
}

func extractWinEntry(ctx context.Context, r sizedReaderAt, e winEntry, comps []string, path string, x *extractor) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rel, _, ok := x.checkPath(comps, path)
	if !ok {
		return nil
	}
	listingDir := e.flags&listingDirectoryFlag != 0
	if !listingDir {
		// The listing size can differ from the size of the stored data.
		if skipped, err := x.skipIfExists(rel, path, -1, e.timestamp()); err != nil || skipped {
			return err
		}
	}

	var af *atomicFile
	defer func() {
		if af != nil {
			_ = af.close()
		}
	}()
	var createErr error
	var openDst func() (*os.File, error)
	if !listingDir {
		openDst = func() (*os.File, error) {
			if af == nil {
				af, createErr = x.createFile(comps)
				if createErr != nil {
					return nil, createErr
				}
			}
			return af.file, nil
		}
	}

	item, err := scanWinItem(ctx, r, e, !listingDir, openDst)
	if err != nil {
		if createErr != nil {
			return err
		}
		var dst *os.File
		if af != nil {
			dst = af.file
		}
		return markSourceError(ctx, dst, err)
	}
	resolved, err := resolveWinItem(e, item)
	if err != nil {
		return sourceError{err}
	}
	if resolved.isDir {
		return x.mkdirAll(comps)
	}

	for _, name := range resolved.namedStreams {
		x.skipNamedStream(path, name)
	}
	f, err := openDst()
	if err != nil {
		return err
	}
	if resolved.defStream != nil {
		if item.wroteInline {
			if err := f.Truncate(0); err != nil {
				return err
			}
		}
		for _, ob := range orderedWinBlobs(resolved.defStream.blobs) {
			if err := ctx.Err(); err != nil {
				return err
			}
			data, _, err := readWinBlob(r, ob.off, ob.blob, resolved.defStream.size)
			if err != nil {
				return sourceError{err}
			}
			if _, err := f.WriteAt(data, ob.off); err != nil {
				return err
			}
		}
	}
	if err := f.Truncate(resolved.size); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return x.commit(af, path, e.timestamp())
}

func (a *trailerArchive) loadDiskSlicesFor(sliceNum, diskNum, partNum int, pw PasswordFunc, onDefault SliceFunc) (loadedSectorArchive, int, error) {
	if diskNum != 0 {
		if partNum != 0 {
			return loadedSectorArchive{}, 0, errors.New("cannot combine -disk and -partition")
		}
		return loadedSectorArchive{}, 0, errors.New("-disk is only supported for .tibx archives")
	}
	if a.isDiskOnly() {
		loaded, err := loadSectorSlices(a.segs, a.sliceBounds(), pw, true)
		if err != nil {
			return loadedSectorArchive{}, 0, err
		}
		reportDefaultSlice(onDefault, sliceNum, len(loaded.slices))
		return loaded, sliceNum, nil
	}
	s, err := pickSlice(a.slices, sliceNum)
	if err != nil {
		return loadedSectorArchive{}, 0, err
	}
	if s.form != formSector {
		return loadedSectorArchive{}, 0, errors.New("not a disk image")
	}
	loaded, err := loadSectorSlices(a.segs, []sliceBounds{{start: s.start, end: s.end}}, pw, true)
	if err != nil {
		return loadedSectorArchive{}, 0, err
	}
	reportDefaultSlice(onDefault, sliceNum, len(a.slices))
	return loaded, 0, nil
}

func (a *trailerArchive) Rebuild(ctx context.Context, opts RebuildOptions) (RebuildSummary, error) {
	loaded, targetSlice, err := a.loadDiskSlicesFor(opts.Slice, opts.Disk, opts.Partition, opts.Password, opts.OnDefaultSlice)
	if err != nil {
		return RebuildSummary{}, err
	}
	opts.Slice = targetSlice
	return rebuildDiskImage(ctx, loaded.reader, loaded.slices, nil, opts)
}

func (a *trailerArchive) OpenDisk(opts DiskOptions) (*Disk, error) {
	loaded, targetSlice, err := a.loadDiskSlicesFor(opts.Slice, opts.Disk, opts.Partition, opts.Password, opts.OnDefaultSlice)
	if err != nil {
		return nil, err
	}
	opts.Slice = targetSlice
	return openDisk(loaded.reader, loaded.slices, opts)
}
