package tib

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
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
	records    []winRecord
}

// trailerArchive reads trailer-based .tib archives (0xA2B924CE variant 0 and
// 0x44686EB4 with a 0x179631B4 volume trailer): file-level, disk-image, and mixed.
type trailerArchive struct {
	segs     *segments
	slices   []trailerSlice
	magic    uint32
}

func openTrailerArchive(groups [][]volume, headerMagic uint32) (*trailerArchive, error) {
	segs := newSegments()
	ok := false
	defer func() {
		if !ok {
			segs.Close()
		}
	}()
	found := make([]trailerSlice, 0, len(groups))
	for _, vols := range groups {
		start := segs.Size()
		paths := make([]string, len(vols))
		for i, v := range vols {
			segs.append(v.path, v.headerLength, v.size)
			paths[i] = v.path
		}
		var trailer []byte
		if segs.Size()-start >= 4 {
			var err error
			trailer, err = readAtSlice(segs, segs.Size()-4, 4)
			if err != nil {
				return nil, err
			}
		}
		switch {
		case bytes.Equal(trailer, trailerSector[:]):
			found = append(found, trailerSlice{
				volumes: paths,
				form:    formSector,
				start:   start,
				end:     segs.Size(),
			})
		case bytes.Equal(trailer, trailerFile[:]):
			if segs.Size()-start < fileTrailerSize {
				return nil, fmt.Errorf("slice ending in %s is truncated", paths[len(paths)-1])
			}
			rawMeta, err := readAtSlice(segs, segs.Size()-fileTrailerSize, 8)
			if err != nil {
				return nil, err
			}
			c := newCursor(rawMeta)
			meta := int64(c.u64Low48())
			if c.err != nil {
				return nil, fmt.Errorf("slice ending in %s is truncated", paths[len(paths)-1])
			}
			recs, err := readWinMetadata(segs, meta)
			if err != nil {
				return nil, err
			}
			found = append(found, trailerSlice{
				volumes:    paths,
				form:       formFile,
				start:      start,
				end:        segs.Size(),
				metaOffset: meta,
				records:    recs,
			})
		default:
			return nil, fmt.Errorf("slice ending in %s: unknown trailer %x", paths[len(paths)-1], trailer)
		}
	}
	ok = true
	return &trailerArchive{
		segs:     segs,
		slices:   found,
		magic:    headerMagic,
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

func (a *trailerArchive) fileSlice(number int) (trailerSlice, error) {
	s, err := pickSlice(a.slices, number)
	if err != nil {
		return trailerSlice{}, err
	}
	if s.form != formFile {
		return trailerSlice{}, ErrDiskImage
	}
	return s, nil
}

func (a *trailerArchive) sliceBounds() []sliceBounds {
	bounds := make([]sliceBounds, len(a.slices))
	for i, s := range a.slices {
		bounds[i] = sliceBounds{start: s.start, end: s.end}
	}
	return bounds
}

func (a *trailerArchive) openFileSlice(s trailerSlice, pwFunc PasswordFunc) (sizedReaderAt, []winEntry, error) {
	configs, err := sliceConfigs(s.records)
	if err != nil {
		return nil, nil, err
	}
	method, cfg := sliceEncryption(s.records, configs)
	parse := func(data []byte) ([]winEntry, error) {
		if cfg != nil && cfg.version.cmp(4, 0) < 0 {
			return parseWinTreeListing(data, cfg.version)
		}
		return parseWinListing(data)
	}

	var reader sizedReaderAt = a.segs
	var rawEntries []winEntry
	if method != "" {
		if cfg == nil || len(cfg.keyBlob) == 0 {
			return nil, nil, fmt.Errorf("the archive is encrypted (%s), but has no encryption key header", method)
		}
		if cfg.listingOffset == 0 {
			return nil, nil, fmt.Errorf("the archive is encrypted (%s), but has no encrypted listing offset", method)
		}
		pw, err := requirePassword(pwFunc, method)
		if err != nil {
			return nil, nil, err
		}
		dk, err := unwrapKey(cfg.keyBlob, pw)
		if err != nil {
			return nil, nil, err
		}
		dr, err := newDecryptReader(a.segs, dk)
		if err != nil {
			return nil, nil, err
		}
		data, err := readWinListingData(dr, cfg.listingOffset)
		if err != nil {
			return nil, nil, err
		}
		rawEntries, err = parse(data)
		if err != nil {
			return nil, nil, err
		}
		reader = dr
	} else {
		var found [][]winEntry
		for _, rec := range s.records {
			if rec.typ == recListing {
				ents, err := parse(rec.data)
				if err != nil {
					return nil, nil, err
				}
				found = append(found, ents)
			}
		}
		if len(found) == 0 && cfg != nil && cfg.listingOffset != 0 {
			data, err := readWinListingData(a.segs, cfg.listingOffset)
			if err != nil {
				return nil, nil, err
			}
			ents, err := parse(data)
			if err != nil {
				return nil, nil, err
			}
			found = append(found, ents)
		}
		if len(found) != 1 {
			return nil, nil, fmt.Errorf("slice has %d listing records", len(found))
		}
		rawEntries = found[0]
	}

	active := make([]winEntry, 0, len(rawEntries))
	for _, e := range rawEntries {
		if e.state != winStateDeleted && e.state != winStateDeletedPrior {
			active = append(active, e)
		}
	}
	return reader, active, nil
}

func (a *trailerArchive) verifyVolumeHeaders() error {
	seen := make(map[string]struct{})
	for _, s := range a.slices {
		for _, p := range s.volumes {
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			if a.magic == magic4468 {
				_, _, err = read4468Header(f)
			} else {
				var h volumeHeader
				h, err = readVolumeHeader(f)
				if err == nil && !h.checksumValid {
					err = fmt.Errorf("%s: invalid volume header checksum", p)
				}
			}
			f.Close()
			if err != nil {
				return err
			}
		}
	}
	return nil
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
	prefix := "Windows"
	magic := a.magic
	if a.magic == magic4468 {
		prefix = "0x44686EB4"
	}

	if a.isDiskOnly() {
		return a.diskOnlyInfo(prefix, magic, opts)
	}

	hasSector := slices.ContainsFunc(a.slices, func(s trailerSlice) bool {
		return s.form == formSector
	})
	kind := "file-level"
	if hasSector {
		kind = "(file-level and disk image)"
	}

	report := &InfoReport{
		Layout: LayoutTrailer,
		Format: fmt.Sprintf("%s %s", prefix, kind),
		Magic:  magic,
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
		configs, err := sliceConfigs(s.records)
		if err != nil {
			return nil, err
		}
		if len(configs) > 0 && configs[0].timestampMs > 0 && configs[0].timestampMs < 1e14 {
			si.Timestamp = time.UnixMilli(int64(configs[0].timestampMs)).UTC()
		}
		method, cfg := sliceEncryption(s.records, configs)
		si.Encryption = method
		if cfg != nil && cfg.passwordProtected {
			si.PasswordOnly = true
		}
		var pwForSlice string
		if method != "" {
			if pwFunc != nil {
				pwForSlice, err = pwFunc(method)
				if err != nil {
					return nil, err
				}
			}
			if pwForSlice == "" {
				si.EncryptionSkipped = true
			}
		}
		if method == "" || pwForSlice != "" {
			var slicePw PasswordFunc
			if pwForSlice != "" {
				slicePw = StaticPassword(pwForSlice)
			}
			_, entries, err := a.openFileSlice(s, slicePw)
			if err != nil {
				return nil, err
			}
			si.HasEntries = true
			si.EntryCount = len(entries)
			var total int64
			allSized := true
			for _, e := range entries {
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
			}
			if si.FileCount > 0 && allSized {
				si.TotalFileSize = total
			}
		}
		if opts.Verbose {
			si.MetaOffset = s.metaOffset
			si.RecordCount = len(s.records)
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

func (a *trailerArchive) diskOnlyInfo(prefix string, magic uint32, opts InfoOptions) (*InfoReport, error) {
	report := &InfoReport{
		Layout: LayoutTrailer,
		Format: fmt.Sprintf("%s disk image", prefix),
		Magic:  magic,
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
	if err := a.verifyVolumeHeaders(); err != nil {
		return VerifyReport{}, err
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
			counts, err := v.verifyMaps(ctx, loaded.reader, sl.maps, opts.Jobs)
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
			counts, err := cv.verifyMaps(ctx, loaded.reader, loaded.slices[len(loaded.slices)-1].maps, opts.Jobs)
			if err != nil {
				return VerifyReport{}, err
			}
			rep.Maps += counts.maps
			rep.Chunks += counts.chunks
			rep.Blocks += counts.blocks
			continue
		}

		rep.HasFiles = true
		dr, entries, err := a.openFileSlice(s, pwFunc)
		if err != nil {
			return VerifyReport{}, err
		}
		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				return VerifyReport{}, err
			}
			path := e.displayPath()
			item, err := readWinItem(dr, e)
			if err != nil {
				return VerifyReport{}, err
			}
			isDir, err := isWinDirectory(item.attrs)
			if err != nil {
				return VerifyReport{}, err
			}
			if isDir {
				rep.Dirs++
				continue
			}
			rep.Files++
			if len(item.streams) > 0 {
				for _, name := range slices.Sorted(maps.Keys(item.streams)) {
					st := item.streams[name]
					for _, ob := range orderedWinBlobs(st.blobs) {
						if cached, ok := verifiedBlobs[ob.blob.recordOffset]; ok {
							if err := checkWinBlob(path, ob.off, ob.blob, cached.md5, cached.length, st.size); err != nil {
								return VerifyReport{}, err
							}
							continue
						}
						data, sum, err := readWinBlob(dr, path, ob.off, ob.blob, st.size)
						if err != nil {
							return VerifyReport{}, err
						}
						verifiedBlobs[ob.blob.recordOffset] = verifiedBlob{md5: sum, length: len(data)}
					}
				}
			} else if raw, ok := item.attrs[attrFileDataNTFS]; ok {
				if _, err := parseNTFSStreams(raw); err != nil {
					return VerifyReport{}, err
				}
			}
		}
	}
	rep.Blobs = len(verifiedBlobs)
	return rep, nil
}

func (a *trailerArchive) List(opts ListOptions) iter.Seq2[ListItem, error] {
	return func(yield func(ListItem, error) bool) {
		s, err := a.fileSlice(opts.Slice)
		if err != nil {
			yield(ListItem{}, err)
			return
		}
		_, entries, err := a.openFileSlice(s, opts.Password)
		if err != nil {
			yield(ListItem{}, err)
			return
		}
		for _, e := range entries {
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
			if !yield(item, nil) {
				return
			}
		}
	}
}

func (a *trailerArchive) Extract(ctx context.Context, opts ExtractOptions) (ExtractSummary, error) {
	s, err := a.fileSlice(opts.Slice)
	if err != nil {
		return ExtractSummary{}, err
	}
	dr, entries, err := a.openFileSlice(s, opts.Password)
	if err != nil {
		return ExtractSummary{}, err
	}
	x, err := newExtractor(opts, true)
	if err != nil {
		return ExtractSummary{}, err
	}
	defer x.close()

	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return x.summary(), err
		}
		if x.full() {
			break
		}
		comps := e.components()
		path := displayPath(comps)
		if !x.wants(path) {
			continue
		}
		item, err := readWinItem(dr, e)
		if err != nil {
			return x.summary(), err
		}
		isDir, err := isWinDirectory(item.attrs)
		if err != nil {
			return x.summary(), err
		}
		if isDir {
			if err := x.mkdirAll(comps); err != nil {
				return x.summary(), err
			}
			continue
		}
		if err := extractWinFile(dr, e, comps, path, item, x); err != nil {
			return x.summary(), err
		}
	}
	return x.summary(), nil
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

func warnNamedStreams(names [][]byte, path string, warn WarnFunc) {
	for _, raw := range names {
		if len(raw) > 0 {
			warnf(warn, "named stream %q of %s is not extracted", decodeUTF16LE(raw), path)
		}
	}
}

func extractWinFile(r sizedReaderAt, e winEntry, comps []string, path string, item winItem, x *extractor) error {
	if skipped, err := x.skipIfExists(comps, path); err != nil || skipped {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(item.streams)) {
		if name != "" {
			warnf(x.warn, "named stream %q of %s is not extracted", decodeUTF16LE([]byte(name)), path)
		}
	}

	var defStream *winStream
	var runs []dataRun
	var size int64

	if st, ok := item.streams[""]; ok {
		defStream = &st
		size = max(max(e.size, 0), st.size)
	} else if raw, ok := item.attrs[attrFileDataRaw]; ok {
		if len(raw) > 0 {
			runs = []dataRun{{offset: 0, data: raw}}
		}
		size = int64(len(raw))
	} else if raw, ok := item.attrs[attrFileDataNTFS]; ok {
		ns, err := parseNTFSStreams(raw)
		if err != nil {
			return err
		}
		warnNamedStreams(ns.named, path, x.warn)
		if ns.hasDefault {
			runs = ns.runs
			size = ns.size
		} else if e.size <= 0 {
			size = 0
		} else {
			x.skip(path, "no file data found")
			return nil
		}
	} else if e.size == 0 {
		size = 0
	} else {
		x.skip(path, "no file data found")
		return nil
	}

	af, err := x.createFile(comps)
	if err != nil {
		return err
	}
	defer af.close()

	f := af.file
	if defStream != nil {
		for _, ob := range orderedWinBlobs(defStream.blobs) {
			data, _, err := readWinBlob(r, path, ob.off, ob.blob, defStream.size)
			if err != nil {
				return err
			}
			if _, err := f.WriteAt(data, ob.off); err != nil {
				return err
			}
		}
	} else {
		for _, run := range runs {
			if _, err := f.WriteAt(run.data, run.offset); err != nil {
				return err
			}
		}
	}
	if err := f.Truncate(size); err != nil {
		return err
	}
	return x.commit(af, path, time.Time{}, e.timestamp())
}

func (a *trailerArchive) Rebuild(ctx context.Context, opts RebuildOptions) (RebuildSummary, error) {
	isFileLevel := !a.isDiskOnly() && a.slices[len(a.slices)-1].form == formFile
	loaded, err := loadSectorSlices(a.segs, a.sliceBounds(), opts.Password, true)
	if err != nil {
		return RebuildSummary{}, err
	}
	return rebuildDiskImage(ctx, loaded.reader, loaded.slices, isFileLevel, opts)
}

func (a *trailerArchive) OpenDisk(opts DiskOptions) (*Disk, error) {
	isFileLevel := !a.isDiskOnly() && a.slices[len(a.slices)-1].form == formFile
	loaded, err := loadSectorSlices(a.segs, a.sliceBounds(), opts.Password, true)
	if err != nil {
		return nil, err
	}
	return openDisk(loaded.reader, loaded.slices, isFileLevel, opts)
}
