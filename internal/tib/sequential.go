package tib

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"iter"
	"maps"
	"slices"
	"strings"
	"time"
)

const (
	seqCatalogHeader        = 32
	seqMaxCatalogName       = 32 * 1024
	seqCatalogMinMeta       = 36
	seqCatalogMaxMeta       = 4096
	seqMaxCatalogSize int64 = 256 * 1024 * 1024
)

// sequentialArchive reads sequential 0x44686EB4 file-level streams (without a volume trailer).
type sequentialArchive struct {
	volumes []volume4468
}

func openSequentialArchive(vols []volume4468) (*sequentialArchive, error) {
	for i, v := range vols {
		wantSeq := uint32(i + 1)
		if v.sequence != wantSeq {
			return nil, fmt.Errorf("volume sequence gap: expected %d, found %d in %s", wantSeq, v.sequence, v.path)
		}
	}
	return &sequentialArchive{volumes: vols}, nil
}

func (a *sequentialArchive) Close() error { return nil }

type seqEntry struct {
	components   []string
	kind         byte
	timestampMs  uint64
	recordOffset int64
}

func (e seqEntry) displayPath() string { return displayPath(e.components) }

func (e seqEntry) sortKey() string {
	c := e.components
	if len(c) > 1 && strings.HasSuffix(c[0], `\`) {
		return strings.ToLower(c[0] + strings.Join(c[1:], `\`))
	}
	return strings.ToLower(strings.Join(c, `\`))
}

func sortSeqEntries(entries []seqEntry) {
	slices.SortFunc(entries, func(a, b seqEntry) int {
		return cmp.Compare(a.sortKey(), b.sortKey())
	})
}

func (e seqEntry) kindName() string {
	switch e.kind {
	case seqKindFile:
		return "file"
	case seqKindDir:
		return "dir"
	default:
		return "unknown"
	}
}

func extractSeqPayload(chain *seqChain, entry seqEntry, x *extractor, mtime time.Time) error {
	disp := entry.displayPath()
	rel, _, ok := x.checkPath(entry.components, disp)
	if !ok {
		_, err := readSeqField(chain, seqDefaultMaxOutput, nil, true)
		return err
	}
	if skipped, err := x.skipIfExists(rel, disp, -1, mtime); err != nil {
		return err
	} else if skipped {
		// Advance past the payload field in the sequential volume stream.
		_, err := readSeqField(chain, seqDefaultMaxOutput, nil, true)
		return err
	}
	af, err := x.createFile(entry.components)
	if err != nil {
		return err
	}
	defer af.close()

	consume := func(r io.Reader) error {
		return copySeqFileContent(r, af.file)
	}
	if _, err := readSeqField(chain, seqDefaultMaxOutput, consume, true); err != nil {
		return fmt.Errorf("%s: %w", disp, err)
	}
	return x.commit(af, disp, mtime)
}

func walkBaseSeqChain(chain *seqChain, x *extractor, warn WarnFunc) iter.Seq2[seqEntry, error] {
	return func(yield func(seqEntry, error) bool) {
		var selected *seqEntry
		var components []string
		for {
			if x != nil && x.full() {
				return
			}
			tag, err := chain.peekTag()
			if err != nil {
				yield(seqEntry{}, err)
				return
			}
			if selected != nil && tag == seqTagPayload {
				if err := extractSeqPayload(chain, *selected, x, time.Time{}); err != nil {
					yield(seqEntry{}, err)
					return
				}
				continue
			}

			var pathRec seqPathRecord
			var consume func(io.Reader) error
			if tag == seqTagPath {
				consume = func(r io.Reader) error {
					var err error
					pathRec, err = readSeqPathRecord(r)
					return err
				}
			}
			tag, err = readSeqField(chain, seqDefaultMaxOutput, consume, true)
			if err != nil {
				yield(seqEntry{}, err)
				return
			}
			if selected != nil && tag == seqTagBlockMap {
				warnf(warn, "%s: data stored in block-map fields is not supported; not extracted", selected.displayPath())
				selected = nil
			}
			switch tag {
			case seqTagPath:
				if int(pathRec.depth) > len(components) {
					yield(seqEntry{}, fmt.Errorf("path depth jumps from %d to %d", len(components), pathRec.depth))
					return
				}
				components = append(slices.Clone(components[:pathRec.depth]), pathRec.name)
				e := seqEntry{components: components, kind: pathRec.kind}
				selected = nil
				if x != nil && e.kind == seqKindFile && x.patterns.Match(e.displayPath()) {
					selected = &e
				}
				if !yield(e, nil) {
					return
				}
			case seqTagEnd:
				return
			}
		}
	}
}

type seqSection struct {
	startVolume  int
	endVolume    int
	logicalStart int64
	length       int64
}

func scanSeqSection(ctx context.Context, volumes []volume4468, startVolume int, logicalStart int64) (seqSection, []byte, map[int64]seqPathRecord, error) {
	paths := make(map[int64]seqPathRecord)
	var catalog []byte
	chain, err := newSeqChain(volumes, startVolume)
	if err != nil {
		return seqSection{}, nil, nil, err
	}
	defer chain.Close()

	for {
		if err := ctx.Err(); err != nil {
			return seqSection{}, nil, nil, err
		}
		start := chain.offset()
		tag, err := chain.peekTag()
		if err != nil {
			return seqSection{}, nil, nil, err
		}
		if tag == seqTagCatalog && catalog != nil {
			return seqSection{}, nil, nil, errors.New("section contains multiple catalogs")
		}
		var pathRec seqPathRecord
		var consume func(io.Reader) error
		fieldLimit := seqDefaultMaxOutput
		switch tag {
		case seqTagPath:
			consume = func(r io.Reader) error {
				var err error
				pathRec, err = readSeqPathRecord(r)
				return err
			}
		case seqTagCatalog:
			fieldLimit = seqMaxCatalogSize
			consume = func(r io.Reader) error {
				var err error
				catalog, err = io.ReadAll(r)
				return err
			}
		}
		tag, err = readSeqField(chain, fieldLimit, consume, true)
		if err != nil {
			return seqSection{}, nil, nil, err
		}
		switch tag {
		case seqTagPath:
			paths[logicalStart+start] = pathRec
		case seqTagEnd:
			off := chain.offset()
			sec := seqSection{
				startVolume:  startVolume,
				endVolume:    chain.volumeAt(off),
				logicalStart: logicalStart,
				length:       off,
			}
			return sec, catalog, paths, nil
		}
	}
}

type catalogRecord struct {
	offset       int
	after        int
	name         string
	timestampMs  uint64
	recordOffset int64
	path         seqPathRecord
}

func decodeCatalogString(data []byte, offset int) (string, int, bool) {
	if offset+4 > len(data) {
		return "", 0, false
	}
	n := int(binary.LittleEndian.Uint32(data[offset:]))
	if n == 0 || n > seqMaxCatalogName {
		return "", 0, false
	}
	end := offset + 4 + 2*n
	if end > len(data) {
		return "", 0, false
	}
	val := decodeUTF16LE(data[offset+4 : end])
	if strings.IndexByte(val, 0) >= 0 {
		return "", 0, false
	}
	return val, end, true
}

func scanCatalogRecords(data []byte, paths map[int64]seqPathRecord) ([]catalogRecord, error) {
	var records []catalogRecord
	seen := make(map[int64]int)
	for off := seqCatalogHeader; off <= len(data)-seqCatalogMinMeta; off += 2 {
		name, pos, ok := decodeCatalogString(data, off)
		if !ok {
			continue
		}
		_, after, ok := decodeCatalogString(data, pos)
		if !ok || after+seqCatalogMinMeta > len(data) {
			continue
		}
		ts := binary.LittleEndian.Uint64(data[after:])
		recOff := int64(binary.LittleEndian.Uint64(data[after+12:]))
		path, ok := paths[recOff]
		if !ok {
			continue
		}
		if prev, dup := seen[recOff]; dup {
			return nil, fmt.Errorf("catalog records at 0x%x and 0x%x both reference path record 0x%x", prev, off, recOff)
		}
		seen[recOff] = off
		records = append(records, catalogRecord{
			offset:       off,
			after:        after,
			name:         name,
			timestampMs:  ts,
			recordOffset: recOff,
			path:         path,
		})
	}
	return records, nil
}

func parseSeqCatalog(data []byte, paths map[int64]seqPathRecord) ([]seqEntry, error) {
	if len(data) < seqCatalogHeader {
		return nil, fmt.Errorf("catalog is only %d bytes", len(data))
	}
	h0 := binary.LittleEndian.Uint32(data[0:4])
	h1 := binary.LittleEndian.Uint32(data[4:8])
	h2 := binary.LittleEndian.Uint32(data[8:12])
	h3 := binary.LittleEndian.Uint32(data[12:16])
	if h0 != 1 || h1 != 2 || h2 != 1 || h3 != 1 {
		return nil, fmt.Errorf("unsupported catalog header: (%d, %d, %d, %d)", h0, h1, h2, h3)
	}
	records, err := scanCatalogRecords(data, paths)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, errors.New("catalog contains no validated path records")
	}
	for i, r := range records {
		end := len(data)
		if i+1 < len(records) {
			end = records[i+1].offset
		}
		metaLen := end - r.after
		if metaLen < seqCatalogMinMeta || metaLen > seqCatalogMaxMeta {
			return nil, fmt.Errorf("catalog record %q at 0x%x has implausible %d-byte metadata", r.name, r.offset, metaLen)
		}
	}
	var current []string
	entries := make([]seqEntry, 0, len(records))
	seenPaths := make(map[string]struct{}, len(records))
	for _, r := range slices.Backward(records) {
		if int(r.path.depth) > len(current) {
			return nil, fmt.Errorf("catalog path %q at 0x%x jumps from reverse depth %d to %d", r.name, r.offset, len(current), r.path.depth)
		}
		current = append(slices.Clone(current[:r.path.depth]), r.name)
		key := strings.Join(current, "\x00")
		if _, dup := seenPaths[key]; dup {
			return nil, fmt.Errorf("catalog contains duplicate path %q", displayPath(current))
		}
		seenPaths[key] = struct{}{}
		entries = append(entries, seqEntry{
			components:   current,
			kind:         r.path.kind,
			timestampMs:  r.timestampMs,
			recordOffset: r.recordOffset,
		})
	}
	return entries, nil
}

type seqSnapshot struct {
	section int
	entries []seqEntry
}

type seqIncomplete struct {
	startVolume int
	err         error
}

func (inc *seqIncomplete) Error() string {
	return fmt.Sprintf("incomplete trailing snapshot starting in volume %d: %v", inc.startVolume+1, inc.err)
}

func (inc *seqIncomplete) Unwrap() error { return inc.err }

type seqIndex struct {
	sections   []seqSection
	snapshots  []seqSnapshot
	incomplete *seqIncomplete
}

func scanSeqIndex(ctx context.Context, volumes []volume4468, requireSnapshots bool) (*seqIndex, error) {
	var sections []seqSection
	var catalogs [][]byte
	paths := make(map[int64]seqPathRecord)
	var incomplete *seqIncomplete
	var logicalStart int64

	for startVol := 0; startVol < len(volumes); {
		sec, catalog, found, err := scanSeqSection(ctx, volumes, startVol, logicalStart)
		if err != nil {
			if te, ok := errors.AsType[*truncatedError](err); ok {
				if te.endVolume >= len(volumes)-1 {
					incomplete = &seqIncomplete{startVolume: startVol, err: err}
					break
				}
				return nil, fmt.Errorf("scan section starting in volume %d: %w", startVol+1, err)
			}
			return nil, err
		}
		maps.Copy(paths, found)
		sections = append(sections, sec)
		catalogs = append(catalogs, catalog)
		// Add each section's opening 12-byte volume header (continuation volume
		// headers within a section are excluded).
		logicalStart += sec.length + header4468Size
		startVol = sec.endVolume + 1
	}

	var snapshots []seqSnapshot
	var prevCatalog []byte
	for i, sec := range sections {
		cat := catalogs[i]
		if len(cat) == 0 || bytes.Equal(cat, prevCatalog) {
			continue
		}
		entries, err := parseSeqCatalog(cat, paths)
		if err != nil {
			return nil, fmt.Errorf("parse catalog in volume %d: %w", sec.endVolume+1, err)
		}
		snapshots = append(snapshots, seqSnapshot{section: i, entries: entries})
		prevCatalog = cat
	}
	if requireSnapshots && len(snapshots) == 0 {
		return nil, errors.New("archive contains no complete snapshot catalog; pass -snapshot 1 to read the base section")
	}
	return &seqIndex{sections: sections, snapshots: snapshots, incomplete: incomplete}, nil
}

type sequentialSlice struct {
	volumes  []volume4468
	number   int
	sections []seqSection
	entries  []seqEntry // sorted; nil when reading the base section without a catalog
	warn     WarnFunc
}

func (a *sequentialArchive) OpenSnapshot(ctx context.Context, opts SnapshotOptions) (Snapshot, error) {
	idx, err := scanSeqIndex(ctx, a.volumes, opts.Number != 1)
	if err != nil {
		return nil, err
	}
	if len(idx.snapshots) == 0 {
		return &sequentialSlice{
			volumes: a.volumes,
			number:  1,
			warn:    opts.Warn,
		}, nil
	}
	snap, err := pickSlice(idx.snapshots, opts.Number)
	if err != nil {
		return nil, err
	}
	number := opts.Number
	if number == 0 {
		number = len(idx.snapshots)
		if idx.incomplete != nil {
			warnf(opts.Warn, "ignoring %v", idx.incomplete)
		}
	}
	sortSeqEntries(snap.entries)
	return &sequentialSlice{
		volumes:  a.volumes,
		number:   number,
		sections: slices.Clip(idx.sections[:snap.section+1]),
		entries:  snap.entries,
		warn:     opts.Warn,
	}, nil
}

func (s *sequentialSlice) Number() int { return s.number }

func (a *sequentialArchive) Info(opts InfoOptions) (*InfoReport, error) {
	rep := &InfoReport{
		Layout: LayoutSequential,
		Kind:   KindFile,
		Format: "file-level",
		Magic:  magic4468,
	}
	for _, v := range a.volumes {
		rep.Volumes = append(rep.Volumes, VolumeInfo{
			Sequence: v.sequence,
			Path:     v.path,
			Size:     v.size,
		})
	}
	idx, err := scanSeqIndex(context.Background(), a.volumes, true)
	if err != nil {
		warnf(opts.Warn, "%v", err)
		return rep, nil
	}
	for i, snap := range idx.snapshots {
		var files, dirs int
		for _, e := range snap.entries {
			if e.kind == seqKindFile {
				files++
			} else if e.kind == seqKindDir {
				dirs++
			}
		}
		backupType := "incremental"
		if i == 0 {
			backupType = "base"
		}
		rep.Snapshots = append(rep.Snapshots, SnapshotInfo{
			Number:        i + 1,
			Kind:          "file-level",
			BackupType:    backupType,
			CatalogVolume: idx.sections[snap.section].endVolume + 1,
			HasEntries:    true,
			EntryCount:    len(snap.entries),
			FileCount:     files,
			DirCount:      dirs,
			TotalFileSize: -1,
		})
	}
	if idx.incomplete != nil {
		warnf(opts.Warn, "%v", idx.incomplete)
	}
	return rep, nil
}

func (s *sequentialSlice) List(ctx context.Context, opts ListOptions) iter.Seq2[ListItem, error] {
	return func(yield func(ListItem, error) bool) {
		if err := rejectPartition(opts.Partition); err != nil {
			yield(ListItem{}, err)
			return
		}
		if err := ctx.Err(); err != nil {
			yield(ListItem{}, err)
			return
		}
		if s.entries == nil {
			chain, err := newSeqChain(s.volumes, 0)
			if err != nil {
				yield(ListItem{}, err)
				return
			}
			defer chain.Close()
			for e, err := range walkBaseSeqChain(chain, nil, s.warn) {
				if err != nil {
					yield(ListItem{}, err)
					return
				}
				if err := ctx.Err(); err != nil {
					yield(ListItem{}, err)
					return
				}
				path := e.displayPath()
				if opts.match(path) && !yield(ListItem{Kind: e.kindName(), Size: -1, Path: path}, nil) {
					return
				}
			}
			return
		}
		for _, e := range s.entries {
			if err := ctx.Err(); err != nil {
				yield(ListItem{}, err)
				return
			}
			path := e.displayPath()
			if opts.match(path) && !yield(ListItem{Kind: e.kindName(), Size: -1, Time: unixMilliUTC(e.timestampMs), Path: path}, nil) {
				return
			}
		}
	}
}

func (a *sequentialArchive) Verify(ctx context.Context, opts VerifyOptions) (VerifyReport, error) {
	idx, err := scanSeqIndex(ctx, a.volumes, opts.Snapshot != 1)
	if err != nil {
		return VerifyReport{}, err
	}
	if len(idx.snapshots) == 0 {
		chain, err := newSeqChain(a.volumes, 0)
		if err != nil {
			return VerifyReport{}, err
		}
		defer chain.Close()
		rep := VerifyReport{SnapshotNumber: 1, SnapshotCount: 1, HasFiles: true}
		for e, err := range walkBaseSeqChain(chain, nil, opts.Warn) {
			if err != nil {
				return VerifyReport{}, err
			}
			if err := ctx.Err(); err != nil {
				return VerifyReport{}, err
			}
			if e.kind == seqKindFile {
				rep.Files++
			} else if e.kind == seqKindDir {
				rep.Dirs++
			}
		}
		rep.EndVolume = chain.volumeAt(chain.offset()) + 1
		return rep, nil
	}
	if opts.Snapshot == 0 && idx.incomplete != nil {
		return VerifyReport{}, idx.incomplete
	}
	snap, err := pickSlice(idx.snapshots, opts.Snapshot)
	if err != nil {
		return VerifyReport{}, err
	}
	rep := VerifyReport{
		SnapshotNumber: opts.Snapshot,
		SnapshotCount:  len(idx.snapshots),
		HasFiles:       true,
	}
	for _, e := range snap.entries {
		if e.kind == seqKindFile {
			rep.Files++
		} else if e.kind == seqKindDir {
			rep.Dirs++
		}
	}
	if opts.Snapshot == 0 {
		rep.EndVolume = len(a.volumes)
	} else {
		rep.EndVolume = idx.sections[snap.section].endVolume + 1
	}
	return rep, nil
}

func extractSeqSection(ctx context.Context, volumes []volume4468, sec seqSection, targets map[int64]seqEntry, x *extractor) (map[int64]struct{}, error) {
	extracted := make(map[int64]struct{})
	chain, err := newSeqChain(volumes, sec.startVolume)
	if err != nil {
		return nil, err
	}
	defer chain.Close()

	var currentOffset int64 = -1
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		start := chain.offset()
		tag, err := chain.peekTag()
		if err != nil {
			return nil, err
		}
		if tag == seqTagPath {
			currentOffset = sec.logicalStart + start
		}
		if tag == seqTagPayload {
			if entry, want := targets[currentOffset]; want {
				if _, dup := extracted[currentOffset]; dup {
					return nil, fmt.Errorf("file record 0x%x has multiple payload fields", currentOffset)
				}
				if err := extractSeqPayload(chain, entry, x, unixMilliUTC(entry.timestampMs)); err != nil {
					return nil, err
				}
				extracted[currentOffset] = struct{}{}
				continue
			}
		}
		tag, err = readSeqField(chain, seqDefaultMaxOutput, nil, true)
		if err != nil {
			return nil, err
		}
		if tag == seqTagEnd {
			endVol := chain.volumeAt(chain.offset())
			if endVol != sec.endVolume || chain.offset() != sec.length {
				return nil, fmt.Errorf(
					"section boundary changed: got volume %d length %d, expected volume %d length %d",
					endVol+1, chain.offset(), sec.endVolume+1, sec.length,
				)
			}
			return extracted, nil
		}
	}
}

func extractSeqSnapshot(ctx context.Context, volumes []volume4468, sections []seqSection, entries []seqEntry, x *extractor) error {
	targets := make(map[int64]seqEntry)
	var dirs []seqEntry
	for _, e := range entries {
		if x.limit > 0 && len(targets) >= x.limit {
			break
		}
		path := e.displayPath()
		if !x.patterns.Match(path) {
			continue
		}
		if e.kind != seqKindDir && e.kind != seqKindFile {
			x.skip(path, fmt.Sprintf("unsupported item type %d", e.kind))
			continue
		}
		rel, _, ok := x.checkPath(e.components, path)
		if !ok {
			continue
		}
		if e.kind == seqKindDir {
			if err := x.mkdirAll(e.components); err != nil {
				return err
			}
			if e.timestampMs != 0 {
				dirs = append(dirs, e)
			}
			continue
		}
		if skipped, err := x.skipIfExists(rel, path, -1, unixMilliUTC(e.timestampMs)); err != nil {
			return err
		} else if skipped {
			continue
		}
		targets[e.recordOffset] = e
	}

	remaining := maps.Clone(targets)

	for _, sec := range sections {
		lo := sec.logicalStart
		hi := lo + sec.length
		hasTarget := false
		for off := range remaining {
			if off >= lo && off < hi {
				hasTarget = true
				break
			}
		}
		if !hasTarget {
			continue
		}
		done, err := extractSeqSection(ctx, volumes, sec, targets, x)
		if err != nil {
			return err
		}
		for off := range done {
			delete(remaining, off)
		}
		if len(remaining) == 0 {
			break
		}
	}

	if len(remaining) > 0 {
		var missing []string
		for off, e := range remaining {
			missing = append(missing, fmt.Sprintf("%s (0x%x)", e.displayPath(), off))
		}
		slices.Sort(missing)
		if len(missing) > 10 {
			missing = missing[:10]
		}
		return fmt.Errorf(
			"extracted %d of %d catalog files; missing: %s",
			len(targets)-len(remaining), len(targets), strings.Join(missing, ", "),
		)
	}

	if len(dirs) > 0 {
		// Set child mtimes before parents so parent mtimes are not clobbered.
		slices.SortFunc(dirs, func(a, b seqEntry) int {
			return cmp.Compare(len(b.components), len(a.components))
		})
		for _, e := range dirs {
			t := unixMilliUTC(e.timestampMs)
			if err := x.setModTime(e.components, t); err != nil {
				warnf(x.warn, "%s: modification time not set: %v", displayPath(e.components), err)
			}
		}
	}
	return nil
}

func (s *sequentialSlice) Extract(ctx context.Context, opts ExtractOptions) (ExtractSummary, error) {
	if err := rejectPartition(opts.Partition); err != nil {
		return ExtractSummary{}, err
	}
	if err := ctx.Err(); err != nil {
		return ExtractSummary{}, err
	}
	x, err := newExtractor(opts, true, s.warn)
	if err != nil {
		return ExtractSummary{}, err
	}
	defer x.close()

	if s.entries != nil {
		if err := extractSeqSnapshot(ctx, s.volumes, s.sections, s.entries, x); err != nil {
			return x.summary(), err
		}
		return x.summary(), nil
	}
	chain, err := newSeqChain(s.volumes, 0)
	if err != nil {
		return x.summary(), err
	}
	defer chain.Close()
	for e, err := range walkBaseSeqChain(chain, x, s.warn) {
		if err != nil {
			return x.summary(), err
		}
		if err := ctx.Err(); err != nil {
			return x.summary(), err
		}
		if e.kind == seqKindFile {
			continue // walkBaseSeqChain extracts the payload.
		}
		path := e.displayPath()
		if !x.patterns.Match(path) {
			continue
		}
		if e.kind != seqKindDir {
			x.skip(path, fmt.Sprintf("unsupported item type %d", e.kind))
			continue
		}
		if _, _, ok := x.checkPath(e.components, path); ok {
			if err := x.mkdirAll(e.components); err != nil {
				return x.summary(), err
			}
		}
	}
	return x.summary(), nil
}
