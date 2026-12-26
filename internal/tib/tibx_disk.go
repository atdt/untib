package tib

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
)

func parseTibxDiskPath(rawPath string) (diskNum, partNum int, ok bool) {
	rest, hasDisk := strings.CutPrefix(rawPath, "disk")
	if !hasDisk {
		return 0, 0, false
	}
	diskStr, after, hasSlash := strings.Cut(rest, "/")
	d, err := strconv.Atoi(diskStr)
	if err != nil || d <= 0 {
		return 0, 0, false
	}
	if !hasSlash {
		return d, 0, true
	}
	partStr, hasPart := strings.CutPrefix(after, "part")
	if !hasPart || strings.ContainsRune(partStr, '/') {
		return 0, 0, false
	}
	p, err := strconv.Atoi(partStr)
	if err != nil || p <= 0 {
		return 0, 0, false
	}
	return d, p, true
}

type tibxPartItem struct {
	partIndex int // M from diskN/partM
	number    int // 1-based consecutive partition number across all disks
	entry     tibxItemEntry
	desc      DiskDescriptor
}

type tibxDiskItem struct {
	diskIndex int // N from diskN
	number    int // 1-based disk number
	hasDisk   bool
	entry     tibxItemEntry
	desc      DiskDescriptor
	parts     []tibxPartItem
}

func decodeTibxItemTags(st *tibxStore, e tibxItemEntry, sliceID uint32, kind string) (DiskDescriptor, error) {
	s1, ok := e.stream(1)
	if !ok {
		return DiskDescriptor{Kind: kind}, nil
	}
	stream, err := st.openStream(s1, sliceID)
	if err != nil {
		return DiskDescriptor{}, err
	}
	raw, err := stream.readAll(defaultMaxRecordSize)
	if err != nil {
		return DiskDescriptor{}, err
	}
	tags, err := readTags(raw)
	if err != nil {
		return DiskDescriptor{}, err
	}
	return decodeDiskDescriptor(tags, kind)
}

// readTibxMetaXML returns the XML of the item "meta", or "" if there is none.
func readTibxMetaXML(st *tibxStore, items []tibxItemEntry, sliceID uint32) (string, error) {
	i := slices.IndexFunc(items, func(e tibxItemEntry) bool { return e.rawPath == "meta" })
	if i < 0 {
		return "", nil
	}
	s0, ok := items[i].stream(0)
	if !ok || s0.Size == 0 {
		return "", nil
	}
	sm, err := st.openStream(s0, sliceID)
	if err != nil {
		return "", err
	}
	raw, err := sm.readAll(defaultMaxRecordSize)
	return string(raw), err
}

func resolveTibxDisks(st *tibxStore, items []tibxItemEntry, sliceID uint32) ([]tibxDiskItem, error) {
	byDisk := make(map[int]*tibxDiskItem)
	getDisk := func(n int) *tibxDiskItem {
		d, ok := byDisk[n]
		if !ok {
			d = &tibxDiskItem{diskIndex: n}
			byDisk[n] = d
		}
		return d
	}

	for _, e := range items {
		dIdx, pIdx, ok := parseTibxDiskPath(e.rawPath)
		if !ok {
			continue
		}
		d := getDisk(dIdx)
		if pIdx == 0 {
			desc, err := decodeTibxItemTags(st, e, sliceID, "disk")
			if err != nil {
				return nil, fmt.Errorf("%s: %w", e.rawPath, err)
			}
			d.hasDisk = true
			d.entry = e
			d.desc = desc
		} else {
			desc, err := decodeTibxItemTags(st, e, sliceID, "partition")
			if err != nil {
				return nil, fmt.Errorf("%s: %w", e.rawPath, err)
			}
			d.parts = append(d.parts, tibxPartItem{
				partIndex: pIdx,
				entry:     e,
				desc:      desc,
			})
		}
	}

	sortedPtrs := slices.SortedFunc(maps.Values(byDisk), func(a, b *tibxDiskItem) int {
		return cmp.Compare(a.diskIndex, b.diskIndex)
	})
	disks := make([]tibxDiskItem, len(sortedPtrs))
	partNum := 0
	for i, d := range sortedPtrs {
		slices.SortFunc(d.parts, func(a, b tibxPartItem) int {
			return cmp.Compare(a.partIndex, b.partIndex)
		})
		d.number = i + 1
		d.desc.Disk = i + 1
		for j := range d.parts {
			partNum++
			d.parts[j].number = partNum
			d.parts[j].desc.Partition = partNum
		}
		disks[i] = *d
	}
	return disks, nil
}

type tibxDiskImage struct {
	store   *tibxStore
	sliceID uint32
	disks   []tibxDiskItem
}

func (d *tibxDiskImage) partitions() []DiskDescriptor {
	var descs []DiskDescriptor
	for _, disk := range d.disks {
		for _, p := range disk.parts {
			descs = append(descs, p.desc)
		}
	}
	return descs
}

func (d *tibxDiskImage) planLayout(diskNum, partNum int, sizeOverride *int64) (diskLayout, error) {
	if diskNum != 0 && partNum != 0 {
		return diskLayout{}, errors.New("cannot combine -disk and -partition")
	}

	// Collect all partitions across disks for -partition selection.
	var allParts []tibxPartItem
	for _, disk := range d.disks {
		allParts = append(allParts, disk.parts...)
	}

	if partNum != 0 {
		idx := slices.IndexFunc(allParts, func(p tibxPartItem) bool { return p.number == partNum })
		if idx < 0 {
			return diskLayout{}, fmt.Errorf("no partition %d; the archive has %d", partNum, len(allParts))
		}
		return d.partLayout(allParts[idx], sizeOverride)
	}

	var chosen *tibxDiskItem
	if diskNum != 0 {
		idx := slices.IndexFunc(d.disks, func(disk tibxDiskItem) bool { return disk.number == diskNum })
		if idx < 0 {
			return diskLayout{}, fmt.Errorf("no disk %d; the archive has %d", diskNum, len(d.disks))
		}
		chosen = &d.disks[idx]
	} else {
		switch len(d.disks) {
		case 0:
			return diskLayout{}, errors.New("slice contains no disks or partitions")
		case 1:
			if d.disks[0].hasDisk {
				chosen = &d.disks[0]
			} else if len(allParts) == 1 {
				return d.partLayout(allParts[0], sizeOverride)
			} else {
				return diskLayout{}, fmt.Errorf("archive has %d partitions and no disk image; pass -partition 1..%d", len(allParts), len(allParts))
			}
		default:
			var b strings.Builder
			fmt.Fprintf(&b, "archive has %d disks; pass -disk 1..%d (or -partition):\n", len(d.disks), len(d.disks))
			for _, disk := range d.disks {
				fmt.Fprintf(&b, "  disk %d", disk.number)
				var details []string
				if disk.desc.HasSize {
					details = append(details, fmt.Sprintf("%d bytes", disk.desc.Size))
				}
				if lbl := disk.desc.DisplayLabel(); lbl != "" {
					details = append(details, lbl)
				}
				if len(details) > 0 {
					fmt.Fprintf(&b, ": %s", strings.Join(details, ", "))
				}
				b.WriteByte('\n')
			}
			return diskLayout{}, errors.New(strings.TrimSuffix(b.String(), "\n"))
		}
	}

	if !chosen.hasDisk {
		if len(chosen.parts) == 1 {
			return d.partLayout(chosen.parts[0], sizeOverride)
		}
		return diskLayout{}, fmt.Errorf("disk %d has no disk metadata; pass -partition", chosen.number)
	}

	diskSize, err := resolveImageSize(chosen.desc.Size, chosen.desc.HasSize, sizeOverride)
	if err != nil {
		return diskLayout{}, err
	}

	sectorSize := chosen.desc.SectorSize
	if !chosen.desc.HasSectorSize || sectorSize <= 0 {
		for _, p := range chosen.parts {
			if p.desc.HasSectorSize && p.desc.SectorSize > 0 {
				sectorSize = p.desc.SectorSize
				break
			}
		}
	}
	if sectorSize <= 0 {
		sectorSize = 512
	}

	var layers []diskLayer
	if s0, ok := chosen.entry.stream(0); ok {
		baseStream, err := d.store.openStream(s0, d.sliceID)
		if err != nil {
			return diskLayout{}, fmt.Errorf("%s: %w", chosen.entry.rawPath, err)
		}
		layers = append(layers, diskLayer{
			desc:   chosen.desc,
			offset: 0,
			size:   diskSize,
			src:    baseStream,
		})
	}

	firstPart := len(layers)
	for _, p := range chosen.parts {
		if !p.desc.HasFirstSector {
			return diskLayout{}, fmt.Errorf("partition %d has no start sector; use -partition to rebuild it separately", p.number)
		}
		start, ok := checkedMulInt64(p.desc.FirstSector, uint64(sectorSize))
		if !ok || start > diskSize {
			return diskLayout{}, fmt.Errorf("partition %d starts beyond disk size", p.number)
		}
		var partSize int64
		if p.desc.HasSize {
			partSize = p.desc.Size
		} else if s0, ok := p.entry.stream(0); ok && s0.Size <= math.MaxInt64 {
			partSize = int64(s0.Size)
		}
		partSize = min(partSize, diskSize-start)
		if partSize <= 0 {
			continue
		}
		s0, ok := p.entry.stream(0)
		if !ok {
			continue
		}
		partStream, err := d.store.openStream(s0, d.sliceID)
		if err != nil {
			return diskLayout{}, fmt.Errorf("%s: %w", p.entry.rawPath, err)
		}
		layers = append(layers, diskLayer{
			desc:        p.desc,
			offset:      start,
			size:        partSize,
			src:         partStream,
			inodeBitmap: d.inodeBitmapReader(p.entry),
		})
	}

	parts := layers[firstPart:]
	slices.SortFunc(parts, func(a, b diskLayer) int { return cmp.Compare(a.offset, b.offset) })
	var end int64
	for _, p := range parts {
		if p.offset < end {
			return diskLayout{}, errors.New("overlapping partitions; pass -partition")
		}
		end = p.offset + p.size
	}

	return diskLayout{
		size:       diskSize,
		sectorSize: sectorSize,
		layers:     layers,
		wantGPT:    sizeOverride == nil,
	}, nil
}

func (d *tibxDiskImage) inodeBitmapReader(e tibxItemEntry) func() ([]byte, error) {
	return func() ([]byte, error) {
		s4, ok := e.stream(4)
		if !ok {
			return nil, nil
		}
		st, err := d.store.openStream(s4, d.sliceID)
		if err != nil {
			return nil, err
		}
		return st.readAll(defaultMaxRecordSize)
	}
}

func (d *tibxDiskImage) partLayout(part tibxPartItem, sizeOverride *int64) (diskLayout, error) {
	s0, ok := part.entry.stream(0)
	if !ok {
		return diskLayout{}, fmt.Errorf("partition %d has no data stream", part.number)
	}
	recorded, hasRecorded := part.desc.Size, part.desc.HasSize
	if !hasRecorded && s0.Size > 0 && s0.Size <= math.MaxInt64 {
		recorded, hasRecorded = int64(s0.Size), true
	}
	size, err := resolveImageSize(recorded, hasRecorded, sizeOverride)
	if err != nil {
		return diskLayout{}, err
	}
	stream, err := d.store.openStream(s0, d.sliceID)
	if err != nil {
		return diskLayout{}, fmt.Errorf("%s: %w", part.entry.rawPath, err)
	}
	return diskLayout{
		size:       size,
		sectorSize: part.desc.SectorSize,
		layers: []diskLayer{{
			desc:        part.desc,
			offset:      0,
			size:        size,
			src:         stream,
			inodeBitmap: d.inodeBitmapReader(part.entry),
		}},
		wantGPT: false,
	}, nil
}
