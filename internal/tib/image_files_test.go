package tib

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/atdt/untib/internal/ext"
	"github.com/atdt/untib/internal/fat"
	"github.com/atdt/untib/internal/ntfs"
)

// extractImage is a test helper that runs yieldImageEntries against a single fs.FS.
func extractImage(ctx context.Context, fsys fs.FS, prefix, subdir string, opts ExtractOptions, warn WarnFunc) (ExtractSummary, error) {
	x, err := newExtractor(opts, false, warn)
	if err != nil {
		return ExtractSummary{}, err
	}
	defer x.close()
	x.keepGoing = true
	return x.extractEntries(ctx, func(yield func(extractEntry) bool) {
		yieldImageEntries(ctx, fsys, prefix, subdir, x, yield)
	})
}

// contents returns the contents of the files in fsys, "dir" for folders, and
// "link" for symbolic links.
func contents(t *testing.T, fsys fs.FS) map[string]string {
	t.Helper()
	out := make(map[string]string)
	fail := func(p string, err error) { t.Errorf("%s: %v", p, err) }
	walkImage(t.Context(), fsys, "", ".", nil, func(string) bool { return true }, fail, func(p, _ string, d fs.DirEntry) bool {
		if d.IsDir() {
			out[p] = "dir"
			return true
		}
		if d.Type()&fs.ModeSymlink != 0 {
			out[p] = "link"
			return true
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			fail(p, err)
		}
		out[p] = string(b)
		return true
	})
	return out
}

func diffContents(t *testing.T, got, want map[string]string) {
	t.Helper()
	if len(want) == 0 {
		t.Error("nothing to compare")
	}
	for p := range want {
		if _, ok := got[p]; !ok {
			t.Errorf("%s is missing", p)
		} else if got[p] != want[p] {
			t.Errorf("%s has the wrong contents (%d bytes, want %d)", p, len(got[p]), len(want[p]))
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("%s is unexpected", p)
		}
	}
}

// TestImageFilesMatchSource lists and extracts the partitions of
// the disk-image fixtures, and compares them with the disks they were made
// from.
func TestImageFilesMatchSource(t *testing.T) {
	t.Parallel()
	const (
		mbr        = "source-disk.img.bz2"
		mbrChanged = "source-disk-changed.img.bz2"
		gpt        = "source-gpt-disk.img.bz2"
		gptChanged = "source-gpt-disk-changed.img.bz2"
		seSplit    = "source-se-split-disk.img.bz2"
		exfat      = "source-exfat-partition.img.bz2"
		extGroups  = "source-ext-groups-disk.img.bz2"
	)
	type fsKind int
	const (
		fsFAT fsKind = iota
		fsNTFS
		fsExt
	)
	type extent struct {
		start, sectors int
		kind           fsKind
	}
	mbrNTFS, mbrFAT := extent{63, 18432, fsNTFS}, extent{18495, 10240, fsFAT}
	exFAT := extent{0, 65536, fsFAT}
	gptNTFS, gptExt4, seFAT := extent{2048, 12288, fsNTFS}, extent{14336, 8192, fsExt}, extent{63, 8129, fsFAT}
	extGrp1, extGrp2, extGrp3 := extent{2048, 81920, fsExt}, extent{83968, 81920, fsExt}, extent{165888, 81920, fsExt}
	for _, tc := range []struct {
		file             string
		slice, partition int
		source           string
		extent           extent
	}{
		{"whole-disk.tib", 0, 1, mbr, mbrNTFS},
		{"whole-disk.tib", 0, 2, mbr, mbrFAT},
		{"whole-disk-split-64kb-volume1.tib", 0, 1, mbr, mbrNTFS},
		{"whole-disk-incremental.tib", 1, 1, mbr, mbrNTFS},
		{"whole-disk-incremental.tib", 2, 1, mbrChanged, mbrNTFS},
		{"whole-disk-incremental.tib", 0, 2, mbrChanged, mbrFAT},
		{"whole-disk-aes256-password-tibpass.tib", 0, 1, mbr, mbrNTFS},
		{"fat16-partition-no-compression.tib", 0, 0, mbr, mbrFAT},
		{"fat16-partition-maximum-compression.tib", 0, 0, mbr, mbrFAT},
		{"fat16-partition-password-tibpass.tib", 0, 0, mbr, mbrFAT},
		{"ntfs-partition.tib", 0, 0, mbr, mbrNTFS},
		{"fat16-partition-se.tib", 0, 0, mbr, mbrFAT},
		{"disk-se-split-64kb1.tib", 0, 0, seSplit, seFAT},
		{"windows-whole-disk.tib", 0, 1, mbr, mbrNTFS},
		{"windows-whole-disk.tib", 0, 2, mbr, mbrFAT},
		{"windows-whole-disk-incremental.tib", 2, 1, mbrChanged, mbrNTFS},
		{"windows-whole-disk-wide-map.tib", 0, 1, mbr, mbrNTFS},
		{"windows-whole-disk-sector-by-sector.tib", 0, 1, mbr, mbrNTFS},
		{"windows-whole-disk-sector-by-sector.tib", 0, 2, mbr, mbrFAT},
		{"windows-ntfs-partition.tib", 0, 0, mbr, mbrNTFS},
		{"windows-gpt-disk.tib", 0, 1, gpt, gptNTFS},
		{"windows-gpt-disk.tib", 0, 2, gpt, gptExt4},
		{"windows-gpt-disk-differential.tib", 2, 1, gptChanged, gptNTFS},
		{"windows-gpt-disk-differential.tib", 2, 2, gptChanged, gptExt4},
		{"windows-gpt-disk-split-64kb-volume1.tib", 0, 1, gpt, gptNTFS},
		{"windows-gpt-disk-split-64kb-volume1.tib", 0, 2, gpt, gptExt4},
		{"windows-gpt-disk-aes256-pbkdf2-password-tibpass-incremental.tib", 2, 1, gptChanged, gptNTFS},
		{"windows-gpt-disk-aes256-pbkdf2-password-tibpass-incremental.tib", 2, 2, gptChanged, gptExt4},
		{"windows-gpt-disk-gost-pbkdf2-password-tibpass.tib", 0, 1, gpt, gptNTFS},
		{"windows-gpt-disk-gost-pbkdf2-password-tibpass.tib", 0, 2, gpt, gptExt4},
		{"windows-exfat-partition.tib", 0, 0, exfat, exFAT},
		{"tibx-exfat-partition.tibx", 0, 0, exfat, exFAT},
		{"tibx-fat16-partition.tibx", 0, 0, mbr, mbrFAT},
		{"tibx-two-disks.tibx", 0, 1, mbr, mbrNTFS},
		{"tibx-two-disks.tibx", 0, 2, mbr, mbrFAT},
		{"tibx-two-disks.tibx", 0, 3, gpt, gptNTFS},
		{"tibx-two-disks.tibx", 0, 4, gpt, gptExt4},
		{"tibx-gpt-disk-sector-by-sector.tibx", 0, 1, gpt, gptNTFS},
		{"tibx-gpt-disk-sector-by-sector.tibx", 0, 2, gpt, gptExt4},
		{"tibx-gpt-disk-aes256-gcm-password-tibpass.tibx", 0, 1, gpt, gptNTFS},
		{"tibx-gpt-disk-aes256-gcm-password-tibpass.tibx", 0, 2, gpt, gptExt4},
		{"tibx-gpt-disk-aes256-uncompressed-split-2mb-password-tibpass.tibx", 0, 1, gpt, gptNTFS},
		{"tibx-gpt-disk-aes256-uncompressed-split-2mb-password-tibpass.tibx", 0, 2, gpt, gptExt4},
		{"tibx-mbr-disk-incremental.tibx", 2, 1, mbrChanged, mbrNTFS},
		{"tibx-mbr-disk-incremental.tibx", 2, 2, mbrChanged, mbrFAT},
		{"ext-groups-disk.tib", 0, 1, extGroups, extGrp1},
		{"ext-groups-disk.tib", 0, 2, extGroups, extGrp2},
		{"ext-groups-disk.tib", 0, 3, extGroups, extGrp3},
		{"tibx-ext-groups-disk.tibx", 0, 1, extGroups, extGrp1},
		{"tibx-ext-groups-disk.tibx", 0, 2, extGroups, extGrp2},
		{"tibx-ext-groups-disk.tibx", 0, 3, extGroups, extGrp3},
	} {
		t.Run(tc.file, func(t *testing.T) {
			t.Parallel()
			disk := sourceDisk(t, tc.source)
			r := bytes.NewReader(disk[tc.extent.start*512 : (tc.extent.start+tc.extent.sectors)*512])
			var source fs.FS
			var err error
			switch tc.extent.kind {
			case fsNTFS:
				source, err = ntfs.Open(r)
			case fsExt:
				source, err = ext.Open(r)
			default:
				source, err = fat.Open(r)
			}
			if err != nil {
				t.Fatal(err)
			}
			want := contents(t, source)

			arch := openArchive(t, filepath.Join(fixturesDir(t), tc.file))
			sl := openSlice(t, arch, SnapshotOptions{Number: tc.slice, Password: StaticPassword("tibpass")})
			ds := sl.(DiskSnapshot)
			parts := ds.Partitions()
			partIdx := 0
			if tc.partition > 0 {
				partIdx = slices.IndexFunc(parts, func(d DiskDescriptor) bool { return d.Partition == tc.partition })
			}
			partName := partitionName(parts, parts[partIdx])
			subdir := strings.TrimSuffix(partName, ":")

			fail := func(p string, err error) { t.Errorf("%s: %v", p, err) }
			wantNoZone := tc.extent.kind == fsFAT && tc.source != exfat
			listed := make(map[string]string)
			for item, err := range sl.List(t.Context(), ListOptions{
				Patterns: mustPatterns(t, partName+"/**"), OnError: fail,
			}) {
				if err != nil {
					t.Fatal(err)
				}
				if item.Path == partName {
					if item.Kind != "part" {
						t.Errorf("%s: Kind = %q, want part", item.Path, item.Kind)
					}
					continue
				}
				rel, ok := strings.CutPrefix(item.Path, partName+"/")
				if !ok {
					t.Fatalf("listed path %q missing prefix %q", item.Path, partName+"/")
				}
				if !item.Time.IsZero() && item.TimeNoZone != wantNoZone {
					t.Errorf("%s: TimeNoZone = %v, want %v", item.Path, item.TimeNoZone, wantNoZone)
				}
				switch item.Kind {
				case "link":
					listed[rel] = "link"
				case "file":
					listed[rel] = want[rel]
					if item.Size != int64(len(want[rel])) {
						t.Errorf("%s is listed with size %d, want %d", item.Path, item.Size, len(want[rel]))
					}
				default:
					listed[rel] = "dir"
				}
			}
			diffContents(t, listed, want)

			wantSkipped := 0
			wantExtracted := make(map[string]string, len(want))
			for k, v := range want {
				if v == "link" {
					wantSkipped++
				} else {
					wantExtracted[k] = v
				}
			}

			dest := t.TempDir()
			sum, err := sl.Extract(t.Context(), ExtractOptions{
				Dest: dest, Patterns: mustPatterns(t, partName), OnError: fail,
			})
			if err != nil || sum.Failed != 0 || sum.Skipped != wantSkipped {
				t.Fatalf("Extract = %+v, %v (want skipped %d)", sum, err, wantSkipped)
			}
			if tc.source == gpt && tc.extent.kind == fsNTFS && sum.SkippedNamedStreams != 2 {
				t.Errorf("%d alternate streams reported, want 2", sum.SkippedNamedStreams)
			}
			ents, err := os.ReadDir(dest)
			if err != nil || len(ents) != 1 || ents[0].Name() != subdir {
				t.Fatalf("dest entries = %v (err=%v), want single folder %q", ents, err, subdir)
			}
			subDest := filepath.Join(dest, subdir)
			diffContents(t, contents(t, os.DirFS(subDest)), wantExtracted)
			checkTimes(t, source, subDest)
		})
	}
}

func checkTimes(t *testing.T, source fs.FS, dest string) {
	t.Helper()
	walkImage(t.Context(), source, "", ".", nil, func(string) bool { return true }, nil, func(p, _ string, d fs.DirEntry) bool {
		if d.Type()&fs.ModeSymlink != 0 {
			return true
		}
		want, err := d.Info()
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.Stat(filepath.Join(dest, filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		wantTime := extractModTimeIn(want, time.Local)
		if delta := got.ModTime().Sub(wantTime).Abs(); delta > time.Second {
			t.Errorf("%s has time %v, want %v", p, got.ModTime().UTC(), wantTime)
		}
		return true
	})
}

type fakeDiskImage struct {
	parts   []DiskDescriptor
	layouts map[int]diskLayout
}

func (f *fakeDiskImage) disks() []DiskDescriptor      { return nil }
func (f *fakeDiskImage) partitions() []DiskDescriptor { return f.parts }
func (f *fakeDiskImage) planLayout(_, partition int, _ *int64) (diskLayout, error) {
	return f.layouts[partition], nil
}

func TestUnsupportedPartitionHandling(t *testing.T) {
	t.Parallel()
	fatData := sourceDisk(t, "source-disk.img.bz2")[18495*512 : (18495+10240)*512]
	xfsData := make([]byte, 8192)
	copy(xfsData, "XFSB")

	img := &fakeDiskImage{
		parts: []DiskDescriptor{
			{Kind: "partition", Partition: 1, Drive: "C:", FSType: "FAT12/16", Size: int64(len(fatData)), HasSize: true},
			{Kind: "partition", Partition: 2, FSType: "XFS", Size: int64(len(xfsData)), HasSize: true},
		},
		layouts: map[int]diskLayout{
			1: {size: int64(len(fatData)), sectorSize: 512, layers: []diskLayer{{size: int64(len(fatData)), src: bytesLayer(fatData)}}},
			2: {size: int64(len(xfsData)), sectorSize: 512, layers: []diskLayer{{size: int64(len(xfsData)), src: bytesLayer(xfsData)}}},
		},
	}

	// Naming an unsupported partition fails in both List and Extract without creating dest.
	const want = "partition 2 (XFS) is not NTFS, FAT, exFAT, or ext2/3/4"
	for _, pattern := range []string{"partition-2", "partition-2/etc", "partition-2/**"} {
		sl := &diskSlice{image: img}
		for _, err := range sl.List(t.Context(), ListOptions{Patterns: mustPatterns(t, pattern)}) {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("List(%q) = %v, want %q", pattern, err, want)
			}
			break
		}
		dest := filepath.Join(t.TempDir(), "out")
		_, err := sl.Extract(t.Context(), ExtractOptions{Dest: dest, Patterns: mustPatterns(t, pattern)})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Extract(%q) = %v, want %q", pattern, err, want)
		}
		assertNotExist(t, dest)
	}

	// Wildcard traversal warns about the unsupported partition and still processes the supported one.
	var warns []string
	sl := &diskSlice{image: img, warn: func(s string) { warns = append(warns, s) }}
	var listed []string
	for item, err := range sl.List(t.Context(), ListOptions{Patterns: mustPatterns(t, "**/HELLO.TXT")}) {
		if err != nil {
			t.Fatalf("List wildcard: %v", err)
		}
		listed = append(listed, item.Path)
	}
	if !slices.Equal(listed, []string{"C:/HELLO.TXT"}) || len(warns) != 1 || !strings.Contains(warns[0], "skipping partition-2 (XFS)") {
		t.Errorf("List wildcard: listed=%q warns=%q", listed, warns)
	}

	warns = nil
	dest := t.TempDir()
	var skipped []string
	sum, err := sl.Extract(t.Context(), ExtractOptions{
		Dest:     dest,
		Patterns: mustPatterns(t, "**/HELLO.TXT"),
		OnSkipPartition: func(name, fsType string) {
			skipped = append(skipped, name+":"+fsType)
		},
	})
	if err != nil || sum.Extracted != 1 || !slices.Equal(skipped, []string{"partition-2:XFS"}) || len(warns) != 1 {
		t.Fatalf("Extract wildcard = %+v, %v; skipped=%q warns=%q", sum, err, skipped, warns)
	}
	if _, err := os.Stat(filepath.Join(dest, "C", "HELLO.TXT")); err != nil {
		t.Errorf("C/HELLO.TXT missing: %v", err)
	}
}

func TestExtJournalWarning(t *testing.T) {
	t.Parallel()
	clean := sourceDisk(t, "source-gpt-disk.img.bz2")[14336*512 : (14336+8192)*512]
	dirty := slices.Clone(clean)
	dirty[1024+0x60] |= 0x04 // INCOMPAT_RECOVER

	for _, tc := range []struct {
		name      string
		data      []byte
		wantWarns int
	}{{"clean", clean, 0}, {"needs recovery", dirty, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			size := int64(len(tc.data))
			var warns []string
			sl := &diskSlice{
				image: &fakeDiskImage{
					parts:   []DiskDescriptor{{Kind: "partition", Partition: 2, FSType: "ext4", Size: size, HasSize: true}},
					layouts: map[int]diskLayout{2: {size: size, sectorSize: 512, layers: []diskLayer{{size: size, src: bytesLayer(tc.data)}}}},
				},
				warn: func(s string) { warns = append(warns, s) },
			}
			check := func(op string) {
				t.Helper()
				if len(warns) != tc.wantWarns {
					t.Errorf("%s warnings = %q, want %d", op, warns, tc.wantWarns)
				}
				for _, w := range warns {
					if !strings.Contains(w, "partition 2: the filesystem journal has not been replayed") {
						t.Errorf("%s warning = %q", op, w)
					}
				}
				warns = nil
			}

			found := false
			for item, err := range sl.List(t.Context(), ListOptions{Patterns: mustPatterns(t, "**/HELLO.TXT")}) {
				if err != nil {
					t.Fatal(err)
				}
				found = found || item.Path == "partition-2/HELLO.TXT"
			}
			if !found {
				t.Error("List did not find HELLO.TXT")
			}
			check("List")

			sum, err := sl.Extract(t.Context(), ExtractOptions{Dest: t.TempDir(), Patterns: mustPatterns(t, "**/HELLO.TXT")})
			if err != nil || sum.Extracted != 1 {
				t.Fatalf("Extract = %+v, %v", sum, err)
			}
			check("Extract")
		})
	}
}

func TestExtImageSpecialFilesExecutableAndXattrs(t *testing.T) {
	t.Parallel()
	img := sourceDisk(t, filepath.Join("..", "..", "internal", "ext", "testdata", "ext4.img.bz2"))
	fsys, err := ext.Open(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}

	kinds := make(map[string]string)
	listImage(t.Context(), fsys, "", ListOptions{Patterns: mustPatterns(t, "**")}, nil, func(item ListItem, err error) bool {
		if err != nil {
			t.Errorf("list: %v", err)
			return false
		}
		kinds[item.Path] = item.Kind
		return true
	})
	for path, wantKind := range map[string]string{
		"hello.txt":    "file",
		"run.sh":       "file",
		"links/fast":   "link",
		"special/pipe": "fifo",
		"special/null": "device",
		"special/blk":  "device",
		"special/sock": "socket",
	} {
		if kinds[path] != wantKind {
			t.Errorf("list kind of %q = %q, want %q", path, kinds[path], wantKind)
		}
	}

	dest := t.TempDir()
	var warns []string
	sum, err := extractImage(t.Context(), fsys, "", "", ExtractOptions{Dest: dest}, func(s string) {
		warns = append(warns, s)
	})
	if err != nil || sum.Failed != 0 {
		t.Fatalf("extractImage = %+v, %v", sum, err)
	}
	// 2 symlinks + 2 device nodes + 1 fifo + 1 socket = 6 skipped items.
	if sum.Skipped != 6 {
		t.Errorf("Skipped = %d, want 6 (warns: %q)", sum.Skipped, warns)
	}
	// xattr/file.txt has 3 xattrs and xattr/ dir has 1 xattr.
	if sum.SkippedXattrs != 4 {
		t.Errorf("SkippedXattrs = %d, want 4", sum.SkippedXattrs)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dest, "run.sh"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode()&0o100 == 0 {
			t.Errorf("run.sh mode = %v, want executable", info.Mode())
		}
		plain, err := os.Stat(filepath.Join(dest, "hello.txt"))
		if err != nil {
			t.Fatal(err)
		}
		if plain.Mode()&0o100 != 0 {
			t.Errorf("hello.txt mode = %v, want non-executable", plain.Mode())
		}
	}
}

func TestPartitionName(t *testing.T) {
	t.Parallel()
	descs := []DiskDescriptor{
		{Kind: "disk", Disk: 1},
		{Kind: "partition", Partition: 1, Drive: "C:"},
		{Kind: "partition", Partition: 2, Drive: "d:"},
		{Kind: "partition", Partition: 3},
	}
	if got := partitionName(descs, descs[1]); got != "C:" {
		t.Errorf("unique drive C: = %q, want C:", got)
	}
	if got := partitionName(descs, descs[2]); got != "D:" {
		t.Errorf("unique drive d: = %q, want D:", got)
	}
	if got := partitionName(descs, descs[3]); got != "partition-3" {
		t.Errorf("no drive = %q, want partition-3", got)
	}

	dup := []DiskDescriptor{
		{Kind: "partition", Partition: 1, Drive: "C:"},
		{Kind: "partition", Partition: 2, Drive: "c:"},
	}
	if got := partitionName(dup, dup[0]); got != "partition-1" {
		t.Errorf("duplicate drive 1 = %q, want partition-1", got)
	}
	if got := partitionName(dup, dup[1]); got != "partition-2" {
		t.Errorf("duplicate drive 2 = %q, want partition-2", got)
	}
}

// TestDamagedChunkLosesOnlyItsFiles damages one chunk that holds part of a
// file, and checks that files elsewhere are still extracted.
func TestDamagedChunkLosesOnlyItsFiles(t *testing.T) {
	t.Parallel()
	source, err := fat.Open(bytes.NewReader(sourceDisk(t, "source-disk.img.bz2")[18495*512:]))
	if err != nil {
		t.Fatal(err)
	}
	want := contents(t, source)
	const victim = "BIG/LINES.TXT"
	raw, err := os.ReadFile(filepath.Join(fixturesDir(t), "fat16-partition-no-compression.tib"))
	if err != nil {
		t.Fatal(err)
	}
	tail := want[victim][len(want[victim])-512:]
	at := bytes.LastIndex(raw, []byte(tail))
	if at < 0 {
		t.Fatal("the archive does not hold the end of the file as it is")
	}
	raw[at] ^= 1
	path := filepath.Join(t.TempDir(), "damaged.tib")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	dest := t.TempDir()
	var failed []string
	sum, err := openSlice(t, openArchive(t, path), SnapshotOptions{}).Extract(t.Context(), ExtractOptions{Dest: dest, OnError: func(p string, err error) {
		failed = append(failed, p)
	}})
	if err != nil || !slices.Contains(failed, "E:/"+victim) || sum.Failed != len(failed) || sum.Extracted == 0 {
		t.Fatalf("Extract = %+v, %v; failed %q", sum, err, failed)
	}
	// The chunk also holds the listings of some folders, which are created empty.
	for _, p := range failed {
		rel := strings.TrimPrefix(p, "E:/")
		if want[rel] == "dir" {
			maps.DeleteFunc(want, func(q, _ string) bool { return strings.HasPrefix(q, rel+"/") })
		} else {
			delete(want, rel)
		}
	}
	diffContents(t, contents(t, os.DirFS(filepath.Join(dest, "E"))), want)
	assertNoTempFiles(t, filepath.Join(dest, "E"))
}

// oddFS is a filesystem with faults.
type oddFS struct {
	fstest.MapFS
	dirErrs  map[string]error // returned along with the entries
	openErrs map[string]error
	readErrs map[string]error
}

func (f oddFS) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := f.MapFS.ReadDir(name)
	return entries, firstError(f.dirErrs[name], err)
}

func firstError(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func (f oddFS) Open(name string) (fs.File, error) {
	if err := f.openErrs[name]; err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	file, err := f.MapFS.Open(name)
	if readErr := f.readErrs[name]; readErr != nil {
		return failingFile{file, readErr}, err
	}
	return file, err
}

type failingFile struct {
	fs.File
	err error
}

func (f failingFile) Read([]byte) (int, error) { return 0, f.err }

func TestExtractImageFaults(t *testing.T) {
	t.Parallel()
	errDamaged := errors.New("damaged")
	long := strings.Repeat("n", 300)
	fsys := oddFS{
		MapFS: fstest.MapFS{
			"a/good":    {Data: []byte("a")},
			"a/reading": {Data: []byte("b")},
			"a/opening": {Data: []byte("c")},
			"b/cloud":   {Data: []byte("d")},
			"b/link":    {Mode: fs.ModeSymlink},
			"b/" + long: {Data: []byte("e")},
			"c/inside":  {Data: []byte("f")},
			"d/last":    {Data: []byte("g")},
		},
		dirErrs:  map[string]error{"a": errDamaged},
		openErrs: map[string]error{"a/opening": errDamaged, "b/cloud": errors.ErrUnsupported},
		readErrs: map[string]error{"a/reading": io.EOF},
	}
	dest := t.TempDir()
	// A file where the image has a folder.
	if err := os.WriteFile(filepath.Join(dest, "c"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	failed, skipped := make(map[string]error), make(map[string]string)
	patterns := mustPatterns(t, "**", "a/opening", "b/cloud", "b/link")
	sum, err := extractImage(t.Context(), fsys, "", "", ExtractOptions{
		Dest:     dest,
		Patterns: patterns,
		OnError:  func(p string, err error) { failed[p] = err },
		OnSkip:   func(p, reason string) { skipped[p] = reason },
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if missing := patterns.Misses(); len(missing) != 0 {
		t.Errorf("failed or skipped paths reported as missing: %q", missing)
	}
	wantFailed := []string{"a", "a/opening", "a/reading", "b/" + long, "c", "c/inside"}
	if got := slices.Sorted(maps.Keys(failed)); !slices.Equal(got, wantFailed) {
		t.Errorf("failed: %q", failed)
	}
	if got := slices.Sorted(maps.Keys(skipped)); !slices.Equal(got, []string{"b/cloud", "b/link"}) {
		t.Errorf("skipped: %q", skipped)
	}
	if sum.Extracted != 2 || sum.Failed != len(wantFailed) || sum.Skipped != 2 {
		t.Errorf("summary = %+v", sum)
	}
	if !errors.Is(failed["a"], errDamaged) || !errors.Is(failed["a/reading"], io.ErrUnexpectedEOF) {
		t.Errorf("a: %v; a/reading: %v", failed["a"], failed["a/reading"])
	}
	diffContents(t, contents(t, os.DirFS(dest)), map[string]string{
		"a": "dir", "a/good": "a", "b": "dir", "c": "mine", "d": "dir", "d/last": "g",
	})
	assertNoTempFiles(t, dest)
}

func TestExtractImageStopsWhenItCannotWrite(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs folder permissions to apply")
	}
	dest := t.TempDir()
	if err := os.Chmod(dest, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dest, 0o700)
	fsys := fstest.MapFS{"a": {}, "b": {}}
	sum, err := extractImage(t.Context(), fsys, "", "", ExtractOptions{Dest: dest, OnError: func(p string, err error) {
		t.Errorf("continued after %s: %v", p, err)
	}}, nil)
	if !errors.Is(err, os.ErrPermission) {
		t.Errorf("Extract = %+v, %v; want a permission error", sum, err)
	}
}

func TestImageFilesLimitMatchAndCancel(t *testing.T) {
	t.Parallel()
	fsys := oddFS{MapFS: fstest.MapFS{
		"Tax/2020":  {Data: []byte("x")},
		"Tax/2021":  {Data: []byte("x")},
		"empty tax": {Mode: fs.ModeDir},
		"other/f":   {Data: []byte("x")},
	}, dirErrs: map[string]error{"other": errors.New("damaged")}}

	dest := t.TempDir()
	if _, err := extractImage(t.Context(), fsys, "", "", ExtractOptions{Dest: dest, Patterns: mustPatterns(t, "*TAX*")}, nil); err != nil {
		t.Fatal(err)
	}
	diffContents(t, contents(t, os.DirFS(dest)), map[string]string{
		"Tax": "dir", "Tax/2020": "x", "Tax/2021": "x", "empty tax": "dir",
	})

	// No pattern, "/", or "*" lists top-level entries without reading subfolders.
	for _, pat := range []*Patterns{nil, mustPatterns(t, "/"), mustPatterns(t, "*")} {
		var got []string
		var errs int
		listImage(t.Context(), fsys, "", ListOptions{
			Patterns: pat,
			OnError:  func(string, error) { errs++ },
		}, nil, func(item ListItem, err error) bool {
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			got = append(got, item.Path)
			return true
		})
		want := []string{"Tax", "empty tax", "other"}
		if !slices.Equal(got, want) || errs != 0 || pat.DirErrors() || len(pat.Misses()) != 0 {
			t.Errorf("top-level (%v): got=%q errs=%d dirErrors=%v unmatched=%q", pat, got, errs, pat.DirErrors(), pat.Misses())
		}
	}
	// A top-level wildcard skips reading subfolders.
	var topWildGot []string
	var topWildErrs int
	topWildPat := mustPatterns(t, "*TAX*")
	listImage(t.Context(), fsys, "", ListOptions{
		Patterns: topWildPat,
		OnError:  func(string, error) { topWildErrs++ },
	}, nil, func(item ListItem, err error) bool {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		topWildGot = append(topWildGot, item.Path)
		return true
	})
	if want := []string{"Tax", "empty tax"}; !slices.Equal(topWildGot, want) || topWildErrs != 0 || topWildPat.DirErrors() {
		t.Errorf("top-level *TAX*: got=%q errs=%d dirErrors=%v", topWildGot, topWildErrs, topWildPat.DirErrors())
	}

	// Exact folder reads only that folder and skips deeper/sibling folders.
	deepFS := oddFS{MapFS: fstest.MapFS{
		"Tax/2020/q1": {Data: []byte("x")},
		"Tax/2021":    {Data: []byte("x")},
		"other/f":     {Data: []byte("x")},
	}, dirErrs: map[string]error{"Tax/2020": errors.New("damaged"), "other": errors.New("damaged")}}
	var taxGot []string
	var taxErrs int
	taxPat := mustPatterns(t, "Tax")
	listImage(t.Context(), deepFS, "", ListOptions{
		Patterns: taxPat,
		OnError:  func(string, error) { taxErrs++ },
	}, nil, func(item ListItem, err error) bool {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		taxGot = append(taxGot, item.Path)
		return true
	})
	if want := []string{"Tax", "Tax/2020", "Tax/2021"}; !slices.Equal(taxGot, want) || taxErrs != 0 || taxPat.DirErrors() {
		t.Errorf("exact Tax: got=%q errs=%d dirErrors=%v", taxGot, taxErrs, taxPat.DirErrors())
	}

	// "/" matches an empty filesystem (root exists even with no entries).
	emptyFS := fstest.MapFS{}
	rootList := mustPatterns(t, "/")
	var emptyItems int
	listImage(t.Context(), emptyFS, "", ListOptions{Patterns: rootList}, nil, func(ListItem, error) bool {
		emptyItems++
		return true
	})
	if emptyItems != 0 || len(rootList.Misses()) != 0 {
		t.Errorf("empty list /: items=%d unmatched=%q", emptyItems, rootList.Misses())
	}
	rootExtract := mustPatterns(t, "/")
	if sum, err := extractImage(t.Context(), emptyFS, "", "", ExtractOptions{Dest: t.TempDir(), Patterns: rootExtract}, nil); err != nil || sum.Extracted != 0 || len(rootExtract.Misses()) != 0 {
		t.Errorf("empty extract /: sum=%+v err=%v unmatched=%q", sum, err, rootExtract.Misses())
	}

	// Named folder skips unrelated folders (never calls ReadDir on "other").
	var prunedErrs int
	anchored := mustPatterns(t, "/Tax")
	dest = t.TempDir()
	if _, err := extractImage(t.Context(), fsys, "", "", ExtractOptions{
		Dest:     dest,
		Patterns: anchored,
		OnError:  func(string, error) { prunedErrs++ },
	}, nil); err != nil {
		t.Fatal(err)
	}
	if prunedErrs != 0 || anchored.DirErrors() {
		t.Errorf("anchored /Tax read unrelated folder: errs=%d dirErrors=%v", prunedErrs, anchored.DirErrors())
	}

	// Recursive unmatched pattern hits the damaged folder and records DirErrors.
	unmatched := mustPatterns(t, "**/nosuch")
	listImage(t.Context(), fsys, "", ListOptions{Patterns: unmatched, OnError: func(string, error) {}}, nil, func(ListItem, error) bool {
		return true
	})
	if !unmatched.DirErrors() || len(unmatched.Misses()) != 1 {
		t.Errorf("damaged list: dirErrors=%v unmatched=%q", unmatched.DirErrors(), unmatched.Misses())
	}

	dest = t.TempDir()
	sum, err := extractImage(t.Context(), fsys, "", "", ExtractOptions{Dest: dest, Limit: 1}, nil)
	if err != nil || sum.Extracted != 1 || sum.Failed != 0 {
		t.Errorf("with a limit, Extract = %+v, %v", sum, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	var paths []string
	var last error
	listImage(ctx, fsys, "", ListOptions{Patterns: mustPatterns(t, "**")}, nil, func(item ListItem, err error) bool {
		if err != nil {
			last = err
			return true
		}
		paths = append(paths, item.Path)
		cancel()
		return true
	})
	if len(paths) != 1 || !errors.Is(last, context.Canceled) {
		t.Errorf("a cancelled listing gave %q, %v", paths, last)
	}
	if _, err := extractImage(ctx, fsys, "", "", ExtractOptions{Dest: t.TempDir()}, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled extraction gave %v", err)
	}

	// Stopping early must not yield again.
	calls := 0
	listImage(t.Context(), fsys, "", ListOptions{Patterns: mustPatterns(t, "**")}, nil, func(ListItem, error) bool {
		calls++
		return false
	})
	if calls != 1 {
		t.Errorf("yielded %d times", calls)
	}

	// Directories and links have no size; links report kind "link".
	kindFS := fstest.MapFS{
		"dir/file": {Data: []byte("ab")},
		"dir/sym":  {Data: []byte("target"), Mode: fs.ModeSymlink},
	}
	var gotItems []ListItem
	listImage(t.Context(), kindFS, "", ListOptions{Patterns: mustPatterns(t, "**")}, nil, func(item ListItem, err error) bool {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		gotItems = append(gotItems, item)
		return true
	})
	wantItems := []ListItem{
		{Kind: "dir", Size: -1, Path: "dir"},
		{Kind: "file", Size: 2, Path: "dir/file"},
		{Kind: "link", Size: -1, Path: "dir/sym"},
	}
	if !slices.Equal(gotItems, wantItems) {
		t.Errorf("listImage items = %+v, want %+v", gotItems, wantItems)
	}
}

func TestCopySparse(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(1, 2))
	for _, size := range []int{0, 1, 4096, 256<<10 - 1, 256 << 10, 1<<20 + 5} {
		want := make([]byte, size)
		for off := 0; off < size; off += 4096 {
			if rng.IntN(2) == 0 {
				want[off] = 1
			}
		}
		f, err := os.Create(filepath.Join(t.TempDir(), "f"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := copySparse(t.Context(), f, bytes.NewReader(want), int64(size)); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(f.Name()); err != nil || !bytes.Equal(got, want) {
			t.Errorf("size %d: contents differ (%v)", size, err)
		}
	}
}

func TestChunkCache(t *testing.T) {
	t.Parallel()
	ds := openDiskSlice(t, openArchive(t, filepath.Join(fixturesDir(t), "ntfs-partition.tib")), SnapshotOptions{})
	open := func() *Disk {
		d, err := ds.OpenDisk(DiskOptions{Partition: 1})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	plain, cached := open(), open()
	for i, l := range cached.layout.layers {
		layer := l.src.(*chunkMapLayer)
		// Little enough to evict chunks.
		layer.cacheChunks(600 << 10)
		// Entries of a map can share a stored chunk.
		for _, m := range []*ChunkMap{layer.m, plain.layout.layers[i].src.(*chunkMapLayer).m} {
			for j := 1; j < len(m.Chunks); j += 2 {
				block := m.Chunks[j].Block
				m.Chunks[j] = m.Chunks[j-1]
				m.Chunks[j].Block = block
			}
		}
	}
	rng := rand.New(rand.NewPCG(3, 4))
	for range 2000 {
		off := rng.Int64N(plain.Size())
		a, b := make([]byte, 1+rng.IntN(20000)), make([]byte, 0)
		b = append(b, a...)
		n, errA := plain.ReadAt(a, off)
		m, errB := cached.ReadAt(b, off)
		if n != m || errA != errB || !bytes.Equal(a, b) {
			t.Fatalf("reads of %d bytes at %d differ: %d, %v and %d, %v", len(a), off, n, errA, m, errB)
		}
	}
}

func TestOnExtractSize(t *testing.T) {
	for _, name := range []string{
		"files.tib",
		"files-4468.tib",
		"mac-files-incremental.tib",
		"tibx-mbr-disk-incremental.tibx",
	} {
		t.Run(name, func(t *testing.T) {
			dest := t.TempDir()
			var total int64
			sum, err := openSlice(t, openArchive(t, filepath.Join(fixturesDir(t), name)), SnapshotOptions{}).Extract(t.Context(), ExtractOptions{
				Dest:      dest,
				OnExtract: func(_ string, size int64) { total += size },
			})
			if err != nil {
				t.Fatal(err)
			}
			var want int64
			err = filepath.WalkDir(dest, func(_ string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				info, err := d.Info()
				if err == nil {
					want += info.Size()
				}
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			if sum.Extracted == 0 || want == 0 || total != want {
				t.Errorf("extracted %d files, reported %d bytes, want %d", sum.Extracted, total, want)
			}
		})
	}
}

type countingFS struct {
	fstest.MapFS
	reads map[string]int
}

func (f *countingFS) ReadDir(name string) ([]fs.DirEntry, error) {
	f.reads[name]++
	return f.MapFS.ReadDir(name)
}

func TestHintNoSecondSearch(t *testing.T) {
	t.Parallel()
	fsys := &countingFS{
		MapFS: fstest.MapFS{
			"BIG/LINES.TXT": {Data: []byte("a")},
			"DEEP/A/B.TXT":  {Data: []byte("b")},
		},
		reads: make(map[string]int),
	}
	p := mustPatterns(t, "C:/BIG/LINES")
	p.matchList("C:")
	p.matchList("D:")
	listImage(t.Context(), fsys, "C:", ListOptions{Patterns: p}, nil, func(ListItem, error) bool {
		return true
	})
	misses := p.Misses()
	want := []string{`no "LINES" in C:/BIG; names must match in full, try "C:/BIG/*LINES*"`}
	if !slices.Equal(misses, want) {
		t.Fatalf("Misses() = %q, want %q", misses, want)
	}
	if fsys.reads["."] != 1 || fsys.reads["BIG"] != 1 || fsys.reads["DEEP"] != 0 {
		t.Errorf("ReadDir counts = %v, want .=1 BIG=1 DEEP=0", fsys.reads)
	}
}

func TestDamagedPartitionContinuesToHealthyPartition(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join(fixturesDir(t), "whole-disk.tib"))
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt partition 1's first compressed chunk (after the 32-byte header).
	clear(raw[32+500 : 32+600])
	path := filepath.Join(t.TempDir(), "damaged.tib")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	sl := openSlice(t, openArchive(t, path), SnapshotOptions{})

	var listErrs []string
	var sawE bool
	for item, err := range sl.List(t.Context(), ListOptions{
		Patterns: mustPatterns(t, "**/HELLO.TXT"),
		OnError:  func(p string, _ error) { listErrs = append(listErrs, p) },
	}) {
		if err != nil {
			t.Fatalf("List stopped on damaged partition: %v", err)
		}
		if item.Path == "E:/HELLO.TXT" {
			sawE = true
		}
	}
	if !sawE || !slices.Contains(listErrs, "C:") {
		t.Errorf("List: sawE=%v errs=%q", sawE, listErrs)
	}

	dest := t.TempDir()
	var extErrs []string
	sum, err := sl.Extract(t.Context(), ExtractOptions{
		Dest:    dest,
		OnError: func(p string, _ error) { extErrs = append(extErrs, p) },
	})
	if err != nil || sum.Extracted == 0 || !slices.Contains(extErrs, "C:") {
		t.Fatalf("Extract = (%+v, %v), errs=%q", sum, err, extErrs)
	}
	if _, err := os.Stat(filepath.Join(dest, "E", "HELLO.TXT")); err != nil {
		t.Errorf("healthy partition E:/HELLO.TXT not extracted: %v", err)
	}

	// Extracting the damaged partition by name reports the read error without a contradictory miss.
	cPat := mustPatterns(t, "C:")
	var cErrs []string
	if _, err := sl.Extract(t.Context(), ExtractOptions{
		Dest:     t.TempDir(),
		Patterns: cPat,
		OnError:  func(p string, _ error) { cErrs = append(cErrs, p) },
	}); err != nil || !slices.Contains(cErrs, "C:") || len(cPat.Misses()) != 0 {
		t.Errorf("Extract damaged C:: err=%v errs=%q misses=%q", err, cErrs, cPat.Misses())
	}
}

func TestExtractModTimeIn(t *testing.T) {
	t.Parallel()
	est := time.FixedZone("EST", -5*3600)

	fatImg := sourceDisk(t, "source-disk.img.bz2")[18495*512 : (18495+10240)*512]
	fatFS, err := fat.Open(bytes.NewReader(fatImg))
	if err != nil {
		t.Fatal(err)
	}
	fatInfo, err := fs.Stat(fatFS, "BIG/LINES.TXT")
	if err != nil {
		t.Fatal(err)
	}
	// FAT16 stores 2004-12-31 19:00:00 without a zone; in EST that is 2005-01-01T00:00:00Z.
	wantFAT := time.Date(2005, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := extractModTimeIn(fatInfo, est); !got.Equal(wantFAT) {
		t.Errorf("FAT16 in EST = %v, want %v", got.UTC(), wantFAT)
	}

	exfatFS, err := fat.Open(bytes.NewReader(sourceDisk(t, "source-exfat-partition.img.bz2")))
	if err != nil {
		t.Fatal(err)
	}
	exfatInfo, err := fs.Stat(exfatFS, "dir/Mixed Case.TXT")
	if err != nil {
		t.Fatal(err)
	}
	wantExFAT := time.Date(2021, 3, 4, 5, 6, 8, 0, time.UTC)
	if got := extractModTimeIn(exfatInfo, est); !got.Equal(wantExFAT) {
		t.Errorf("exFAT with UTC offset in EST = %v, want %v", got.UTC(), wantExFAT)
	}
}
