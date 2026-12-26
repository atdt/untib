package ntfs

import (
	"bytes"
	"compress/bzip2"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"testing/iotest"
)

type manifest struct {
	Files map[string]manifestFile
	Links map[string]string
}

type manifestFile struct {
	size int64
	sum  string
}

func (f *manifestFile) UnmarshalJSON(b []byte) error {
	return json.Unmarshal(b, &[]any{&f.size, &f.sum})
}

var images sync.Map // path to func() ([]byte, error)

// readBzip2 returns the decompressed file, which callers must not modify.
func readBzip2(t testing.TB, path string) []byte {
	t.Helper()
	load, _ := images.LoadOrStore(path, sync.OnceValues(func() ([]byte, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return io.ReadAll(bzip2.NewReader(f))
	}))
	b, err := load.(func() ([]byte, error))()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func loadVolume(t testing.TB, name string) ([]byte, manifest) {
	t.Helper()
	var img []byte
	if name == "source-gpt-disk" {
		disk := readBzip2(t, filepath.Join("..", "..", "testdata", "fixtures", name+".img.bz2"))
		img = disk[1<<20 : 7<<20]
	} else {
		img = readBzip2(t, filepath.Join("testdata", name+".img.bz2"))
	}
	b, err := os.ReadFile(filepath.Join("testdata", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var m manifest
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return img, m
}

func openVolume(t testing.TB, img []byte) *FS {
	t.Helper()
	v, err := Open(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// unlisted files are in a volume but not its manifest.
func unlisted(path string) bool {
	return strings.HasPrefix(path, "late/") || path == "link/wof" ||
		strings.HasPrefix(path, "System Volume Information/")
}

func TestVolumesMatchManifests(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"frag", "c512", "c64k", "wof", "source-gpt-disk"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			img, want := loadVolume(t, name)
			v := openVolume(t, img)
			err := fs.WalkDir(v, ".", func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					t.Errorf("%s: %v", path, err)
					return nil
				}
				if d.IsDir() {
					return nil
				}
				if d.Type() == fs.ModeSymlink {
					target, err := v.ReadLink(path)
					if wantTarget, ok := want.Links[path]; err != nil || !ok || target != wantTarget {
						t.Errorf("ReadLink(%q) = %q, %v; want %q", path, target, err, wantTarget)
					}
					delete(want.Links, path)
					return nil
				}
				f, ok := want.Files[path]
				if !ok {
					if !unlisted(path) {
						t.Errorf("unexpected file %q", path)
					}
					return nil
				}
				delete(want.Files, path)
				checkFile(t, v, path, f)
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			for path := range want.Files {
				t.Errorf("missing file %q", path)
			}
			for path := range want.Links {
				t.Errorf("missing link %q", path)
			}
		})
	}
}

func checkFile(t *testing.T, v *FS, path string, want manifestFile) {
	t.Helper()
	f, err := v.Open(path)
	if err != nil {
		t.Error(err)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() != want.size {
		t.Errorf("%s: Stat size = %d, %v; want %d", path, info.Size(), err, want.size)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Errorf("%s: %v", path, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want.sum {
		t.Errorf("%s: SHA-256 = %s, want %s", path, got, want.sum)
	}
}

// TestVolumeCoverage checks that the frag volume still has the layouts it was
// made for.
func TestVolumeCoverage(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "frag")
	v := openVolume(t, img)
	for _, c := range []struct {
		path             string
		minRuns, minAttr int
	}{
		{"$MFT", 100, 2},
		{"striped.bin", 1400, 2},
		{"fragcomp/text.txt", 500, 2},
		// Three units stored whole. A fourth run means that one is split.
		{"fragcomp/random.bin", 4, 1},
	} {
		ref := uint64(mftRecord)
		if c.path != "$MFT" {
			e, err := v.lookup(c.path)
			if err != nil {
				t.Fatal(err)
			}
			ref = e.ref
		}
		rec, err := v.readFile(ref)
		if err != nil {
			t.Fatal(err)
		}
		data := matching(rec.attrs, attrData, "")
		s, err := v.newStream(data)
		if err != nil {
			t.Fatal(err)
		}
		if len(s.runs) < c.minRuns || len(data) < c.minAttr {
			t.Errorf("%s has %d runs in %d attributes, want at least %d in %d",
				c.path, len(s.runs), len(data), c.minRuns, c.minAttr)
		}
	}
}

func TestFSTest(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "source-gpt-disk")
	if err := fstest.TestFS(openVolume(t, img), "HELLO.TXT", "DEEP/A/B/C/BOTTOM.TXT", "COMPRESSED/LINES.TXT"); err != nil {
		t.Fatal(err)
	}
}

func TestOpenErrors(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "frag")
	v := openVolume(t, img)
	for _, c := range []struct {
		path string
		want error
	}{
		{"missing", fs.ErrNotExist},
		{"small.txt/child", fs.ErrNotExist},
		{"link/junction/child", fs.ErrNotExist},
		{"$MFT", fs.ErrNotExist},
		{"/small.txt", fs.ErrInvalid},
	} {
		if _, err := v.Open(c.path); !errors.Is(err, c.want) {
			t.Errorf("Open(%q) = %v, want %v", c.path, err, c.want)
		}
	}
	if _, err := v.Open("link/file"); err == nil {
		t.Error("Open of a symbolic link succeeded")
	}
	if _, err := v.ReadLink("small.txt"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("ReadLink of a regular file = %v, want ErrInvalid", err)
	}
	if _, err := Open(bytes.NewReader(make([]byte, 4096))); err == nil {
		t.Error("Open of a volume with no boot sector succeeded")
	}
}

func TestUnsupportedContents(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "frag")
	v := openVolume(t, img)
	if _, err := v.Open("link/wof"); err == nil {
		t.Error("Open(link/wof), which has no compressed stream, succeeded")
	}
	wimPoint := []byte{0x17, 0, 0, 0x80, 16, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0}
	if _, err := v.openWOF(record{}, wimPoint, 1); !errors.Is(err, errors.ErrUnsupported) || !strings.Contains(err.Error(), "WIMBoot") {
		t.Errorf("openWOF(WIMBoot) = %v, want WIMBoot ErrUnsupported", err)
	}
	for name, field := range map[string]int{"provider": 12, "method": 20} {
		point := []byte{0x17, 0, 0, 0x80, 16, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0}
		point[field] = 9
		if _, err := v.openWOF(record{}, point, 1); !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("openWOF with an unknown %s = %v, want ErrUnsupported", name, err)
		}
	}
	for _, flags := range []uint16{flagEncrypted, 2} {
		if _, err := v.newStream([]attr{{typ: attrData, flags: flags}}); !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("newStream with flags 0x%x = %v, want ErrUnsupported", flags, err)
		}
	}
}

func TestStoredElsewhere(t *testing.T) {
	t.Parallel()
	const cloud = tagCloud | 0x6000
	stored := &stream{runs: []run{{0, 100, 16}}}
	partial := &stream{runs: []run{{0, 100, 16}, {16, hole, 1}}}
	compressed := &stream{unit: 16, runs: []run{{0, 100, 3}, {3, hole, 13}}}
	compressedPartial := &stream{unit: 16, runs: []run{{0, 100, 3}, {3, hole, 29}}}
	for _, c := range []struct {
		name       string
		tag, attrs uint32
		s          *stream
		want       bool
	}{
		{"plain", 0, 0, stored, false},
		{"plain sparse", 0, 0, partial, false},
		{"deduplicated", tagDedup, 0, stored, true},
		{"cloud, present", cloud, 0, stored, false},
		{"cloud, partly present", cloud, 0, partial, true},
		{"cloud, present and compressed", cloud, 0, compressed, false},
		{"cloud, partly present and compressed", cloud, 0, compressedPartial, true},
		{"cloud, empty", cloud, 0, &stream{}, false},
		{"unfamiliar, empty", 0x8000001b, 0, &stream{}, true},
		{"unfamiliar, not empty", 0x8000001b, 0, &stream{size: 1}, false},
		{"cloud, offline", cloud, attributeOffline, stored, true},
		{"recall", 0, attributeRecall, stored, true},
	} {
		if got := storedElsewhere(c.tag, c.attrs, c.s); got != c.want {
			t.Errorf("%s: storedElsewhere = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestNamedStreams(t *testing.T) {
	t.Parallel()
	rec := record{attrs: []attr{
		{typ: attrData}, {typ: attrData, name: "b"}, {typ: attrData, name: "a"},
		{typ: attrData, name: "b", lowVCN: 9}, {typ: attrData, name: wofStreamName}, {typ: attrIndexRoot, name: indexName},
	}}
	if got := namedStreams(rec); !slices.Equal(got, []string{"b", "a"}) {
		t.Errorf("namedStreams = %q", got)
	}
	img, _ := loadVolume(t, "wof")
	f, err := openVolume(t, img).Open("xpress4k/text.txt")
	if err != nil {
		t.Fatal(err)
	}
	// The file has this stream besides the one with its compressed contents.
	if got := f.(*openFile).NamedStreams(); !slices.Equal(got, []string{"note"}) {
		t.Errorf("a compressed file has alternate streams %q", got)
	}
}

// TestReparsePointOnEmptyFile checks that a file with an unfamiliar reparse
// point and an empty data stream does not read as empty.
func TestReparsePointOnEmptyFile(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "frag")
	const path = "link/file"
	if _, err := openVolume(t, img).ReadLink(path); err != nil {
		t.Fatal(err)
	}
	// This changes the tag in the file's record and in its directory entry.
	changed := bytes.ReplaceAll(img, le.AppendUint32(nil, tagSymlink), le.AppendUint32(nil, 0x8000001b))
	v := openVolume(t, changed)
	info, err := v.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("Lstat = %v, %v; want a regular file", info, err)
	}
	if b, err := fs.ReadFile(v, path); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("ReadFile = %d bytes, %v; want ErrUnsupported", len(b), err)
	}
}

func recordOffset(v *FS, ref uint64) int64 {
	n := int64(ref&refMask) * v.recordSize
	r := v.mft.runs[v.mft.runAt(n/v.clusterSize)]
	return (r.lcn-r.vcn)*v.clusterSize + n
}

// attrOffset returns the offset in img of an attribute in the record of path.
func attrOffset(t *testing.T, v *FS, img []byte, path string, typ uint32) int64 {
	t.Helper()
	e, err := v.lookup(path)
	if err != nil {
		t.Fatal(err)
	}
	at := recordOffset(v, e.ref)
	for at += int64(le.Uint16(img[at+0x14:])); le.Uint32(img[at:]) != typ; at += int64(le.Uint32(img[at+4:])) {
		if le.Uint32(img[at:]) == attrEnd {
			t.Fatalf("%s has no attribute 0x%x", path, typ)
		}
	}
	return at
}

// TestMisnamedDirectory checks that an entry whose reference is to another
// directory is refused even if that directory has been read.
func TestMisnamedDirectory(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "source-gpt-disk")
	v := openVolume(t, img)
	sizes, err := v.lookup("SIZES")
	if err != nil {
		t.Fatal(err)
	}
	deep, err := v.lookup("DEEP")
	if err != nil {
		t.Fatal(err)
	}
	damaged := bytes.Clone(img)
	changed := 0
	for at := 0; at+24 <= len(damaged); at += 8 {
		if le.Uint64(damaged[at:]) == sizes.ref && le.Uint64(damaged[at+16:])&refMask == rootRecord {
			le.PutUint64(damaged[at:], deep.ref)
			changed++
		}
	}
	if changed == 0 {
		t.Fatal("entry not found")
	}
	v = openVolume(t, damaged)
	if _, err := v.ReadDir("DEEP"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"SIZES", "SIZES/A"} {
		if _, err := v.ReadDir(path); err == nil {
			t.Errorf("ReadDir(%q) succeeded", path)
		}
	}
}

func TestRunListOverflow(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "source-gpt-disk")
	v := openVolume(t, img)
	// The run's length in bytes is a small number modulo 1<<64.
	count := math.MaxUint64/uint64(v.clusterSize) + 2
	runs := append([]byte{0x08}, le.AppendUint64(nil, count)...)
	a := attr{typ: attrData, size: 1, initializedSize: 1, highVCN: int64(count) - 1, runList: runs}
	if _, err := v.openStream([]attr{a}); err == nil {
		t.Error("openStream with a run longer than 1<<63 bytes succeeded")
	}
}

// TestReadDirAllocs checks that reading part of a directory does not cost as
// much as reading all of it. It cannot run in parallel.
func TestReadDirAllocs(t *testing.T) {
	img, _ := loadVolume(t, "frag")
	f, err := openVolume(t, img).Open("late")
	if err != nil {
		t.Fatal(err)
	}
	if n := testing.AllocsPerRun(100, func() {
		if _, err := f.(fs.ReadDirFile).ReadDir(1); err != nil {
			t.Fatal(err)
		}
	}); n > 10 {
		t.Errorf("ReadDir(1) makes %v allocations", n)
	}
}

// TestDamagedMetadata checks that damage gives an error rather than wrong or
// missing files, or a walk that never ends.
func TestDamagedMetadata(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "source-gpt-disk")
	v := openVolume(t, img)
	entry := func(path string) indexEntry {
		e, err := v.lookup(path)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	find := func(b []byte, path string, typ uint32) int64 { return attrOffset(t, v, b, path, typ) }
	indexNode := func(b []byte, path string) int64 {
		at := find(b, path, attrIndexRoot)
		return at + int64(le.Uint16(b[at+20:])) + 16
	}
	firstEntry := func(b []byte, path string) int64 {
		at := indexNode(b, path)
		return at + int64(le.Uint32(b[at:]))
	}
	for _, c := range []struct {
		name   string
		damage func(b []byte)
	}{
		{"directory cycle", func(b []byte) {
			le.PutUint64(b[firstEntry(b, "DEEP/A/B"):], entry("DEEP").ref)
		}},
		{"directory cycle through the root", func(b []byte) {
			le.PutUint64(b[firstEntry(b, "DEEP/A/B"):], rootRecord)
		}},
		{"directory named by the wrong parent", func(b []byte) {
			le.PutUint64(b[firstEntry(b, "DEEP/A/B")+16:], entry("DEEP").ref)
		}},
		{"size beyond the run list", func(b []byte) {
			b[find(b, "SIZES/R4097.TXT", attrData)+48+3] = 1
		}},
		{"value inside its attribute header", func(b []byte) {
			b[find(b, "HELLO.TXT", attrData)+20] = 1
		}},
		{"early last entry", func(b []byte) {
			b[firstEntry(b, "SIZES")+12] |= entryIsLast
		}},
		{"DOS name without a long name", func(b []byte) {
			b[firstEntry(b, "SIZES")+16+65] = namespaceDOS
		}},
		{"root says it has no children", func(b []byte) {
			b[indexNode(b, ".")+12] = 0
		}},
	} {
		b := bytes.Clone(img)
		c.damage(b)
		damaged := openVolume(t, b)
		var errs []error
		visited := 0
		err := fs.WalkDir(damaged, ".", func(path string, d fs.DirEntry, err error) error {
			if visited++; visited > 1000 {
				return errors.New("walk does not end")
			}
			if err == nil && !d.IsDir() {
				_, err = fs.ReadFile(damaged, path)
			}
			errs = append(errs, err)
			return nil
		})
		if err != nil || errors.Join(errs...) == nil {
			t.Errorf("%s: walk returned %v and gave no read error", c.name, err)
		}
	}
}

// TestDamagedExtensionRecord checks that a file is not read without the
// attributes its attribute list names.
func TestDamagedExtensionRecord(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "frag")
	v := openVolume(t, img)
	e, err := v.lookup("striped.bin")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := v.readRecord(e.ref)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := v.readAttributeList(matching(rec.attrs, attrList, ""))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(entries, func(l listEntry) bool { return l.typ == attrData && l.ref != e.ref })
	if i < 0 {
		t.Fatal("no extension record holds data")
	}
	off := recordOffset(v, entries[i].ref)
	firstAttr := off + int64(le.Uint16(img[off+0x14:]))
	for _, c := range []struct {
		name string
		at   int64
	}{
		{"base sequence number", off + 0x26},
		{"base record number", off + 0x20},
		{"attribute type", firstAttr},
	} {
		damaged := bytes.Clone(img)
		damaged[c.at] ^= 1
		if _, err := openVolume(t, damaged).Open("striped.bin"); err == nil {
			t.Errorf("Open with a changed %s succeeded", c.name)
		}
	}
}

func TestReadAtOffsets(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		"frag/fragcomp/text.txt", "frag/comp/mixed.bin", "frag/comp/zero-units.bin", "frag/striped.bin",
		"frag/sparse.bin", "frag/small.txt", "wof/xpress4k/mixed.bin", "wof/lzx/mixed.bin",
	} {
		volume, path, _ := strings.Cut(name, "/")
		img, _ := loadVolume(t, volume)
		v := openVolume(t, img)
		want, err := fs.ReadFile(v, path)
		if err != nil {
			t.Fatal(err)
		}
		f, err := v.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		r := f.(io.ReaderAt)
		if path == "small.txt" {
			if err := iotest.TestReader(io.NewSectionReader(r, 0, int64(len(want))), want); err != nil {
				t.Errorf("%s: %v", path, err)
			}
		}
		var wg sync.WaitGroup
		for g := range 4 {
			wg.Go(func() {
				rng := rand.New(rand.NewPCG(1, uint64(g)))
				for range 200 {
					off := rng.IntN(len(want))
					p := make([]byte, rng.IntN(150000))
					n, err := r.ReadAt(p, int64(off))
					if wantN := min(len(p), len(want)-off); n != wantN || n < len(p) != (err == io.EOF) ||
						!bytes.Equal(p[:n], want[off:off+n]) {
						t.Errorf("%s: ReadAt(%d, %d) = %d, %v; want %d matching bytes", path, len(p), off, n, err, wantN)
						return
					}
				}
			})
		}
		wg.Wait()
	}
}

// TestReadErrors checks that a failed read is reported, not returned as data.
func TestReadErrors(t *testing.T) {
	t.Parallel()
	testReadErrors(t, "frag", "striped.bin")
	testReadErrors(t, "wof", "lzx/text.txt")
}

func testReadErrors(t *testing.T, volume, path string) {
	t.Helper()
	img, _ := loadVolume(t, volume)
	want, err := fs.ReadFile(openVolume(t, img), path)
	if err != nil {
		t.Fatal(err)
	}
	for n := range 40 {
		r := &failingReader{r: bytes.NewReader(img), remaining: n}
		v, err := Open(r)
		if err == nil {
			var got []byte
			if got, err = fs.ReadFile(v, path); err == nil && !bytes.Equal(got, want) {
				t.Fatalf("failure at read %d gave wrong data and no error", n)
			}
		}
		if r.failed && !errors.Is(err, errRead) {
			t.Fatalf("failure at read %d: error = %v, want %v", n, err, errRead)
		}
	}
}

var errRead = errors.New("read failed")

type failingReader struct {
	r         io.ReaderAt
	remaining int
	failed    bool
}

func (f *failingReader) ReadAt(p []byte, off int64) (int, error) {
	if f.remaining == 0 {
		f.failed = true
		return 0, errRead
	}
	f.remaining--
	return f.r.ReadAt(p, off)
}

func TestDamagedIndexBlock(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "c512")
	all, err := openVolume(t, img).ReadDir("many")
	if err != nil {
		t.Fatal(err)
	}
	damaged := bytes.Clone(img)
	name := utf16Bytes("a file with a fairly long name 00150.txt")
	for at := 0; ; {
		i := bytes.Index(damaged[at:], name)
		if i < 0 {
			break
		}
		at += i
		if block := bytes.LastIndex(damaged[:at], []byte("INDX")); block >= 0 && at-block < 4096 {
			damaged[block] = 'X'
		}
		at += len(name)
	}
	v := openVolume(t, damaged)
	some, err := v.ReadDir("many")
	if err == nil || len(some) == 0 || len(some) >= len(all) {
		t.Fatalf("ReadDir = %d of %d entries, %v; want some entries and an error", len(some), len(all), err)
	}
	if _, err := v.Open("many/a file with a fairly long name 00150.txt"); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Open of an entry in the damaged block = %v, want the damage reported", err)
	}
}

// TestDuplicateNames checks that a name that two files share gives an error,
// and that other files can still be read.
func TestDuplicateNames(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "c512")
	want, err := openVolume(t, img).ReadDir("many")
	if err != nil {
		t.Fatal(err)
	}
	const name, other = "a file with a fairly long name 00101.txt", "a file with a fairly long name 00102.txt"
	// This renames the file in its record as well as in the directory.
	v := openVolume(t, bytes.ReplaceAll(img, utf16Bytes(other), utf16Bytes(name)))
	got, err := v.ReadDir("many")
	if err == nil || len(got) != len(want) {
		t.Errorf("ReadDir = %d entries, %v; want %d and an error", len(got), err, len(want))
	}
	same := 0
	for _, e := range got {
		if e.Name() == name {
			same++
		}
	}
	if same != 2 {
		t.Fatalf("%d files are named %q, want 2", same, name)
	}
	if _, err := v.Open("many/" + name); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Open of a name that two files share: %v", err)
	}
	if _, err := fs.ReadFile(v, "many/a file with a fairly long name 00103.txt"); err != nil {
		t.Error(err)
	}
}

func utf16Bytes(s string) []byte {
	var b []byte
	for _, c := range s {
		b = append(b, byte(c), byte(c>>8))
	}
	return b
}

func TestDecodeLZNT1(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, src, want string
		ok              bool
	}{
		{"literals and copy", "\x05\xb0\x08abc\x00\x20", "abcabc\x00\x00", true},
		{"overlapping copy", "\x03\xb0\x02a\x04\x00", "aaaaaaaa", true},
		{"stored chunk", "\x02\x30xyz\x00\x00", "xyz\x00\x00\x00\x00\x00", true},
		{"no data", "", "\x00\x00\x00\x00\x00\x00\x00\x00", true},
		{"copy before start", "\x02\xb0\x01\x00\x00", "", false},
		{"distance too long", "\x03\xb0\x02a\x00\x10", "", false},
		{"length too long", "\x03\xb0\x02a\xff\x00", "", false},
		{"truncated chunk", "\xff\xb0a", "", false},
	} {
		dst := bytes.Repeat([]byte{0xee}, 8)
		err := decodeLZNT1(dst, []byte(c.src))
		if c.ok != (err == nil) || c.ok && string(dst) != c.want {
			t.Errorf("%s: got %q, %v; want %q", c.name, dst, err, c.want)
		}
	}
}

// FuzzVolume overwrites parts of a volume's metadata and reads everything.
func FuzzVolume(f *testing.F) {
	img, _ := loadVolume(f, "source-gpt-disk")
	mft := bytes.Index(img, []byte("FILE"))
	f.Add(uint32(mft+5*1024+0x14), []byte{0xff})
	f.Add(uint32(0x0d), []byte{0xf4})
	f.Add(uint32(mft+0x100), []byte{0x11, 0x01, 0xff})
	f.Fuzz(func(t *testing.T, off uint32, patch []byte) {
		if len(patch) > 64 {
			return
		}
		b := slices.Clone(img)
		copy(b[int(off)%len(b):], patch)
		v, err := Open(bytes.NewReader(b))
		if err != nil {
			return
		}
		_ = fs.WalkDir(v, ".", func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			_, _ = v.ReadLink(path)
			if f, err := v.Open(path); err == nil {
				_, _ = io.CopyN(io.Discard, f, 4<<20)
			}
			return nil
		})
	})
}

// TestDamagedWOF checks that a compressed file with an invalid chunk table or
// chunk gives an error.
func TestDamagedWOF(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "wof")
	v := openVolume(t, img)
	for _, path := range []string{"xpress4k/text.txt", "lzx/text.txt"} {
		f, err := v.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		r, _, _ := f.(*openFile).Outer()
		w := r.(*wofFile)
		start := w.data.runs[0].lcn * v.clusterSize
		for _, c := range []struct {
			name  string
			at    int64
			patch []byte
		}{
			{"chunk past the end", 0, []byte{0xff, 0xff, 0xff, 0xff}},
			{"chunks out of order", 4, []byte{0, 0, 0, 0}},
			{"chunk longer than its contents", 0, []byte{0, 0, 1, 0}},
			{"chunk with no valid codes", w.tableSize(), bytes.Repeat([]byte{0xff}, 256)},
		} {
			b := bytes.Clone(img)
			copy(b[start+c.at:], c.patch)
			if _, err := fs.ReadFile(openVolume(t, b), path); err == nil {
				t.Errorf("%s: read with a %s succeeded", path, c.name)
			}
		}
	}
}

// TestMissingReparsePoint checks that a compressed file does not read as the
// zeros of its unnamed stream.
func TestMissingReparsePoint(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "wof")
	v := openVolume(t, img)
	const path = "xpress4k/text.txt"
	damaged := bytes.Clone(img)
	damaged[attrOffset(t, v, img, path, attrReparsePoint)] ^= 0x01
	if _, err := fs.ReadFile(openVolume(t, damaged), path); err == nil {
		t.Error("read of a compressed file with no reparse point succeeded")
	}
}

// TestLZXUncompressedBlocks checks a form of block the wof volume lacks.
func TestLZXUncompressedBlocks(t *testing.T) {
	t.Parallel()
	recent := "\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00"
	// Each header is 3 bits of type, a 0 bit and 16 bits of size.
	src := "\x00\x60\x00\x30" + recent + "abc\x00" + "\x00\x60\x00\x20" + recent + "de"
	dst := make([]byte, 5)
	if err := new(lzxDecoder).decode(dst, []byte(src)); err != nil || string(dst) != "abcde" {
		t.Errorf("decode = %q, %v; want abcde", dst, err)
	}
	for n := range len(src) {
		if err := new(lzxDecoder).decode(dst, []byte(src[:n])); err == nil {
			t.Errorf("decode of %d of %d bytes succeeded", n, len(src))
		}
	}
}

func FuzzDecodeXpress(f *testing.F) {
	f.Add(append(bytes.Repeat([]byte{0x88}, 128), make([]byte, 160)...))
	f.Fuzz(func(t *testing.T, src []byte) {
		_ = new(xpressDecoder).decode(make([]byte, 16<<10), src)
	})
}

func FuzzDecodeLZX(f *testing.F) {
	f.Add([]byte("\x00\x60\x00\x30\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00abc\x00"))
	f.Add([]byte("\x00\x30\x22\x22\x22\x22\x22\x22\x22\x22"))
	f.Fuzz(func(t *testing.T, src []byte) {
		_ = new(lzxDecoder).decode(make([]byte, lzxWindow), src)
	})
}

func FuzzDecodeLZNT1(f *testing.F) {
	f.Add([]byte("\x05\xb0\x08abc\x00\x20"))
	f.Fuzz(func(t *testing.T, src []byte) {
		_ = decodeLZNT1(make([]byte, 65536), src)
	})
}
