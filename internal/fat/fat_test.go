package fat

import (
	"bytes"
	"compress/bzip2"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"testing/iotest"
	"time"
)

type manifestFile struct {
	size, modTime int64
	sum           string
}

func (f *manifestFile) UnmarshalJSON(b []byte) error {
	return json.Unmarshal(b, &[]any{&f.size, &f.sum, &f.modTime})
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

// volumes has the FAT volumes; exfat is another.
var volumes = []string{"fat12", "source-disk", "fat32"}

func loadVolume(t testing.TB, name string) ([]byte, map[string]manifestFile) {
	t.Helper()
	var img []byte
	if name == "source-disk" {
		img = readBzip2(t, filepath.Join("..", "..", "testdata", "fixtures", name+".img.bz2"))[18495*512:]
	} else {
		img = readBzip2(t, filepath.Join("testdata", name+".img.bz2"))
	}
	b, err := os.ReadFile(filepath.Join("testdata", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var m struct{ Files map[string]manifestFile }
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return img, m.Files
}

func openVolume(t testing.TB, img []byte) *FS {
	t.Helper()
	v, err := Open(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVolumesMatchManifests(t *testing.T) {
	t.Parallel()
	for i, name := range []string{"fat12", "source-disk", "fat32", "exfat"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			img, want := loadVolume(t, name)
			v := openVolume(t, img)
			if bits := []int64{12, 16, 32, 32}[i]; v.entryBits != bits || v.exFAT != (name == "exfat") {
				t.Errorf("volume is FAT%d, want FAT%d", v.entryBits, bits)
			}
			err := fs.WalkDir(v, ".", func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					t.Error(err)
					return nil
				}
				if d.IsDir() {
					return nil
				}
				w, ok := want[path]
				if !ok {
					t.Errorf("unexpected file %q", path)
					return nil
				}
				delete(want, path)
				b, err := fs.ReadFile(v, path)
				if err != nil {
					t.Error(err)
					return nil
				}
				info, err := d.Info()
				if err != nil {
					t.Error(err)
					return nil
				}
				sum := sha256.Sum256(b)
				if got := (manifestFile{info.Size(), info.ModTime().Unix(), hex.EncodeToString(sum[:])}); got != w {
					t.Errorf("%s: got %v, want %v", path, got, w)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			for path := range want {
				t.Errorf("missing file %q", path)
			}
		})
	}
}

// TestVolumeCoverage checks that a file in each made volume is fragmented.
func TestVolumeCoverage(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"fat12", "fat32", "exfat"} {
		img, _ := loadVolume(t, name)
		v := openVolume(t, img)
		e, err := v.lookup("fragmented.txt")
		if err != nil {
			t.Fatal(err)
		}
		f, err := v.openFile(e)
		if err != nil {
			t.Fatal(err)
		}
		if len(f.extents) < 30 {
			t.Errorf("%s: fragmented.txt has %d extents, want at least 30", name, len(f.extents))
		}
	}
}

func TestFSTest(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "source-disk")
	if err := fstest.TestFS(openVolume(t, img), "HELLO.TXT", "DEEP/A/B/C/BOTTOM.TXT", "BIG/LINES.TXT"); err != nil {
		t.Fatal(err)
	}
}

func TestOpenErrors(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "source-disk")
	v := openVolume(t, img)
	for path, want := range map[string]error{
		"missing":         fs.ErrNotExist,
		"HELLO.TXT/child": fs.ErrNotExist,
		"/HELLO.TXT":      fs.ErrInvalid,
	} {
		if _, err := v.Open(path); !errors.Is(err, want) {
			t.Errorf("Open(%q) = %v, want %v", path, err, want)
		}
	}
	if _, err := v.ReadDir("HELLO.TXT"); err == nil {
		t.Error("ReadDir of a file succeeded")
	}
	if _, err := Open(bytes.NewReader(make([]byte, 4096))); err == nil {
		t.Error("Open of a volume with no boot sector succeeded")
	}
}

// setNext sets the entry of a cluster in the FAT at table.
func setNext(v *FS, img []byte, table int64, cluster, next uint32) {
	at := table + int64(cluster)*v.entryBits/8
	switch v.entryBits {
	case 12:
		shift := cluster % 2 * 4
		le.PutUint16(img[at:], le.Uint16(img[at:])&^(0xfff<<shift)|uint16(next&0xfff)<<shift)
	case 16:
		le.PutUint16(img[at:], uint16(next))
	case 32:
		le.PutUint32(img[at:], next)
	}
}

// TestDifferentFATs checks that a link on which the two FATs disagree gives an
// error for the file or directory it belongs to, and for no other.
func TestDifferentFATs(t *testing.T) {
	t.Parallel()
	for _, name := range volumes {
		img, _ := loadVolume(t, name)
		v := openVolume(t, img)
		if v.copy == 0 {
			t.Fatalf("%s has no second FAT", name)
		}
		path, dir, other := "large.txt", "many", "SHORT.TXT"
		if name == "source-disk" {
			path, dir, other = "BIG/LINES.TXT", "SIZES", "HELLO.TXT"
		}
		file, err := v.lookup(path)
		if err != nil {
			t.Fatal(err)
		}
		folder, err := v.lookup(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, table := range []int64{v.table, v.copy} {
			b := bytes.Clone(img)
			// Both links lead to a valid chain.
			setNext(v, b, table, file.cluster, file.cluster+2)
			setNext(v, b, table, folder.cluster, file.cluster)
			damaged := openVolume(t, b)
			if _, err := fs.ReadFile(damaged, path); err == nil {
				t.Errorf("%s: read of %s succeeded", name, path)
			}
			if entries, err := damaged.ReadDir(dir); err == nil || len(entries) == 0 {
				t.Errorf("%s: ReadDir(%s) = %d entries, %v; want some and an error", name, dir, len(entries), err)
			}
			if _, err := fs.ReadFile(damaged, other); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}

		b := bytes.Clone(img)
		clear(b[v.copy : v.copy+v.tableSize])
		if _, err := fs.ReadFile(openVolume(t, b), path); err != nil {
			t.Errorf("%s with no second FAT: %v", name, err)
		}
	}
}

func TestDamagedChains(t *testing.T) {
	t.Parallel()
	for _, name := range volumes {
		img, _ := loadVolume(t, name)
		v := openVolume(t, img)
		path, dir := "large.txt", "many"
		if name == "source-disk" {
			path, dir = "BIG/LINES.TXT", "SIZES"
		}
		file, err := v.lookup(path)
		if err != nil {
			t.Fatal(err)
		}
		folder, err := v.lookup(dir)
		if err != nil {
			t.Fatal(err)
		}
		extents, _, err := v.chain(file.cluster, 5)
		if err != nil {
			t.Fatal(err)
		}
		middle := uint32(extents[0].cluster + extents[0].count - 1)
		for what, next := range map[string]uint32{
			"loop":         file.cluster,
			"early end":    0xfffffff,
			"free cluster": 0,
			"bad cluster":  0xffffff7,
			"huge cluster": 0xfffffef,
		} {
			b := bytes.Clone(img)
			setNext(v, b, v.table, middle, next)
			setNext(v, b, v.copy, middle, next)
			if _, err := fs.ReadFile(openVolume(t, b), path); err == nil {
				t.Errorf("%s: read of a file whose chain has a %s succeeded", name, what)
			}
		}
		for what, next := range map[string]uint32{"loop": folder.cluster, "free cluster": 0} {
			b := bytes.Clone(img)
			setNext(v, b, v.table, folder.cluster, next)
			setNext(v, b, v.copy, folder.cluster, next)
			if _, err := openVolume(t, b).ReadDir(dir); err == nil {
				t.Errorf("%s: ReadDir of a directory whose chain has a %s succeeded", name, what)
			}
		}
	}
}

// TestLoopingDirectory checks that a directory whose last cluster leads back
// to its first gives each of its files once, and an error.
func TestLoopingDirectory(t *testing.T) {
	t.Parallel()
	for _, name := range volumes {
		img, _ := loadVolume(t, name)
		v := openVolume(t, img)
		dir := "many"
		if name == "source-disk" {
			dir = "SIZES"
		}
		e, err := v.lookup(dir)
		if err != nil {
			t.Fatal(err)
		}
		want, err := v.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		extents, _, err := v.chain(e.cluster, v.clusters)
		if err != nil {
			t.Fatal(err)
		}
		end := extents[len(extents)-1]
		last := end.cluster + end.count - 1
		b := bytes.Clone(img)
		setNext(v, b, v.table, uint32(last), e.cluster)
		setNext(v, b, v.copy, uint32(last), e.cluster)
		// Fill the slots after the last file, so that no end marker hides a
		// repeated cluster.
		at := v.data + (last-firstCluster)*v.clusterSize
		for slot := b[at : at+v.clusterSize]; len(slot) > 0; slot = slot[slotSize:] {
			if slot[0] == 0 {
				slot[0] = 0xe5
			}
		}
		got, err := openVolume(t, b).ReadDir(dir)
		if err == nil || len(got) != len(want) {
			t.Errorf("%s: ReadDir = %d entries, %v; want %d and an error", name, len(got), err, len(want))
		}
	}
}

// TestDamagedDirectories checks that a directory entry that leads to the wrong
// directory gives an error, also when that directory has been read, and that
// it cannot make a walk that never ends.
func TestDamagedDirectories(t *testing.T) {
	t.Parallel()
	for _, name := range volumes {
		img, _ := loadVolume(t, name)
		v := openVolume(t, img)
		parent, child, ancestor := "deep/d", "deep/d/d", "deep"
		if name == "source-disk" {
			parent, child, ancestor = "DEEP/A", "DEEP/A/B", "DEEP"
		}
		var clusters []uint32
		for _, path := range []string{parent, child, ancestor} {
			e, err := v.lookup(path)
			if err != nil {
				t.Fatal(err)
			}
			clusters = append(clusters, e.cluster)
		}
		at := v.data + (int64(clusters[0])-firstCluster)*v.clusterSize
		for v.slotCluster(img[at:]) != clusters[1] || img[at] == 0xe5 {
			if img[at] == 0 {
				t.Fatalf("%s: no slot for %s", name, child)
			}
			at += slotSize
		}
		for _, target := range []uint32{clusters[2], clusters[0], 0, v.rootCluster} {
			b := bytes.Clone(img)
			le.PutUint16(b[at+26:], uint16(target))
			damaged := openVolume(t, b)
			if _, err := damaged.ReadDir(ancestor); err != nil {
				t.Fatal(err)
			}
			if _, err := damaged.ReadDir(child); err == nil {
				t.Errorf("%s: ReadDir of a directory entry with cluster %d succeeded", name, target)
			}
			visited := 0
			if err := fs.WalkDir(damaged, ".", func(string, fs.DirEntry, error) error {
				if visited++; visited > 5000 {
					return errors.New("walk does not end")
				}
				return nil
			}); err != nil {
				t.Errorf("%s: directory entry with cluster %d: %v", name, target, err)
			}
		}
	}
}

// TestDamagedDots checks that a directory with one damaged byte in its "." or
// ".." entry gives an error and all of its files.
func TestDamagedDots(t *testing.T) {
	t.Parallel()
	for _, name := range volumes {
		img, _ := loadVolume(t, name)
		v := openVolume(t, img)
		dir := "many"
		if name == "source-disk" {
			dir = "SIZES"
		}
		e, err := v.lookup(dir)
		if err != nil {
			t.Fatal(err)
		}
		want, err := v.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		at := v.data + (int64(e.cluster)-firstCluster)*v.clusterSize
		for _, slot := range []int64{0, slotSize} {
			for _, off := range []int64{0, 1, 10, 26, 27} {
				for _, value := range []byte{0, 0xe5, 'A'} {
					b := bytes.Clone(img)
					if b[at+slot+off] == value {
						continue
					}
					b[at+slot+off] = value
					damaged := openVolume(t, b)
					got, err := damaged.ReadDir(dir)
					if err == nil || len(got) != len(want) {
						t.Errorf("%s: byte %d = %#x: ReadDir = %d entries, %v; want %d and an error",
							name, slot+off, value, len(got), err, len(want))
						continue
					}
					if _, err := fs.ReadFile(damaged, dir+"/"+got[0].Name()); err != nil {
						t.Error(err)
					}
				}
			}
		}
	}
}

// TestWrongDirectory checks that an entry that leads to another directory
// gives that directory's files and an error.
func TestWrongDirectory(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "source-disk")
	v := openVolume(t, img)
	deep, err := v.lookup("DEEP")
	if err != nil {
		t.Fatal(err)
	}
	other, err := v.lookup("DEEP/A/B")
	if err != nil {
		t.Fatal(err)
	}
	b := bytes.Clone(img)
	at := v.root
	for string(b[at:at+11]) != "DEEP       " {
		at += slotSize
	}
	if got := v.slotCluster(b[at:]); got != deep.cluster {
		t.Fatalf("slot has cluster %d, want %d", got, deep.cluster)
	}
	le.PutUint16(b[at+26:], uint16(other.cluster))
	entries, err := openVolume(t, b).ReadDir("DEEP")
	if err == nil || len(entries) != 1 || entries[0].Name() != "C" {
		t.Errorf("ReadDir = %v, %v; want C and an error", entries, err)
	}
}

func TestActiveFAT(t *testing.T) {
	t.Parallel()
	img, want := loadVolume(t, "fat32")
	v := openVolume(t, img)
	b := bytes.Clone(img)
	clear(b[v.table : v.table+v.tableSize])
	b[40] = 0x81 // only the second FAT is current
	got, err := fs.ReadFile(openVolume(t, b), "fragmented.txt")
	if err != nil || int64(len(got)) != want["fragmented.txt"].size {
		t.Errorf("ReadFile = %d bytes, %v; want %d", len(got), err, want["fragmented.txt"].size)
	}
}

func TestReadAtOffsets(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"fat12", "fat32"} {
		img, _ := loadVolume(t, name)
		v := openVolume(t, img)
		want, err := fs.ReadFile(v, "fragmented.txt")
		if err != nil {
			t.Fatal(err)
		}
		f, err := v.Open("fragmented.txt")
		if err != nil {
			t.Fatal(err)
		}
		r := f.(io.ReaderAt)
		if err := iotest.TestReader(io.NewSectionReader(r, 0, 5000), want[:5000]); err != nil {
			t.Error(err)
		}
		rng := rand.New(rand.NewPCG(1, 2))
		for range 500 {
			off := rng.IntN(len(want))
			p := make([]byte, rng.IntN(20000))
			n, err := r.ReadAt(p, int64(off))
			if wantN := min(len(p), len(want)-off); n != wantN || n < len(p) != (err == io.EOF) ||
				!bytes.Equal(p[:n], want[off:off+n]) {
				t.Fatalf("%s: ReadAt(%d, %d) = %d, %v; want %d matching bytes", name, len(p), off, n, err, wantN)
			}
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

// TestReadErrors checks that a failed read is reported, not returned as data.
func TestReadErrors(t *testing.T) {
	t.Parallel()
	for _, name := range volumes {
		img, _ := loadVolume(t, name)
		path := "names/exactly13char"
		if name == "source-disk" {
			path = "BIG/LINES.TXT"
		}
		for n := range 12 {
			r := &failingReader{r: bytes.NewReader(img), remaining: n}
			v, err := Open(r)
			if err == nil {
				_, err = fs.ReadFile(v, path)
			}
			if r.failed != errors.Is(err, errRead) {
				t.Errorf("%s: failure at read %d (%v): error = %v", name, n, r.failed, err)
			}
		}
	}
}

// TestReadDirAllocs checks that reading part of a directory does not cost as
// much as reading all of it. It cannot run in parallel.
func TestReadDirAllocs(t *testing.T) {
	img, _ := loadVolume(t, "fat32")
	f, err := openVolume(t, img).Open("many")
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

// rootSlot returns the offset of a file's slot in the FAT12/16 root directory.
func rootSlot(t *testing.T, v *FS, img []byte, short string) int64 {
	t.Helper()
	for at := v.root; at < v.root+v.rootSize; at += slotSize {
		if string(img[at:at+11]) == short {
			return at
		}
	}
	t.Fatalf("no slot for %q", short)
	return 0
}

// TestTruncatedRoot checks that only the slots that could be read are used.
func TestTruncatedRoot(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "source-disk")
	v := openVolume(t, img)
	at := rootSlot(t, v, img, "HELLO   TXT")
	truncated := openVolume(t, img[:at+28])
	if b, err := fs.ReadFile(truncated, "HELLO.TXT"); err == nil {
		t.Errorf("ReadFile = %d bytes, want an error", len(b))
	}
	entries, err := truncated.ReadDir(".")
	if err == nil {
		t.Error("ReadDir succeeded")
	}
	for _, e := range entries {
		if e.Name() == "HELLO.TXT" {
			t.Error("ReadDir returned an entry that was read in part")
		}
	}
}

// TestDamagedSecondFAT checks that zeros at the start of the second FAT do not
// make it count as omitted.
func TestDamagedSecondFAT(t *testing.T) {
	t.Parallel()
	for _, name := range volumes {
		img, _ := loadVolume(t, name)
		v := openVolume(t, img)
		path, longer := "fragmented.txt", "large.txt"
		if name == "source-disk" {
			path, longer = "BIG/TEXT.TXT", "BIG/LINES.TXT"
		}
		e, err := v.lookup(path)
		if err != nil {
			t.Fatal(err)
		}
		other, err := v.lookup(longer)
		if err != nil {
			t.Fatal(err)
		}
		if other.size < e.size {
			t.Fatalf("%s: %s is shorter than %s", name, longer, path)
		}
		b := bytes.Clone(img)
		clear(b[v.copy : v.copy+4])
		setNext(v, b, v.table, e.cluster, other.cluster)
		if _, err := fs.ReadFile(openVolume(t, b), path); err == nil {
			t.Errorf("%s: read of %s succeeded", name, path)
		}
	}
}

type countingReader struct {
	r     io.ReaderAt
	reads int
}

func (c *countingReader) ReadAt(p []byte, off int64) (int, error) {
	c.reads++
	return c.r.ReadAt(p, off)
}

// TestLoopCost checks that finding a loop takes time in proportion to the
// loop, not to the volume.
func TestLoopCost(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "fat32")
	v := openVolume(t, img)
	e, err := v.lookup("large.txt")
	if err != nil {
		t.Fatal(err)
	}
	b := bytes.Clone(img)
	far := uint32(v.clusters) // its FAT entry is not in the same buffer
	for _, table := range []int64{v.table, v.copy} {
		setNext(v, b, table, e.cluster, far)
		setNext(v, b, table, far, e.cluster)
	}
	r := &countingReader{r: bytes.NewReader(b)}
	damaged, err := Open(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := damaged.Open("large.txt"); err == nil {
		t.Error("Open succeeded")
	}
	if r.reads > 50 {
		t.Errorf("Open made %d reads", r.reads)
	}
}

// TestDuplicateNames checks that a name that two files share gives an error,
// and that other files can still be read.
func TestDuplicateNames(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "source-disk")
	v := openVolume(t, img)
	want, err := v.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	b := bytes.Clone(img)
	at := rootSlot(t, v, img, "HELLO   TXT")
	free := v.root
	for b[free] != 0 {
		free += slotSize
	}
	copy(b[free:], b[at:at+slotSize])
	le.PutUint32(b[free+28:], 1)
	damaged := openVolume(t, b)
	got, err := damaged.ReadDir(".")
	if err == nil || len(got) != len(want)+1 {
		t.Errorf("ReadDir = %d entries, %v; want %d and an error", len(got), err, len(want)+1)
	}
	if _, err := damaged.Open("HELLO.TXT"); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Open of a name that two files share: %v", err)
	}
	if _, err := fs.ReadFile(damaged, "BIG/LINES.TXT"); err != nil {
		t.Error(err)
	}
}

func shortSlot(name string, attributes, flags byte) []byte {
	slot := make([]byte, slotSize)
	copy(slot, name)
	slot[11], slot[12] = attributes, flags
	return slot
}

// longSlots returns the slots that give the long name for a short one.
func longSlots(long, short string) []byte {
	var sum byte
	for _, c := range []byte(short) {
		sum = (sum>>1 | sum<<7) + c
	}
	units := append([]rune(long), 0)
	for len(units)%unitsPerSlot != 0 {
		units = append(units, 0xffff)
	}
	var out []byte
	last := len(units) / unitsPerSlot
	for n := last; n > 0; n-- {
		slot := make([]byte, slotSize)
		slot[0], slot[11], slot[13] = byte(n), attrLongName, sum
		if n == last {
			slot[0] |= 0x40
		}
		for i, u := range units[(n-1)*unitsPerSlot : n*unitsPerSlot] {
			at := 1 + 2*i
			if i >= 5 {
				at += 3
			}
			if i >= 11 {
				at += 2
			}
			le.PutUint16(slot[at:], uint16(u))
		}
		out = append(out, slot...)
	}
	return out
}

func TestParseSlots(t *testing.T) {
	t.Parallel()
	const short = "LONGNA~1TXT"
	long := longSlots("a long name with 3 slots.txt", short)
	file := shortSlot(short, 0x20, 0)
	deleted := bytes.Clone(file)
	deleted[0] = 0xe5
	for _, c := range []struct {
		name  string
		slots [][]byte
		want  string // names, joined by a bar
		ok    bool
	}{
		{"short", [][]byte{shortSlot("FILE    TXT", 0x20, 0)}, "FILE.TXT", true},
		{"no extension", [][]byte{shortSlot("FILE       ", 0x20, 0)}, "FILE", true},
		{"lowercase base", [][]byte{shortSlot("FILE    TXT", 0x20, 0x08)}, "file.TXT", true},
		{"lowercase extension", [][]byte{shortSlot("FILE    TXT", 0x20, 0x10)}, "FILE.txt", true},
		{"code page", [][]byte{shortSlot("\x9aBER    TXT", 0x20, 0)}, "ÜBER.TXT", true},
		{"0xe5 stored as 0x05", [][]byte{shortSlot("\x05A      TXT", 0x20, 0)}, "σA.TXT", true},
		{"long", [][]byte{long, file}, "a long name with 3 slots.txt", true},
		{"long for another file", [][]byte{long, shortSlot("OTHER   TXT", 0x20, 0)}, "OTHER.TXT", true},
		{"long with a missing slot", [][]byte{long[:32], long[64:], file}, "LONGNA~1.TXT", true},
		{"long with no last slot", [][]byte{long[32:], file}, "LONGNA~1.TXT", true},
		{"long, deleted", [][]byte{long, deleted, file}, "LONGNA~1.TXT", true},
		{"volume label", [][]byte{shortSlot("LABEL      ", 0x08, 0), file}, "LONGNA~1.TXT", true},
		{"after the end", [][]byte{file, make([]byte, 32), shortSlot("STALE   TXT", 0x20, 0)}, "LONGNA~1.TXT", true},
		{"leading dot", [][]byte{shortSlot(".A      TXT", 0x20, 0)}, ".A.TXT", true},
		{"dot entries", [][]byte{shortSlot(dotName, 0x10, 0), shortSlot(dotDotName, 0x10, 0), file}, "LONGNA~1.TXT", true},
		{"slash", [][]byte{shortSlot("A/B     TXT", 0x20, 0), file}, "LONGNA~1.TXT", false},
		{"no name", [][]byte{shortSlot("           ", 0x20, 0), file}, "LONGNA~1.TXT", false},
	} {
		entries, err := (&FS{entryBits: 16}).parseSlots(bytes.Join(c.slots, nil), 0)
		var names []string
		for _, e := range entries {
			names = append(names, e.name)
		}
		if got := strings.Join(names, "|"); got != c.want || c.ok != (err == nil) {
			t.Errorf("%s: got %q, %v; want %q", c.name, got, err, c.want)
		}
	}
}

func TestModTime(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		date, clock uint16
		want        string
		wantNoZone  bool
	}{
		{0, 0, "0001-01-01 00:00:00", false},
		{0x0021, 0, "1980-01-01 00:00:00", true},
		{0xff9f, 0xbf7d, "2107-12-31 23:59:58", true},
		{44 << 9, 0, "2024-01-01 00:00:00", true}, // month and day are 0
	} {
		e := dirEntry{date: c.date, clock: c.clock}
		if got := e.ModTime().Format(time.DateTime); got != c.want {
			t.Errorf("ModTime(%#x, %#x) = %s, want %s", c.date, c.clock, got, c.want)
		}
		if got := e.ModTimeNoZone(); got != c.wantNoZone {
			t.Errorf("ModTimeNoZone(%#x, %#x) = %v, want %v", c.date, c.clock, got, c.wantNoZone)
		}
	}
}

// FuzzVolume overwrites parts of a volume's metadata and reads everything.
func FuzzVolume(f *testing.F) {
	img, _ := loadVolume(f, "source-disk")
	v := openVolume(f, img)
	f.Add(uint32(13), []byte{0x80})
	f.Add(uint32(v.table+4), []byte{2, 0})
	f.Add(uint32(v.root+26), []byte{3, 0})
	f.Fuzz(func(t *testing.T, off uint32, patch []byte) {
		if len(patch) > 64 {
			return
		}
		b := bytes.Clone(img)
		copy(b[int(off)%len(b):], patch)
		readAll(b)
	})
}

// readAll reads every file of a volume and ignores errors.
func readAll(img []byte) {
	v, err := Open(bytes.NewReader(img))
	if err != nil {
		return
	}
	_ = fs.WalkDir(v, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if f, err := v.Open(path); err == nil {
			_, _ = io.CopyN(io.Discard, f, 4<<20)
		}
		return nil
	})
}
