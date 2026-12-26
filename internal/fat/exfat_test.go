package fat

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// setSlots returns the offsets in img of the slots of the entry set of p.
func setSlots(t *testing.T, v *FS, img []byte, p string) []int64 {
	t.Helper()
	dir, err := v.lookup(path.Dir(p))
	if err != nil {
		t.Fatal(err)
	}
	want, err := v.lookup(p)
	if err != nil {
		t.Fatal(err)
	}
	extents, _, err := v.extents(dir, v.clusters)
	if err != nil {
		t.Fatal(err)
	}
	var slots []int64
	var b []byte
	for _, x := range extents {
		start := v.data + (x.cluster-firstCluster)*v.clusterSize
		for at := start; at < start+x.count*v.clusterSize; at += slotSize {
			slots = append(slots, at)
			b = append(b, img[at:at+slotSize]...)
		}
	}
	for i := range slots {
		if b[i*slotSize] != typeFile {
			continue
		}
		if e, n, err := v.parseSet(b[i*slotSize:]); err == nil && e == want {
			return slots[i : i+n/slotSize]
		}
	}
	t.Fatalf("%s: no entry set", p)
	return nil
}

// editSet returns a copy of the volume in which the entry set of p is changed
// and has the right checksum.
func editSet(t *testing.T, img []byte, p string, edit func(set []byte)) *FS {
	t.Helper()
	slots := setSlots(t, openVolume(t, img), img, p)
	var set []byte
	for _, at := range slots {
		set = append(set, img[at:at+slotSize]...)
	}
	edit(set)
	le.PutUint16(set[2:], setSum(set))
	b := bytes.Clone(img)
	for i, at := range slots {
		copy(b[at:], set[i*slotSize:][:slotSize])
	}
	return openVolume(t, b)
}

func TestExFATFSTest(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "exfat")
	if err := fstest.TestFS(openVolume(t, img), "SHORT.TXT", "names/"+strings.Repeat("x", 255)); err != nil {
		t.Fatal(err)
	}
}

func TestExFATBoot(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "exfat")
	for _, off := range []int{80, 88, 92, 96, 108, 109, 110, 511, 512 + 3} {
		b := bytes.Clone(img)
		b[off]++
		if _, err := Open(bytes.NewReader(b)); err == nil || errors.Is(err, ErrNotFAT) {
			t.Errorf("Open with byte %d changed: %v", off, err)
		}
	}
	// The checksum leaves out the flags and the percentage in use.
	b := bytes.Clone(img)
	b[106] |= 2
	b[112]++
	openVolume(t, b)
}

// TestExFATDamagedSet damages each byte of an entry set. The file must be
// missing, with an error, and the others must remain.
func TestExFATDamagedSet(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "exfat")
	v := openVolume(t, img)
	const name = "Mixed Case, with spaces.text"
	slots := setSlots(t, v, img, name)
	all, err := v.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for i := range len(slots) * slotSize {
		b := bytes.Clone(img)
		b[slots[i/slotSize]+int64(i%slotSize)] ^= 0x11
		v := openVolume(t, b)
		if got, err := v.ReadDir("."); err == nil || len(got) != len(all)-1 {
			t.Errorf("byte %d: ReadDir = %d entries, %v; want %d and an error", i, len(got), err, len(all)-1)
		}
		if _, err := v.Open(name); err == nil {
			t.Errorf("byte %d: Open succeeded", i)
		}
		if _, err := fs.ReadFile(v, "SHORT.TXT"); err != nil {
			t.Errorf("byte %d: %v", i, err)
		}
	}
}

// TestExFATFlippedBits flips each bit of an entry set. No flip may hide the
// file without an error.
func TestExFATFlippedBits(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "exfat")
	v := openVolume(t, img)
	var set []byte
	for _, at := range setSlots(t, v, img, "large.txt") {
		set = append(set, img[at:at+slotSize]...)
	}
	for bit := range len(set) * 8 {
		b := bytes.Clone(set)
		b[bit/8] ^= 1 << (bit % 8)
		if entries, err := v.parseSets(b); err == nil {
			t.Errorf("byte %d, bit %d: %d entries and no error", bit/8, bit%8, len(entries))
		}
	}
}

// TestExFATDirectorySize gives a directory a size that does not match its
// clusters.
func TestExFATDirectorySize(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "exfat")
	v := openVolume(t, img)
	e, err := v.lookup("many")
	if err != nil {
		t.Fatal(err)
	}
	all, err := v.ReadDir("many")
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int64{slotSize, 512, e.size - v.clusterSize, e.size - 1, e.size - slotSize} {
		for _, contiguous := range []bool{false, true} {
			v := editSet(t, img, "many", func(set []byte) {
				if contiguous {
					set[slotSize+1] |= streamContiguous
				}
				le.PutUint64(set[slotSize+8:], uint64(size))
				le.PutUint64(set[slotSize+24:], uint64(size))
			})
			got, err := v.ReadDir("many")
			// Only a whole number of contiguous clusters is consistent.
			consistent := contiguous && size%v.clusterSize == 0
			if (err == nil) != consistent {
				t.Errorf("size %d, contiguous %v: %v", size, contiguous, err)
			}
			limit := min(len(all), int(size)/(3*slotSize))
			if len(got) > limit {
				t.Errorf("size %d, contiguous %v: %d entries, want at most %d", size, contiguous, len(got), limit)
			}
		}
	}
}

// TestExFATUnwrittenDirectory records that only part of a directory is written.
func TestExFATUnwrittenDirectory(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "exfat")
	e, err := openVolume(t, img).lookup("many")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		written int64
		entries int
	}{
		{0, 0},
		{512, 2},
		{e.size - 1, 300},
	} {
		v := editSet(t, img, "many", func(set []byte) {
			le.PutUint64(set[slotSize+8:], uint64(tc.written))
		})
		got, err := v.ReadDir("many")
		if err == nil || len(got) != tc.entries {
			t.Errorf("%d bytes written: %d entries, %v, want %d entries and an error", tc.written, len(got), err, tc.entries)
		}
	}
}

func TestExFATRevision(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "exfat")
	for _, tc := range []struct {
		major, minor byte
		ok           bool
	}{{1, 0, true}, {1, 99, true}, {0, 0, false}, {2, 0, false}} {
		b := bytes.Clone(img)
		b[104], b[105] = tc.minor, tc.major
		le.PutUint32(b[11*512:], bootSum(b[:11*512]))
		if _, err := Open(bytes.NewReader(b)); (err == nil) != tc.ok || errors.Is(err, ErrNotFAT) {
			t.Errorf("revision %d.%02d: %v", tc.major, tc.minor, err)
		}
	}
}

func TestExFATContiguousRange(t *testing.T) {
	t.Parallel()
	v := &FS{exFAT: true, clusterSize: 512, clusters: 0xfffffff5}
	for _, tc := range []struct {
		cluster uint32
		count   int64
		ok      bool
	}{
		{0xfffffff0, 7, true},
		{0xfffffff0, 8, false},
		{0xfffffff0, 20, false},
		{2, 0xfffffff5, true},
		{2, 0xfffffff6, false},
		{2, 1<<32 + 1, false},
		{1, 1, false},
	} {
		if _, _, err := v.contiguous(tc.cluster, tc.count*v.clusterSize); (err == nil) != tc.ok {
			t.Errorf("%d clusters from %#x: %v", tc.count, tc.cluster, err)
		}
	}
}

func TestExFATUnwrittenTail(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "exfat")
	for _, p := range []string{"fragmented.txt", "large.txt"} {
		want, err := fs.ReadFile(openVolume(t, img), p)
		if err != nil {
			t.Fatal(err)
		}
		for _, written := range []int{0, 1, 512, 70001} {
			v := editSet(t, img, p, func(set []byte) { le.PutUint64(set[slotSize+8:], uint64(written)) })
			want := append(bytes.Clone(want[:written]), make([]byte, len(want)-written)...)
			if got, err := fs.ReadFile(v, p); err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s with %d bytes written: wrong contents, %v", p, written, err)
			}
			f, err := v.Open(p)
			if err != nil {
				t.Fatal(err)
			}
			buf := bytes.Repeat([]byte{1}, 10)
			if n, err := f.(*openFile).ReadAt(buf, 69995); n != 10 || err != nil || !bytes.Equal(buf, want[69995:70005]) {
				t.Errorf("%s with %d bytes written: ReadAt = %d, %v, %q", p, written, n, err, buf)
			}
		}
	}
}

func TestExFATInvalidSets(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "exfat")
	const contiguous, chained = "large.txt", "fragmented.txt"
	v := openVolume(t, img)
	for p, want := range map[string]bool{contiguous: true, chained: false} {
		if e, err := v.lookup(p); err != nil || e.contiguous != want {
			t.Fatalf("%s: contiguous = %v, %v", p, e.contiguous, err)
		}
	}
	for _, tc := range []struct {
		what, path string
		edit       func(stream []byte)
	}{
		{"cluster 0", contiguous, func(s []byte) { le.PutUint32(s[20:], 0) }},
		{"cluster past the end", contiguous, func(s []byte) { le.PutUint32(s[20:], uint32(v.clusters)+1) }},
		{"huge size", contiguous, func(s []byte) { le.PutUint64(s[24:], 1<<62) }},
		{"negative size", contiguous, func(s []byte) { le.PutUint64(s[24:], 1<<63) }},
		{"more written than its size", contiguous, func(s []byte) { le.PutUint64(s[8:], 1<<20) }},
		{"no clusters", contiguous, func(s []byte) { s[1] = 0 }},
		{"a size beyond its chain", chained, func(s []byte) { le.PutUint64(s[24:], 200000) }},
	} {
		v := editSet(t, img, tc.path, func(set []byte) { tc.edit(set[slotSize:]) })
		if _, err := fs.ReadFile(v, tc.path); err == nil {
			t.Errorf("read of a file with %s succeeded", tc.what)
		}
	}
	for _, name := range []string{"a/b", "..", "."} {
		v := editSet(t, img, "SHORT.TXT", func(set []byte) {
			set[slotSize+3] = byte(len(name))
			for i, c := range name {
				le.PutUint16(set[2*slotSize+2+2*i:], uint16(c))
			}
		})
		if _, err := v.ReadDir("."); err == nil {
			t.Errorf("no error for the name %q", name)
		}
	}
	// A directory that leads back up must not make a walk endless.
	up := editSet(t, img, "deep/d/d", func(set []byte) {
		e, err := v.lookup("deep")
		if err != nil {
			t.Fatal(err)
		}
		le.PutUint32(set[slotSize+20:], e.cluster)
	})
	if _, err := up.Open("deep/d/d"); err == nil {
		t.Error("a directory that contains itself was opened")
	}
}

// TestExFATExtraParts adds an entry to the entry set of a file.
func TestExFATExtraParts(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "exfat")
	v := openVolume(t, img)
	var set []byte
	for _, at := range setSlots(t, v, img, "large.txt") {
		set = append(set, img[at:at+slotSize]...)
	}
	set = append(set, make([]byte, slotSize)...)
	set[1]++
	for typ, ok := range map[byte]bool{0xc2: false, typeStream: false, typeName: false, 0xe0: true, 0xe1: true} {
		set[len(set)-slotSize] = typ
		le.PutUint16(set[2:], setSum(set))
		entries, err := v.parseSets(set)
		if (err == nil) != ok || (len(entries) == 1) != ok {
			t.Errorf("type %#x: %d entries, %v", typ, len(entries), err)
		}
		if err != nil && !strings.Contains(err.Error(), "large.txt") {
			t.Errorf("type %#x: error does not name the file: %v", typ, err)
		}
	}
}

func TestExFATUnknownEntries(t *testing.T) {
	t.Parallel()
	v := &FS{exFAT: true, clusterSize: 512, clusters: 100}
	slots := func(types ...byte) []byte {
		var b []byte
		for _, typ := range types {
			b = append(b, append([]byte{typ}, make([]byte, slotSize-1)...)...)
		}
		return b
	}
	guid := slots(0xa0, typeStream, typeStream)
	guid[1] = 2
	le.PutUint16(guid[2:], setSum(guid))
	damaged := bytes.Clone(guid)
	damaged[slotSize+5]++
	for _, tc := range []struct {
		what    string
		b       []byte
		wantErr bool
	}{
		{"unused entries", slots(0x05, 0x40, 0x41, typeBitmap, typeUpcase, typeLabel), false},
		{"an unknown entry that can be ignored", guid, false},
		{"a damaged entry that could be ignored", damaged, true},
		{"an unknown entry", slots(0x86), true},
		{"a part without its start", slots(typeName), true},
		{"entries after the end", slots(0, typeName), false},
	} {
		if entries, err := v.parseSets(tc.b); (err != nil) != tc.wantErr || len(entries) != 0 {
			t.Errorf("%s: %d entries, %v", tc.what, len(entries), err)
		}
	}
}

func TestExFATModTime(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		hundredths, zone byte
		want             string
		wantNoZone       bool
	}{
		{0, 0, "2024-01-02 03:04:06", true},
		{199, 0x80, "2024-01-02 03:04:07.99", false},
		{0, 0x80 | 4, "2024-01-02 02:04:06", false},           // UTC+1
		{0, 0x80 | (0x80 - 28), "2024-01-02 10:04:06", false}, // UTC-7
		{0, 0x80 | 22, "2024-01-01 21:34:06", false},          // UTC+5:30
	} {
		e := dirEntry{date: 44<<9 | 1<<5 | 2, clock: 3<<11 | 4<<5 | 3, hundredths: c.hundredths, zone: c.zone}
		if got := e.ModTime().Format("2006-01-02 15:04:05.99"); got != c.want {
			t.Errorf("hundredths %d, zone %#x: %s, want %s", c.hundredths, c.zone, got, c.want)
		}
		if got := e.ModTimeNoZone(); got != c.wantNoZone {
			t.Errorf("hundredths %d, zone %#x: ModTimeNoZone = %v, want %v", c.hundredths, c.zone, got, c.wantNoZone)
		}
	}
	if (dirEntry{zone: 0}).ModTimeNoZone() {
		t.Error("zero date reported ModTimeNoZone = true")
	}
}

// TestExFATSecondFAT checks that the flags choose the FAT.
func TestExFATSecondFAT(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "exfat")
	want, err := fs.ReadFile(openVolume(t, img), "fragmented.txt")
	if err != nil {
		t.Fatal(err)
	}
	// Add a second FAT with the contents of the first, and clear the first.
	v := openVolume(t, img)
	b := slices.Concat(img[:v.table], make([]byte, v.tableSize), img[v.table:v.table+v.tableSize], img[v.data:])
	b[110] = 2
	le.PutUint32(b[88:], uint32((v.table+2*v.tableSize)/512))
	for flags, second := range []bool{false, true} {
		b[106] = byte(flags) // not in the checksum
		le.PutUint32(b[11*512:], bootSum(b[:11*512]))
		v, err := Open(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := fs.ReadFile(v, "fragmented.txt"); (err == nil && bytes.Equal(got, want)) != second {
			t.Errorf("flags %d: %d bytes, %v", flags, len(got), err)
		}
	}
}

func FuzzExFAT(f *testing.F) {
	img, _ := loadVolume(f, "exfat")
	v := openVolume(f, img)
	root := v.data + int64(v.rootCluster-firstCluster)*v.clusterSize
	f.Add(uint32(v.table+4*int64(v.rootCluster)), []byte{2, 0})
	f.Add(uint32(root+1), []byte{3, 0})
	f.Fuzz(func(t *testing.T, off uint32, patch []byte) {
		if len(patch) > 64 {
			return
		}
		b := bytes.Clone(img)
		copy(b[int(off)%len(b):], patch)
		le.PutUint32(b[11*512:], bootSum(b[:11*512]))
		readAll(b)
	})
}
