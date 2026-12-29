package ext

import (
	"bytes"
	"compress/bzip2"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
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
	Files   map[string]manifestFile
	Links   map[string]string
	Special map[string]string
	Dirs    []string
	Modes   map[string]uint32
	Times   map[string]int64
	Xattrs  map[string][]string
}

type manifestFile struct {
	size int64
	sum  string
}

func (f *manifestFile) UnmarshalJSON(b []byte) error {
	return json.Unmarshal(b, &[]any{&f.size, &f.sum})
}

var images sync.Map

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
	img := readBzip2(t, filepath.Join("testdata", name+".img.bz2"))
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

func fsModeToPOSIXPerm(m fs.FileMode) uint32 {
	p := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		p |= modeSetuid
	}
	if m&fs.ModeSetgid != 0 {
		p |= modeSetgid
	}
	if m&fs.ModeSticky != 0 {
		p |= modeSticky
	}
	return p
}

func TestVolumesMatchManifests(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"ext2", "ext3", "ext4", "ext4-meta-bg"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			img, want := loadVolume(t, name)
			v := openVolume(t, img)

			var gotDirs []string
			err := fs.WalkDir(v, ".", func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					t.Errorf("%s: %v", path, err)
					return nil
				}
				if path == "." {
					return nil
				}
				info, err := d.Info()
				if err != nil {
					t.Errorf("%s: Info: %v", path, err)
					return nil
				}
				if info.Mode().Type() != d.Type() {
					t.Errorf("%s: DirEntry.Type() = %v, Info.Mode().Type() = %v", path, d.Type(), info.Mode().Type())
				}
				switch {
				case d.IsDir():
					gotDirs = append(gotDirs, path)
					f, err := v.Open(path)
					if err != nil {
						t.Errorf("%s: Open dir: %v", path, err)
						return nil
					}
					defer f.Close()
					checkXattrs(t, path, f, want.Xattrs[path])
					delete(want.Xattrs, path)
					return nil

				case d.Type() == fs.ModeSymlink:
					target, err := v.ReadLink(path)
					wantTarget, ok := want.Links[path]
					if err != nil || !ok || target != wantTarget {
						t.Errorf("ReadLink(%q) = %q, %v; want %q", path, target, err, wantTarget)
					}
					delete(want.Links, path)
					// Symlinks cannot be opened, so inspect their xattrs directly.
					if wantXA, ok := want.Xattrs[path]; ok {
						checkSymlinkXattrs(t, v, path, wantXA)
						delete(want.Xattrs, path)
					}
					return nil

				case d.Type() != 0:
					var gotKind string
					switch {
					case d.Type()&fs.ModeNamedPipe != 0:
						gotKind = "fifo"
					case d.Type()&fs.ModeCharDevice != 0:
						gotKind = "chr"
					case d.Type()&fs.ModeDevice != 0:
						gotKind = "blk"
					case d.Type()&fs.ModeSocket != 0:
						gotKind = "sock"
					}
					if wantKind, ok := want.Special[path]; !ok || gotKind != wantKind {
						t.Errorf("%s: special kind = %q (type %v), want %q", path, gotKind, d.Type(), wantKind)
					}
					delete(want.Special, path)
					return nil
				}

				wf, ok := want.Files[path]
				if !ok {
					t.Errorf("unexpected file %q", path)
					return nil
				}
				delete(want.Files, path)

				if info.Size() != wf.size {
					t.Errorf("%s: size = %d, want %d", path, info.Size(), wf.size)
				}
				if wantPerm, ok := want.Modes[path]; ok {
					if gotPerm := fsModeToPOSIXPerm(info.Mode()); gotPerm != wantPerm {
						t.Errorf("%s: mode = %#o, want %#o", path, gotPerm, wantPerm)
					}
				}
				if wantNS, ok := want.Times[path]; ok {
					if gotNS := info.ModTime().UnixNano(); gotNS != wantNS {
						t.Errorf("%s: mtime = %d (%v), want %d", path, gotNS, info.ModTime(), wantNS)
					}
				}

				f, err := v.Open(path)
				if err != nil {
					t.Errorf("%s: Open: %v", path, err)
					return nil
				}
				defer f.Close()
				checkXattrs(t, path, f, want.Xattrs[path])
				delete(want.Xattrs, path)

				b, err := io.ReadAll(f)
				if err != nil {
					t.Errorf("%s: ReadAll: %v", path, err)
					return nil
				}
				if int64(len(b)) != wf.size {
					t.Errorf("%s: read %d bytes, want %d", path, len(b), wf.size)
				}
				sum := sha256.Sum256(b)
				if got := hex.EncodeToString(sum[:]); got != wf.sum {
					t.Errorf("%s: sha256 = %s, want %s", path, got, wf.sum)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			slices.Sort(gotDirs)
			slices.Sort(want.Dirs)
			if !slices.Equal(gotDirs, want.Dirs) {
				t.Errorf("dirs = %q, want %q", gotDirs, want.Dirs)
			}
			if len(want.Files) > 0 {
				t.Errorf("missing files: %v", want.Files)
			}
			if len(want.Links) > 0 {
				t.Errorf("missing links: %v", want.Links)
			}
			if len(want.Special) > 0 {
				t.Errorf("missing special files: %v", want.Special)
			}
			if len(want.Xattrs) > 0 {
				t.Errorf("unchecked xattrs: %v", want.Xattrs)
			}
		})
	}
}

func checkXattrs(t *testing.T, path string, f fs.File, want []string) {
	t.Helper()
	xa, ok := f.(interface{ Xattrs() ([]string, error) })
	if !ok {
		t.Fatalf("%s: file does not implement Xattrs", path)
	}
	got, err := xa.Xattrs()
	assertXattrs(t, path, got, err, want)
}

func checkSymlinkXattrs(t *testing.T, v *FS, path string, want []string) {
	t.Helper()
	e, err := v.lookup(path)
	if err != nil {
		t.Errorf("%s: lookup: %v", path, err)
		return
	}
	in, err := v.readEntry(e)
	if err != nil {
		t.Errorf("%s: readEntry: %v", path, err)
		return
	}
	got, err := v.xattrNames(in)
	assertXattrs(t, path, got, err, want)
}

func assertXattrs(t *testing.T, path string, got []string, err error, want []string) {
	t.Helper()
	if err != nil {
		t.Errorf("%s: xattrs: %v", path, err)
		return
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("%s: xattrs = %q, want %q", path, got, want)
	}
}

func checkTestReader(t *testing.T, v *FS, path string) {
	t.Helper()
	want, err := fs.ReadFile(v, path)
	if err != nil {
		t.Fatalf("ReadFile(%q): %v", path, err)
	}
	f, err := v.Open(path)
	if err != nil {
		t.Fatalf("Open(%q): %v", path, err)
	}
	defer f.Close()
	if err := iotest.TestReader(f, want); err != nil {
		t.Errorf("TestReader(%q): %v", path, err)
	}
}

func TestVolumeFeatureCoverage(t *testing.T) {
	t.Parallel()
	// Verify the ext4 fixture exercises inline data, depth>=1 extent tree, and unwritten extents.
	img, _ := loadVolume(t, "ext4")
	v := openVolume(t, img)

	for _, p := range []string{"inline", "inline/tiny.txt", "inline/medium.txt"} {
		e, err := v.lookup(p)
		if err != nil {
			t.Fatalf("lookup(%q): %v", p, err)
		}
		in, err := v.readInode(e.ino)
		if err != nil {
			t.Fatalf("readInode(%q): %v", p, err)
		}
		if !in.hasInlineData() {
			t.Errorf("%s does not have inline data flag", p)
		}
	}
	for _, p := range []string{"frag-extents.bin", "unwritten.bin", "sparse.bin", "inline/medium.txt"} {
		checkTestReader(t, v, p)
	}

	// Verify ext2 fixture exercises !INCOMPAT_FILETYPE and double-indirect blocks.
	img2, _ := loadVolume(t, "ext2")
	v2 := openVolume(t, img2)
	if v2.incompat&incompatFiletype != 0 {
		t.Error("ext2 fixture unexpectedly has INCOMPAT_FILETYPE")
	}
	checkTestReader(t, v2, "double-indirect.bin")

	// Verify ext4-meta-bg exercises meta_bg and bigalloc.
	imgM, _ := loadVolume(t, "ext4-meta-bg")
	vM := openVolume(t, imgM)
	if vM.incompat&incompatMetaBG == 0 || vM.roCompat&roCompatBigalloc == 0 {
		t.Errorf("ext4-meta-bg features: incompat=0x%x roCompat=0x%x", vM.incompat, vM.roCompat)
	}
	if vM.blockSize != 1024 || vM.clusterSize != 4096 || vM.firstDataBlock != 0 {
		t.Errorf("ext4-meta-bg geometry: block=%d cluster=%d first=%d", vM.blockSize, vM.clusterSize, vM.firstDataBlock)
	}
}

func TestFSTest(t *testing.T) {
	t.Parallel()
	// source-ext-groups-disk.img.bz2 has three ext partitions (ext4 1 KiB,
	// ext4 4 KiB 64bit+metadata_csum, ext2) with only regular files and dirs.
	disk := readBzip2(t, filepath.Join("..", "..", "testdata", "fixtures", "source-ext-groups-disk.img.bz2"))
	for _, tc := range []struct {
		name           string
		start, sectors int
	}{
		{"ext4-1k", 2048, 81920},
		{"ext4-4k", 83968, 81920},
		{"ext2", 165888, 81920},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			v := openVolume(t, disk[tc.start*512:(tc.start+tc.sectors)*512])
			if err := fstest.TestFS(v, "f1.txt", "f250.txt"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestOpenErrors(t *testing.T) {
	t.Parallel()
	img, _ := loadVolume(t, "ext4")
	v := openVolume(t, img)

	for _, tc := range []struct {
		path string
		want error
	}{
		{"missing", fs.ErrNotExist},
		{"hello.txt/child", fs.ErrNotExist},
		{"links/fast/child", fs.ErrNotExist},
		{"/hello.txt", fs.ErrInvalid},
		{"../hello.txt", fs.ErrInvalid},
	} {
		if _, err := v.Open(tc.path); !errors.Is(err, tc.want) {
			t.Errorf("Open(%q) = %v, want %v", tc.path, err, tc.want)
		}
	}
	for _, p := range []string{"links/fast", "special/pipe", "special/null", "special/blk", "special/sock"} {
		if _, err := v.Open(p); err == nil {
			t.Errorf("Open(%q) unexpectedly succeeded", p)
		}
	}
	if _, err := v.ReadDir("hello.txt"); err == nil {
		t.Error("ReadDir of a regular file succeeded")
	}
	if _, err := v.ReadLink("hello.txt"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("ReadLink of regular file = %v, want fs.ErrInvalid", err)
	}
	if _, err := v.Lstat("links/fast"); err != nil {
		t.Errorf("Lstat(links/fast) = %v", err)
	}
	// Non-ext and short buffers return ErrNotExt.
	if _, err := Open(bytes.NewReader(make([]byte, 512))); !errors.Is(err, ErrNotExt) {
		t.Errorf("Open(512B) = %v, want ErrNotExt", err)
	}
	if _, err := Open(bytes.NewReader(make([]byte, 4096))); !errors.Is(err, ErrNotExt) {
		t.Errorf("Open(zeros) = %v, want ErrNotExt", err)
	}
}

func TestFeatureFlagsAndEncryption(t *testing.T) {
	t.Parallel()
	base, _ := loadVolume(t, "ext4")

	// Unsupported incompat flags fail with ErrUnsupported.
	for _, flag := range []uint32{incompatJournalDev, incompatCompression, incompatDirdata, 0x80000000} {
		img := slices.Clone(base)
		incompat := le.Uint32(img[superblockOffset+0x60:]) | flag
		le.PutUint32(img[superblockOffset+0x60:], incompat)
		if _, err := Open(bytes.NewReader(img)); !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("incompat 0x%x: Open = %v, want ErrUnsupported", flag, err)
		}
	}

	// INCOMPAT_RECOVER and INCOMPAT_ENCRYPT are accepted at Open.
	img := slices.Clone(base)
	incompat := le.Uint32(img[superblockOffset+0x60:]) | incompatRecover | incompatEncrypt
	le.PutUint32(img[superblockOffset+0x60:], incompat)
	v := openVolume(t, img)

	// Mark hello.txt, deep (dir), and links/fast (symlink) as encrypted in the inode table.
	markEncrypted := func(path string) {
		e, err := v.lookup(path)
		if err != nil {
			t.Fatalf("lookup(%q): %v", path, err)
		}
		gd, err := v.groupDesc(uint64(e.ino-1) / v.inodesPerGroup)
		if err != nil {
			t.Fatal(err)
		}
		off := int64(gd.inodeTable)*v.blockSize + int64(uint64(e.ino-1)%v.inodesPerGroup)*v.inodeSize
		flags := le.Uint32(img[off+0x20:]) | flagEncrypt
		le.PutUint32(img[off+0x20:], flags)
	}
	markEncrypted("hello.txt")
	markEncrypted("deep")
	markEncrypted("links/fast")

	v = openVolume(t, img)
	if _, err := v.Lstat("hello.txt"); err != nil {
		t.Errorf("Lstat encrypted file = %v", err)
	}
	if _, err := v.Open("hello.txt"); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("Open encrypted file = %v, want ErrUnsupported", err)
	}
	if _, err := v.ReadDir("deep"); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("ReadDir encrypted dir = %v, want ErrUnsupported", err)
	}
	if _, err := v.Open("deep"); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("Open encrypted dir = %v, want ErrUnsupported", err)
	}
	if _, err := v.ReadLink("links/fast"); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("ReadLink encrypted link = %v, want ErrUnsupported", err)
	}
	// Sibling unencrypted file still reads fine.
	if b, err := fs.ReadFile(v, "empty.txt"); err != nil || len(b) != 0 {
		t.Errorf("ReadFile(empty.txt) = %q, %v", b, err)
	}
}

func TestMetaBGDescriptorBlock(t *testing.T) {
	t.Parallel()
	// 4 KiB blocks, 64-byte descriptors -> 64 descriptors per block, 32768 blocks per group.
	v := &FS{
		blockSize:      4096,
		firstDataBlock: 0,
		blocksPerGroup: 32768,
		descSize:       64,
		descPerBlock:   64,
		incompat:       incompatMetaBG | incompat64Bit,
		roCompat:       roCompatSparseSuper,
		firstMetaBG:    2,
	}
	// nr < firstMetaBG: linear after superblock (block 0 -> blocks 1, 2).
	if got := v.descriptorBlock(0); got != 1 {
		t.Errorf("nr=0: got %d, want 1", got)
	}
	if got := v.descriptorBlock(1); got != 2 {
		t.Errorf("nr=1: got %d, want 2", got)
	}
	// nr = 2: bg = 128 (even, no backup super under sparse_super) -> 128 * 32768.
	if got := v.descriptorBlock(2); got != 128*32768 {
		t.Errorf("nr=2: got %d, want %d", got, 128*32768)
	}
	// With sparse_super2, backup superblock only in backupBGs.
	v.compat |= compatSparseSuper2
	v.backupBGs = [2]uint64{128, 256}
	if got := v.descriptorBlock(2); got != 128*32768+1 {
		t.Errorf("sparse_super2 nr=2: got %d, want %d", got, 128*32768+1)
	}
	if got := v.descriptorBlock(3); got != 192*32768 {
		t.Errorf("sparse_super2 nr=3: got %d, want %d", got, 192*32768)
	}
	// 1 KiB block size with bigalloc (firstDataBlock == 0), nr == 0, firstMetaBG == 0 -> block 2.
	v1k := &FS{
		blockSize:      1024,
		firstDataBlock: 0,
		blocksPerGroup: 32768,
		descSize:       64,
		descPerBlock:   16,
		incompat:       incompatMetaBG | incompat64Bit,
		firstMetaBG:    0,
	}
	if got := v1k.descriptorBlock(0); got != 2 {
		t.Errorf("1k bigalloc meta_bg nr=0: got %d, want 2", got)
	}
}

func TestRecLenFromDisk64K(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		dlen uint16
		bs   int
		want int
	}{
		{12, 4096, 12},
		{0xffff, 4096, 0xffff},
		{0xffff, 65536, 65536},
		{0, 65536, 65536},
		{0xfffc, 65536, 0xfffc},
		{12, 65536, 12},
	} {
		if got := recLenFromDisk(tc.dlen, tc.bs); got != tc.want {
			t.Errorf("recLenFromDisk(0x%x, %d) = %d, want %d", tc.dlen, tc.bs, got, tc.want)
		}
	}
}

func TestDirectoryCorruptionAndCycles(t *testing.T) {
	t.Parallel()
	base, _ := loadVolume(t, "ext4")

	// 1. Directory cycle: point "deep" entry inside root back to rootInode (2).
	t.Run("cycle", func(t *testing.T) {
		img := slices.Clone(base)
		v := openVolume(t, img)
		rootIn, err := v.readInode(rootInode)
		if err != nil {
			t.Fatal(err)
		}
		m := &blockMapper{v: v, in: rootIn}
		span, err := m.lookup(0)
		if err != nil {
			t.Fatal(err)
		}
		blkOff := int64(span.phys) * v.blockSize
		idx := bytes.Index(img[blkOff:blkOff+v.blockSize], []byte("deep"))
		if idx < 8 {
			t.Fatal("could not locate 'deep' entry in root block")
		}
		le.PutUint32(img[blkOff+int64(idx)-8:], rootInode)
		v = openVolume(t, img)
		if _, err := v.Open("deep/deep"); err == nil || !strings.Contains(err.Error(), "contains itself") {
			t.Errorf("Open(deep/deep) = %v, want cycle error", err)
		}
	})

	// 2. Partial directory read: corrupt one leaf block of the multi-block htree directory.
	t.Run("partial_dir_read", func(t *testing.T) {
		img := slices.Clone(base)
		v := openVolume(t, img)
		e, err := v.lookup("htree")
		if err != nil {
			t.Fatal(err)
		}
		in, err := v.readInode(e.ino)
		if err != nil {
			t.Fatal(err)
		}
		m := &blockMapper{v: v, in: in}
		// Block 1 is a leaf block in htree. Corrupt its first rec_len to 0 (invalid for 4K block).
		span, err := m.lookup(1)
		if err != nil {
			t.Fatal(err)
		}
		blkOff := int64(span.phys+1-span.start) * v.blockSize
		le.PutUint16(img[blkOff+4:], 0)

		v = openVolume(t, img)
		entries, err := v.ReadDir("htree")
		if err == nil {
			t.Fatal("ReadDir(htree) succeeded despite damaged block")
		}
		if len(entries) == 0 || len(entries) >= 350 {
			t.Errorf("ReadDir(htree) returned %d entries, want partial listing (0 < n < 350)", len(entries))
		}
	})

	// 3. Extent validation: ee_len == 32768 is initialized; ee_len == 32769 is unwritten (len 1); ee_len == 0 is invalid.
	t.Run("extent_lengths", func(t *testing.T) {
		v := &FS{blockSize: 4096, blocksCount: 100000, firstDataBlock: 0}
		m := &blockMapper{v: v, in: inode{ino: 42}}

		makeLeaf := func(eeBlock uint32, eeLen uint16, pblk uint32) []byte {
			node := make([]byte, 60)
			le.PutUint16(node[0:], extentMagic)
			le.PutUint16(node[2:], 1)
			le.PutUint16(node[4:], 4)
			le.PutUint16(node[6:], 0)
			le.PutUint32(node[12:], eeBlock)
			le.PutUint16(node[16:], eeLen)
			le.PutUint32(node[20:], pblk)
			return node
		}
		// ee_len == 32768 -> initialized extent of 32768 blocks!
		span, err := m.findLeafExtent(makeLeaf(0, 32768, 100), 1, true, 0, 10, 1<<32)
		if err != nil || span.phys != 100 || span.count != 32768 {
			t.Errorf("ee_len=32768: span=%+v err=%v", span, err)
		}
		// ee_len == 32769 -> unwritten extent of 1 block (phys == 0)!
		span, err = m.findLeafExtent(makeLeaf(0, 32769, 100), 1, true, 0, 0, 1<<32)
		if err != nil || span.phys != 0 || span.count != 1 {
			t.Errorf("ee_len=32769: span=%+v err=%v", span, err)
		}
		// ee_len == 0 -> error!
		if _, err := m.findLeafExtent(makeLeaf(0, 0, 100), 1, true, 0, 0, 1<<32); err == nil {
			t.Error("ee_len=0 unexpectedly succeeded")
		}
	})

	// 4. Uninitialized inode group rejects inode read.
	t.Run("uninit_group", func(t *testing.T) {
		img := slices.Clone(base)
		// Group 0 descriptor is at block 1 (offset 4096); set EXT4_BG_INODE_UNINIT at +0x12.
		le.PutUint16(img[4096+0x12:], le.Uint16(img[4096+0x12:])|bgInodeUninit)
		v := openVolume(t, img)
		if _, err := v.ReadDir("."); err == nil || !strings.Contains(err.Error(), "uninitialized") {
			t.Errorf("ReadDir(.) with INODE_UNINIT = %v, want uninitialized error", err)
		}
	})
}
