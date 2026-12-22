package tib

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestAtomicFileAndExtractor(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "sub", "out.img")

	// Abort cleans up the temporary file.
	af, err := createAtomicFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	tmpPath := filepath.Join(filepath.Dir(outPath), af.tmp)
	af.file.Write([]byte("partial"))
	if err := af.close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(tmpPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary file not removed: %v", err)
	}

	// Commit writes atomically with 0600 and refuses overwrite.
	af, err = createAtomicFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	af.file.Write([]byte("final"))
	if err := af.commit(); err != nil {
		t.Fatal(err)
	}
	af.close()
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("file perm = %o, want 0600", perm)
		}
	}
	af2, err := createAtomicFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	defer af2.close()
	if err := af2.commit(); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected ErrExist on overwrite, got %v", err)
	}

	// Extractor with os.Root: Windows drive normalization, traversal rejection, timestamps, skip existing.
	dest := filepath.Join(dir, "extracted")
	var skipped []string
	x, err := newExtractor(ExtractOptions{
		Dest: dest,
		OnSkip: func(path, reason string) {
			skipped = append(skipped, path+": "+reason)
		},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer x.close()

	for _, bad := range [][]string{{}, {".."}, {"a", "..", "b"}, {"a/b"}, {"a\x00b"}} {
		if _, err := safeRelPath(bad, true); err == nil {
			t.Errorf("safeRelPath(%q) should have failed", bad)
		}
	}

	comps := []string{"C:", "Docs", "hello.txt"}
	rf, err := x.createFile(comps)
	if err != nil {
		t.Fatal(err)
	}
	rf.file.Write([]byte("world"))
	mtime := time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)
	if err := x.commit(rf, displayPath(comps), mtime); err != nil {
		t.Fatal(err)
	}
	rf.close()

	gotPath := filepath.Join(dest, "C", "Docs", "hello.txt")
	got, err := os.ReadFile(gotPath)
	if err != nil || string(got) != "world" {
		t.Fatalf("extracted content = %q, err = %v", got, err)
	}
	st, _ := os.Stat(gotPath)
	if !st.ModTime().UTC().Equal(mtime) {
		t.Fatalf("mtime = %v, want %v", st.ModTime().UTC(), mtime)
	}

	// Second commit of the same path skips gracefully.
	rf2, err := x.createFile(comps)
	if err != nil {
		t.Fatal(err)
	}
	defer rf2.close()
	if err := x.commit(rf2, displayPath(comps), time.Time{}); err != nil {
		t.Fatal(err)
	}
	sum := x.summary()
	if sum != (ExtractSummary{Extracted: 1, Skipped: 1}) || len(skipped) != 1 {
		t.Fatalf("unexpected summary: %+v (%v)", sum, skipped)
	}
}

func TestExtractModTimeOutOfRange(t *testing.T) {
	dest := t.TempDir()
	var warnings []string
	x, err := newExtractor(ExtractOptions{
		Dest: dest,
		Warn: func(msg string) { warnings = append(warnings, msg) },
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer x.root.Close()

	for i, year := range []int{1601, 3427} {
		comps := []string{"C:", fmt.Sprintf("%d.txt", year)}
		mtime := time.Date(year, 1, 4, 0, 0, 0, 0, time.UTC)
		before := time.Now().Add(-time.Minute)
		af, err := x.createFile(comps)
		if err != nil {
			t.Fatal(err)
		}
		err = x.commit(af, displayPath(comps), mtime)
		af.close()
		if err != nil {
			t.Fatal(err)
		}
		if len(warnings) != i+1 || !strings.Contains(warnings[i], fmt.Sprintf("%d-01-04", year)) {
			t.Fatalf("year %d: warnings = %q", year, warnings)
		}
		path := filepath.Join(dest, "C", comps[1])
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := st.ModTime(); got.Before(before) || got.After(time.Now().Add(time.Minute)) {
			t.Errorf("year %d: file mtime = %v, want extraction time", year, got)
		}
		if err := x.setModTime([]string{"C:"}, mtime); err == nil {
			t.Errorf("year %d: directory time accepted", year)
		}
	}
}

func TestRestoreBackupGPT(t *testing.T) {
	const sectorSize = 512
	const totalSectors = 100
	const diskSize = totalSectors * sectorSize

	f, err := os.CreateTemp(t.TempDir(), "gpt-*.img")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(diskSize); err != nil {
		t.Fatal(err)
	}

	// Build a valid primary GPT at LBA 1 and partition array at LBA 2..33 (128 * 128B = 32 sectors).
	entries := make([]byte, 128*128)
	copy(entries[0:16], []byte("PARTITION-ENTRY1"))
	tableCRC := crc32.ChecksumIEEE(entries)

	hdr := make([]byte, sectorSize)
	copy(hdr[0:8], "EFI PART")
	binary.LittleEndian.PutUint32(hdr[8:12], 0x00010000)
	binary.LittleEndian.PutUint32(hdr[12:16], 92)
	binary.LittleEndian.PutUint64(hdr[24:32], 1)               // current LBA
	binary.LittleEndian.PutUint64(hdr[32:40], totalSectors-1)  // backup LBA
	binary.LittleEndian.PutUint64(hdr[40:48], 34)              // first usable
	binary.LittleEndian.PutUint64(hdr[48:56], totalSectors-34) // last usable
	binary.LittleEndian.PutUint64(hdr[72:80], 2)               // table LBA
	binary.LittleEndian.PutUint32(hdr[80:84], 128)             // count
	binary.LittleEndian.PutUint32(hdr[84:88], 128)             // stride
	binary.LittleEndian.PutUint32(hdr[88:92], tableCRC)
	binary.LittleEndian.PutUint32(hdr[16:20], crc32.ChecksumIEEE(hdr[:92]))

	f.WriteAt(hdr, sectorSize)
	f.WriteAt(entries, 2*sectorSize)

	var warnings []string
	if err := restoreBackupGPT(f, sectorSize, diskSize, func(m string) { warnings = append(warnings, m) }); err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}

	// Check reconstructed secondary header at last LBA.
	var secHdr [92]byte
	if err := readFullAt(f, secHdr[:], (totalSectors-1)*sectorSize); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(secHdr[:], []byte("EFI PART")) {
		t.Fatalf("secondary GPT signature missing")
	}
	if got := binary.LittleEndian.Uint64(secHdr[24:32]); got != totalSectors-1 {
		t.Fatalf("secondary current LBA = %d, want %d", got, totalSectors-1)
	}
	if got := binary.LittleEndian.Uint64(secHdr[32:40]); got != 1 {
		t.Fatalf("secondary backup LBA = %d, want 1", got)
	}
	wantBackupTable := uint64(totalSectors - 1 - 32)
	if got := binary.LittleEndian.Uint64(secHdr[72:80]); got != wantBackupTable {
		t.Fatalf("secondary table LBA = %d, want %d", got, wantBackupTable)
	}
	storedCRC := binary.LittleEndian.Uint32(secHdr[16:20])
	chk := secHdr
	clear(chk[16:20])
	if crc32.ChecksumIEEE(chk[:]) != storedCRC {
		t.Fatalf("secondary GPT header CRC invalid")
	}
	secEntries := make([]byte, len(entries))
	if err := readFullAt(f, secEntries, int64(wantBackupTable)*sectorSize); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(secEntries, entries) {
		t.Fatalf("secondary GPT entries mismatch")
	}
}

func TestRealDiskImageFixtures(t *testing.T) {
	t.Parallel()
	fix := fixturesDir(t)

	cases := []struct {
		name      string
		file      string
		pw        string
		slice     int
		partition int
		wantSize  int64
		wantGPT   bool
	}{
		{"4468-whole-disk", "whole-disk.tib", "", 0, 0, 16 << 20, false},
		{"4468-split", "whole-disk-split-64kb-volume1.tib", "", 0, 0, 16 << 20, false},
		{"4468-incremental-s1", "whole-disk-incremental.tib", "", 1, 0, 16 << 20, false},
		{"4468-incremental-s2", "whole-disk-incremental.tib", "", 2, 0, 16 << 20, false},
		{"4468-aes256", "whole-disk-aes256-password-tibpass.tib", "tibpass", 0, 0, 16 << 20, false},
		{"win-gpt-disk", "windows-gpt-disk.tib", "", 0, 0, 12 << 20, true},
		{"win-gpt-p1", "windows-gpt-disk.tib", "", 0, 1, 6 << 20, false},
		{"win-gpt-p2", "windows-gpt-disk.tib", "", 0, 2, 4 << 20, false},
		{"win-gpt-diff-s2", "windows-gpt-disk-differential.tib", "", 2, 0, 12 << 20, true},
		{"win-gpt-split", "windows-gpt-disk-split-64kb-volume1.tib", "", 0, 0, 12 << 20, true},
		{"win-whole-disk", "windows-whole-disk.tib", "", 0, 0, 16 << 20, false},
		{"win-whole-disk-inc-s1", "windows-whole-disk-incremental.tib", "", 1, 0, 16 << 20, false},
		{"win-whole-disk-inc-s2", "windows-whole-disk-incremental.tib", "", 2, 0, 16 << 20, false},
		{"win-whole-disk-aes256", "windows-whole-disk-aes256-password-tibpass.tib", "tibpass", 0, 0, 16 << 20, false},
		{"win-wide-map", "windows-whole-disk-wide-map.tib", "", 0, 0, 16 << 20, false},
		{"win-sector-by-sector", "windows-whole-disk-sector-by-sector.tib", "", 0, 0, 16 << 20, false},
		{"win-nonstop-disk-image", filepath.Join("windows-nonstop-disk", "image.data"), "", 0, 0, 16 << 20, false},
		{"fat16-uncompressed", "fat16-partition-no-compression.tib", "", 0, 0, 10240 * 512, false},
		{"fat16-max-compression", "fat16-partition-maximum-compression.tib", "", 0, 0, 10240 * 512, false},
		{"fat16-pw-only", "fat16-partition-password-tibpass.tib", "", 0, 0, 10240 * 512, false},
		{"ntfs-partition", "ntfs-partition.tib", "", 0, 0, 18432 * 512, false},
		{"win-ntfs-partition-disk", "windows-ntfs-partition.tib", "", 0, 0, 16 << 20, false},
		{"win-ntfs-partition-p1", "windows-ntfs-partition.tib", "", 0, 1, 18432 * 512, false},
		{"8f5c-partition", "fat16-partition-se.tib", "", 0, 0, 10240 * 512, false},
		{"8f5c-split-first", "disk-se-split-64kb1.tib", "", 0, 0, 4 << 20, false},
		{"8f5c-split-last", "disk-se-split-64kb.tib", "", 0, 0, 4 << 20, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			volPath := filepath.Join(fix, tc.file)
			var pwFn PasswordFunc
			if tc.pw != "" {
				pwFn = StaticPassword(tc.pw)
			}

			arch, err := Open(volPath)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer arch.Close()
			da := arch.(DiskArchive)

			// Rebuild sequentially and in parallel; verify byte-for-byte identical output.
			seqOut := filepath.Join(t.TempDir(), "seq.img")
			parOut := filepath.Join(t.TempDir(), "par.img")

			s1, err := da.Rebuild(context.Background(), RebuildOptions{
				Output:    seqOut,
				Slice:     tc.slice,
				Partition: tc.partition,
				Jobs:      1,
				Password:  pwFn,
			})
			if err != nil {
				t.Fatalf("sequential rebuild failed: %v", err)
			}
			if s1.Size != tc.wantSize {
				t.Fatalf("size = %d, want %d", s1.Size, tc.wantSize)
			}

			s2, err := da.Rebuild(context.Background(), RebuildOptions{
				Output:    parOut,
				Slice:     tc.slice,
				Partition: tc.partition,
				Jobs:      4,
				Password:  pwFn,
			})
			if err != nil {
				t.Fatalf("parallel rebuild failed: %v", err)
			}
			b1, _ := os.ReadFile(seqOut)
			b2, _ := os.ReadFile(parOut)
			if s2.Size != s1.Size || !bytes.Equal(b1, b2) {
				t.Fatalf("parallel output differs from sequential output")
			}

			if tc.wantGPT {
				// Primary GPT at LBA 1 and reconstructed secondary GPT at last LBA.
				if !bytes.HasPrefix(b1[512:520], []byte("EFI PART")) {
					t.Fatalf("missing primary GPT signature")
				}
				if !bytes.HasPrefix(b1[len(b1)-512:len(b1)-504], []byte("EFI PART")) {
					t.Fatalf("missing reconstructed secondary GPT signature")
				}
			}

			// Verify OpenDisk matches the rebuilt image byte-for-byte across
			// unaligned stride reads and deterministic random reads.
			disk, err := da.OpenDisk(DiskOptions{
				Slice:     tc.slice,
				Partition: tc.partition,
				Password:  pwFn,
			})
			if err != nil {
				t.Fatalf("OpenDisk: %v", err)
			}
			if disk.Size() != s1.Size {
				t.Fatalf("disk.Size() = %d, want %d", disk.Size(), s1.Size)
			}
			const stride = 65537
			got := make([]byte, len(b1))
			for off := 0; off < len(got); off += stride {
				end := min(off+stride, len(got))
				n, err := disk.ReadAt(got[off:end], int64(off))
				if err != nil || n != end-off {
					t.Fatalf("ReadAt(%d, %d) = %d, %v", off, end-off, n, err)
				}
			}
			if !bytes.Equal(got, b1) {
				for i := range b1 {
					if got[i] != b1[i] {
						t.Fatalf("first mismatch at byte 0x%x: got 0x%02x, want 0x%02x", i, got[i], b1[i])
					}
				}
			}
			rng := rand.New(rand.NewPCG(1, 2))
			for range 40 {
				off := rng.Int64N(disk.Size())
				length := int(rng.Int64N(min(disk.Size()-off, 512<<10)) + 1)
				buf := make([]byte, length)
				n, err := disk.ReadAt(buf, off)
				if err != nil || n != length {
					t.Fatalf("random ReadAt(0x%x, %d) = %d, %v", off, length, n, err)
				}
				if !bytes.Equal(buf, b1[off:off+int64(length)]) {
					t.Fatalf("random ReadAt(0x%x, %d) data mismatch", off, length)
				}
			}

			if tc.partition == 0 {
				rep, err := arch.Verify(context.Background(), VerifyOptions{
					Slice:    tc.slice,
					Jobs:     4,
					Password: pwFn,
				})
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				if rep.Chunks == 0 {
					t.Fatal("verified 0 chunks")
				}
			}
		})
	}

	encArch, err := Open(filepath.Join(fix, "whole-disk-aes256-password-tibpass.tib"))
	if err != nil {
		t.Fatal(err)
	}
	defer encArch.Close()
	encDisk := encArch.(DiskArchive)

	// Wrong password must return ErrWrongPassword.
	_, err = encDisk.Rebuild(context.Background(), RebuildOptions{
		Output:   filepath.Join(t.TempDir(), "bad.img"),
		Password: StaticPassword("wrong"),
	})
	if !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong password err = %v, want ErrWrongPassword", err)
	}

	// Missing password must report encryption method.
	_, err = encDisk.Rebuild(context.Background(), RebuildOptions{
		Output: filepath.Join(t.TempDir(), "nopw.img"),
	})
	if err == nil || !strings.Contains(err.Error(), "encrypted (aes256)") {
		t.Fatalf("missing password err = %v", err)
	}
}

// The 0x8F5C36C6 fixtures report their magic, and in the split archive the
// unnumbered volume is the last one. TestRebuildMatchesSource checks their
// contents.
func Test8F5CFixtures(t *testing.T) {
	t.Parallel()
	fix := fixturesDir(t)
	split := []string{"disk-se-split-64kb1.tib", "disk-se-split-64kb.tib"}
	cases := []struct {
		name, file string
		volumes    []string
	}{
		{"partition", "fat16-partition-se.tib", []string{"fat16-partition-se.tib"}},
		{"split-first", "disk-se-split-64kb1.tib", split},
		{"split-last", "disk-se-split-64kb.tib", split},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			arch, err := Open(filepath.Join(fix, tc.file))
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer arch.Close()
			info, err := arch.Info(InfoOptions{})
			if err != nil {
				t.Fatalf("Info: %v", err)
			}
			if info.Magic != magic8F5C {
				t.Fatalf("magic = %#x, want %#x", info.Magic, magic8F5C)
			}
			if len(info.Slices) != 1 {
				t.Fatalf("slices = %d, want 1", len(info.Slices))
			}
			var vols []string
			for _, v := range info.Slices[0].Volumes {
				vols = append(vols, filepath.Base(v))
			}
			if fmt.Sprint(vols) != fmt.Sprint(tc.volumes) {
				t.Fatalf("volumes = %v, want %v", vols, tc.volumes)
			}
		})
	}
}

// Rebuild once per expensive KDF. The hashes cover the rebuilt images,
// including zero-filled sectors omitted from the backups.
func TestDiskKDFs(t *testing.T) {
	t.Parallel()
	fix := fixturesDir(t)
	for _, tc := range []struct {
		name, file string
		slice      int
		wantSHA256 string
	}{
		{"aes256-pbkdf2-inc", "windows-gpt-disk-aes256-pbkdf2-password-tibpass-incremental.tib", 2, "539231da4cbb081acbe217e5fab5738e9392aec5f487e569883d1a01313edefd"},
		{"gost-pbkdf2", "windows-gpt-disk-gost-pbkdf2-password-tibpass.tib", 0, "c4de76aaeabbc1e1a3e2eee3c189564a057504941f72b88aed5ced6cc1742f38"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "gost-pbkdf2" && testing.Short() {
				t.Skip("skipping 2^18 PBKDF2-GOST94 fixture in -short mode")
			}
			t.Parallel()
			arch, err := Open(filepath.Join(fix, tc.file))
			if err != nil {
				t.Fatal(err)
			}
			defer arch.Close()

			out := filepath.Join(t.TempDir(), "disk.img")
			sum, err := arch.(DiskArchive).Rebuild(t.Context(), RebuildOptions{
				Output: out, Slice: tc.slice, Password: StaticPassword("tibpass"),
			})
			if err != nil {
				t.Fatal(err)
			}
			if sum.Size != 12<<20 {
				t.Fatalf("size = %d, want %d", sum.Size, 12<<20)
			}

			data, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != tc.wantSHA256 {
				t.Fatalf("rebuilt image SHA-256 = %s, want %s", got, tc.wantSHA256)
			}
		})
	}
}
