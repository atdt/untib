package tib

import (
	"context"
	"encoding/binary"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var sourceFilesSHA256 = map[string]string{
	"C/BIG/LINES.TXT":                   "85e76e013820a402d2d960ccf518f3c32dbea2af1e3b62481102bb3f4acdf1d0",
	"C/BIG/TEXT.TXT":                    "78dd7b307e2d71394c133684b6262a28c86589833440b6c322a9a37eb3f496bc",
	"C/DEEP/A/B/C/BOTTOM.TXT":           "682598b17a41d8605da9941839f8e843eab34d5744b495071ca4f9c4e07d16d9",
	"C/EMPTY.TXT":                       "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	"C/HELLO.TXT":                       "eb2ab96cd08ffcf1f9e01453312deffcf9f2db4691374658761e288afad5451a",
	"C/SIZES/R4095.TXT":                 "98d5ce208d71130d6a08be390243f52ee1fd99847ebf138c2584a93c4fd0a081",
	"C/SIZES/R4097.TXT":                 "fba52890371e74a2b182eca236d6690c52ee4abae7a70df5aef742d9b29de085",
	"C/names/Long Name With Spaces.txt": "c8ae3af38fc0d2d62ffcad8e1aaacadd822ee82f0ed021850f3266fa2a0f0676",
	"C/names/עברית.txt":                 "e32b0a4b614fb2abaac4fd73ac41864465fc31085d5e4e48947f7b201e217715",
	"D/BIG/LINES.TXT":                   "14f59133895ae88b4383f60c85d99bafb0c19cccf36957ebd262005d463f6765",
	"D/BIG/TEXT.TXT":                    "725bdc5a61c2348ce59522a66ca21628cc70f7d2902fa982bbb172f0b2813b06",
	"D/DEEP/A/B/C/BOTTOM.TXT":           "682598b17a41d8605da9941839f8e843eab34d5744b495071ca4f9c4e07d16d9",
	"D/EMPTY.TXT":                       "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	"D/HELLO.TXT":                       "eb2ab96cd08ffcf1f9e01453312deffcf9f2db4691374658761e288afad5451a",
	"D/SIZES/R4095.TXT":                 "1b687950387d383d947eed5d57e7b6f7746160fec1d2b22fc734327e89dc3009",
	"D/SIZES/R4097.TXT":                 "518d0b52b06a21bc629a64c648e16b087deadd383c137167ba12ec47d937ad77",
}

func TestRealFileLevelFixtures(t *testing.T) {
	t.Parallel()
	fix := fixturesDir(t)

	changedSHA256 := maps.Clone(sourceFilesSHA256)
	delete(changedSHA256, "C/HELLO.TXT")
	changedSHA256["C/ADDED.TXT"] = "687f6f460eb0addba4ec5a11457626d70128b1088b252d9ffc35957da900a1e2"
	changedSHA256["C/BIG/LINES.TXT"] = "f56e0a07d70da2b46c195d1d665f8c555ae74c24ed9271ed2ef2cb77dee5db54"
	changedSHA256["D/ADDED.TXT"] = "687f6f460eb0addba4ec5a11457626d70128b1088b252d9ffc35957da900a1e2"

	cases := []struct {
		name     string
		file     string
		pw       string
		slice    int
		wantEnc  string
		wantHash map[string]string // exact check (nil = just verify non-empty)
	}{
		{"files-base-s1", "files.tib", "", 1, "", sourceFilesSHA256},
		{"files-base-default", "files.tib", "", 0, "", sourceFilesSHA256},
		{"files-inc-default", "files-incremental.tib", "", 0, "", changedSHA256},
		{"files-max-comp", "files-maximum-compression.tib", "", 0, "", sourceFilesSHA256},
		{"files-split-4kb", "files-split-4kb-volume1.tib", "", 0, "", sourceFilesSHA256},
		{"files-pw-only", "files-password-tibpass.tib", "", 0, "", sourceFilesSHA256},
		{"files-aes128", "files-aes128-password-tibpass.tib", "tibpass", 0, "aes128", sourceFilesSHA256},
		{"files-aes192", "files-aes192-password-tibpass.tib", "tibpass", 0, "aes192", sourceFilesSHA256},
		{"files-aes256", "files-aes256-password-tibpass.tib", "tibpass", 0, "aes256", sourceFilesSHA256},
		{"files-inc-s1", "files-incremental.tib", "", 1, "", sourceFilesSHA256},
		{"files-inc-s2", "files-incremental.tib", "", 2, "", changedSHA256},
		{"files-diff-s2", "files-differential.tib", "", 2, "", changedSHA256},
		{"files-v5", "files-v5.tib", "", 1, "", nil},
		{"files-v5-inc-s2", "files-v5-incremental.tib", "", 2, "", nil},
		{"files-v5-aes256", "files-v5-aes256-password-tibpass.tib", "tibpass", 0, "aes256", nil},
		{"files-4468-s1", "files-4468.tib", "", 1, "", sourceFilesSHA256},
		{"files-4468-max-comp", "files-4468-maximum-compression.tib", "", 0, "", sourceFilesSHA256},
		{"files-4468-pw-only", "files-4468-password-tibpass.tib", "", 0, "", sourceFilesSHA256},
		{"files-4468-v2", "files-4468-v2.tib", "", 0, "", sourceFilesSHA256},
		{"files-4468-v3", "files-4468-v3.tib", "", 0, "", sourceFilesSHA256},
		{"files-4468-ntfs", "files-4468-ntfs.tib", "", 0, "", nil},
		{"files-4468-v3-ntfs", "files-4468-v3-ntfs.tib", "", 0, "", nil},
		{"files-4468-split", "files-4468-split-4kb-volume1.tib", "", 0, "", sourceFilesSHA256},
		{"files-4468-inc-s2", "files-4468-incremental.tib", "", 2, "", changedSHA256},
		{"files-4468-diff-s2", "files-4468-differential.tib", "", 2, "", changedSHA256},
		{"files-4468-v3-aes128", "files-4468-v3-aes128-password-tibpass.tib", "tibpass", 0, "aes128", sourceFilesSHA256},
		{"files-4468-v3-aes192", "files-4468-v3-aes192-password-tibpass.tib", "tibpass", 0, "aes192", sourceFilesSHA256},
		{"files-4468-v3-aes256", "files-4468-v3-aes256-password-tibpass.tib", "tibpass", 0, "aes256", sourceFilesSHA256},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			arch := openArchive(t, filepath.Join(fix, tc.file))

			var pwFn PasswordFunc
			if tc.pw != "" {
				pwFn = StaticPassword(tc.pw)
			}

			// Info without password must succeed and report encryption method.
			infoNoPw, err := arch.Info(InfoOptions{})
			if err != nil {
				t.Fatalf("Info(no pw): %v", err)
			}
			if len(infoNoPw.Snapshots) == 0 {
				t.Fatalf("Info returned 0 slices")
			}
			if tc.wantEnc != "" && infoNoPw.Snapshots[0].Encryption != tc.wantEnc {
				t.Fatalf("Info encryption = %q, want %q", infoNoPw.Snapshots[0].Encryption, tc.wantEnc)
			}

			// Verify
			rep, err := arch.Verify(context.Background(), VerifyOptions{Snapshot: tc.slice, Password: pwFn})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if !rep.HasFiles || rep.Files == 0 {
				t.Fatalf("Verify found 0 files: %+v", rep)
			}

			// Open slice once for List and Extract.
			sl := openSlice(t, arch, SnapshotOptions{Number: tc.slice, Password: pwFn})

			// List
			var listed int
			for _, err := range sl.List(t.Context(), ListOptions{}) {
				if err != nil {
					t.Fatalf("List: %v", err)
				}
				listed++
			}
			if listed == 0 {
				t.Fatalf("List returned 0 items")
			}

			// Extract
			dest := t.TempDir()
			sum, err := sl.Extract(context.Background(), ExtractOptions{Dest: dest})
			if err != nil {
				t.Fatalf("Extract: %v", err)
			}
			if sum.Extracted == 0 {
				t.Fatalf("Extract extracted 0 files")
			}
			gotHashes := hashTree(t, dest)
			if tc.wantHash != nil && !maps.Equal(gotHashes, tc.wantHash) {
				t.Fatalf("extracted hashes mismatch:\ngot  %v\nwant %v", gotHashes, tc.wantHash)
			}
		})
	}
}

func TestLargeInlineFixture(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping >256 MiB fixture in -short mode")
	}
	t.Parallel()

	arch := openArchive(t, filepath.Join(fixturesDir(t), "files-large-inline.tib"))

	rep, err := arch.Verify(t.Context(), VerifyOptions{})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if rep.Files != 4 {
		t.Fatalf("Verify files = %d, want 4", rep.Files)
	}

	dest := t.TempDir()
	sum, err := openSlice(t, arch, SnapshotOptions{}).Extract(t.Context(), ExtractOptions{Dest: dest})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if sum.Extracted != 4 || sum.SkippedNamedStreams != 1 {
		t.Fatalf("Extract summary = %+v, want 4 files and 1 skipped ADS", sum)
	}
	want := map[string]string{
		"C/BIG-NTFS.BIN": "fc53c42d30c1a6e76df139fbda8346c075ead923d910d1d226ebc4dca7257520",
		"C/Z-AFTER.TXT":  "2d3f260a05db5f12190cdfcbbe0b1734bf5f5eb02837688cf591cd7f446a510c",
		"D/BIG-FAT.BIN":  "ee65f4031689c0e99219c2cf36e33ee7cebeb7f6f2fa287da8d8d3f3595be2e6",
		"D/Z-AFTER.TXT":  "c8ae5daddfbe8bbd2dbabee60b8d82941d73287d49c0694ec43a1f90db3b9a26",
	}
	if got := hashTree(t, dest); !maps.Equal(got, want) {
		t.Fatalf("extracted hashes mismatch:\ngot  %v\nwant %v", got, want)
	}
}

// Exercise each expensive KDF once. Other fixtures cover List and Verify.
func TestFileKDFs(t *testing.T) {
	t.Parallel()
	fix := fixturesDir(t)
	base := map[string]string{
		"ADS/HOST.TXT":                    "41ccf9594a47d0676712f3a996bc162a3debf82c765e99b54b793268b7949003",
		"ATTRS/HIDDEN.TXT":                "0eab384eb0562f1469b76c3bf5d6ee07151fbc1151152b873dee30efde43f7e3",
		"ATTRS/READONLY.TXT":              "4d3af4b6237c3830ddb2a18e0d5af5392c752f6a244a592d282fa7ef20175d58",
		"BIG/LINES.TXT":                   "49c4eb32a7b427b81a79834bf62014041f5ada7029a7e584823c4829965cdd8c",
		"COMPRESSED/LINES.TXT":            "52c9fcad280e281e193f606a9d548130d0bc72e27d365092275a196e48ac15ff",
		"DEEP/A/B/C/BOTTOM.TXT":           "682598b17a41d8605da9941839f8e843eab34d5744b495071ca4f9c4e07d16d9",
		"EMPTY.TXT":                       "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"HELLO.TXT":                       "eb2ab96cd08ffcf1f9e01453312deffcf9f2db4691374658761e288afad5451a",
		"LINKS/HARDLINK-A.TXT":            "65e0462900aa6df59b07b258fcde5c4ad83f2447ccbda467269cd6007c433b89",
		"LINKS/HARDLINK-B.TXT":            "65e0462900aa6df59b07b258fcde5c4ad83f2447ccbda467269cd6007c433b89",
		"SIZES/R4095.TXT":                 "98d5ce208d71130d6a08be390243f52ee1fd99847ebf138c2584a93c4fd0a081",
		"SIZES/R4097.TXT":                 "fba52890371e74a2b182eca236d6690c52ee4abae7a70df5aef742d9b29de085",
		"SPARSE/SPARSE.BIN":               "e87c51ce0482beb4af70bf4f957eb6a1d592c4e257c9e2972b254fa9a441c2b9",
		"names/Long Name With Spaces.txt": "c8ae3af38fc0d2d62ffcad8e1aaacadd822ee82f0ed021850f3266fa2a0f0676",
		"names/עברית.txt":                 "e32b0a4b614fb2abaac4fd73ac41864465fc31085d5e4e48947f7b201e217715",
	}
	changed := maps.Clone(base)
	delete(changed, "HELLO.TXT")
	changed["ADDED.TXT"] = "687f6f460eb0addba4ec5a11457626d70128b1088b252d9ffc35957da900a1e2"
	changed["BIG/LINES.TXT"] = "4f9031b362459eff8f37d0dff830d3928f4349db048c1786c0780c1289af2993"
	changed["SPARSE/SPARSE.BIN"] = "061bdcce359ce71ed58d127227cc82f4bf293e225e64c08ce1116b23a68c2217"

	for _, tc := range []struct {
		name, file, method, prefix string
		slice                      int
		want                       map[string]string
	}{
		{"aes256-pbkdf2-inc", "files-v5-aes256-pbkdf2-password-tibpass-incremental.tib", "aes256", "C/", 2, changed},
		{"aes256-scrypt", "files-v5-aes256-scrypt-password-tibpass.tib", "aes256", "D/", 0, base},
		{"gost-pbkdf2", "files-v5-gost-pbkdf2-password-tibpass.tib", "gost", "D/", 0, base},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.method == "gost" && testing.Short() {
				t.Skip("skipping 2^18 PBKDF2-GOST94 fixture in -short mode")
			}
			t.Parallel()
			arch := openArchive(t, filepath.Join(fix, tc.file))

			info, err := arch.Info(InfoOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if len(info.Snapshots) == 0 || info.Snapshots[0].Encryption != tc.method {
				t.Fatalf("Info: expected %s encryption, got %+v", tc.method, info.Snapshots)
			}

			dest := t.TempDir()
			sl := openSlice(t, arch, SnapshotOptions{Number: tc.slice, Password: StaticPassword("tibpass")})
			_, err = sl.Extract(t.Context(), ExtractOptions{Dest: dest})
			if err != nil {
				t.Fatal(err)
			}
			if got := collectExtractedHashes(t, dest, tc.prefix); !maps.Equal(got, tc.want) {
				t.Fatalf("extracted hashes mismatch:\ngot  %v\nwant %v", got, tc.want)
			}
		})
	}
}

func TestSyntheticSequentialArchive(t *testing.T) {
	dir := t.TempDir()
	vol1 := filepath.Join(dir, "backup1.tib")
	vol2 := filepath.Join(dir, "backup2.tib")

	stream, _ := buildSeqSection(t, 0, []struct {
		name string
		data []byte
	}{
		{"hello.txt", []byte("sequential-stream-content")},
	})

	// Split stream across two numbered volumes with 12-byte 0x44686EB4 headers.
	splitAt := len(stream) / 2
	if err := os.WriteFile(vol1, append(build4468Header(0x12345678, 1), stream[:splitAt]...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vol2, append(build4468Header(0x12345678, 2), stream[splitAt:]...), 0o600); err != nil {
		t.Fatal(err)
	}

	arch := openArchive(t, vol1)

	info, err := arch.Info(InfoOptions{})
	if err != nil {
		t.Fatalf("sequential Info: %v", err)
	}
	if info.Format != "file-level" || len(info.Volumes) != 2 || len(info.Snapshots) != 1 {
		t.Fatalf("unexpected sequential info: %+v", info)
	}

	vrep, err := arch.Verify(context.Background(), VerifyOptions{})
	if err != nil {
		t.Fatalf("sequential Verify: %v", err)
	}
	if vrep.Files != 1 || vrep.Dirs != 1 || vrep.EndVolume != 2 {
		t.Fatalf("unexpected sequential verify: %+v", vrep)
	}

	dest := t.TempDir()
	sum, err := openSlice(t, arch, SnapshotOptions{}).Extract(context.Background(), ExtractOptions{Dest: dest})
	if err != nil {
		t.Fatalf("sequential Extract: %v", err)
	}
	if sum.Extracted != 1 {
		t.Fatalf("sequential extracted = %d", sum.Extracted)
	}
	got, err := os.ReadFile(filepath.Join(dest, "C", "hello.txt"))
	if err != nil || string(got) != "sequential-stream-content" {
		t.Fatalf("sequential content = %q, err = %v", got, err)
	}
}

func TestSequentialSnapshotExtractLimit(t *testing.T) {
	var section []byte
	type catEntry struct {
		name string
		off  uint64
	}
	var catEntries []catEntry
	addDir := func(name string, depth uint32) {
		off := uint64(len(section))
		section = append(section, packSeqPath(t, name, seqKindDir, depth)...)
		catEntries = append(catEntries, catEntry{name: name, off: off})
	}
	addFile := func(name string, depth uint32, data []byte) {
		off := uint64(len(section))
		section = append(section, packSeqPath(t, name, seqKindFile, depth)...)
		section = append(section, packSeqPayload(t, data)...)
		catEntries = append(catEntries, catEntry{name: name, off: off})
	}

	addDir(`C:\`, 0)
	addDir("a", 1)
	addFile("first.txt", 2, []byte("one"))
	addFile("second.txt", 2, []byte("two"))
	// Directory sorting after a\second.txt must not fail timestamp restoration
	// when -limit stops before it is created.
	addDir("z", 1)

	wantDirTime := time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC)
	var cat []byte
	cat = binary.LittleEndian.AppendUint32(cat, 1)
	cat = binary.LittleEndian.AppendUint32(cat, 2)
	cat = binary.LittleEndian.AppendUint32(cat, 1)
	cat = binary.LittleEndian.AppendUint32(cat, 1)
	cat = append(cat, make([]byte, 16)...)
	for _, ce := range slices.Backward(catEntries) {
		u := encodeUTF16LEBytes(ce.name)
		for range 2 {
			cat = binary.LittleEndian.AppendUint32(cat, uint32(len(u)/2))
			cat = append(cat, u...)
		}
		meta := make([]byte, seqCatalogMinMeta)
		binary.LittleEndian.PutUint64(meta[0:8], uint64(wantDirTime.UnixMilli()))
		binary.LittleEndian.PutUint64(meta[12:20], ce.off)
		cat = append(cat, meta...)
	}
	section = append(section, packSeqField(t, seqTagCatalog, cat)...)
	section = append(section, packSeqField(t, seqTagEnd, nil)...)

	vol := filepath.Join(t.TempDir(), "backup1.tib")
	if err := os.WriteFile(vol, append(build4468Header(0x22334455, 1), section...), 0o600); err != nil {
		t.Fatal(err)
	}

	arch := openArchive(t, vol)

	dest := t.TempDir()
	sum, err := openSlice(t, arch, SnapshotOptions{}).Extract(context.Background(), ExtractOptions{Dest: dest, Limit: 1})
	if err != nil {
		t.Fatalf("Extract(-limit 1): %v", err)
	}
	if sum.Extracted != 1 {
		t.Fatalf("Extracted = %d, want 1", sum.Extracted)
	}
	got, err := os.ReadFile(filepath.Join(dest, "C", "a", "first.txt"))
	if err != nil || string(got) != "one" {
		t.Fatalf("first.txt = %q, err = %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "C", "z")); !os.IsNotExist(err) {
		t.Fatalf("expected C/z not to be created, stat err = %v", err)
	}
	info, err := os.Stat(filepath.Join(dest, "C", "a"))
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(wantDirTime) {
		t.Fatalf("C/a mtime = %v, want %v", info.ModTime(), wantDirTime)
	}
}

func TestSequentialOpenSlice(t *testing.T) {
	t.Parallel()

	t.Run("multi-slice reuse early stop and limit", func(t *testing.T) {
		t.Parallel()
		sec1, _ := buildSeqSection(t, 0, []struct {
			name string
			data []byte
		}{
			{"hello.txt", []byte("one")},
			{"keep.txt", []byte("same")},
		})
		sec2, _ := buildSeqSection(t, int64(len(sec1))+header4468Size, []struct {
			name string
			data []byte
		}{
			{"added.txt", []byte("new")},
			{"keep.txt", []byte("updated")},
		})
		dir := t.TempDir()
		vol1 := filepath.Join(dir, "chain1.tib")
		vol2 := filepath.Join(dir, "chain2.tib")
		if err := os.WriteFile(vol1, append(build4468Header(0x11223344, 1), sec1...), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vol2, append(build4468Header(0x11223344, 2), sec2...), 0o600); err != nil {
			t.Fatal(err)
		}
		a := openArchive(t, vol1)

		sl2, err := a.OpenSnapshot(t.Context(), SnapshotOptions{})
		if err != nil {
			t.Fatalf("OpenSnapshot(0): %v", err)
		}
		if sl2.Number() != 2 {
			t.Fatalf("sl2.Number() = %d, want 2", sl2.Number())
		}
		sl1, err := a.OpenSnapshot(t.Context(), SnapshotOptions{Number: 1})
		if err != nil {
			t.Fatalf("OpenSnapshot(1): %v", err)
		}
		if sl1.Number() != 1 {
			t.Fatalf("sl1.Number() = %d, want 1", sl1.Number())
		}

		// Early termination during listing leaves the slice usable.
		seen := 0
		for _, err := range sl2.List(t.Context(), ListOptions{}) {
			if err != nil {
				t.Fatalf("sl2.List early: %v", err)
			}
			seen++
			break
		}
		if seen != 1 {
			t.Fatalf("early stop yielded %d items, want 1", seen)
		}

		var paths2 []string
		for item, err := range sl2.List(t.Context(), ListOptions{Patterns: mustPatterns(t, "**")}) {
			if err != nil {
				t.Fatalf("sl2.List: %v", err)
			}
			paths2 = append(paths2, item.Path)
		}
		if !slices.Equal(paths2, []string{"C:", "C:/added.txt", "C:/keep.txt"}) {
			t.Fatalf("sl2.List = %v", paths2)
		}

		// Extraction limit and full extraction reuse the same opened slice.
		sumLim, err := sl2.Extract(t.Context(), ExtractOptions{Dest: t.TempDir(), Limit: 1})
		if err != nil || sumLim.Extracted != 1 {
			t.Fatalf("sl2.Extract(limit=1) = (%+v, %v)", sumLim, err)
		}

		dest2 := t.TempDir()
		if sum, err := sl2.Extract(t.Context(), ExtractOptions{Dest: dest2}); err != nil || sum.Extracted != 2 {
			t.Fatalf("sl2.Extract = (%+v, %v)", sum, err)
		}
		if got, err := os.ReadFile(filepath.Join(dest2, "C", "added.txt")); err != nil || string(got) != "new" {
			t.Fatalf("sl2 added.txt = %q, err = %v", got, err)
		}

		dest1 := t.TempDir()
		if sum, err := sl1.Extract(t.Context(), ExtractOptions{Dest: dest1}); err != nil || sum.Extracted != 2 {
			t.Fatalf("sl1.Extract = (%+v, %v)", sum, err)
		}
		if got, err := os.ReadFile(filepath.Join(dest1, "C", "hello.txt")); err != nil || string(got) != "one" {
			t.Fatalf("sl1 hello.txt = %q, err = %v", got, err)
		}
		if _, err := os.Stat(filepath.Join(dest1, "C", "added.txt")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("sl1 should not contain added.txt: %v", err)
		}
	})

	t.Run("catalog-less base fallback streams fresh per traversal", func(t *testing.T) {
		t.Parallel()
		var section []byte
		section = append(section, packSeqPath(t, `C:\`, seqKindDir, 0)...)
		section = append(section, packSeqPath(t, "a.txt", seqKindFile, 1)...)
		section = append(section, packSeqPayload(t, []byte("alpha"))...)
		section = append(section, packSeqPath(t, "b.txt", seqKindFile, 1)...)
		section = append(section, packSeqPayload(t, []byte("beta"))...)
		section = append(section, packSeqField(t, seqTagEnd, nil)...)

		vol := filepath.Join(t.TempDir(), "nocat1.tib")
		if err := os.WriteFile(vol, append(build4468Header(0x33445566, 1), section...), 0o600); err != nil {
			t.Fatal(err)
		}
		a := openArchive(t, vol)

		if _, err := a.OpenSnapshot(t.Context(), SnapshotOptions{}); err == nil || !strings.Contains(err.Error(), "no complete snapshot catalog") {
			t.Fatalf("OpenSnapshot(0) without catalog = %v", err)
		}
		sl, err := a.OpenSnapshot(t.Context(), SnapshotOptions{Number: 1})
		if err != nil {
			t.Fatalf("OpenSnapshot(1) without catalog: %v", err)
		}
		if sl.Number() != 1 {
			t.Fatalf("sl.Number() = %d, want 1", sl.Number())
		}

		// Early stop closes the stream; subsequent full List opens a fresh one.
		for _, err := range sl.List(t.Context(), ListOptions{}) {
			if err != nil {
				t.Fatalf("List early: %v", err)
			}
			break
		}
		var paths []string
		for item, err := range sl.List(t.Context(), ListOptions{Patterns: mustPatterns(t, "**")}) {
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			paths = append(paths, item.Path)
		}
		if !slices.Equal(paths, []string{"C:", "C:/a.txt", "C:/b.txt"}) {
			t.Fatalf("paths = %v", paths)
		}

		// Streaming extraction honors Limit and remains reusable for full extraction.
		limDir := t.TempDir()
		sumLim, err := sl.Extract(t.Context(), ExtractOptions{Dest: limDir, Limit: 1})
		if err != nil || sumLim.Extracted != 1 {
			t.Fatalf("Extract(limit=1) = (%+v, %v)", sumLim, err)
		}
		fullDir := t.TempDir()
		sumFull, err := sl.Extract(t.Context(), ExtractOptions{Dest: fullDir})
		if err != nil || sumFull.Extracted != 2 {
			t.Fatalf("Extract(full) = (%+v, %v)", sumFull, err)
		}
		if got, err := os.ReadFile(filepath.Join(fullDir, "C", "b.txt")); err != nil || string(got) != "beta" {
			t.Fatalf("b.txt = %q, err = %v", got, err)
		}
	})
}
