package tib

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var macSourceSHA256 = map[string]string{
	".hidden":                                "5c9f9cd83cd20bc6b154521d6c687594713c5621fca27706b428aff14f97909d",
	"dir with spaces/nested/deeper/leaf.txt": "228f53dffd6b6319ed1b344d9cf02213ca244033597ee8ac043fda89f023b0f6",
	"empty.txt":                              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	"hardlink-to-hello":                      "9c7781b008d6b10a782180d0c2a85c43a1f7382be757bc417971b94f968e7a73",
	"hello.txt":                              "9c7781b008d6b10a782180d0c2a85c43a1f7382be757bc417971b94f968e7a73",
	"pattern-64k.txt":                        "9d0c742c3c10826e53bd431980ac6b20913851a58490e515d0597f6ac1f70883",
	"random-16k.bin":                         "82f75c648eda95f9073a1064210da15f4285fd98fc2ca1423d2a044e7c713cf6",
	"run.sh":                                 "299001868fb8c02fd431c336c6d058f5558c5dff5b5af5e6fe04b870a6a9cbba",
	"unicode-nai\u0308ve-日本.txt":             "f682a5ef26796a5f98678d3a028d07c8853e6c5fc01005b55bd95852d00fc917",
	"xattr.txt":                              "fd8b3ce5ab7cc09d635ace69d1c7d4dbca0ecfe54d52024b2d4b720071dcb65a",
	strings.Repeat("x", 200) + ".txt":        "1272a49868c41260330ce643f91dffd1114abc24bf149dfb4ebfb8833bbe5670",
	"zeros-4m.bin":                           "bb9f8df61474d25e71fa00722318cd387396ca1736605e1248821cc0de3d3af8",
}

func TestRealMacFixtures(t *testing.T) {
	t.Parallel()
	fix := fixturesDir(t)

	changed := maps.Clone(macSourceSHA256)
	delete(changed, "empty.txt")
	changed["added/new.txt"] = "777aab8bd48eb72d4daf41ed584f5e409773a9a9b2f7c21e91241ecf63942437"
	changed["hello.txt"] = "412a2ed50ca5bb1f385f1d2c3e16e7969984e5b841bde4e8226f1e60cf4b7ff7"
	changed["hardlink-to-hello"] = changed["hello.txt"]
	changed["random-16k.bin"] = "95ecc4dc8110a1ebabb3bdd9a48714e58d1f88e9b3939aa46d65f83cb5d72057"

	const home = "Users/test/Source/"
	cases := []struct {
		name   string
		file   string
		pw     string
		method string
		slice  int
		prefix string
		kinds  []string
		want   map[string]string
	}{
		{"files", "mac-files.tib", "", "", 0, home, []string{"full"}, macSourceSHA256},
		{"disk", "mac-disk.tib", "", "", 0, "", []string{"full"}, macSourceSHA256},
		{"inc-s1", "mac-files-incremental.tib", "", "", 1, home, []string{"full", "incremental"}, macSourceSHA256},
		{"inc-s2", "mac-files-incremental.tib", "", "", 2, home, []string{"full", "incremental"}, changed},
		{"aes256", "mac-files-aes256-password-tibpass.tib", "tibpass", "aes256", 0, home, []string{"full"}, macSourceSHA256},
		{"aes256-inc-s1", "mac-files-aes256-incremental-password-tibpass.tib", "tibpass", "aes256", 1, home, []string{"full", "incremental"}, macSourceSHA256},
		{"aes256-inc-s2", "mac-files-aes256-incremental-password-tibpass.tib", "tibpass", "aes256", 2, home, []string{"full", "incremental"}, changed},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(fix, tc.file)
			arch := openArchive(t, path)
			if !SupportsEncryption(arch) {
				t.Fatal("SupportsEncryption = false")
			}

			// Encrypted archive Info without password must succeed and report method.
			if tc.pw != "" {
				noPwInfo, err := arch.Info(InfoOptions{})
				if err != nil {
					t.Fatalf("Info(no pw): %v", err)
				}
				if noPwInfo.Encryption != tc.method || len(noPwInfo.Snapshots) != 0 {
					t.Fatalf("Info(no pw) = enc:%q slices:%d", noPwInfo.Encryption, len(noPwInfo.Snapshots))
				}
			}

			prompts := 0
			var pwFn PasswordFunc
			if tc.pw != "" {
				pwFn = func(method string) (string, error) {
					prompts++
					return tc.pw, nil
				}
			}

			info, err := arch.Info(InfoOptions{Verbose: true, Password: pwFn})
			if err != nil {
				t.Fatalf("Info: %v", err)
			}
			if !info.HeaderChecksumOK {
				t.Fatal("HeaderChecksumOK = false")
			}
			if info.Layout != LayoutContainer || info.Format != "container" {
				t.Fatalf("layout/format = (%v, %q), want (LayoutContainer, container)", info.Layout, info.Format)
			}
			var kinds []string
			for _, s := range info.Snapshots {
				if s.Kind != "file-level" {
					t.Fatalf("slice %d Kind = %q, want file-level", s.Number, s.Kind)
				}
				kinds = append(kinds, s.BackupType)
			}
			if !slices.Equal(kinds, tc.kinds) {
				t.Fatalf("slice backup types = %v, want %v", kinds, tc.kinds)
			}
			if tc.name == "disk" {
				if len(info.Snapshots[0].Maps) != 0 {
					t.Fatalf("disk info should not populate reconstructible Maps: %+v", info.Snapshots[0].Maps)
				}
				if len(info.Snapshots[0].Disks) != 2 {
					t.Fatalf("disk info Disks = %+v, want 2 entries", info.Snapshots[0].Disks)
				}
				if info.Snapshots[0].Disks[0].Kind != "disk" || info.Snapshots[0].Disks[0].SectorSize != 512 || info.Snapshots[0].Disks[0].Size != 2097152*512 || info.Snapshots[0].Disks[0].Model != "QEMU HARDDISK" || info.Snapshots[0].Disks[0].Device != "disk4" {
					t.Fatalf("unexpected disk descriptor: %+v", info.Snapshots[0].Disks[0])
				}
				if info.Snapshots[0].Disks[1].Kind != "partition" || info.Snapshots[0].Disks[1].FirstSector != 40 || info.Snapshots[0].Disks[1].Size != 2097072*512 || info.Snapshots[0].Disks[1].Label != "Source" || info.Snapshots[0].Disks[1].Device != "disk4s1" {
					t.Fatalf("unexpected partition descriptor: %+v", info.Snapshots[0].Disks[1])
				}
			}

			rep, err := arch.Verify(context.Background(), VerifyOptions{Snapshot: tc.slice, Password: pwFn})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if rep.Files == 0 || rep.Chunks == 0 {
				t.Fatalf("unexpected verify report: %+v", rep)
			}

			sl := openSlice(t, arch, SnapshotOptions{Number: tc.slice, Password: pwFn})
			listed := 0
			for _, err := range sl.List(t.Context(), ListOptions{}) {
				if err != nil {
					t.Fatalf("List: %v", err)
				}
				listed++
			}
			if listed == 0 {
				t.Fatal("List yielded 0 entries")
			}

			dest := t.TempDir()
			var xattrs []string
			sum, err := sl.Extract(context.Background(), ExtractOptions{
				Dest: dest,
				OnXattr: func(path, name string) {
					xattrs = append(xattrs, path+":"+name)
				},
			})
			if err != nil {
				t.Fatalf("Extract: %v", err)
			}
			if sum.Extracted != len(tc.want) {
				t.Fatalf("Extracted = %d, want %d (skipped=%d)", sum.Extracted, len(tc.want), sum.Skipped)
			}
			if sum.SkippedXattrs == 0 || len(xattrs) != sum.SkippedXattrs {
				t.Fatalf("expected skipped xattrs for %s, got summary=%d callbacks=%v", tc.name, sum.SkippedXattrs, xattrs)
			}
			got := collectExtractedHashes(t, dest, tc.prefix)
			if !maps.Equal(got, tc.want) {
				for k, wv := range tc.want {
					if gv, ok := got[k]; !ok {
						t.Errorf("missing extracted file %q", k)
					} else if gv != wv {
						t.Errorf("file %q sha256 = %s, want %s", k, gv, wv)
					}
				}
				for k := range got {
					if _, ok := tc.want[k]; !ok {
						t.Errorf("unexpected extracted file %q", k)
					}
				}
			}

			// Verify password was prompted at most once during Unlock of both streams
			// (Info unlocked metadata; Verify unlocked data; after unlocking both,
			// List and Extract never prompt again).
			if tc.pw != "" && prompts > 2 {
				t.Fatalf("password prompted %d times across Info/Verify/List/Extract", prompts)
			}
		})
	}

	// Additional fixtures: AES-128, AES-192, 3-slice chain, retention chain, POSIX.
	extra := []struct {
		file       string
		pw         string
		method     string
		wantSlices int
	}{
		{"mac-files-aes128-password-tibpass.tib", "tibpass", "aes128", 1},
		{"mac-files-aes192-password-tibpass.tib", "tibpass", "aes192", 1},
		{"mac-files-chain-3slices.tib", "", "", 3},
		{"mac-files-chain-retention.tib", "", "", 3},
		{"mac-posix.tib", "", "", 1},
	}
	for _, tc := range extra {
		t.Run(tc.file, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(fix, tc.file)
			arch := openArchive(t, path)
			var pwFn PasswordFunc
			if tc.pw != "" {
				pwFn = StaticPassword(tc.pw)
			}
			info, err := arch.Info(InfoOptions{Verbose: true, Password: pwFn})
			if err != nil {
				t.Fatalf("Info: %v", err)
			}
			if tc.method != "" && info.Encryption != tc.method {
				t.Fatalf("Encryption = %q, want %q", info.Encryption, tc.method)
			}
			if len(info.Snapshots) != tc.wantSlices {
				t.Fatalf("len(Slices) = %d, want %d (kinds: %+v)", len(info.Snapshots), tc.wantSlices, info.Snapshots)
			}
			rep, err := arch.Verify(context.Background(), VerifyOptions{Password: pwFn})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if rep.Files == 0 || rep.Chunks == 0 {
				t.Fatalf("unexpected verify report: %+v", rep)
			}

			// Extract latest slice and confirm no errors.
			dest := t.TempDir()
			sum, err := openSlice(t, arch, SnapshotOptions{Password: pwFn}).Extract(context.Background(), ExtractOptions{Dest: dest})
			if err != nil {
				t.Fatalf("Extract: %v", err)
			}
			if sum.Extracted == 0 {
				t.Fatal("extracted 0 files")
			}
			if tc.file == "mac-posix.tib" && sum.Skipped == 0 {
				t.Fatal("expected mac-posix.tib to skip symlinks/special files")
			}
		})
	}
}

func TestRealMacMultiFlushAndResumed(t *testing.T) {
	t.Parallel()
	tibPath := filepath.Join(fixturesDir(t), "mac-files-20000-killed-resumed.tib")
	metaRaw, err := os.ReadFile(tibPath + ".metadata")
	if err != nil {
		t.Fatal(err)
	}
	const killedMetaPrefixLen = 655232
	if len(metaRaw) <= killedMetaPrefixLen {
		t.Fatalf("metadata length %d <= %d", len(metaRaw), killedMetaPrefixLen)
	}

	t.Run("metadata", func(t *testing.T) {
		t.Parallel()

		// Verify the metadata stream exercises multi-flush non-root 0x40 subtrees,
		// tag 0x0c incomplete session termination, tag 0x4a part limits across
		// sessions, multiple 0x50 link records, and tag 0x48 intermediate-slice
		// invalidation.
		us, err := openUnitStream(bytes.NewReader(metaRaw))
		if err != nil {
			t.Fatalf("openUnitStream: %v", err)
		}
		scan, err := us.scanMetadataStream()
		if err != nil {
			t.Fatalf("scanMetadataStream: %v", err)
		}
		sessions, incomplete, err := parseMetadataSessions(scan)
		if err != nil {
			t.Fatalf("parseMetadataSessions: %v", err)
		}
		if incomplete {
			t.Fatal("parseMetadataSessions reported incomplete on resumed archive")
		}
		if len(sessions) != 4 {
			t.Fatalf("len(sessions) = %d, want 4", len(sessions))
		}
		nonRootPaths := 0
		for _, st := range sessions[0].subtrees {
			if st.rootID != 0 && len(st.path) > 0 {
				nonRootPaths++
			}
		}
		if len(sessions[0].subtrees) != 29 || nonRootPaths == 0 || len(sessions[0].unitIndex) != 5 {
			t.Fatalf("session 1 metadata: subtrees=%d nonRootPaths=%d unitIndex=%d",
				len(sessions[0].subtrees), nonRootPaths, len(sessions[0].unitIndex))
		}
		if len(sessions[1].partLimits) == 0 || len(sessions[1].links) != 2 {
			t.Fatalf("session 2 metadata: partLimits=%d links=%d", len(sessions[1].partLimits), len(sessions[1].links))
		}
		if len(sessions[2].subtrees) != 36 || len(sessions[2].partLimits) == 0 || len(sessions[2].links) != 6 {
			t.Fatalf("session 3 metadata: subtrees=%d partLimits=%d links=%d",
				len(sessions[2].subtrees), len(sessions[2].partLimits), len(sessions[2].links))
		}
		if !slices.Equal(sessions[3].invalidated, []uint64{20106}) {
			t.Fatalf("session 4 invalidated = %v, want [20106]", sessions[3].invalidated)
		}

		// The 655,232-byte prefix ends cleanly on a unit boundary inside session 2
		// with no session terminator (identical to the killed-mid-backup stream).
		usKilled, err := openUnitStream(bytes.NewReader(metaRaw[:killedMetaPrefixLen]))
		if err != nil {
			t.Fatalf("openUnitStream(killed prefix): %v", err)
		}
		killedScan, err := usKilled.scanMetadataStream()
		if err != nil {
			t.Fatalf("scanMetadataStream(killed prefix): %v", err)
		}
		if len(killedScan.units) != 16 {
			t.Fatalf("killed prefix units = %d, want 16", len(killedScan.units))
		}
		killedSessions, killedIncomplete, err := parseMetadataSessions(killedScan)
		if err != nil {
			t.Fatalf("parseMetadataSessions(killed prefix): %v", err)
		}
		if !killedIncomplete || len(killedSessions) != 1 || len(killedSessions[0].unitIndex) != 5 {
			t.Fatalf("killed prefix parsed = (sessions=%d incomplete=%v), want (1, true)", len(killedSessions), killedIncomplete)
		}
	})

	t.Run("killed", func(t *testing.T) {
		t.Parallel()

		// Committed slice 1 remains readable with a warning; whole-archive Verify fails.
		killedDir := t.TempDir()
		killedTib := filepath.Join(killedDir, "killed.tib")
		tibRaw, err := os.ReadFile(tibPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(killedTib, tibRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(killedTib+".metadata", metaRaw[:killedMetaPrefixLen], 0o600); err != nil {
			t.Fatal(err)
		}
		kArch := openArchive(t, killedTib)

		var infoWarns []string
		kInfo, err := kArch.Info(InfoOptions{Warn: func(msg string) { infoWarns = append(infoWarns, msg) }})
		if err != nil {
			t.Fatalf("Info(killed): %v", err)
		}
		if len(kInfo.Snapshots) != 1 || kInfo.Snapshots[0].FileCount != 20000 || kInfo.Snapshots[0].TotalFileSize != 20000*16 {
			t.Fatalf("Info(killed) slices = %+v", kInfo.Snapshots)
		}
		if len(infoWarns) != 1 || !strings.Contains(infoWarns[0], "unterminated metadata session") {
			t.Fatalf("Info(killed) warns = %v, want 1 unterminated-session warning", infoWarns)
		}

		var listWarns []string
		kSl := openSlice(t, kArch, SnapshotOptions{Warn: func(msg string) { listWarns = append(listWarns, msg) }})
		kListed := 0
		for _, err := range kSl.List(t.Context(), ListOptions{Patterns: mustPatterns(t, "**")}) {
			if err != nil {
				t.Fatalf("List(killed): %v", err)
			}
			kListed++
		}
		if kListed != 20103 || len(listWarns) != 1 || !strings.Contains(listWarns[0], "unterminated metadata session") {
			t.Fatalf("List(killed): count=%d warns=%v", kListed, listWarns)
		}
		var listSlice1Warns []string
		kSl1 := openSlice(t, kArch, SnapshotOptions{Number: 1, Warn: func(msg string) { listSlice1Warns = append(listSlice1Warns, msg) }})
		for _, err := range kSl1.List(t.Context(), ListOptions{}) {
			if err != nil {
				t.Fatalf("List(killed, slice 1): %v", err)
			}
		}
		if len(listSlice1Warns) != 0 {
			t.Fatalf("List(killed, slice 1) unexpected warns = %v", listSlice1Warns)
		}

		kDest := t.TempDir()
		kSum, err := kSl.Extract(context.Background(), ExtractOptions{
			Dest:     kDest,
			Patterns: mustPatterns(t, "**/d000/f00000.txt"),
		})
		if err != nil {
			t.Fatalf("Extract(killed): %v", err)
		}
		if kSum.Extracted != 1 || len(listWarns) != 1 {
			t.Fatalf("Extract(killed): sum=%+v warns=%v", kSum, listWarns)
		}
		if got, err := os.ReadFile(filepath.Join(kDest, "Users/test/Many/d000/f00000.txt")); err != nil || string(got) != "d000/f00000.txt\n" {
			t.Fatalf("Extract(killed) d000/f00000.txt = (%q, %v)", got, err)
		}

		if _, err := kArch.Verify(context.Background(), VerifyOptions{}); !errors.Is(err, errUnterminatedSession) {
			t.Fatalf("Verify(killed, all) = %v, want errUnterminatedSession", err)
		}
		kRep, err := kArch.Verify(context.Background(), VerifyOptions{Snapshot: 1})
		if err != nil {
			t.Fatalf("Verify(killed, slice 1): %v", err)
		}
		if kRep.SnapshotCount != 1 || kRep.Files != 20000 || kRep.Dirs != 103 || kRep.Chunks != 5 {
			t.Fatalf("Verify(killed, slice 1) = %+v", kRep)
		}
		if got := len(kArch.(*containerArchive).catalog.unitIndex); got != 5 {
			t.Fatalf("killed catalog unitIndex len = %d, want 5 (unterminated session 2 index must be discarded)", got)
		}
	})

	t.Run("resumed", func(t *testing.T) {
		t.Parallel()

		arch := openArchive(t, tibPath)

		info, err := arch.Info(InfoOptions{})
		if err != nil {
			t.Fatalf("Info: %v", err)
		}
		if len(info.Snapshots) != 2 {
			t.Fatalf("len(Slices) = %d, want 2", len(info.Snapshots))
		}
		wantSizes := []int64{20000 * 16, 20000 * 24}
		wantTypes := []string{"full", "incremental"}
		for i, s := range info.Snapshots {
			if s.BackupType != wantTypes[i] || s.FileCount != 20000 || s.DirCount != 103 || s.TotalFileSize != wantSizes[i] {
				t.Fatalf("slice %d = (%s, files=%d, dirs=%d, bytes=%d), want (%s, 20000, 103, %d)",
					s.Number, s.BackupType, s.FileCount, s.DirCount, s.TotalFileSize, wantTypes[i], wantSizes[i])
			}
		}

		repAll, err := arch.Verify(context.Background(), VerifyOptions{})
		if err != nil {
			t.Fatalf("Verify(all): %v", err)
		}
		if repAll.SnapshotCount != 2 || repAll.Files != 40000 || repAll.Dirs != 206 || repAll.Blobs != 160600 || repAll.Chunks != 11 {
			t.Fatalf("Verify(all) = %+v", repAll)
		}
		for _, tc := range []struct {
			slice      int
			wantChunks int
		}{
			{1, 5},
			{2, 6},
		} {
			rep, err := arch.Verify(context.Background(), VerifyOptions{Snapshot: tc.slice})
			if err != nil {
				t.Fatalf("Verify(slice %d): %v", tc.slice, err)
			}
			if rep.SnapshotCount != 1 || rep.Files != 20000 || rep.Dirs != 103 || rep.Chunks != tc.wantChunks {
				t.Fatalf("Verify(slice %d) = %+v, want 1 slice, 20000 files, 103 dirs, %d chunks", tc.slice, rep, tc.wantChunks)
			}
		}

		for _, tc := range []struct {
			slice    int
			suffix   string
			wantSize int64
		}{
			{1, "", 16},
			{2, "changed\n", 24},
		} {
			sl := openSlice(t, arch, SnapshotOptions{Number: tc.slice})
			var count int
			var sawFirst, sawLast bool
			for item, err := range sl.List(t.Context(), ListOptions{Patterns: mustPatterns(t, "**")}) {
				if err != nil {
					t.Fatalf("List(slice %d): %v", tc.slice, err)
				}
				count++
				if item.Path == "Users/test/Many/d000/f00000.txt" && item.Size == tc.wantSize {
					sawFirst = true
				}
				if item.Path == "Users/test/Many/d099/f00199.txt" && item.Size == tc.wantSize {
					sawLast = true
				}
			}
			if count != 20103 || !sawFirst || !sawLast {
				t.Fatalf("List(slice %d): count=%d sawFirst=%v sawLast=%v", tc.slice, count, sawFirst, sawLast)
			}

			// Extract boundary files sampled across every tenth directory
			// (spanning every intermediate flush and grouped 0x60 data unit).
			dest := t.TempDir()
			for _, pat := range []string{"**/*0/f00000.txt", "**/*9/f00199.txt"} {
				sum, err := sl.Extract(context.Background(), ExtractOptions{
					Dest:     dest,
					Patterns: mustPatterns(t, pat),
				})
				if err != nil {
					t.Fatalf("Extract(slice %d, %s): %v", tc.slice, pat, err)
				}
				if sum.Extracted != 10 || sum.Skipped != 0 {
					t.Fatalf("Extract(slice %d, %s) = %+v, want 10 extracted", tc.slice, pat, sum)
				}
			}
			for g := range 10 {
				for _, rel := range []string{
					fmt.Sprintf("d%02d0/f00000.txt", g),
					fmt.Sprintf("d%02d9/f00199.txt", g),
				} {
					got, err := os.ReadFile(filepath.Join(dest, "Users/test/Many", rel))
					want := rel + "\n" + tc.suffix
					if err != nil || string(got) != want {
						t.Fatalf("slice %d %s = (%q, %v), want %q", tc.slice, rel, got, err, want)
					}
				}
			}
		}
	})
}

func appendBlob(dst, payload []byte) []byte {
	dst = binary.LittleEndian.AppendUint32(dst, uint32(len(payload)))
	return append(dst, payload...)
}

func appendMetaCmd(dst []byte, tag uint16, blob []byte) []byte {
	dst = binary.LittleEndian.AppendUint16(dst, tag)
	return appendBlob(dst, blob)
}

func encodeResItemInfo(name string, itemType uint32, size uint64, mtime time.Time) []byte {
	u16 := encodeUTF16LEBytes(name)
	var b []byte
	b = binary.LittleEndian.AppendUint16(b, uint16(len(u16)/2))
	b = binary.LittleEndian.AppendUint16(b, 0)
	b = binary.LittleEndian.AppendUint32(b, itemType)
	b = binary.LittleEndian.AppendUint64(b, size)
	b = binary.LittleEndian.AppendUint64(b, 1) // inode
	var ms uint64
	if !mtime.IsZero() {
		ms = uint64(mtime.UnixMilli())
	}
	b = binary.LittleEndian.AppendUint64(b, ms)
	b = binary.LittleEndian.AppendUint64(b, ms)
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = append(b, u16...)
	return b
}

func encodeItemBlobForTest(res []residentAttr, nonres []nonresAttr, hashRef itemHashRef, childIDs []uint64, childBlobs [][]byte) []byte {
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, uint32(len(res)))
	for _, ra := range res {
		id := ra.id
		if ra.dedupKey {
			id |= resAttrDedupBit
		}
		b = binary.LittleEndian.AppendUint32(b, id)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(ra.value)))
		b = append(b, ra.value...)
	}
	var nr []byte
	for _, a := range nonres {
		nr = binary.LittleEndian.AppendUint32(nr, a.id)
		var pb []byte
		for _, p := range a.parts {
			pb = binary.LittleEndian.AppendUint64(pb, p.unitOffset)
			pb = binary.LittleEndian.AppendUint32(pb, p.inUnitOffset)
			pb = binary.LittleEndian.AppendUint32(pb, p.length)
			pb = binary.LittleEndian.AppendUint32(pb, p.storedSpan)
		}
		nr = appendBlob(nr, pb)
		nr = appendBlob(nr, nil) // no key points
	}
	b = appendBlob(b, nr)
	if !hashRef.valid {
		b = binary.LittleEndian.AppendUint32(b, hashOffsetAbsent)
	} else {
		b = binary.LittleEndian.AppendUint32(b, hashRef.inUnitOffset)
		b = binary.LittleEndian.AppendUint64(b, hashRef.unitOffset)
		b = binary.LittleEndian.AppendUint32(b, hashRef.storedSpan)
	}
	if len(childIDs) > 0 {
		var ids []byte
		for _, id := range childIDs {
			ids = binary.LittleEndian.AppendUint64(ids, id)
		}
		b = appendBlob(b, ids)
		for _, cb := range childBlobs {
			b = appendBlob(b, cb)
		}
	}
	return b
}

func buildSingleVolumeContainer(archiveID [8]byte, volumeKey [4]byte, dataStream []byte) []byte {
	const B = 512
	H := uint32(0x38)
	T := uint32((B - int(H)) / 3)
	nBlocks := (len(dataStream) + B - 1) / B
	var extents []allocExtent
	if nBlocks > 0 {
		extents = []allocExtent{{logical: 0, physical: 3, count: uint64(nBlocks)}}
	}
	tree := encodeAllocNodeForTest(8, 0, false, 0, 4, extents)
	rootBlk := buildRootBlock(B, 1, H, T, uint64(len(dataStream)), 0, tree)
	tibBuf := make([]byte, (3+nBlocks)*B)
	copy(tibBuf[0:], buildTestVolumeHeader(testHeaderSpec{
		length:    36,
		variant:   containerFlag,
		archiveID: archiveID,
		volumeKey: volumeKey,
		sequence:  1,
		field1C:   B,
	}))
	copy(tibBuf[B:2*B], rootBlk)
	copy(tibBuf[2*B:3*B], rootBlk)
	copy(tibBuf[3*B:], dataStream)
	return tibBuf
}

func TestCatalogSessionReplayInvalidationsAndLimits(t *testing.T) {
	// Session 1: aborted (0x0b) — its slice (id 99) must be discarded.
	var sess1 []byte
	sess1 = binary.LittleEndian.AppendUint16(sess1, metaTagSessionHeader)
	sess1 = append(sess1, make([]byte, 14)...)
	var stAbort []byte
	stAbort = binary.LittleEndian.AppendUint64(stAbort, 0)
	stAbort = appendBlob(stAbort, nil)
	stAbort = appendBlob(stAbort, binary.LittleEndian.AppendUint64(nil, 99))
	stAbort = appendBlob(stAbort, encodeItemBlobForTest([]residentAttr{{id: resAttrState, value: []byte{backupStateBackedUp}}}, nil, itemHashRef{}, nil, nil))
	sess1 = appendMetaCmd(sess1, metaTagSubtree, stAbort)
	sess1 = binary.LittleEndian.AppendUint16(sess1, metaTagSessionAbort)

	// Session 2: valid slice 10 (later invalidated by 0x48) and slice 20 with file 21
	// having 2 parts, later limited to 1 part by tag 0x4a across sessions.
	var sess2 []byte
	sess2 = binary.LittleEndian.AppendUint16(sess2, metaTagSessionHeader)
	sess2 = append(sess2, make([]byte, 14)...)
	// Unknown tag >= 0x40 must be skipped cleanly.
	sess2 = appendMetaCmd(sess2, 0x00fe, []byte("ignored-future-tag"))
	// Tag 0x80 dedup store skipped cleanly.
	sess2 = appendMetaCmd(sess2, metaTagDedupStore, appendBlob(nil, []byte("skip-me")))
	// Tag 0x0e sparse marker (no payload).
	sess2 = binary.LittleEndian.AppendUint16(sess2, metaTagMarker0E)

	file21 := encodeItemBlobForTest(
		[]residentAttr{
			{id: resAttrItemInfo, value: encodeResItemInfo("doc.txt", itemTypeRegular, 10, time.Unix(1700000000, 0).UTC())},
			{id: resAttrState, value: []byte{backupStateBackedUp}},
		},
		[]nonresAttr{{
			id: nonresAttrFileData,
			parts: []attrPart{
				{unitOffset: 0, inUnitOffset: 9, length: 5, storedSpan: 32},
				{unitOffset: 32, inUnitOffset: 9, length: 5, storedSpan: 32},
			},
		}},
		itemHashRef{}, nil, nil,
	)
	slice10 := encodeItemBlobForTest([]residentAttr{{id: resAttrState, value: []byte{backupStateBackedUp}}}, nil, itemHashRef{}, nil, nil)
	slice20 := encodeItemBlobForTest(
		[]residentAttr{{id: resAttrState, value: []byte{backupStateClosed}}},
		nil, itemHashRef{},
		[]uint64{21}, [][]byte{file21},
	)
	var stValid []byte
	stValid = binary.LittleEndian.AppendUint64(stValid, 0)
	stValid = appendBlob(stValid, nil)
	ids := binary.LittleEndian.AppendUint64(nil, 10)
	ids = binary.LittleEndian.AppendUint64(ids, 20)
	stValid = appendBlob(stValid, ids)
	stValid = appendBlob(stValid, slice10)
	stValid = appendBlob(stValid, slice20)
	sess2 = appendMetaCmd(sess2, metaTagSubtree, stValid)
	// Invalidate slice 10 via tag 0x48.
	sess2 = appendMetaCmd(sess2, metaTagInvalidated, binary.LittleEndian.AppendUint64(nil, 10))
	// Limit item 21 attr index 0 to 2 parts first, then 1 part in session 3.
	var lim2 []byte
	lim2 = binary.LittleEndian.AppendUint64(lim2, 21)
	lim2 = binary.LittleEndian.AppendUint32(lim2, 1)
	lim2 = binary.LittleEndian.AppendUint32(lim2, 0)
	lim2 = binary.LittleEndian.AppendUint32(lim2, 2)
	sess2 = appendMetaCmd(sess2, metaTagPartLimits, lim2)
	sess2 = binary.LittleEndian.AppendUint16(sess2, metaTagSessionEnd)
	sess2 = binary.LittleEndian.AppendUint64(sess2, 21)

	// Session 3: tighter 0x4a part limit (1 part) for item 21 attr index 0.
	var sess3 []byte
	var lim1 []byte
	lim1 = binary.LittleEndian.AppendUint64(lim1, 21)
	lim1 = binary.LittleEndian.AppendUint32(lim1, 1)
	lim1 = binary.LittleEndian.AppendUint32(lim1, 0)
	lim1 = binary.LittleEndian.AppendUint32(lim1, 1)
	sess3 = appendMetaCmd(sess3, metaTagPartLimits, lim1)
	sess3 = binary.LittleEndian.AppendUint16(sess3, metaTagSessionEnd)
	sess3 = binary.LittleEndian.AppendUint64(sess3, 21)

	all := append(append(sess1, sess2...), sess3...)
	cat, err := buildContainerCatalog(metadataScan{data: all})
	if err != nil {
		t.Fatalf("buildContainerCatalog: %v", err)
	}
	if len(cat.slices) != 1 || cat.slices[0].rootNode.id != 20 {
		t.Fatalf("slices = %+v, want single slice id 20", cat.slices)
	}
	if len(cat.slices[0].entries) != 1 || len(cat.slices[0].entries[0].node.nonresAttrs[0].parts) != 1 {
		t.Fatalf("item 21 parts after 0x4a limit = %+v, want 1 part", cat.slices[0].entries)
	}

	// Unknown command tag < 0x40 must fail.
	badTag := binary.LittleEndian.AppendUint16(nil, 0x0019)
	if _, err := buildContainerCatalog(metadataScan{data: badTag}); err == nil {
		t.Fatal("expected error for unknown tag < 0x40")
	}

	// Unterminated session at EOF is discarded and flagged as incomplete.
	var unterm []byte
	unterm = binary.LittleEndian.AppendUint16(unterm, metaTagSessionHeader)
	unterm = append(unterm, make([]byte, 14)...)
	untermCat, err := buildContainerCatalog(metadataScan{data: unterm})
	if err != nil || !untermCat.incomplete || len(untermCat.slices) != 0 {
		t.Fatalf("unterminated-only catalog = (%+v, %v), want incomplete with 0 slices", untermCat, err)
	}

	// End-to-end check for a container with zero complete slices and a trailing
	// unterminated session: Info warns with 0 slices; List, Extract, and Verify fail.
	untermDir := t.TempDir()
	untermTib := filepath.Join(untermDir, "only-unterm.tib")
	uBuf := buildSingleVolumeContainer([8]byte{1, 2, 3, 4, 5, 6, 7, 8}, [4]byte{1, 1, 1, 1}, nil)
	if err := os.WriteFile(untermTib, uBuf, 0o600); err != nil {
		t.Fatal(err)
	}
	uMeta := buildUnit(unitTypeMetadata, unitCompZlib, wrapSubstream(0x00, unterm), true, 0)
	if err := os.WriteFile(untermTib+".metadata", uMeta, 0o600); err != nil {
		t.Fatal(err)
	}
	uArch := openArchive(t, untermTib)
	var uWarns []string
	uInfo, err := uArch.Info(InfoOptions{Warn: func(msg string) { uWarns = append(uWarns, msg) }})
	if err != nil || len(uInfo.Snapshots) != 0 || len(uWarns) != 1 {
		t.Fatalf("Info(unterm-only) = (slices=%d, warns=%v, err=%v)", len(uInfo.Snapshots), uWarns, err)
	}
	if _, err := uArch.OpenSnapshot(t.Context(), SnapshotOptions{}); !errors.Is(err, errUnterminatedSession) {
		t.Fatalf("OpenSnapshot(unterm-only) err = %v, want errUnterminatedSession", err)
	}
	for _, slice := range []int{0, 1} {
		if _, err := uArch.Verify(context.Background(), VerifyOptions{Snapshot: slice}); !errors.Is(err, errUnterminatedSession) {
			t.Fatalf("Verify(unterm-only, slice %d) err = %v, want errUnterminatedSession", slice, err)
		}
	}

	// Slice 3 linking to an invalidated slice 2 (ended with 0x0c) whose prior
	// slice 1 is live must still be classified as incremental.
	makeSliceSubtree := func(sliceID uint64) []byte {
		node := encodeItemBlobForTest([]residentAttr{{id: resAttrState, value: []byte{backupStateBackedUp}}}, nil, itemHashRef{}, nil, nil)
		var st []byte
		st = binary.LittleEndian.AppendUint64(st, 0)
		st = appendBlob(st, nil)
		st = appendBlob(st, binary.LittleEndian.AppendUint64(nil, sliceID))
		st = appendBlob(st, node)
		return st
	}
	makeLink := func(from, to uint64) []byte {
		var fwd, rev []byte
		fwd = binary.LittleEndian.AppendUint64(fwd, from)
		fwd = binary.LittleEndian.AppendUint64(fwd, to)
		rev = binary.LittleEndian.AppendUint64(rev, to)
		rev = binary.LittleEndian.AppendUint64(rev, from)
		var lb []byte
		lb = binary.LittleEndian.AppendUint16(lb, linkTypePriorVersion)
		lb = appendBlob(lb, fwd)
		lb = appendBlob(lb, rev)
		lb = appendBlob(lb, nil)
		return lb
	}
	var chain []byte
	chain = appendMetaCmd(chain, metaTagSubtree, makeSliceSubtree(1))
	chain = binary.LittleEndian.AppendUint16(chain, metaTagSessionEnd)
	chain = binary.LittleEndian.AppendUint64(chain, 1)
	chain = appendMetaCmd(chain, metaTagSubtree, makeSliceSubtree(2))
	chain = appendMetaCmd(chain, metaTagLinks, makeLink(2, 1))
	chain = binary.LittleEndian.AppendUint16(chain, metaTagSessionIncC)
	chain = binary.LittleEndian.AppendUint64(chain, 2)
	chain = appendMetaCmd(chain, metaTagSubtree, makeSliceSubtree(3))
	chain = appendMetaCmd(chain, metaTagLinks, makeLink(3, 2))
	chain = binary.LittleEndian.AppendUint16(chain, metaTagSessionEnd)
	chain = binary.LittleEndian.AppendUint64(chain, 3)
	chain = appendMetaCmd(chain, metaTagInvalidated, binary.LittleEndian.AppendUint64(nil, 2))
	chain = binary.LittleEndian.AppendUint16(chain, metaTagSessionEnd)
	chain = binary.LittleEndian.AppendUint64(chain, 3)

	chainCat, err := buildContainerCatalog(metadataScan{data: chain})
	if err != nil {
		t.Fatalf("buildContainerCatalog(invalidated intermediate): %v", err)
	}
	if len(chainCat.slices) != 2 || chainCat.slices[0].kind != "full" || chainCat.slices[1].kind != "incremental" {
		t.Fatalf("slices = %+v, want [full, incremental]", chainCat.slices)
	}
}

func TestCatalogHashesPOSIXXattrAndWindowsStreams(t *testing.T) {
	// 1. Hash payload verification across all three encodings (0x40, 0x80, 0xc0).
	dataBytes := []byte("0123456789ABCDEF")
	dataUnit := buildUnit(unitTypeStandalone, unitCompRaw, wrapSubstream(0xb0, append([]byte{0xc0, 4, 0, 0, 0}, dataBytes...)), false, 0)

	makeHashUnit := func(enc byte, sizes []uint32, corruptDigest bool) []byte {
		var hp []byte
		hp = append(hp, hashPayloadMagic)
		hp = binary.LittleEndian.AppendUint64(hp, 42) // itemID
		hp = binary.LittleEndian.AppendUint32(hp, 1)  // attrCount
		hp = binary.LittleEndian.AppendUint32(hp, nonresAttrFileData)
		hp = binary.LittleEndian.AppendUint32(hp, 1) // partCount
		hp = binary.LittleEndian.AppendUint64(hp, 0) // unitOffset
		hp = binary.LittleEndian.AppendUint32(hp, 9) // inUnitOffset
		hp = binary.LittleEndian.AppendUint32(hp, uint32(len(dataBytes)))
		hp = binary.LittleEndian.AppendUint32(hp, uint32(len(dataUnit)))
		hp = append(hp, enc)
		hp = binary.LittleEndian.AppendUint32(hp, uint32(len(sizes)))
		switch enc {
		case hashBlockSizesEach:
			for _, s := range sizes {
				hp = binary.LittleEndian.AppendUint32(hp, s)
			}
		case hashBlockSizeSingle:
			hp = binary.LittleEndian.AppendUint32(hp, sizes[0])
		case hashBlockSizeTail:
			hp = binary.LittleEndian.AppendUint32(hp, sizes[0])
			hp = binary.LittleEndian.AppendUint32(hp, sizes[len(sizes)-1])
		}
		off := 0
		for _, s := range sizes {
			sum := md5.Sum(dataBytes[off : off+int(s)])
			if corruptDigest {
				sum[0] ^= 0xff
			}
			hp = append(hp, sum[:]...)
			off += int(s)
		}
		return buildUnit(unitTypeStandalone, unitCompRaw, wrapSubstream(0x00, hp), false, 0)
	}

	for _, tc := range []struct {
		name  string
		enc   byte
		sizes []uint32
	}{
		{"0x40 per-block", hashBlockSizesEach, []uint32{3, 5, 8}},
		{"0x80 single-size", hashBlockSizeSingle, []uint32{4, 4, 4, 4}},
		{"0xc0 normal-and-tail", hashBlockSizeTail, []uint32{6, 6, 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hu := makeHashUnit(tc.enc, tc.sizes, false)
			stream := append(bytes.Clone(dataUnit), hu...)
			us, err := openUnitStream(bytes.NewReader(stream))
			if err != nil {
				t.Fatal(err)
			}
			ref := itemHashRef{valid: true, unitOffset: uint64(len(dataUnit)), inUnitOffset: 4, storedSpan: uint32(len(hu))}
			node := &itemNode{
				id:          42,
				nonresAttrs: []nonresAttr{{id: nonresAttrFileData, parts: []attrPart{{unitOffset: 0, inUnitOffset: 9, length: uint32(len(dataBytes)), storedSpan: uint32(len(dataUnit))}}}},
				hashRef:     ref,
			}
			bound, err := loadBoundHashes(us, node, nil)
			if err != nil {
				t.Fatalf("loadBoundHashes: %v", err)
			}
			if _, err := streamAndVerifyAttr(context.Background(), us, node.id, &node.nonresAttrs[0], bound[nonresAttrFileData], nil, nil); err != nil {
				t.Fatalf("streamAndVerifyAttr: %v", err)
			}

			// Corrupt MD5 digest must fail during streaming verification.
			huBad := makeHashUnit(tc.enc, tc.sizes, true)
			streamBad := append(bytes.Clone(dataUnit), huBad...)
			usBad, _ := openUnitStream(bytes.NewReader(streamBad))
			nodeBad := &itemNode{
				id:          42,
				nonresAttrs: node.nonresAttrs,
				hashRef:     itemHashRef{valid: true, unitOffset: uint64(len(dataUnit)), inUnitOffset: 4, storedSpan: uint32(len(huBad))},
			}
			boundBad, err := loadBoundHashes(usBad, nodeBad, nil)
			if err != nil {
				t.Fatalf("loadBoundHashes(bad): %v", err)
			}
			if _, err := streamAndVerifyAttr(context.Background(), usBad, nodeBad.id, &nodeBad.nonresAttrs[0], boundBad[nonresAttrFileData], nil, nil); err == nil {
				t.Fatal("expected MD5 mismatch error")
			}
		})
	}

	// 2. POSIX attribute 6 for devices (28 bytes) and symlinks (24 + 2*n).
	var devRaw []byte
	devRaw = binary.LittleEndian.AppendUint32(devRaw, 28)
	devRaw = binary.LittleEndian.AppendUint32(devRaw, itemTypeCharDev)
	devRaw = binary.LittleEndian.AppendUint32(devRaw, 0)
	devRaw = binary.LittleEndian.AppendUint32(devRaw, 0)
	devRaw = binary.LittleEndian.AppendUint32(devRaw, 0o666)
	devRaw = binary.LittleEndian.AppendUint32(devRaw, 3)
	devRaw = binary.LittleEndian.AppendUint32(devRaw, 2)
	pa, err := decodePOSIXAttr(devRaw)
	if err != nil || pa.fileType != itemTypeCharDev || pa.major != 3 || pa.minor != 2 {
		t.Fatalf("decodePOSIXAttr(device) = (%+v, %v)", pa, err)
	}

	target := "../hello.txt"
	tU16 := encodeUTF16LEBytes(target)
	var symRaw []byte
	symRaw = binary.LittleEndian.AppendUint32(symRaw, uint32(24+len(tU16)))
	symRaw = binary.LittleEndian.AppendUint32(symRaw, itemTypeSymlink)
	symRaw = binary.LittleEndian.AppendUint32(symRaw, 501)
	symRaw = binary.LittleEndian.AppendUint32(symRaw, 20)
	symRaw = binary.LittleEndian.AppendUint32(symRaw, 0o777)
	symRaw = binary.LittleEndian.AppendUint16(symRaw, uint16(len(target)))
	symRaw = append(symRaw, tU16...)
	symRaw = binary.LittleEndian.AppendUint16(symRaw, 0)
	paSym, err := decodePOSIXAttr(symRaw)
	if err != nil || paSym.target != target {
		t.Fatalf("decodePOSIXAttr(symlink) = (%+v, %v)", paSym, err)
	}
	if got := itemKindName(itemTypeSymlink); got != "link" {
		t.Fatalf("itemKindName(itemTypeSymlink) = %q, want %q", got, "link")
	}

	// 3. Extended attribute 7 decoding.
	var xRaw []byte
	xName := append([]byte("user.tag"), 0)
	xVal := []byte("hello-xattr")
	xRaw = binary.LittleEndian.AppendUint16(xRaw, uint16(len(xName)))
	xRaw = binary.LittleEndian.AppendUint64(xRaw, uint64(len(xVal)))
	xRaw = append(xRaw, xName...)
	xRaw = append(xRaw, xVal...)
	var xdec xattrDecoder
	if _, err := xdec.Write(xRaw); err != nil {
		t.Fatalf("xattrDecoder.Write: %v", err)
	}
	if err := xdec.finalize(); err != nil || !slices.Equal(xdec.names, []string{"user.tag"}) {
		t.Fatalf("xattrDecoder = (%v, %v)", xdec.names, err)
	}

	// 4. Synthetic end-to-end container archive with Windows NTFS backup streams
	// (attribute 2), including a named stream skipped via OnNamedStream, plus
	// disk parameter UUID mismatch rejection.
	dir := t.TempDir()
	tibPath := filepath.Join(dir, "win-container.tib")
	metaPath := tibPath + ".metadata"

	var ntfsPayload []byte
	// Unnamed BACKUP_DATA (id=1) stream: "win-in-container"
	winContent := []byte("win-in-container")
	ntfsPayload = binary.LittleEndian.AppendUint32(ntfsPayload, ntfsData)
	ntfsPayload = binary.LittleEndian.AppendUint32(ntfsPayload, 0)
	ntfsPayload = binary.LittleEndian.AppendUint64(ntfsPayload, uint64(len(winContent)))
	ntfsPayload = binary.LittleEndian.AppendUint32(ntfsPayload, 0)
	ntfsPayload = append(ntfsPayload, winContent...)
	// Named alternate data stream ":zone"
	adsName := encodeUTF16LEBytes(":zone")
	adsVal := []byte("Internet")
	ntfsPayload = binary.LittleEndian.AppendUint32(ntfsPayload, ntfsAlternateData)
	ntfsPayload = binary.LittleEndian.AppendUint32(ntfsPayload, 0)
	ntfsPayload = binary.LittleEndian.AppendUint64(ntfsPayload, uint64(len(adsVal)))
	ntfsPayload = binary.LittleEndian.AppendUint32(ntfsPayload, uint32(len(adsName)))
	ntfsPayload = append(ntfsPayload, adsName...)
	ntfsPayload = append(ntfsPayload, adsVal...)

	winUnit := buildUnit(unitTypeStandalone, unitCompZlib, wrapSubstream(0xb0, append([]byte{0xc0, 2, 0, 0, 0}, ntfsPayload...)), false, 0)

	tibBuf := buildSingleVolumeContainer([8]byte{9, 8, 7, 6, 5, 4, 3, 2}, [4]byte{1, 2, 3, 4}, winUnit)
	if err := os.WriteFile(tibPath, tibBuf, 0o600); err != nil {
		t.Fatal(err)
	}

	// Build metadata session with source C:\ -> note.txt using attribute 2.
	var srcVal []byte
	srcPathU16 := encodeUTF16LEBytes("C:")
	srcVal = binary.LittleEndian.AppendUint16(srcVal, uint16(len(srcPathU16)/2))
	srcVal = binary.LittleEndian.AppendUint16(srcVal, '\\')
	srcVal = binary.LittleEndian.AppendUint32(srcVal, sourceTypeFiles)
	srcVal = append(srcVal, srcPathU16...)

	fileNode := encodeItemBlobForTest(
		[]residentAttr{
			{id: resAttrItemInfo, value: encodeResItemInfo("note.txt", itemTypeRegular, uint64(len(winContent)), time.Date(2025, 2, 3, 4, 5, 6, 0, time.UTC))},
			{id: resAttrState, value: []byte{backupStateBackedUp}},
		},
		[]nonresAttr{{
			id:    nonresAttrWinData,
			parts: []attrPart{{unitOffset: 0, inUnitOffset: 9, length: uint32(len(ntfsPayload)), storedSpan: uint32(len(winUnit))}},
		}},
		itemHashRef{}, nil, nil,
	)
	srcNode := encodeItemBlobForTest(
		[]residentAttr{
			{id: resAttrItemInfo, value: encodeResItemInfo("C:", itemTypeSourceRoot, 0, time.Time{})},
			{id: resAttrSource, value: srcVal},
		},
		nil, itemHashRef{},
		[]uint64{3}, [][]byte{fileNode},
	)
	sliceUUID := make([]byte, 25)
	copy(sliceUUID[:16], bytes.Repeat([]byte{0xab}, 16))
	sliceNode := encodeItemBlobForTest(
		[]residentAttr{
			{id: resAttrState, value: []byte{backupStateBackedUp}},
			{id: resAttrSliceInfo, value: sliceUUID},
		},
		nil, itemHashRef{},
		[]uint64{2}, [][]byte{srcNode},
	)
	var st []byte
	st = binary.LittleEndian.AppendUint64(st, 0)
	st = appendBlob(st, nil)
	st = appendBlob(st, binary.LittleEndian.AppendUint64(nil, 1))
	st = appendBlob(st, sliceNode)
	var metaCmds []byte
	metaCmds = binary.LittleEndian.AppendUint16(metaCmds, metaTagSessionHeader)
	metaCmds = append(metaCmds, make([]byte, 14)...)
	metaCmds = appendMetaCmd(metaCmds, metaTagSubtree, st)
	metaCmds = binary.LittleEndian.AppendUint16(metaCmds, metaTagSessionEnd)
	metaCmds = binary.LittleEndian.AppendUint64(metaCmds, 3)

	metaUnit := buildUnit(unitTypeMetadata, unitCompZlib, wrapSubstream(0x00, metaCmds), true, 0)
	if err := os.WriteFile(metaPath, metaUnit, 0o600); err != nil {
		t.Fatal(err)
	}

	arch := openArchive(t, tibPath)
	if _, err := arch.Verify(context.Background(), VerifyOptions{}); err != nil {
		t.Fatalf("Verify(win-container): %v", err)
	}
	winSl := openSlice(t, arch, SnapshotOptions{})
	var topPaths []string
	for item, err := range winSl.List(t.Context(), ListOptions{}) {
		if err != nil {
			t.Fatalf("List(win-container): %v", err)
		}
		topPaths = append(topPaths, item.Path)
	}
	if !slices.Equal(topPaths, []string{"C:"}) {
		t.Fatalf("List(win-container) top level = %q, want [C:]", topPaths)
	}
	var namedStreams []string
	dest := t.TempDir()
	sum, err := winSl.Extract(context.Background(), ExtractOptions{
		Dest: dest,
		OnNamedStream: func(path, name string) {
			namedStreams = append(namedStreams, path+name)
		},
	})
	if err != nil {
		t.Fatalf("Extract(win-container): %v", err)
	}
	if sum.Extracted != 1 || sum.SkippedNamedStreams != 1 || len(namedStreams) != 1 {
		t.Fatalf("Extract summary = %+v named=%v", sum, namedStreams)
	}
	gotData, err := os.ReadFile(filepath.Join(dest, "C", "note.txt"))
	if err != nil || !bytes.Equal(gotData, winContent) {
		t.Fatalf("extracted win content = (%q, %v), want %q", gotData, err, winContent)
	}

	// 5. Disk parameters UUID disagreeing with resident 0x80 UUID must fail.
	diskRec := buildSliceDirRecord(append(encodeTag(tagDisk, nil), encodeUintTag(tagSectorSize, 512)...))
	wrongGUID := buildSliceDirRecord(encodeTag(tagUUID, bytes.Repeat([]byte{0xcd}, 16)))
	badSliceNode := encodeItemBlobForTest(
		[]residentAttr{
			{id: resAttrState, value: []byte{backupStateBackedUp}},
			{id: resAttrSliceInfo, value: sliceUUID},
			{id: resAttrDiskParams, value: append(diskRec, wrongGUID...)},
		},
		nil, itemHashRef{}, nil, nil,
	)
	var badST []byte
	badST = binary.LittleEndian.AppendUint64(badST, 0)
	badST = appendBlob(badST, nil)
	badST = appendBlob(badST, binary.LittleEndian.AppendUint64(nil, 1))
	badST = appendBlob(badST, badSliceNode)
	var badCmds []byte
	badCmds = appendMetaCmd(badCmds, metaTagSubtree, badST)
	badCmds = binary.LittleEndian.AppendUint16(badCmds, metaTagSessionEnd)
	badCmds = binary.LittleEndian.AppendUint64(badCmds, 1)
	if _, err := buildContainerCatalog(metadataScan{data: badCmds}); err == nil {
		t.Fatal("expected error when attribute 0xa0 slice UUID disagrees with attribute 0x80")
	}
}

func TestCatalogSecurityAndIntegrityRegressions(t *testing.T) {
	t.Parallel()
	// Helper to write a minimal single-file synthetic container archive.
	type synthSpec struct {
		fileContent     []byte
		declaredSize    uint64
		storedPartLen   uint32
		redirectPartOff uint64
		corruptDataByte bool
		corruptVolCRC   bool
		multiUnit       bool
		corruptContIdx  bool
	}
	buildArchive := func(t *testing.T, sp synthSpec) string {
		t.Helper()
		dir := t.TempDir()
		tibPath := filepath.Join(dir, "test.tib")
		metaPath := tibPath + ".metadata"

		orig := sp.fileContent
		stored := bytes.Clone(orig)
		if sp.corruptDataByte {
			stored[0] ^= 0xff
		}

		var dataStream []byte
		var part attrPart
		var idxEntries []dataUnitIndexEntry

		if sp.multiUnit {
			mid := len(stored) / 2
			u1 := buildUnit(unitTypeMultiFirst, unitCompZlib, wrapSubstream(0xb0, append([]byte{0xc0, 4, 0, 0, 0}, stored[:mid]...)), false, 0)
			u2 := buildUnit(unitTypeMultiFinal, unitCompZlib, wrapSubstream(0xb0, stored[mid:]), false, 0)
			off1 := uint64(len(dataStream))
			dataStream = append(dataStream, u1...)
			off2 := uint64(len(dataStream))
			dataStream = append(dataStream, u2...)
			part = attrPart{unitOffset: off1, inUnitOffset: 9, length: uint32(len(stored)), storedSpan: uint32(len(u1) + len(u2))}

			// Decode u1 and u2 header words / unpacked lengths for 0x70 index.
			usTmp, _ := openUnitStream(bytes.NewReader(dataStream))
			du1, _ := usTmp.readUnit(int64(off1))
			du2, _ := usTmp.readUnit(int64(off2))
			u2Len := uint32(len(du2.payload))
			if sp.corruptContIdx {
				u2Len++
			}
			idxEntries = []dataUnitIndexEntry{
				{offset: off1, headerWord: du1.shortWord, unpackedLen: uint32(len(du1.payload))},
				{offset: off2, headerWord: du2.shortWord, unpackedLen: u2Len},
			}
		} else {
			u1 := buildUnit(unitTypeStandalone, unitCompZlib, wrapSubstream(0xb0, append([]byte{0xc0, 4, 0, 0, 0}, stored...)), false, 0)
			uAlt := buildUnit(unitTypeStandalone, unitCompZlib, wrapSubstream(0xb0, append([]byte{0xc0, 4, 0, 0, 0}, bytes.Repeat([]byte{'Z'}, len(stored))...)), false, 0)
			dataStream = append(dataStream, u1...)
			altOff := uint64(len(dataStream))
			dataStream = append(dataStream, uAlt...)
			partLen := uint32(len(stored))
			if sp.storedPartLen != 0 {
				partLen = sp.storedPartLen
			}
			partOff := uint64(0)
			if sp.redirectPartOff != 0 {
				partOff = altOff
			}
			part = attrPart{unitOffset: partOff, inUnitOffset: 9, length: partLen, storedSpan: uint32(len(u1))}
		}

		// Build hash payload referencing the original unit (offset 0, original MD5).
		var hp []byte
		hp = append(hp, hashPayloadMagic)
		hp = binary.LittleEndian.AppendUint64(hp, 2) // itemID
		hp = binary.LittleEndian.AppendUint32(hp, 1) // attrCount
		hp = binary.LittleEndian.AppendUint32(hp, nonresAttrFileData)
		hp = binary.LittleEndian.AppendUint32(hp, 1) // partCount
		hp = binary.LittleEndian.AppendUint64(hp, 0) // original unitOffset 0
		hp = binary.LittleEndian.AppendUint32(hp, 9)
		hp = binary.LittleEndian.AppendUint32(hp, uint32(len(orig)))
		hp = binary.LittleEndian.AppendUint32(hp, part.storedSpan)
		hp = append(hp, hashBlockSizeSingle)
		hp = binary.LittleEndian.AppendUint32(hp, 1)
		hp = binary.LittleEndian.AppendUint32(hp, uint32(len(orig)))
		sum := md5.Sum(orig)
		hp = append(hp, sum[:]...)
		hashUnit := buildUnit(unitTypeStandalone, unitCompRaw, wrapSubstream(0x00, hp), false, 0)
		hashOff := uint64(len(dataStream))
		dataStream = append(dataStream, hashUnit...)

		tibBuf := buildSingleVolumeContainer([8]byte{4, 3, 2, 1, 8, 7, 6, 5}, [4]byte{1, 1, 1, 1}, dataStream)
		if sp.corruptVolCRC {
			tibBuf[0x18] ^= 0xff
		}
		if err := os.WriteFile(tibPath, tibBuf, 0o600); err != nil {
			t.Fatal(err)
		}

		declSize := uint64(len(orig))
		if sp.declaredSize != 0 {
			declSize = sp.declaredSize
		}
		fileNode := encodeItemBlobForTest(
			[]residentAttr{
				{id: resAttrItemInfo, value: encodeResItemInfo("file.bin", itemTypeRegular, declSize, time.Unix(1700000000, 0).UTC())},
				{id: resAttrState, value: []byte{backupStateBackedUp}},
			},
			[]nonresAttr{{id: nonresAttrFileData, parts: []attrPart{part}}},
			itemHashRef{valid: true, unitOffset: hashOff, inUnitOffset: 4, storedSpan: uint32(len(hashUnit))},
			nil, nil,
		)
		sliceNode := encodeItemBlobForTest(
			[]residentAttr{{id: resAttrState, value: []byte{backupStateBackedUp}}},
			nil, itemHashRef{},
			[]uint64{2}, [][]byte{fileNode},
		)
		var st []byte
		st = binary.LittleEndian.AppendUint64(st, 0)
		st = appendBlob(st, nil)
		st = appendBlob(st, binary.LittleEndian.AppendUint64(nil, 1))
		st = appendBlob(st, sliceNode)

		var cmds []byte
		cmds = binary.LittleEndian.AppendUint16(cmds, metaTagSessionHeader)
		cmds = append(cmds, make([]byte, 14)...)
		if len(idxEntries) > 0 {
			var idxBlob []byte
			idxBlob = binary.LittleEndian.AppendUint64(idxBlob, idxEntries[0].offset)
			idxBlob = binary.LittleEndian.AppendUint64(idxBlob, idxEntries[len(idxEntries)-1].offset)
			var rawEntries []byte
			for _, e := range idxEntries {
				rawEntries = binary.LittleEndian.AppendUint64(rawEntries, e.offset)
				rawEntries = binary.LittleEndian.AppendUint32(rawEntries, e.headerWord)
				rawEntries = binary.LittleEndian.AppendUint32(rawEntries, e.unpackedLen)
			}
			idxBlob = appendBlob(idxBlob, rawEntries)
			cmds = appendMetaCmd(cmds, metaTagUnitIndex, idxBlob)
		}
		cmds = appendMetaCmd(cmds, metaTagSubtree, st)
		cmds = binary.LittleEndian.AppendUint16(cmds, metaTagSessionEnd)
		cmds = binary.LittleEndian.AppendUint64(cmds, 2)

		metaUnit := buildUnit(unitTypeMetadata, unitCompZlib, wrapSubstream(0x00, cmds), true, 0)
		if err := os.WriteFile(metaPath, metaUnit, 0o600); err != nil {
			t.Fatal(err)
		}
		return tibPath
	}

	sample := []byte("0123456789abcdefghijklmnopqrstuvwxyz")

	// Finding 1a: redirected part descriptor rejected by BOTH Verify and Extract.
	t.Run("redirected part descriptor", func(t *testing.T) {
		p := buildArchive(t, synthSpec{fileContent: sample, redirectPartOff: 1})
		arch := openArchive(t, p)
		if _, err := arch.Verify(context.Background(), VerifyOptions{}); err == nil {
			t.Fatal("Verify accepted redirected part descriptor")
		}
		dest := t.TempDir()
		extractOneFailure(t, arch, dest, "file.bin", "")
		if _, err := os.Stat(filepath.Join(dest, "file.bin")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("Extract published file despite hash binding failure")
		}
	})

	// Finding 1b: corrupted file byte recompressed with valid zlib rejected by Extract too.
	t.Run("corrupted content rejected by Extract", func(t *testing.T) {
		p := buildArchive(t, synthSpec{fileContent: sample, corruptDataByte: true})
		arch := openArchive(t, p)
		if _, err := arch.Verify(context.Background(), VerifyOptions{}); err == nil {
			t.Fatal("Verify accepted corrupted content")
		}
		dest := t.TempDir()
		extractOneFailure(t, arch, dest, "file.bin", "")
		if _, err := os.Stat(filepath.Join(dest, "file.bin")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("Extract left corrupted file on disk")
		}
		assertNoTempFiles(t, dest)
	})

	// Finding 3: shortened file-data part rejected by BOTH Verify and Extract.
	t.Run("shortened part size mismatch", func(t *testing.T) {
		p := buildArchive(t, synthSpec{fileContent: sample, storedPartLen: uint32(len(sample) - 1)})
		arch := openArchive(t, p)
		if _, err := arch.Verify(context.Background(), VerifyOptions{}); err == nil {
			t.Fatal("Verify accepted shortened file part")
		}
		extractOneFailure(t, arch, t.TempDir(), "file.bin", "")
	})

	// Finding 4: invalid volume header checksum rejected by Verify.
	t.Run("invalid volume header checksum", func(t *testing.T) {
		p := buildArchive(t, synthSpec{fileContent: sample, corruptVolCRC: true})
		arch := openArchive(t, p)
		if _, err := arch.Verify(context.Background(), VerifyOptions{}); err == nil {
			t.Fatal("Verify accepted invalid volume header checksum")
		}
	})

	// Finding 5: corrupted continuation unit index rejected by Verify -slice 1.
	t.Run("corrupted continuation unit index in slice verify", func(t *testing.T) {
		p := buildArchive(t, synthSpec{fileContent: sample, multiUnit: true, corruptContIdx: true})
		arch := openArchive(t, p)
		if _, err := arch.Verify(context.Background(), VerifyOptions{Snapshot: 1}); err == nil {
			t.Fatal("Verify(Slice: 1) accepted corrupted continuation unit index entry")
		}
	})

	// Finding 2: broken forward/reverse links and unapplicable deletions rejected.
	t.Run("link consistency and deletion validation", func(t *testing.T) {
		// 2a: Forward/reverse link mismatch in tag 0x50.
		var linkBlob []byte
		linkBlob = binary.LittleEndian.AppendUint16(linkBlob, linkTypePriorVersion)
		var fwd, rev []byte
		fwd = binary.LittleEndian.AppendUint64(fwd, 22)
		fwd = binary.LittleEndian.AppendUint64(fwd, 999)
		rev = binary.LittleEndian.AppendUint64(rev, 6)
		rev = binary.LittleEndian.AppendUint64(rev, 22)
		linkBlob = appendBlob(linkBlob, fwd)
		linkBlob = appendBlob(linkBlob, rev)
		linkBlob = appendBlob(linkBlob, nil)
		if _, err := parseLinksBlob(linkBlob, nil); err == nil {
			t.Fatal("expected error for forward/reverse link mismatch")
		}

		// 2b: Matching forward/reverse link pointing to nonexistent item 999.
		var cmds []byte
		s1 := encodeItemBlobForTest(
			[]residentAttr{{id: resAttrState, value: []byte{backupStateBackedUp}}},
			nil, itemHashRef{},
			[]uint64{6}, [][]byte{
				encodeItemBlobForTest([]residentAttr{
					{id: resAttrItemInfo, value: encodeResItemInfo("doomed.txt", itemTypeRegular, 0, time.Time{})},
					{id: resAttrState, value: []byte{backupStateBackedUp}},
				}, nil, itemHashRef{}, nil, nil),
			},
		)
		s2 := encodeItemBlobForTest(
			[]residentAttr{{id: resAttrState, value: []byte{backupStateBackedUp}}},
			nil, itemHashRef{},
			[]uint64{22}, [][]byte{
				encodeItemBlobForTest([]residentAttr{
					{id: resAttrItemInfo, value: encodeResItemInfo("doomed.txt", itemTypeRegular, 0, time.Time{})},
					{id: resAttrState, value: []byte{backupStateDeleted}},
				}, nil, itemHashRef{}, nil, nil),
			},
		)
		var st []byte
		st = binary.LittleEndian.AppendUint64(st, 0)
		st = appendBlob(st, nil)
		ids := binary.LittleEndian.AppendUint64(nil, 1)
		ids = binary.LittleEndian.AppendUint64(ids, 2)
		st = appendBlob(st, ids)
		st = appendBlob(st, s1)
		st = appendBlob(st, s2)
		cmds = appendMetaCmd(cmds, metaTagSubtree, st)

		var badLinks []byte
		badLinks = binary.LittleEndian.AppendUint16(badLinks, linkTypePriorVersion)
		var f2, r2 []byte
		f2 = binary.LittleEndian.AppendUint64(f2, 2)
		f2 = binary.LittleEndian.AppendUint64(f2, 1)
		f2 = binary.LittleEndian.AppendUint64(f2, 22)
		f2 = binary.LittleEndian.AppendUint64(f2, 999)
		r2 = binary.LittleEndian.AppendUint64(r2, 1)
		r2 = binary.LittleEndian.AppendUint64(r2, 2)
		r2 = binary.LittleEndian.AppendUint64(r2, 999)
		r2 = binary.LittleEndian.AppendUint64(r2, 22)
		badLinks = appendBlob(badLinks, f2)
		badLinks = appendBlob(badLinks, r2)
		badLinks = appendBlob(badLinks, nil)
		cmds = appendMetaCmd(cmds, metaTagLinks, badLinks)
		cmds = binary.LittleEndian.AppendUint16(cmds, metaTagSessionEnd)
		cmds = binary.LittleEndian.AppendUint64(cmds, 22)

		if _, err := buildContainerCatalog(metadataScan{data: cmds}); err == nil {
			t.Fatal("expected error for broken deletion prior-version link")
		}
	})

	// Step 6 finding 1: corrupt extended attribute fails Verify, but only warns
	// during Extract so intact file contents are still recovered.
	t.Run("corrupt xattr warns during Extract and fails Verify", func(t *testing.T) {
		dir := t.TempDir()
		tibPath := filepath.Join(dir, "bad-xattr.tib")
		metaPath := tibPath + ".metadata"

		content := []byte("intact-file-data")
		// Truncated xattr payload (declares 100-byte value, only 2 bytes present).
		var badXattr []byte
		badXattr = binary.LittleEndian.AppendUint16(badXattr, 5)
		badXattr = binary.LittleEndian.AppendUint64(badXattr, 100)
		badXattr = append(badXattr, 'u', '.', 'x', 'a', 0, 'O', 'K')

		uData := buildUnit(unitTypeStandalone, unitCompRaw, wrapSubstream(0xb0, append([]byte{0xc0, 4, 0, 0, 0}, content...)), false, 0)
		uXattr := buildUnit(unitTypeStandalone, unitCompRaw, wrapSubstream(0xb0, append([]byte{0xc0, 7, 0, 0, 0}, badXattr...)), false, 0)
		xattrOff := uint64(len(uData))
		dataStream := append(bytes.Clone(uData), uXattr...)

		tibBuf := buildSingleVolumeContainer([8]byte{7, 7, 7, 7, 1, 2, 3, 4}, [4]byte{1, 2, 3, 4}, dataStream)
		if err := os.WriteFile(tibPath, tibBuf, 0o600); err != nil {
			t.Fatal(err)
		}

		fileNode := encodeItemBlobForTest(
			[]residentAttr{
				{id: resAttrItemInfo, value: encodeResItemInfo("keep.txt", itemTypeRegular, uint64(len(content)), time.Unix(1700000000, 0).UTC())},
				{id: resAttrState, value: []byte{backupStateBackedUp}},
			},
			[]nonresAttr{
				{id: nonresAttrFileData, parts: []attrPart{{unitOffset: 0, inUnitOffset: 9, length: uint32(len(content)), storedSpan: uint32(len(uData))}}},
				{id: nonresAttrXattr, parts: []attrPart{{unitOffset: xattrOff, inUnitOffset: 9, length: uint32(len(badXattr)), storedSpan: uint32(len(uXattr))}}},
			},
			itemHashRef{}, nil, nil,
		)
		sliceNode := encodeItemBlobForTest(
			[]residentAttr{{id: resAttrState, value: []byte{backupStateBackedUp}}},
			nil, itemHashRef{}, []uint64{2}, [][]byte{fileNode},
		)
		var st []byte
		st = binary.LittleEndian.AppendUint64(st, 0)
		st = appendBlob(st, nil)
		st = appendBlob(st, binary.LittleEndian.AppendUint64(nil, 1))
		st = appendBlob(st, sliceNode)
		var cmds []byte
		cmds = binary.LittleEndian.AppendUint16(cmds, metaTagSessionHeader)
		cmds = append(cmds, make([]byte, 14)...)
		cmds = appendMetaCmd(cmds, metaTagSubtree, st)
		cmds = binary.LittleEndian.AppendUint16(cmds, metaTagSessionEnd)
		cmds = binary.LittleEndian.AppendUint64(cmds, 2)
		if err := os.WriteFile(metaPath, buildUnit(unitTypeMetadata, unitCompZlib, wrapSubstream(0x00, cmds), true, 0), 0o600); err != nil {
			t.Fatal(err)
		}

		arch := openArchive(t, tibPath)
		if _, err := arch.Verify(context.Background(), VerifyOptions{}); err == nil {
			t.Fatal("Verify should reject corrupt extended attributes")
		}
		var warns []string
		dest := t.TempDir()
		sl := openSlice(t, arch, SnapshotOptions{Warn: func(msg string) { warns = append(warns, msg) }})
		sum, err := sl.Extract(context.Background(), ExtractOptions{Dest: dest})
		if err != nil {
			t.Fatalf("Extract should recover intact file despite corrupt xattr: %v", err)
		}
		if sum.Extracted != 1 || len(warns) != 1 {
			t.Fatalf("Extract summary=%+v warns=%v, want 1 file and 1 warning", sum, warns)
		}
		got, err := os.ReadFile(filepath.Join(dest, "keep.txt"))
		if err != nil || !bytes.Equal(got, content) {
			t.Fatalf("recovered content = (%q, %v), want %q", got, err, content)
		}
		assertNoTempFiles(t, dest)
	})

	// Windows Nonstop (continuous) fixture: sidecar discovery (cdp1.data ->
	// cdp.metadata), repeated deletion in slice 3, cumulative 0x70/0x71 replay
	// across all 3 slices, and direct extraction of slice 3.
	t.Run("windows nonstop files 3 slices", func(t *testing.T) {
		cdpPath := filepath.Join(fixturesDir(t), "windows-nonstop-files-3slices", "cdp1.data")
		arch := openArchive(t, cdpPath)

		info, err := arch.Info(InfoOptions{})
		if err != nil {
			t.Fatalf("Info(cdp1.data): %v", err)
		}
		if len(info.Snapshots) != 3 {
			t.Fatalf("len(Slices) = %d, want 3", len(info.Snapshots))
		}
		if info.Snapshots[0].FileCount != 11 || info.Snapshots[1].FileCount != 10 || info.Snapshots[2].FileCount != 10 {
			t.Fatalf("unexpected slice file counts: %d, %d, %d",
				info.Snapshots[0].FileCount, info.Snapshots[1].FileCount, info.Snapshots[2].FileCount)
		}

		rep, err := arch.Verify(context.Background(), VerifyOptions{})
		if err != nil {
			t.Fatalf("Verify(all): %v", err)
		}
		if rep.SnapshotCount != 3 || rep.Files != 31 || rep.Dirs != 22 || rep.Chunks == 0 {
			t.Fatalf("unexpected Verify(all) report: %+v", rep)
		}
		for s := 1; s <= 3; s++ {
			srep, err := arch.Verify(context.Background(), VerifyOptions{Snapshot: s})
			if err != nil {
				t.Fatalf("Verify(slice %d): %v", s, err)
			}
			if srep.SnapshotCount != 1 {
				t.Fatalf("Verify(slice %d) SnapshotCount = %d, want 1", s, srep.SnapshotCount)
			}
		}

		baseHashes := map[string]string{
			"Users/test/Src/ads.txt":              "41ccf9594a47d0676712f3a996bc162a3debf82c765e99b54b793268b7949003",
			"Users/test/Src/hello.txt":            "225ba4ebd6f74f58835d4f5c42019ecccdd06eb5a56d549450d7636d3b59a2af",
			"Users/test/Src/hidden.txt":           "0eab384eb0562f1469b76c3bf5d6ee07151fbc1151152b873dee30efde43f7e3",
			"Users/test/Src/random-20k.bin":       "09b345c13824fd162edca422474e905bbc64bb06672dff476e7864c20ab1fd98",
			"Users/test/Src/readonly.txt":         "414bbdd698dbaea40ced285f6e34dda9f93a7b28fc30b18b5cff5e9d910f1fa3",
			"Users/test/Src/sub/deeper/leaf.txt":  "7ff9a17673821b61bc09f06885905aa31deffd05d230262e2a514e9e45d67446",
			"Users/test/Src/text-24k.txt":         "ae8294cc9438db162709c84f015c22b617074d1e44fcb15d60507cebcfa98a0a",
			"Users/test/Src/unicode-naïve-日本.txt": "cfba917bb45eea5ebd1635f52537eec06b6232489cf58c95cfb9a6f49454b631",
		}
		slice1Want := maps.Clone(baseHashes)
		slice1Want["Users/test/Src/doomed/gone.txt"] = "0170b238c83ecb476c5d75836583e1564244194a63577062e1f588669cf477f3"
		slice1Want["Users/test/Src/doomed/inner/gone2.txt"] = "c625f20897e7f7473da887d5213468ce3453bf26d1266d5166a7fccf47316564"
		slice1Want["Users/test/Src/evolving.txt"] = "22b8800559122a3425125da44cd2b117b6a3c1f0c627d3a3a90c3b350fe822d5"

		slice2Want := maps.Clone(baseHashes)
		slice2Want["Users/test/Src/evolving.txt"] = "0cc49adf0b771296f646ecd74923dbdf10c5240946d967736bb2a709d26c315f"
		slice2Want["Users/test/Src/fresh/new.txt"] = "65c76653ae3a921d760dc92dcf22dbe836d01bdf8e05abc3e00c6316b86dd2c5"

		slice3Want := maps.Clone(baseHashes)
		slice3Want["Users/test/Src/evolving.txt"] = "35f7095d3b40fbab0f368784a90d05130b095c7a4e7f32cab57584123e6f1889"
		slice3Want["Users/test/Src/fresh/new.txt"] = "65c76653ae3a921d760dc92dcf22dbe836d01bdf8e05abc3e00c6316b86dd2c5"

		for _, tc := range []struct {
			slice    int
			want     map[string]string
			evolving string
		}{
			{1, slice1Want, "version 1\r\n"},
			{2, slice2Want, "version 2, longer than before\r\n"},
			{3, slice3Want, "version 3\r\n"},
		} {
			dest := t.TempDir()
			var named []string
			sl := openSlice(t, arch, SnapshotOptions{Number: tc.slice})
			sum, err := sl.Extract(context.Background(), ExtractOptions{
				Dest: dest,
				OnNamedStream: func(path, name string) {
					named = append(named, path+name)
				},
			})
			if err != nil {
				t.Fatalf("Extract(slice %d): %v", tc.slice, err)
			}
			if sum.Extracted != len(tc.want) || sum.Skipped != 0 || sum.SkippedNamedStreams != 1 {
				t.Fatalf("Extract(slice %d) summary = %+v, want %d extracted, 0 skipped, 1 named stream", tc.slice, sum, len(tc.want))
			}
			if !slices.Equal(named, []string{"Users/test/Src/ads.txt:secret:$DATA"}) {
				t.Fatalf("Extract(slice %d) named streams = %v", tc.slice, named)
			}
			got := hashTree(t, dest)
			if !maps.Equal(got, tc.want) {
				t.Fatalf("Extract(slice %d) hashes mismatch:\ngot:  %v\nwant: %v", tc.slice, got, tc.want)
			}
			ev, err := os.ReadFile(filepath.Join(dest, "Users/test/Src/evolving.txt"))
			if err != nil || string(ev) != tc.evolving {
				t.Fatalf("slice %d evolving.txt = (%q, %v), want %q", tc.slice, ev, err, tc.evolving)
			}
		}

		// Direct extraction of the latest slice (default Number: 0) on a fresh
		// archive handle must not depend on extracting earlier slices first.
		freshArch := openArchive(t, cdpPath)
		directDest := t.TempDir()
		if _, err := openSlice(t, freshArch, SnapshotOptions{}).Extract(context.Background(), ExtractOptions{Dest: directDest}); err != nil {
			t.Fatalf("direct Extract(slice 3): %v", err)
		}
		if got := hashTree(t, directDest); !maps.Equal(got, slice3Want) {
			t.Fatalf("direct Extract(slice 3) hashes mismatch:\ngot:  %v\nwant: %v", got, slice3Want)
		}
	})

	t.Run("windows nonstop disk container", func(t *testing.T) {
		cdpPath := filepath.Join(fixturesDir(t), "windows-nonstop-disk", "cdp1.data")
		arch := openArchive(t, cdpPath)

		info, err := arch.Info(InfoOptions{Verbose: true})
		if err != nil {
			t.Fatalf("Info: %v", err)
		}
		if len(info.Snapshots) != 1 || info.Snapshots[0].FileCount != 3 || info.Snapshots[0].DirCount != 1 {
			t.Fatalf("unexpected slices: %+v", info.Snapshots)
		}
		rep, err := arch.Verify(context.Background(), VerifyOptions{})
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if rep.Files != 3 || rep.Dirs != 1 || rep.Chunks == 0 {
			t.Fatalf("unexpected verify report: %+v", rep)
		}
		dest := t.TempDir()
		sum, err := openSlice(t, arch, SnapshotOptions{}).Extract(context.Background(), ExtractOptions{Dest: dest})
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if sum.Extracted != 3 || sum.Skipped != 0 {
			t.Fatalf("Extract summary = %+v, want 3 extracted, 0 skipped", sum)
		}
		got := hashTree(t, dest)
		want := map[string]string{
			"hello.txt":           "486fc87b8d09d5d16e333e88a586bf4f62f2386caaa6f67c5ffcbc075efb2ca5",
			"dir/text.txt":        "05aba1ef83c2c985c2cb20daa85984794c921a60151be08fc44b7d259ba2b0dd",
			"dir/random-300k.bin": "12dfcab80bf3f09ab04eb2e88baad281bccf2458ee9ad7c0b7535f391b0fa5b0",
		}
		if !maps.Equal(got, want) {
			t.Fatalf("extracted hashes mismatch:\ngot:  %v\nwant: %v", got, want)
		}
		hello, err := os.ReadFile(filepath.Join(dest, "hello.txt"))
		if err != nil || string(hello) != "hello from the small disk\r\n" {
			t.Fatalf("hello.txt = (%q, %v), want %q", hello, err, "hello from the small disk\r\n")
		}
	})

	t.Run("metadata fallback restricted to nonstop data volumes", func(t *testing.T) {
		dir := t.TempDir()
		fix := fixturesDir(t)
		srcTib, err := os.ReadFile(filepath.Join(fix, "mac-files.tib"))
		if err != nil {
			t.Fatal(err)
		}
		srcMeta, err := os.ReadFile(filepath.Join(fix, "mac-disk.tib.metadata"))
		if err != nil {
			t.Fatal(err)
		}

		// backup2026.tib must NOT load an unrelated backup.metadata.
		tibPath := filepath.Join(dir, "backup2026.tib")
		if err := os.WriteFile(tibPath, srcTib, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "backup.metadata"), srcMeta, 0644); err != nil {
			t.Fatal(err)
		}
		got, err := findContainerMetadataPath(tibPath)
		if err != nil {
			t.Fatalf("findContainerMetadataPath(.tib): %v", err)
		}
		if got != tibPath+".metadata" {
			t.Fatalf("findContainerMetadataPath(%q) = %q, want %q", tibPath, got, tibPath+".metadata")
		}
		if _, err := Open(tibPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Open(backup2026.tib without sidecar) = %v, want os.ErrNotExist", err)
		}

		// Numbered .data volumes (Windows Nonstop) still find <stem>.metadata.
		dataPath := filepath.Join(dir, "cdp1.data")
		cdpMeta := filepath.Join(dir, "cdp.metadata")
		if err := os.WriteFile(dataPath, nil, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cdpMeta, nil, 0644); err != nil {
			t.Fatal(err)
		}
		got, err = findContainerMetadataPath(dataPath)
		if err != nil {
			t.Fatalf("findContainerMetadataPath(.data): %v", err)
		}
		if got != cdpMeta {
			t.Fatalf("findContainerMetadataPath(%q) = %q, want %q", dataPath, got, cdpMeta)
		}
	})

	t.Run("hash parser rejects oversized attr and part counts", func(t *testing.T) {
		buildHashStream := func(payload []byte) (*unitStream, itemHashRef) {
			unit := buildUnit(unitTypeStandalone, unitCompRaw, wrapSubstream(0xb0, payload), false, 0)
			us, err := openUnitStream(bytes.NewReader(unit))
			if err != nil {
				t.Fatal(err)
			}
			return us, itemHashRef{valid: true, unitOffset: 0, inUnitOffset: 4, storedSpan: uint32(len(unit))}
		}

		// Huge attrCount (0xffffffff) with empty tail.
		var badAttrs []byte
		badAttrs = append(badAttrs, hashPayloadMagic)
		badAttrs = binary.LittleEndian.AppendUint64(badAttrs, 1)
		badAttrs = binary.LittleEndian.AppendUint32(badAttrs, 0xffffffff)
		us, ref := buildHashStream(badAttrs)
		if _, err := parseItemHashes(us, 1, ref, nil); err == nil || !strings.Contains(err.Error(), "attribute count") {
			t.Fatalf("oversized attrCount = %v, want attribute count error", err)
		}

		// Huge partCount (0xffffffff) with empty tail.
		var badParts []byte
		badParts = append(badParts, hashPayloadMagic)
		badParts = binary.LittleEndian.AppendUint64(badParts, 1)
		badParts = binary.LittleEndian.AppendUint32(badParts, 1)
		badParts = binary.LittleEndian.AppendUint32(badParts, nonresAttrFileData)
		badParts = binary.LittleEndian.AppendUint32(badParts, 0xffffffff)
		us, ref = buildHashStream(badParts)
		if _, err := parseItemHashes(us, 1, ref, nil); err == nil || !strings.Contains(err.Error(), "part count") {
			t.Fatalf("oversized partCount = %v, want part count error", err)
		}
	})
}

func buildSyntheticCatalogChain(versions, filesPerDir int, modifyOne bool) metadataScan {
	mtime := time.Unix(1700000000, 0).UTC()
	var data []byte
	nextID := uint64(1)
	allocID := func() uint64 {
		id := nextID
		nextID++
		return id
	}

	var prevSliceID, prevDirID, prevHotFileID uint64
	for v := range versions {
		sliceID := allocID()
		dirID := allocID()

		var fileIDs []uint64
		var fileBlobs [][]byte
		var hotFileID uint64
		if v == 0 {
			fileIDs = make([]uint64, filesPerDir)
			fileBlobs = make([][]byte, filesPerDir)
			for i := range filesPerDir {
				fid := allocID()
				if i == 0 {
					hotFileID = fid
				}
				fileIDs[i] = fid
				fileBlobs[i] = encodeItemBlobForTest(
					[]residentAttr{
						{id: resAttrItemInfo, value: encodeResItemInfo(fmt.Sprintf("file-%03d.txt", i), itemTypeRegular, 1024, mtime)},
						{id: resAttrState, value: []byte{backupStateBackedUp}},
					},
					[]nonresAttr{{
						id:    nonresAttrFileData,
						parts: []attrPart{{unitOffset: 0, inUnitOffset: 4, length: 1024, storedSpan: 128}},
					}},
					itemHashRef{}, nil, nil,
				)
			}
		} else if modifyOne {
			hotFileID = allocID()
			fileIDs = []uint64{hotFileID}
			fileBlobs = [][]byte{encodeItemBlobForTest(
				[]residentAttr{
					{id: resAttrItemInfo, value: encodeResItemInfo("file-000.txt", itemTypeRegular, 1024+uint64(v), mtime)},
					{id: resAttrState, value: []byte{backupStateBackedUp}},
				},
				[]nonresAttr{{
					id:    nonresAttrFileData,
					parts: []attrPart{{unitOffset: 0, inUnitOffset: 4, length: 1024, storedSpan: 128}},
				}},
				itemHashRef{}, nil, nil,
			)}
		}

		dirBlob := encodeItemBlobForTest(
			[]residentAttr{
				{id: resAttrItemInfo, value: encodeResItemInfo("work", itemTypeDir, 0, mtime)},
				{id: resAttrState, value: []byte{backupStateBackedUp}},
			},
			nil, itemHashRef{}, fileIDs, fileBlobs,
		)
		sliceBlob := encodeItemBlobForTest(
			[]residentAttr{
				{id: resAttrState, value: []byte{backupStateBackedUp}},
			},
			nil, itemHashRef{}, []uint64{dirID}, [][]byte{dirBlob},
		)

		var sess []byte
		sess = binary.LittleEndian.AppendUint16(sess, metaTagSessionHeader)
		sess = append(sess, make([]byte, 14)...)

		var st []byte
		st = binary.LittleEndian.AppendUint64(st, 0)
		st = appendBlob(st, nil)
		st = appendBlob(st, binary.LittleEndian.AppendUint64(nil, sliceID))
		st = appendBlob(st, sliceBlob)
		sess = appendMetaCmd(sess, metaTagSubtree, st)

		if v > 0 {
			pairs := [][2]uint64{
				{sliceID, prevSliceID},
				{dirID, prevDirID},
			}
			if modifyOne {
				pairs = append(pairs, [2]uint64{hotFileID, prevHotFileID})
			}
			var fwd, rev []byte
			for _, p := range pairs {
				fwd = binary.LittleEndian.AppendUint64(fwd, p[0])
				fwd = binary.LittleEndian.AppendUint64(fwd, p[1])
				rev = binary.LittleEndian.AppendUint64(rev, p[1])
				rev = binary.LittleEndian.AppendUint64(rev, p[0])
			}

			var links []byte
			links = binary.LittleEndian.AppendUint16(links, linkTypePriorVersion)
			links = appendBlob(links, fwd)
			links = appendBlob(links, rev)
			links = appendBlob(links, nil)
			sess = appendMetaCmd(sess, metaTagLinks, links)
		}

		sess = binary.LittleEndian.AppendUint16(sess, metaTagSessionEnd)
		sess = binary.LittleEndian.AppendUint64(sess, nextID-1)
		data = append(data, sess...)

		prevSliceID = sliceID
		prevDirID = dirID
		if hotFileID != 0 {
			prevHotFileID = hotFileID
		}
	}
	return metadataScan{data: data}
}

func TestContainerOpenSlice(t *testing.T) {
	t.Parallel()
	path := filepath.Join(fixturesDir(t), "mac-files-aes256-incremental-password-tibpass.tib")
	const home = "Users/test/Source/"

	t.Run("list then extract reuses cached password", func(t *testing.T) {
		t.Parallel()
		a := openArchive(t, path).(*containerArchive)

		prompts := 0
		pwFn := func(string) (string, error) {
			prompts++
			return "tibpass", nil
		}

		sl2, err := a.OpenSnapshot(t.Context(), SnapshotOptions{Password: pwFn})
		if err != nil {
			t.Fatalf("OpenSnapshot(0): %v", err)
		}
		if sl2.Number() != 2 {
			t.Fatalf("sl2.Number() = %d, want 2", sl2.Number())
		}
		if !a.metaStream.unlocked() || a.dataStream.unlocked() {
			t.Fatalf("after OpenSnapshot: meta=%v data=%v, want meta=true data=false", a.metaStream.unlocked(), a.dataStream.unlocked())
		}
		if prompts != 1 {
			t.Fatalf("prompts after OpenSnapshot = %d, want 1", prompts)
		}

		var paths2 []string
		for item, err := range sl2.List(t.Context(), ListOptions{Patterns: mustPatterns(t, "**")}) {
			if err != nil {
				t.Fatalf("sl2.List: %v", err)
			}
			paths2 = append(paths2, item.Path)
		}
		if !slices.Contains(paths2, home+"added/new.txt") || slices.Contains(paths2, home+"empty.txt") {
			t.Fatalf("sl2.List did not match slice 2 entries")
		}
		if a.dataStream.unlocked() {
			t.Fatal("List unlocked data stream")
		}
		if prompts != 1 {
			t.Fatalf("prompts after List = %d, want 1", prompts)
		}

		// Opening slice 1 leaves slice 2 usable and does not prompt again.
		sl1, err := a.OpenSnapshot(t.Context(), SnapshotOptions{Number: 1, Password: pwFn})
		if err != nil {
			t.Fatalf("OpenSnapshot(1): %v", err)
		}
		if sl1.Number() != 1 || prompts != 1 {
			t.Fatalf("after OpenSnapshot(1): number=%d prompts=%d, want 1, 1", sl1.Number(), prompts)
		}

		dest2 := t.TempDir()
		if _, err := sl2.Extract(t.Context(), ExtractOptions{Dest: dest2}); err != nil {
			t.Fatalf("sl2.Extract: %v", err)
		}
		if !a.dataStream.unlocked() || prompts != 1 {
			t.Fatalf("after sl2.Extract: data=%v prompts=%d, want true, 1", a.dataStream.unlocked(), prompts)
		}
		if _, err := os.Stat(filepath.Join(dest2, home, "added/new.txt")); err != nil {
			t.Fatalf("sl2 missing added/new.txt: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dest2, home, "empty.txt")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("sl2 should not contain empty.txt: %v", err)
		}

		dest1 := t.TempDir()
		if _, err := sl1.Extract(t.Context(), ExtractOptions{Dest: dest1}); err != nil {
			t.Fatalf("sl1.Extract: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dest1, home, "empty.txt")); err != nil {
			t.Fatalf("sl1 missing empty.txt: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dest1, home, "added/new.txt")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("sl1 should not contain added/new.txt: %v", err)
		}
		if prompts != 1 {
			t.Fatalf("prompts at end = %d, want 1", prompts)
		}
	})

	t.Run("extract unlocks data stream after Info unlocked metadata", func(t *testing.T) {
		t.Parallel()
		a := openArchive(t, path).(*containerArchive)
		if _, err := a.Info(InfoOptions{Password: StaticPassword("tibpass")}); err != nil {
			t.Fatalf("Info: %v", err)
		}
		if !a.metaStream.unlocked() || a.dataStream.unlocked() {
			t.Fatalf("after Info: meta=%v data=%v, want meta=true data=false", a.metaStream.unlocked(), a.dataStream.unlocked())
		}

		prompts := 0
		sl, err := a.OpenSnapshot(t.Context(), SnapshotOptions{
			Number: 1,
			Password: func(string) (string, error) {
				prompts++
				return "tibpass", nil
			},
		})
		if err != nil {
			t.Fatalf("OpenSnapshot: %v", err)
		}
		if prompts != 0 {
			t.Fatalf("prompts after OpenSnapshot = %d, want 0", prompts)
		}

		// Canceled context must fail before prompting for a password.
		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := sl.Extract(canceled, ExtractOptions{Dest: t.TempDir()}); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled Extract = %v, want context.Canceled", err)
		}
		if prompts != 0 {
			t.Fatalf("prompts after canceled Extract = %d, want 0", prompts)
		}

		if _, err := sl.Extract(t.Context(), ExtractOptions{Dest: t.TempDir()}); err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if prompts != 1 {
			t.Fatalf("prompts after Extract = %d, want 1", prompts)
		}
	})
}

func BenchmarkBuildContainerCatalog(b *testing.B) {
	for _, tc := range []struct {
		name      string
		versions  int
		modifyOne bool
	}{
		{"unchanged/versions=128/files=64", 128, false},
		{"unchanged/versions=256/files=64", 256, false},
		{"modified1/versions=128/files=64", 128, true},
		{"modified1/versions=256/files=64", 256, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			scan := buildSyntheticCatalogChain(tc.versions, 64, tc.modifyOne)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				cat, err := buildContainerCatalog(scan)
				if err != nil {
					b.Fatal(err)
				}
				if len(cat.slices) != tc.versions {
					b.Fatalf("len(slices) = %d, want %d", len(cat.slices), tc.versions)
				}
				if got := cat.slices[tc.versions-1].fileCount; got != 64 {
					b.Fatalf("last slice fileCount = %d, want 64", got)
				}
				if tc.modifyOne {
					wantFirst := uint64(1024)
					wantLast := uint64(1024 + tc.versions - 1)
					if cat.slices[0].entries[1].info.size != wantFirst || cat.slices[tc.versions-1].entries[1].info.size != wantLast {
						b.Fatalf("modified sizes = (%d, %d), want (%d, %d)",
							cat.slices[0].entries[1].info.size, cat.slices[tc.versions-1].entries[1].info.size, wantFirst, wantLast)
					}
				}
			}
		})
	}
}
