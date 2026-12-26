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
)

func copyFixture(t *testing.T, name string) string {
	t.Helper()
	return copyFixtureTo(t, t.TempDir(), name)
}

func copyFixtureTo(t *testing.T, dir, name string) string {
	t.Helper()
	src := filepath.Join(fixturesDir(t), name)
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, name)
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return dst
}

func flipFileByte(t *testing.T, path string, fileOffset int64) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if fileOffset < 0 || fileOffset >= int64(len(data)) {
		t.Fatalf("offset %d out of range for %s (%d bytes)", fileOffset, path, len(data))
	}
	data[fileOffset] ^= 0xFF
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func volumeHeaderLen(t *testing.T, path string) int64 {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	return rawPayloadOffset(f)
}

func assertNotExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s not to exist, got err=%v", path, err)
	}
}

func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, de := range entries {
		if strings.HasPrefix(de.Name(), tempPrefix) {
			t.Fatalf("leftover temp file in %s: %s", dir, de.Name())
		}
	}
}

func TestCorruptDiskImageChunk(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		fixture   string
		wantInErr string
	}{
		{"compressed-gpt", "windows-gpt-disk.tib", "chunk at 0x"},
		{"uncompressed-fat16", "fat16-partition-no-compression.tib", "Adler-32 mismatch"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			vol := copyFixture(t, tc.fixture)

			// Locate the first stored chunk and the volume header offset before mutating.
			segs, bounds, _, err := openTrailerSegments(vol)
			if err != nil {
				t.Fatal(err)
			}
			hdrLen := volumeHeaderLen(t, vol)
			loaded, err := loadSectorSlices(segs, bounds, nil, true)
			if err != nil {
				segs.Close()
				t.Fatal(err)
			}
			sm := loaded.slices[0].maps[0]
			cm, err := loadChunkMap(loaded.reader, sm.MapOffset, sm.MapEnd)
			segs.Close()
			if err != nil {
				t.Fatal(err)
			}
			c := cm.Chunks[0]
			// Flip a byte near the end of the chunk so it lands past any bitmap prefix
			// (inside zlib data or the trailing Adler-32 checksum).
			flipFileByte(t, vol, hdrLen+c.Offset+int64(c.Size)-2)

			arch := openArchive(t, vol)

			// Non-verbose Info still succeeds so the user can inspect the archive layout.
			if rep, err := arch.Info(InfoOptions{}); err != nil || len(rep.Snapshots) == 0 {
				t.Fatalf("Info on archive with corrupt chunk: rep=%+v err=%v", rep, err)
			}

			// Verify must report the corrupt chunk.
			if _, err := arch.Verify(context.Background(), VerifyOptions{Jobs: 2}); err == nil || !strings.Contains(err.Error(), tc.wantInErr) {
				t.Fatalf("Verify err = %v, want substring %q", err, tc.wantInErr)
			}

			want, got, warns := rebuildDamaged(t, tc.fixture, vol, RebuildOptions{Jobs: 2})
			if !strings.Contains(warns[0], tc.wantInErr) {
				t.Errorf("Rebuild warnings %q, want the first to contain %q", warns, tc.wantInErr)
			}
			// Only the checksum is damaged, but a second warning means that a
			// repair was skipped.
			for i := range want {
				if got[i] != want[i] && (got[i] != 0 || len(warns) == 1) {
					t.Fatalf("byte %d differs", i)
				}
			}
		})
	}
}

func TestCorruptDiskSliceDirectoryAndRawRecovery(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		fixture string
		pw      string
	}{
		{"unencrypted-gpt-p1", "windows-gpt-disk.tib", ""},
		{"encrypted-whole-disk-p1", "whole-disk-aes256-password-tibpass.tib", "tibpass"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			vol := copyFixture(t, tc.fixture)
			var pwFn PasswordFunc
			if tc.pw != "" {
				pwFn = StaticPassword(tc.pw)
			}

			// Rebuild the undamaged partition 1 first as a reference, and locate the
			// slice directory + partition 1 chunk map range.
			refArch, err := Open(vol)
			if err != nil {
				t.Fatalf("Open reference: %v", err)
			}
			refImg := filepath.Join(t.TempDir(), "ref.img")
			refSum, err := openDiskSlice(t, refArch, SnapshotOptions{Password: pwFn}).Rebuild(context.Background(), RebuildOptions{
				Output:    refImg,
				Partition: 1,
			})
			refArch.Close()
			if err != nil {
				t.Fatalf("reference rebuild: %v", err)
			}
			wantBytes, err := os.ReadFile(refImg)
			if err != nil {
				t.Fatal(err)
			}

			var dirOff, dirLen uint64
			var target SliceMap
			func() {
				segs, bounds, _, err := openTrailerSegments(vol)
				if err != nil {
					t.Fatal(err)
				}
				defer segs.Close()
				last := bounds[len(bounds)-1]
				tags, err := readSectorTrailer(segs, last.end, last.end-last.start)
				if err != nil {
					t.Fatal(err)
				}
				var okOff, okLen bool
				dirOff, okOff, err = tagUint(tags, tagOffset)
				if err != nil {
					t.Fatal(err)
				}
				dirLen, okLen, err = tagUint(tags, tagLength)
				if err != nil {
					t.Fatal(err)
				}
				if !okOff || !okLen || dirLen < 2 {
					t.Fatalf("missing slice directory tags in %s", tc.fixture)
				}
				loaded, err := loadSectorSlices(segs, bounds, pwFn, true)
				if err != nil {
					t.Fatal(err)
				}
				for _, sm := range loaded.slices[0].maps {
					if sm.Partition == 1 {
						target = sm
						break
					}
				}
			}()
			if target.MapEnd == 0 {
				t.Fatalf("failed to locate partition 1 map in %s", tc.fixture)
			}

			// Corrupt the slice directory bytes on disk.
			hdrLen := volumeHeaderLen(t, vol)
			raw, err := os.ReadFile(vol)
			if err != nil {
				t.Fatal(err)
			}
			fileDirStart := hdrLen + int64(dirOff)
			if tc.pw == "" {
				// Record size 0 triggers immediate malformed slice directory error.
				raw[fileDirStart] = 0
				raw[fileDirStart+1] = 0
			} else {
				// Corrupt ciphertext across the slice directory so decrypted records fail.
				for i := range int64(dirLen) {
					raw[fileDirStart+i] ^= 0xA5
				}
			}
			if err := os.WriteFile(vol, raw, 0o600); err != nil {
				t.Fatal(err)
			}

			// Normal Info, Verify, and OpenSnapshot must fail cleanly.
			arch := openArchive(t, vol)

			if _, err := arch.Info(InfoOptions{Password: pwFn}); err == nil {
				t.Fatal("expected Info to fail on corrupt slice directory")
			}
			if _, err := arch.Verify(context.Background(), VerifyOptions{Password: pwFn}); err == nil {
				t.Fatal("expected Verify to fail on corrupt slice directory")
			}
			if _, err := arch.OpenSnapshot(t.Context(), SnapshotOptions{Password: pwFn}); err == nil {
				t.Fatal("expected normal OpenSnapshot to fail on corrupt slice directory")
			}

			// Recovery escape hatch: InspectRawMap and RebuildRawDisk with MapRange
			// bypass the corrupt slice directory and recover the exact image.
			mr := MapRange{Offset: target.MapOffset, End: target.MapEnd}
			cm, err := InspectRawMap(vol, mr, pwFn)
			if err != nil || len(cm.Chunks) == 0 {
				t.Fatalf("InspectRawMap on damaged dir: cm=%+v err=%v", cm, err)
			}
			recImg := filepath.Join(t.TempDir(), "recovered.img")
			sz := refSum.Size
			recSum, err := RebuildRawDisk(context.Background(), vol, mr, pwFn, nil, RebuildOptions{
				Output: recImg,
				Size:   &sz,
			})
			if err != nil {
				t.Fatalf("RebuildRawDisk recovery: %v", err)
			}
			gotBytes, err := os.ReadFile(recImg)
			if err != nil {
				t.Fatal(err)
			}
			if recSum.Size != refSum.Size || !bytes.Equal(gotBytes, wantBytes) {
				t.Fatalf("recovered image differs from undamaged reference")
			}
		})
	}
}

func TestTruncatedDiskImageRawRecovery(t *testing.T) {
	t.Parallel()
	vol := copyFixture(t, "windows-gpt-disk.tib")

	// Reference rebuild of partition 1 and its chunk map range.
	refArch, err := Open(vol)
	if err != nil {
		t.Fatal(err)
	}
	refImg := filepath.Join(t.TempDir(), "ref-p1.img")
	refSum, err := openDiskSlice(t, refArch, SnapshotOptions{}).Rebuild(context.Background(), RebuildOptions{
		Output:    refImg,
		Partition: 1,
	})
	refArch.Close()
	if err != nil {
		t.Fatal(err)
	}
	wantBytes, err := os.ReadFile(refImg)
	if err != nil {
		t.Fatal(err)
	}

	var p1 SliceMap
	func() {
		segs, bounds, _, err := openTrailerSegments(vol)
		if err != nil {
			t.Fatal(err)
		}
		defer segs.Close()
		loaded, err := loadSectorSlices(segs, bounds, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		for _, sm := range loaded.slices[0].maps {
			if sm.Partition == 1 {
				p1 = sm
				break
			}
		}
	}()
	if p1.MapEnd == 0 {
		t.Fatal("failed to locate partition 1 map")
	}

	// Truncate the archive immediately after partition 1's chunk map, removing
	// the slice directory, sector trailer, and volume trailer.
	hdrLen := volumeHeaderLen(t, vol)
	if err := os.Truncate(vol, hdrLen+p1.MapEnd); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(vol); err == nil || !strings.Contains(err.Error(), "trailer") {
		t.Fatalf("Open truncated disk image err = %v, want volume trailer error", err)
	}

	mr := MapRange{Offset: p1.MapOffset, End: p1.MapEnd}
	if _, err := InspectRawMap(vol, mr, nil); err != nil {
		t.Fatalf("InspectRawMap on truncated archive: %v", err)
	}
	recImg := filepath.Join(t.TempDir(), "recovered-p1.img")
	sz := refSum.Size
	if _, err := RebuildRawDisk(context.Background(), vol, mr, nil, nil, RebuildOptions{
		Output: recImg,
		Size:   &sz,
	}); err != nil {
		t.Fatalf("RebuildRawDisk on truncated archive: %v", err)
	}
	gotBytes, err := os.ReadFile(recImg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes, wantBytes) {
		t.Fatal("recovered partition 1 differs from undamaged reference")
	}

	// Corrupting the payload offset field invalidates the header checksum; raw
	// recovery must fall back to the declared header length instead of trusting
	// the damaged offset.
	flipFileByte(t, vol, 0x1D)
	if _, err := InspectRawMap(vol, mr, nil); err != nil {
		t.Fatalf("InspectRawMap with damaged payload offset: %v", err)
	}
	recImg2 := filepath.Join(t.TempDir(), "recovered-p1-damaged-hdr.img")
	if _, err := RebuildRawDisk(context.Background(), vol, mr, nil, nil, RebuildOptions{
		Output: recImg2,
		Size:   &sz,
	}); err != nil {
		t.Fatalf("RebuildRawDisk with damaged payload offset: %v", err)
	}
	gotBytes2, err := os.ReadFile(recImg2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes2, wantBytes) {
		t.Fatal("recovered partition 1 with damaged payload offset differs from reference")
	}
}

func TestCorruptWinFileDataAndHealthyRecovery(t *testing.T) {
	t.Run("v4-inline-data", func(t *testing.T) {
		vol := copyFixture(t, "files.tib")

		// Locate C:/HELLO.TXT's item metadata record offset in the volume.
		arch0, err := Open(vol)
		if err != nil {
			t.Fatal(err)
		}
		fa0 := arch0.(*trailerArchive)
		hdrLen := volumeHeaderLen(t, vol)
		fs, err := fa0.openFileSlice(context.Background(), fa0.slices[0], nil)
		if err != nil {
			arch0.Close()
			t.Fatal(err)
		}
		var metaOff int64 = -1
		if err := fs.forEachEntry(context.Background(), func(e winEntry) error {
			if e.displayPath() == "C:/HELLO.TXT" {
				metaOff = e.metaOffset
				return errStopListing
			}
			return nil
		}); err != nil {
			arch0.Close()
			t.Fatal(err)
		}
		arch0.Close()
		if metaOff < 0 {
			t.Fatal("failed to locate C:/HELLO.TXT in files.tib")
		}

		// Corrupt a byte inside the file's record chain.
		flipFileByte(t, vol, hdrLen+metaOff+2)

		arch := openArchive(t, vol)

		// Info and List still succeed because slice metadata is intact.
		if rep, err := arch.Info(InfoOptions{}); err != nil || len(rep.Snapshots) != 1 {
			t.Fatalf("Info: rep=%+v err=%v", rep, err)
		}
		sl := openSlice(t, arch, SnapshotOptions{})
		var listed int
		for _, err := range sl.List(t.Context(), ListOptions{}) {
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			listed++
		}
		if listed == 0 {
			t.Fatal("List returned 0 items")
		}

		// Verify fails and identifies HELLO.TXT.
		if _, err := arch.Verify(context.Background(), VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "HELLO.TXT") {
			t.Fatalf("Verify err = %v, want error naming HELLO.TXT", err)
		}

		// Full Extract reports HELLO.TXT and leaves neither the corrupt file nor a
		// temporary file on disk.
		destAll := t.TempDir()
		extractOneFailure(t, arch, destAll, "HELLO.TXT", "")
		assertNotExist(t, filepath.Join(destAll, "C", "HELLO.TXT"))
		assertNoTempFiles(t, filepath.Join(destAll, "C"))

		// Healthy files in the same archive — including EMPTY.TXT immediately
		// preceding the corrupted HELLO.TXT — remain recoverable by pattern.
		destHealthy := t.TempDir()
		sum, err := sl.Extract(context.Background(), ExtractOptions{
			Dest:     destHealthy,
			Patterns: mustPatterns(t, "**/EMPTY.TXT"),
		})
		if err != nil {
			t.Fatalf("Extract adjacent healthy file: %v", err)
		}
		if sum.Extracted != 2 { // C/ and D/ EMPTY.TXT
			t.Fatalf("extracted = %d, want 2", sum.Extracted)
		}
		hashes := hashTree(t, destHealthy)
		if hashes["C/EMPTY.TXT"] != sourceFilesSHA256["C/EMPTY.TXT"] {
			t.Fatalf("recovered adjacent healthy file hash mismatch: %v", hashes)
		}
	})

	t.Run("blob-record-data", func(t *testing.T) {
		vol := buildSyntheticWinFileArchive(t, t.TempDir(), "blobs.tib", []synthWinFile{
			{path: "C:/bad.txt", name: "bad.txt", data: []byte("corrupted-blob-payload")},
			{path: "C:/good.txt", name: "good.txt", data: []byte("healthy-blob-payload")},
		})

		arch0, err := Open(vol)
		if err != nil {
			t.Fatal(err)
		}
		fa0 := arch0.(*trailerArchive)
		hdrLen := volumeHeaderLen(t, vol)
		fs, err := fa0.openFileSlice(context.Background(), fa0.slices[0], nil)
		if err != nil {
			arch0.Close()
			t.Fatal(err)
		}
		var blobOff int64 = -1
		if err := fs.forEachEntry(context.Background(), func(e winEntry) error {
			if e.name == "bad.txt" {
				item, err := scanWinItem(t.Context(), fs.reader, e, false, nil)
				if err != nil {
					return err
				}
				for _, b := range item.streams[""].blobs {
					blobOff = b.recordOffset
					break
				}
				return errStopListing
			}
			return nil
		}); err != nil {
			arch0.Close()
			t.Fatal(err)
		}
		arch0.Close()
		if blobOff < 0 {
			t.Fatal("failed to locate bad.txt blob")
		}

		// Corrupt a byte inside bad.txt's compressed blob (past the 1-byte type tag).
		flipFileByte(t, vol, hdrLen+blobOff+4)

		arch := openArchive(t, vol)

		// Verify fails naming bad.txt.
		if _, err := arch.Verify(context.Background(), VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "bad.txt") {
			t.Fatalf("Verify err = %v, want error naming bad.txt", err)
		}

		// Full Extract reports bad.txt and leaves no partial/final file.
		destAll := t.TempDir()
		extractOneFailure(t, arch, destAll, "bad.txt", "")
		assertNotExist(t, filepath.Join(destAll, "C", "bad.txt"))
		assertNoTempFiles(t, filepath.Join(destAll, "C"))

		// Healthy blob-backed file in the same archive remains recoverable by pattern.
		destHealthy := t.TempDir()
		sum, err := openSlice(t, arch, SnapshotOptions{}).Extract(context.Background(), ExtractOptions{
			Dest:     destHealthy,
			Patterns: mustPatterns(t, "**/good.txt"),
		})
		if err != nil || sum.Extracted != 1 {
			t.Fatalf("Extract healthy file: sum=%+v err=%v", sum, err)
		}
		got, err := os.ReadFile(filepath.Join(destHealthy, "C", "good.txt"))
		if err != nil || string(got) != "healthy-blob-payload" {
			t.Fatalf("recovered good.txt = %q, err = %v", got, err)
		}
	})
}

func TestCorruptWinMetadataAndTruncation(t *testing.T) {
	t.Run("corrupt-listing-metadata", func(t *testing.T) {
		vol := copyFixture(t, "files.tib")
		arch, err := Open(vol)
		if err != nil {
			t.Fatal(err)
		}
		fa := arch.(*trailerArchive)
		hdrLen := volumeHeaderLen(t, vol)
		recs, err := readWinMetadata(context.Background(), fa.segs, fa.slices[0])
		if err != nil {
			t.Fatal(err)
		}
		var listingStart int64 = -1
		for _, rec := range recs {
			if rec.typ == recListing {
				listingStart = rec.start
				break
			}
		}
		arch.Close()
		if listingStart < 0 {
			t.Fatal("listing record not found")
		}
		flipFileByte(t, vol, hdrLen+listingStart+5)
		arch2 := openArchive(t, vol)
		if _, err := arch2.Info(InfoOptions{}); err == nil {
			t.Fatal("expected Info to fail on corrupt listing metadata")
		}
		if _, err := arch2.Verify(context.Background(), VerifyOptions{}); err == nil {
			t.Fatal("expected Verify to fail on corrupt listing metadata")
		}
	})

	t.Run("corrupt-slice2-metadata-slice1-recoverable", func(t *testing.T) {
		dir := t.TempDir()
		copyFixtureTo(t, dir, "files.tib")
		inc := copyFixtureTo(t, dir, "files-incremental.tib")

		arch, err := Open(inc)
		if err != nil {
			t.Fatal(err)
		}
		fa := arch.(*trailerArchive)
		s2 := fa.slices[1]
		recs, err := readWinMetadata(context.Background(), fa.segs, s2)
		if err != nil {
			t.Fatal(err)
		}
		var listingCRCStreamOff int64 = -1
		for _, rec := range recs {
			if rec.typ == recListing {
				listingCRCStreamOff = rec.end - 1
				break
			}
		}
		arch.Close()
		if listingCRCStreamOff < 0 {
			t.Fatal("slice 2 listing record not found")
		}
		hdrLen := volumeHeaderLen(t, inc)
		flipFileByte(t, inc, hdrLen+(listingCRCStreamOff-s2.start))

		arch2 := openArchive(t, inc)

		if _, err := arch2.Verify(context.Background(), VerifyOptions{}); err == nil {
			t.Fatal("expected full Verify to fail on corrupt slice 2 listing")
		}
		if _, err := arch2.Verify(context.Background(), VerifyOptions{Snapshot: 1}); err != nil {
			t.Fatalf("Verify slice 1: %v", err)
		}

		sl1 := openSlice(t, arch2, SnapshotOptions{Number: 1})
		listed := 0
		for _, err := range sl1.List(t.Context(), ListOptions{}) {
			if err != nil {
				t.Fatalf("List slice 1: %v", err)
			}
			listed++
		}
		if listed == 0 {
			t.Fatal("List slice 1 returned 0 entries")
		}

		dest := t.TempDir()
		sum, err := sl1.Extract(context.Background(), ExtractOptions{Dest: dest})
		if err != nil || sum.Extracted != len(sourceFilesSHA256) {
			t.Fatalf("Extract slice 1 = (%+v, %v)", sum, err)
		}
		if got := hashTree(t, dest); !maps.Equal(got, sourceFilesSHA256) {
			t.Fatalf("slice 1 extracted hashes mismatch")
		}
	})

	t.Run("slice2-meta-offset-in-slice1-rejected", func(t *testing.T) {
		dir := t.TempDir()
		copyFixtureTo(t, dir, "files.tib")
		inc := copyFixtureTo(t, dir, "files-incremental.tib")

		arch, err := Open(inc)
		if err != nil {
			t.Fatal(err)
		}
		fa := arch.(*trailerArchive)
		s1Meta := fa.slices[0].metaOffset
		s2 := fa.slices[1]
		arch.Close()

		// Overwrite slice 2's metadata offset in its 12-byte trailer to point
		// at slice 1's metadata.
		raw, err := os.ReadFile(inc)
		if err != nil {
			t.Fatal(err)
		}
		hdrLen := volumeHeaderLen(t, inc)
		trailerOff := hdrLen + (s2.end - s2.start) - fileTrailerSize
		binary.LittleEndian.PutUint64(raw[trailerOff:trailerOff+8], uint64(s1Meta))
		if err := os.WriteFile(inc, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		arch2 := openArchive(t, inc)
		if _, err := arch2.Verify(context.Background(), VerifyOptions{Snapshot: 2}); err == nil || !strings.Contains(err.Error(), "outside slice") {
			t.Fatalf("Verify slice 2 err = %v, want outside-slice error", err)
		}
	})

	t.Run("record-104-boundary-against-trailer", func(t *testing.T) {
		// Rebuilds a single-volume trailer-based file archive with modified
		// bytes between record 104 and the 12-byte slice trailer.
		rewriteEnd := func(t *testing.T, mutate func(metaAndData []byte) []byte) string {
			t.Helper()
			src := copyFixture(t, "files-v5-aes256-password-tibpass.tib")
			raw, err := os.ReadFile(src)
			if err != nil {
				t.Fatal(err)
			}
			h, err := readVolumeHeader(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			ft, err := readTrailer(bytes.NewReader(raw), int64(len(raw)), h)
			if err != nil || len(ft) != 1 {
				t.Fatalf("readTrailer: %v (len=%d)", err, len(ft))
			}
			data := raw[h.payloadOffset : h.payloadOffset+int64(ft[0].size)]
			body := data[:len(data)-fileTrailerSize]
			trailer := data[len(data)-fileTrailerSize:]
			newBody := mutate(bytes.Clone(body))
			newData := append(newBody, trailer...)
			out := append(bytes.Clone(h.raw), newData...)
			out = append(out, buildWinTrailer(h.raw, []trailerEntry{{volumeKey: h.volumeKey, size: uint64(len(newData))}})...)
			dst := filepath.Join(t.TempDir(), "mut.tib")
			if err := os.WriteFile(dst, out, 0o600); err != nil {
				t.Fatal(err)
			}
			return dst
		}

		pw := func(string) (string, error) { return "tibpass", nil }

		// Case 1: drop the final CRC byte of record 104 so it would bleed into
		// the leading zero byte of the 12-byte trailer.
		shortCRC := rewriteEnd(t, func(body []byte) []byte {
			return body[:len(body)-1]
		})
		arch1 := openArchive(t, shortCRC)
		if _, err := arch1.Verify(context.Background(), VerifyOptions{Password: pw}); err == nil {
			t.Fatal("expected Verify to reject record 104 missing its final CRC byte")
		}

		// Case 2: insert garbage between record 104 and the 12-byte trailer.
		withGarbage := rewriteEnd(t, func(body []byte) []byte {
			return append(body, 0xDE, 0xAD, 0xBE, 0xEF)
		})
		arch2 := openArchive(t, withGarbage)
		if _, err := arch2.Verify(context.Background(), VerifyOptions{Password: pw}); err == nil || !strings.Contains(err.Error(), "trailing bytes") {
			t.Fatalf("Verify with trailing garbage err = %v, want trailing bytes error", err)
		}
	})

	t.Run("truncated-mid-stream", func(t *testing.T) {
		vol := copyFixture(t, "files.tib")
		st, err := os.Stat(vol)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(vol, st.Size()/2); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(vol); err == nil || !strings.Contains(err.Error(), "trailer") {
			t.Fatalf("Open truncated files.tib err = %v, want volume trailer error", err)
		}
	})

	t.Run("corrupt-header-breaks-trailer-mirror", func(t *testing.T) {
		vol := copyFixture(t, "files.tib")
		flipFileByte(t, vol, 0x18)
		if _, err := Open(vol); err == nil || !strings.Contains(err.Error(), "trailer") {
			t.Fatalf("Open with broken header/trailer mirror err = %v", err)
		}
	})

	t.Run("empty-and-tiny-files", func(t *testing.T) {
		dir := t.TempDir()
		for _, tc := range []struct {
			name string
			data []byte
		}{
			{"empty.tib", nil},
			{"tiny.tib", []byte{0xce, 0x24, 0xb9}},
		} {
			p := filepath.Join(dir, tc.name)
			if err := os.WriteFile(p, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(p); err == nil || !strings.Contains(err.Error(), "not a .tib or .tibx volume") {
				t.Fatalf("Open(%s) err = %v", tc.name, err)
			}
		}
	})
}

func TestMissingSplitVolumes(t *testing.T) {
	t.Run("windows-missing-middle", func(t *testing.T) {
		dir := t.TempDir()
		v1 := copyFixtureTo(t, dir, "files-split-4kb-volume1.tib")
		copyFixtureTo(t, dir, "files-split-4kb-volume3.tib")
		if _, err := Open(v1); err == nil || !strings.Contains(err.Error(), "volume 2") || !strings.Contains(err.Error(), "missing") {
			t.Fatalf("Open err = %v, want missing volume 2", err)
		}
	})

	t.Run("windows-missing-last-trailer", func(t *testing.T) {
		dir := t.TempDir()
		v1 := copyFixtureTo(t, dir, "files-split-4kb-volume1.tib")
		copyFixtureTo(t, dir, "files-split-4kb-volume2.tib")
		if _, err := Open(v1); err == nil || !strings.Contains(err.Error(), "trailer") {
			t.Fatalf("Open err = %v, want missing volume trailer error", err)
		}
	})

	t.Run("4468-disk-missing-middle", func(t *testing.T) {
		dir := t.TempDir()
		v1 := copyFixtureTo(t, dir, "whole-disk-split-64kb-volume1.tib")
		copyFixtureTo(t, dir, "whole-disk-split-64kb-volume3.tib")
		if _, err := Open(v1); err == nil || !strings.Contains(err.Error(), "volume 2") || !strings.Contains(err.Error(), "missing") {
			t.Fatalf("Open err = %v, want missing volume 2", err)
		}
	})

	t.Run("4468-disk-missing-last-trailer", func(t *testing.T) {
		dir := t.TempDir()
		v1 := copyFixtureTo(t, dir, "whole-disk-split-64kb-volume1.tib")
		copyFixtureTo(t, dir, "whole-disk-split-64kb-volume2.tib")
		_, err := Open(v1)
		if err == nil || !strings.Contains(err.Error(), "trailer") || !strings.Contains(err.Error(), "2 volumes") {
			t.Fatalf("Open err = %v, want missing volume trailer across 2 volumes", err)
		}
	})

	t.Run("4468-disk-missing-last-trailer-non-numbered-name", func(t *testing.T) {
		dir := t.TempDir()
		v1 := filepath.Join(dir, "Backup.tib")
		v2 := filepath.Join(dir, "Backup1.tib")
		data1, err := os.ReadFile(filepath.Join(fixturesDir(t), "whole-disk-split-64kb-volume1.tib"))
		if err != nil {
			t.Fatal(err)
		}
		data2, err := os.ReadFile(filepath.Join(fixturesDir(t), "whole-disk-split-64kb-volume2.tib"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(v1, data1, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(v2, data2, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = Open(v1)
		if err == nil || !strings.Contains(err.Error(), "trailer") || !strings.Contains(err.Error(), "2 volumes") {
			t.Fatalf("Open err = %v, want missing volume trailer across 2 volumes", err)
		}
	})
}

func TestCorruptSequentialIncompleteAndPayload(t *testing.T) {
	sec1, payloadOffs1 := buildSeqSection(t, 0, []struct {
		name string
		data []byte
	}{
		{"hello.txt", []byte("slice-one-hello")},
	})
	sec2, _ := buildSeqSection(t, int64(len(sec1))+header4468Size, []struct {
		name string
		data []byte
	}{
		{"added.txt", []byte("slice-two-added")},
	})

	t.Run("incomplete-trailing-snapshot", func(t *testing.T) {
		dir := t.TempDir()
		vol1 := filepath.Join(dir, "bak1.tib")
		vol2 := filepath.Join(dir, "bak2.tib")
		if err := os.WriteFile(vol1, append(build4468Header(0x12345678, 1), sec1...), 0o600); err != nil {
			t.Fatal(err)
		}
		// Truncate slice 2 mid-stream so its catalog/end record is missing.
		if err := os.WriteFile(vol2, append(build4468Header(0x12345678, 2), sec2[:len(sec2)/2]...), 0o600); err != nil {
			t.Fatal(err)
		}

		arch := openArchive(t, vol1)

		// Info lists the complete slice 1 and warns about the incomplete trailing snapshot.
		var infoWarns []string
		rep, err := arch.Info(InfoOptions{Warn: func(m string) { infoWarns = append(infoWarns, m) }})
		if err != nil {
			t.Fatalf("Info: %v", err)
		}
		if len(rep.Snapshots) != 1 || len(infoWarns) != 1 || !strings.Contains(infoWarns[0], "incomplete trailing snapshot") {
			t.Fatalf("Info: slices=%d warns=%v", len(rep.Snapshots), infoWarns)
		}

		// OpenSnapshot warns once on open; subsequent List and Extract fall back to slice 1 without repeating it.
		var sliceWarns []string
		sl, err := arch.OpenSnapshot(t.Context(), SnapshotOptions{
			Warn: func(m string) { sliceWarns = append(sliceWarns, m) },
		})
		if err != nil {
			t.Fatalf("OpenSnapshot: %v", err)
		}
		if sl.Number() != 1 || len(sliceWarns) != 1 || !strings.Contains(sliceWarns[0], "incomplete trailing snapshot") {
			t.Fatalf("OpenSnapshot: number=%d warns=%v", sl.Number(), sliceWarns)
		}
		var paths []string
		for item, err := range sl.List(t.Context(), ListOptions{Patterns: mustPatterns(t, "**")}) {
			if err != nil {
				t.Fatalf("sl.List: %v", err)
			}
			paths = append(paths, item.Path)
		}
		if !strings.Contains(strings.Join(paths, ","), "C:/hello.txt") {
			t.Fatalf("List: paths=%v", paths)
		}
		dest := t.TempDir()
		if sum, err := sl.Extract(t.Context(), ExtractOptions{Dest: dest}); err != nil || sum.Extracted != 1 {
			t.Fatalf("sl.Extract = (%+v, %v)", sum, err)
		}
		got, err := os.ReadFile(filepath.Join(dest, "C", "hello.txt"))
		if err != nil || string(got) != "slice-one-hello" {
			t.Fatalf("extracted = %q, err = %v", got, err)
		}
		if len(sliceWarns) != 1 {
			t.Fatalf("sliceWarns after List+Extract = %v, want 1", sliceWarns)
		}

		// Full Verify rejects the incomplete trailing snapshot; slice-1 Verify succeeds.
		if _, err := arch.Verify(context.Background(), VerifyOptions{}); err == nil {
			t.Fatal("expected full Verify to fail on incomplete trailing snapshot")
		} else if _, ok := errors.AsType[*seqIncomplete](err); !ok {
			t.Fatalf("Verify err = %T (%v), want *seqIncomplete", err, err)
		}
		if _, err := arch.Verify(context.Background(), VerifyOptions{Snapshot: 1}); err != nil {
			t.Fatalf("Verify slice 1: %v", err)
		}
	})

	t.Run("corrupt-payload-in-slice", func(t *testing.T) {
		dir := t.TempDir()
		vol1 := filepath.Join(dir, "bak1.tib")
		raw := append(build4468Header(0x12345678, 1), sec1...)
		// Flip a byte inside hello.txt's deflate payload.
		raw[int(header4468Size)+payloadOffs1[0]+4] ^= 0xFF
		if err := os.WriteFile(vol1, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		arch := openArchive(t, vol1)

		if _, err := arch.Verify(context.Background(), VerifyOptions{}); err == nil {
			t.Fatal("expected Verify to fail on corrupt payload")
		}

		if _, err := arch.OpenSnapshot(t.Context(), SnapshotOptions{}); err == nil {
			t.Fatal("expected OpenSnapshot to fail on corrupt payload")
		}
	})

	t.Run("corrupt-payload-length-names-file", func(t *testing.T) {
		// Valid DEFLATE stream whose WIN32_STREAM_ID declares more bytes than present.
		dir := t.TempDir()
		vol1 := filepath.Join(dir, "bak1.tib")
		var badPayload []byte
		badPayload = binary.LittleEndian.AppendUint32(badPayload, seqContentStream)
		badPayload = binary.LittleEndian.AppendUint32(badPayload, 0)
		badPayload = binary.LittleEndian.AppendUint64(badPayload, 100) // claims 100 bytes
		badPayload = binary.LittleEndian.AppendUint32(badPayload, 0)
		badPayload = append(badPayload, []byte("short")...) // only 5 bytes

		var stream []byte
		stream = append(stream, packSeqPath(t, `C:\`, seqKindDir, 0)...)
		stream = append(stream, packSeqPath(t, "hello.txt", seqKindFile, 1)...)
		stream = append(stream, packSeqField(t, seqTagPayload, badPayload)...)
		stream = append(stream, packSeqField(t, seqTagEnd, nil)...)

		if err := os.WriteFile(vol1, append(build4468Header(0x12345678, 1), stream...), 0o600); err != nil {
			t.Fatal(err)
		}

		arch := openArchive(t, vol1)

		dest := t.TempDir()
		_, err := openSlice(t, arch, SnapshotOptions{Number: 1}).Extract(context.Background(), ExtractOptions{
			Dest: dest,
		})
		if err == nil || !strings.Contains(err.Error(), "hello.txt") {
			t.Fatalf("Extract err = %v, want error naming hello.txt", err)
		}
		assertNotExist(t, filepath.Join(dest, "C", "hello.txt"))
		assertNoTempFiles(t, filepath.Join(dest, "C"))
	})
}

func TestTruncatedIncrementalRejectedAndBaseRecoverable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		base   string
		inc    string
		isDisk bool
	}{
		{"win-file-inc", "files.tib", "files-incremental.tib", false},
		{"4468-file-inc", "files-4468.tib", "files-4468-incremental.tib", false},
		{"win-gpt-diff", "windows-gpt-disk.tib", "windows-gpt-disk-differential.tib", true},
		{"4468-disk-inc", "whole-disk.tib", "whole-disk-incremental.tib", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			basePath := copyFixtureTo(t, dir, tc.base)
			incPath := copyFixtureTo(t, dir, tc.inc)

			info, err := os.Stat(incPath)
			if err != nil {
				t.Fatal(err)
			}
			// Truncate the incremental by 1 byte so its volume trailer fails validation.
			if err := os.Truncate(incPath, info.Size()-1); err != nil {
				t.Fatal(err)
			}

			// Opening the truncated incremental must fail instead of falling back to the base.
			if _, err := Open(incPath); err == nil || !strings.Contains(err.Error(), "trailer") {
				t.Fatalf("Open(%s) err = %v, want missing volume trailer error", tc.inc, err)
			}

			// Opening the intact base volume directly still works without moving the truncated file.
			arch := openArchive(t, basePath)

			rep, err := arch.Info(InfoOptions{})
			if err != nil {
				t.Fatalf("Info(%s): %v", tc.base, err)
			}
			if len(rep.Snapshots) != 1 {
				t.Fatalf("Info(%s) slices = %d, want 1", tc.base, len(rep.Snapshots))
			}
			if _, err := arch.Verify(context.Background(), VerifyOptions{}); err != nil {
				t.Fatalf("Verify(%s): %v", tc.base, err)
			}
		})
	}
}

func TestDiscoverWindowsSiblingDifferentials(t *testing.T) {
	dir := t.TempDir()
	ak := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	vkBase := [4]byte{0x11, 0, 0, 0}
	vkDiff1 := [4]byte{0x22, 0, 0, 0}
	vkDiff2 := [4]byte{0x33, 0, 0, 0}

	dBase := []byte("base-payload")
	d1 := []byte("diff-one-payload")
	d2 := []byte("diff-two-payload")

	hBase := buildWinHeader(ak, vkBase, 1)
	h1 := buildWinHeader(ak, vkDiff1, 2)
	h2 := buildWinHeader(ak, vkDiff2, 2)

	fBase := buildWinTrailer(hBase, []trailerEntry{{vkBase, uint64(len(dBase))}})
	f1 := buildWinTrailer(h1, []trailerEntry{{vkBase, uint64(len(dBase))}, {vkDiff1, uint64(len(d1))}})
	f2 := buildWinTrailer(h2, []trailerEntry{{vkBase, uint64(len(dBase))}, {vkDiff2, uint64(len(d2))}})

	pBase := filepath.Join(dir, "base.tib")
	p1 := filepath.Join(dir, "diff1.tib")
	p2 := filepath.Join(dir, "diff2.tib")
	for _, item := range []struct {
		path string
		data []byte
	}{
		{pBase, append(append(bytes.Clone(hBase), dBase...), fBase...)},
		{p1, append(append(bytes.Clone(h1), d1...), f1...)},
		{p2, append(append(bytes.Clone(h2), d2...), f2...)},
	} {
		if err := os.WriteFile(item.path, item.data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		target   string
		wantVols []string
	}{
		{pBase, []string{pBase}},
		{p1, []string{pBase, p1}},
		{p2, []string{pBase, p2}},
	} {
		groups, err := discoverWindows(tc.target, true)
		if err != nil {
			t.Fatalf("discoverWindows(%s): %v", filepath.Base(tc.target), err)
		}
		var got []string
		for _, g := range groups {
			for _, v := range g {
				got = append(got, v.path)
			}
		}
		if len(got) != len(tc.wantVols) {
			t.Fatalf("discoverWindows(%s) = %v, want %v", filepath.Base(tc.target), got, tc.wantVols)
		}
		for i := range got {
			if got[i] != tc.wantVols[i] {
				t.Fatalf("discoverWindows(%s)[%d] = %s, want %s", filepath.Base(tc.target), i, got[i], tc.wantVols[i])
			}
		}
	}
}

func TestWinVerifyExtractAgreement(t *testing.T) {
	buildArchive := func(t *testing.T, name string, entry winEntry, fileAttr uint32, extraRecords [][]byte) string {
		t.Helper()
		var stream []byte
		metaOff := int64(len(stream))
		stream = append(stream, packWinRecord(t, recFirstMeta, []byte{0})...)
		attr := make([]byte, 4)
		binary.LittleEndian.PutUint32(attr, fileAttr)
		stream = append(stream, packWinRecord(t, attrFileAttributes, attr)...)
		for _, rec := range extraRecords {
			stream = append(stream, rec...)
		}
		stream = append(stream, packWinRecord(t, recDataEnd, nil)...)

		entry.metaOffset = metaOff
		entry.state = 1
		metaStart := uint64(len(stream))
		stream = append(stream, packWinRecord(t, recConfig, buildWinConfigV52(nil))...)
		stream = append(stream, packWinRecord(t, recListing, buildWinListingV4([]winEntry{entry}))...)
		stream = append(stream, packWinRecord(t, recEnd, nil)...)
		stream = binary.LittleEndian.AppendUint64(stream, metaStart)
		stream = append(stream, trailerFile[:]...)

		p := filepath.Join(t.TempDir(), name+".tib")
		if err := os.WriteFile(p, wrapSingleWinVolume(stream, false), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("non-empty-file-no-data", func(t *testing.T) {
		p := buildArchive(t, "nodata", winEntry{
			path: "C:/missing.txt", name: "missing.txt", size: 7, flags: 0,
		}, 0x20, nil)
		arch := openArchive(t, p)

		if _, err := arch.Verify(context.Background(), VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "no file data found") {
			t.Fatalf("Verify err = %v, want no file data found", err)
		}
		dest := t.TempDir()
		extractOneFailure(t, arch, dest, "", "no file data found")
		assertNotExist(t, filepath.Join(dest, "C", "missing.txt"))
	})

	t.Run("non-empty-file-only-named-stream", func(t *testing.T) {
		var stream []byte
		adsData := []byte("alt")
		blobOff := uint64(len(stream))
		stream = append(stream, packWinRecord(t, recBlob, adsData)...)
		stream = append(stream, packWinRecord(t, recBlobSuffix, nil)...)

		metaOff := int64(len(stream))
		stream = append(stream, packWinRecord(t, recFirstMeta, []byte{0})...)
		attr := make([]byte, 4)
		binary.LittleEndian.PutUint32(attr, 0x20)
		stream = append(stream, packWinRecord(t, attrFileAttributes, attr)...)
		bm := buildWinBlockMap(string(encodeUTF16LEBytes(":ads:$DATA")), uint64(len(adsData)), []struct {
			streamOff uint64
			recOff    uint64
			digest    [16]byte
		}{{streamOff: 0, recOff: blobOff, digest: md5.Sum(adsData)}})
		stream = append(stream, packWinRecord(t, recBlockMap, bm)...)
		stream = append(stream, packWinRecord(t, recDataEnd, nil)...)

		metaStart := uint64(len(stream))
		stream = append(stream, packWinRecord(t, recConfig, buildWinConfigV52(nil))...)
		stream = append(stream, packWinRecord(t, recListing, buildWinListingV4([]winEntry{{
			path: "C:/onlyads.txt", name: "onlyads.txt", size: 7, metaOffset: metaOff, flags: 0, state: 1,
		}}))...)
		stream = append(stream, packWinRecord(t, recEnd, nil)...)
		stream = binary.LittleEndian.AppendUint64(stream, metaStart)
		stream = append(stream, trailerFile[:]...)

		p := filepath.Join(t.TempDir(), "onlyads.tib")
		if err := os.WriteFile(p, wrapSingleWinVolume(stream, false), 0o600); err != nil {
			t.Fatal(err)
		}
		arch := openArchive(t, p)

		if _, err := arch.Verify(context.Background(), VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "no file data found") {
			t.Fatalf("Verify err = %v, want no file data found", err)
		}
		extractOneFailure(t, arch, t.TempDir(), "", "no file data found")
	})

	t.Run("listing-file-attr-dir", func(t *testing.T) {
		p := buildArchive(t, "file-as-dir", winEntry{
			path: "C:/mismatch", name: "mismatch", size: 0, flags: 0,
		}, fileAttrDirectory, nil)
		arch := openArchive(t, p)

		if _, err := arch.Verify(context.Background(), VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "listing marks file, attributes mark directory") {
			t.Fatalf("Verify err = %v, want mismatch error", err)
		}
		extractOneFailure(t, arch, t.TempDir(), "", "listing marks file, attributes mark directory")
	})

	t.Run("listing-dir-attr-file", func(t *testing.T) {
		p := buildArchive(t, "dir-as-file", winEntry{
			path: "C:/mismatch", name: "mismatch", size: 0, flags: listingDirectoryFlag,
		}, 0x20, nil)
		arch := openArchive(t, p)

		if _, err := arch.Verify(context.Background(), VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "listing marks directory, attributes mark file") {
			t.Fatalf("Verify err = %v, want mismatch error", err)
		}
		extractOneFailure(t, arch, t.TempDir(), "", "listing marks directory, attributes mark file")
	})

	t.Run("empty-file-no-data-valid", func(t *testing.T) {
		p := buildArchive(t, "empty", winEntry{
			path: "C:/empty.txt", name: "empty.txt", size: 0, flags: 0,
		}, 0x20, nil)
		arch := openArchive(t, p)

		rep, err := arch.Verify(context.Background(), VerifyOptions{})
		if err != nil || rep.Files != 1 || rep.Dirs != 0 {
			t.Fatalf("Verify = %+v, err = %v, want 1 file", rep, err)
		}
		dest := t.TempDir()
		sum, err := openSlice(t, arch, SnapshotOptions{}).Extract(context.Background(), ExtractOptions{Dest: dest})
		if err != nil || sum.Extracted != 1 {
			t.Fatalf("Extract = %+v, err = %v, want 1 extracted", sum, err)
		}
		got, err := os.ReadFile(filepath.Join(dest, "C", "empty.txt"))
		if err != nil || len(got) != 0 {
			t.Fatalf("extracted empty file: len=%d err=%v", len(got), err)
		}
	})
}

// Damaging any one byte either stops extraction before the first file, or
// affects only the files that it reports.
func TestExtractDamagedFiles(t *testing.T) {
	// The first file of each archive is the one damaged.
	for _, files := range [][]string{
		{"files.tib"},
		{"files-v5.tib"},
		{"files-4468.tib"},
		{"mac-files.tib", "mac-files.tib.metadata"},
		{"mac-posix.tib", "mac-posix.tib.metadata"},
	} {
		t.Run(files[0], func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for _, name := range files {
				copyFixtureTo(t, dir, name)
			}
			path := filepath.Join(dir, files[0])
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			goodDir := t.TempDir()
			if _, err := openSlice(t, openArchive(t, path), SnapshotOptions{}).Extract(t.Context(), ExtractOptions{Dest: goodDir}); err != nil {
				t.Fatal(err)
			}
			want := hashTree(t, goodDir)

			partial := 0
			for i := range 60 {
				off := 64 + i*(len(raw)-128)/60
				damaged := bytes.Clone(raw)
				damaged[off] ^= 0xa5
				if err := os.WriteFile(path, damaged, 0o600); err != nil {
					t.Fatal(err)
				}
				arch, err := Open(path)
				if err != nil {
					continue
				}
				sl, err := arch.OpenSnapshot(t.Context(), SnapshotOptions{})
				if err != nil {
					arch.Close()
					continue
				}
				dest := t.TempDir()
				failed := make(map[string]bool)
				sum, err := sl.Extract(t.Context(), ExtractOptions{
					Dest:    dest,
					OnError: func(p string, _ error) { failed[strings.Replace(p, ":", "", 1)] = true },
				})
				arch.Close()
				if err != nil {
					if sum != (ExtractSummary{}) {
						t.Errorf("offset %d: stopped after %+v: %v", off, sum, err)
					}
					continue
				}
				got := hashTree(t, dest)
				for p, h := range want {
					if got[p] != h && (got[p] != "" || !failed[p]) {
						t.Errorf("offset %d: %s is wrong or missing, reported %v", off, p, failed[p])
					}
				}
				if len(failed) > 0 && len(got) > 0 {
					partial++
				}
			}
			if partial == 0 {
				t.Error("no damaged byte affected only some of the files")
			}
		})
	}
}

func TestMarkSourceError(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	_, writeErr := f.Write([]byte("x"))
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		err  error
		want bool
	}{
		{"read", t.Context(), errors.New("damaged"), true},
		{"write", t.Context(), fmt.Errorf("item 1: %w", writeErr), false},
		{"canceled", canceled, context.Canceled, false},
	} {
		if _, got := errors.AsType[sourceError](markSourceError(tc.ctx, f, tc.err)); got != tc.want {
			t.Errorf("%s: marked = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestVerifyContinuesPastDamage(t *testing.T) {
	t.Parallel()

	t.Run("disk-tib-two-chunks", func(t *testing.T) {
		p := copyFixture(t, "whole-disk.tib")
		arch := openArchive(t, p).(*trailerArchive)
		loaded, err := loadSectorSlices(arch.segs, arch.sliceBounds(), nil, true)
		if err != nil {
			t.Fatal(err)
		}
		m, err := loadChunkMap(loaded.reader, loaded.slices[0].maps[1].MapOffset, loaded.slices[0].maps[1].MapEnd)
		if err != nil || len(m.Chunks) < 2 {
			t.Fatalf("loadChunkMap: len=%d err=%v", len(m.Chunks), err)
		}
		hdrLen := volumeHeaderLen(t, p)
		off0 := hdrLen + m.Chunks[0].Offset + 8
		off1 := hdrLen + m.Chunks[1].Offset + 8
		arch.Close()

		flipFileByte(t, p, off0)
		flipFileByte(t, p, off1)

		rep, err := openArchive(t, p).Verify(t.Context(), VerifyOptions{Jobs: 2})
		if err == nil {
			t.Fatal("expected Verify error")
		}
		if rep.BadChunks != 2 || len(rep.Problems) != 2 || rep.Chunks <= 2 || !slices.Equal(rep.AffectedSnapshots, []int{1}) {
			t.Fatalf("disk Verify = %+v, err=%v", rep, err)
		}
		if rep.Problems[0].Path != "partition 1" || rep.Problems[1].Path != "partition 1" {
			t.Fatalf("disk Verify paths = %+v, want partition 1", rep.Problems)
		}
	})

	t.Run("disk-tib-shared-chunk-one-line", func(t *testing.T) {
		dir := t.TempDir()
		base := copyFixtureTo(t, dir, "whole-disk.tib")
		inc := copyFixtureTo(t, dir, "whole-disk-incremental.tib")
		arch := openArchive(t, inc).(*trailerArchive)
		loaded, err := loadSectorSlices(arch.segs, arch.sliceBounds(), nil, true)
		if err != nil {
			t.Fatal(err)
		}
		mDisk, err := loadChunkMap(loaded.reader, loaded.slices[0].maps[0].MapOffset, loaded.slices[0].maps[0].MapEnd)
		if err != nil || len(mDisk.Chunks) == 0 {
			t.Fatalf("loadChunkMap disk: len=%d err=%v", len(mDisk.Chunks), err)
		}
		m1, err := loadChunkMap(loaded.reader, loaded.slices[0].maps[1].MapOffset, loaded.slices[0].maps[1].MapEnd)
		if err != nil {
			t.Fatal(err)
		}
		m2, err := loadChunkMap(loaded.reader, loaded.slices[1].maps[1].MapOffset, loaded.slices[1].maps[1].MapEnd)
		if err != nil {
			t.Fatal(err)
		}
		inSlice2 := make(map[int64]bool, len(m2.Chunks))
		for _, c := range m2.Chunks {
			inSlice2[c.Offset] = true
		}
		var sharedOff int64 = -1
		for _, c := range m1.Chunks {
			if inSlice2[c.Offset] {
				sharedOff = c.Offset
				break
			}
		}
		if sharedOff < 0 {
			t.Fatal("did not find a chunk shared by slices 1 and 2")
		}
		hdrLen := volumeHeaderLen(t, base)
		diskOff := hdrLen + mDisk.Chunks[0].Offset + 8
		partOff := hdrLen + sharedOff + 8
		arch.Close()

		flipFileByte(t, base, diskOff)
		flipFileByte(t, base, partOff)

		rep, err := openArchive(t, inc).Verify(t.Context(), VerifyOptions{Jobs: 2})
		if err == nil {
			t.Fatal("expected Verify error")
		}
		if rep.BadChunks != 2 || len(rep.Problems) != 2 ||
			rep.Problems[0].Path != "disk" || !slices.Equal(rep.Problems[0].Snapshots, []int{1}) ||
			rep.Problems[1].Path != "partition 1" || !slices.Equal(rep.Problems[1].Snapshots, []int{1, 2}) {
			t.Fatalf("shared chunk Verify = %+v, err=%v", rep, err)
		}
	})

	t.Run("file-tib-two-items", func(t *testing.T) {
		p := copyFixture(t, "files.tib")
		arch := openArchive(t, p).(*trailerArchive)
		fs, err := arch.openFileSlice(t.Context(), arch.slices[0], nil)
		if err != nil {
			t.Fatal(err)
		}
		var itemOffs []int64
		if err := fs.forEachEntry(t.Context(), func(e winEntry) error {
			if e.flags&listingDirectoryFlag == 0 && e.metaOffset > 0 {
				itemOffs = append(itemOffs, e.metaOffset+4)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		hdrLen := volumeHeaderLen(t, p)
		arch.Close()
		if len(itemOffs) < 2 {
			t.Fatalf("need at least 2 files, found %d", len(itemOffs))
		}
		flipFileByte(t, p, hdrLen+itemOffs[0])
		flipFileByte(t, p, hdrLen+itemOffs[1])

		rep, err := openArchive(t, p).Verify(t.Context(), VerifyOptions{})
		if err == nil {
			t.Fatal("expected Verify error")
		}
		if rep.BadFiles != 2 || len(rep.Problems) != 2 || rep.Files <= 2 {
			t.Fatalf("file Verify = %+v, err=%v", rep, err)
		}
	})

	t.Run("container-tib-two-units", func(t *testing.T) {
		dir := t.TempDir()
		p := copyFixtureTo(t, dir, "mac-files.tib")
		copyFixtureTo(t, dir, "mac-files.tib.metadata")
		arch := openArchive(t, p).(*containerArchive)
		cat, _, err := arch.loadCatalog(nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := arch.unlockData(nil); err != nil {
			t.Fatal(err)
		}
		var unitOffs []int64
		for off, u := range cat.unitIndex {
			if u.unpackedLen > 16 {
				unitOffs = append(unitOffs, int64(off))
			}
		}
		slices.Sort(unitOffs)
		if len(unitOffs) < 2 {
			t.Fatalf("need at least 2 units, found %d", len(unitOffs))
		}
		rawFile, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var physOffs []int64
		for _, off := range unitOffs[:2] {
			var probe [16]byte
			if _, err := arch.dataStream.raw.ReadAt(probe[:], off); err != nil {
				t.Fatal(err)
			}
			idx := bytes.Index(rawFile, probe[:])
			if idx < 0 {
				t.Fatalf("unit at 0x%x not found in file", off)
			}
			physOffs = append(physOffs, int64(idx))
		}
		arch.Close()
		flipFileByte(t, p, physOffs[0])
		flipFileByte(t, p, physOffs[1])

		rep, err := openArchive(t, p).Verify(t.Context(), VerifyOptions{})
		if err == nil {
			t.Fatal("expected Verify error")
		}
		if rep.BadChunks < 2 || len(rep.Problems) < 2 || rep.Chunks <= 2 {
			t.Fatalf("container Verify = %+v, err=%v", rep, err)
		}
	})
}
