package tib

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// The zlib checksum doesn't cover the presence bitmap.
func TestDetectMovedBlock(t *testing.T) {
	t.Parallel()
	vol := damageFirstChunk(t, "windows-gpt-disk.tib", 1, func(bitmap []byte) {
		if bitmap[0]&0b1100 != 0b0100 {
			t.Fatalf("presence bitmap starts with %#08b, want block 2 stored and block 3 absent", bitmap[0])
		}
		bitmap[0] ^= 0b1100
	})

	arch := openArchive(t, vol)
	_, err := arch.Verify(t.Context(), VerifyOptions{Jobs: 2})
	if err == nil || !strings.Contains(err.Error(), "partition 1: chunk at 0x") || !strings.Contains(err.Error(), "MD5 mismatch") {
		t.Errorf("Verify err = %v, want an MD5 mismatch in partition 1", err)
	}

	wantMismatch := func(op string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "MD5 mismatch") {
			t.Errorf("%s err = %v, want an MD5 mismatch", op, err)
		}
	}
	_, _, warns := rebuildDamaged(t, "windows-gpt-disk.tib", vol, RebuildOptions{Jobs: 2})
	// The first chunk covers 256 KiB.
	want := "partition 1, bytes 0-262143: data can be missing or wrong: chunk at 0x0: MD5 mismatch"
	if !slices.Equal(warns, []string{want}) {
		t.Errorf("Rebuild warnings %q, want %q", warns, want)
	}
	sl := openDiskSlice(t, arch, SnapshotOptions{})
	disk, err := sl.OpenDisk(DiskOptions{Partition: 1})
	if err != nil {
		t.Fatal(err)
	}
	_, err = disk.ReadAt(make([]byte, 512), 0)
	wantMismatch("ReadAt", err)
	_, err = sl.Extract(t.Context(), ExtractOptions{Dest: t.TempDir(), Patterns: mustPatterns(t, "C:")})
	wantMismatch("Extract", err)
}

func TestVerifyWarnsOfUnusableChunkMD5Table(t *testing.T) {
	t.Parallel()
	a := openArchive(t, copyFixture(t, "windows-gpt-disk.tib")).(*trailerArchive)
	loaded, err := loadSectorSlices(a.segs, a.sliceBounds(), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	part := loaded.slices[0].maps[1]
	for _, tc := range []struct {
		name   string
		change func(tags map[uint16][]byte)
		want   string
	}{
		{"intact", func(map[uint16][]byte) {}, ""},
		{"no tags", func(tags map[uint16][]byte) {
			delete(tags, tagChunkMD5s)
			delete(tags, tagChunkMD5sLen)
		}, ""},
		{"no offset", func(tags map[uint16][]byte) { delete(tags, tagChunkMD5s) }, "offset or length is missing"},
		{"no length", func(tags map[uint16][]byte) { delete(tags, tagChunkMD5sLen) }, "offset or length is missing"},
		{"empty table", func(tags map[uint16][]byte) { tags[tagChunkMD5sLen] = []byte{0} }, "table is 0 bytes for 21 chunks"},
		{"short table", func(tags map[uint16][]byte) { tags[tagChunkMD5sLen] = []byte{16} }, "table is 16 bytes for 21 chunks"},
		{"malformed length", func(tags map[uint16][]byte) { tags[tagChunkMD5sLen] = []byte{8: 1} }, "overflows uint64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sm := part
			sm.tags = maps.Clone(part.tags)
			tc.change(sm.tags)
			var warns []string
			warn := func(s string) { warns = append(warns, s) }
			cv := newChunkVerifier()
			rec := newVerifyRecorder()
			if _, err := cv.verifyMaps(t.Context(), loaded.reader, []SliceMap{sm}, 1, 1, nil, warn, rec); err != nil {
				t.Fatal(err)
			}
			cv.report(rec)
			if len(rec.problems) > 0 {
				t.Fatalf("unexpected verify problems: %v", rec.problems)
			}
			if tc.want == "" {
				if len(warns) != 0 {
					t.Errorf("unexpected warnings %q", warns)
				}
			} else if len(warns) != 1 || !strings.Contains(warns[0], tc.want) {
				t.Errorf("warnings %q, want one containing %q", warns, tc.want)
			}
		})
	}
}
