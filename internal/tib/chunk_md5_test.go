package tib

import (
	"maps"
	"os"
	"strings"
	"testing"
)

// The zlib checksum doesn't cover the presence bitmap.
func TestVerifyDetectsMovedBlock(t *testing.T) {
	t.Parallel()
	vol := copyFixture(t, "windows-gpt-disk.tib")
	a := openArchive(t, vol).(*trailerArchive)
	loaded, err := loadSectorSlices(a.segs, a.sliceBounds(), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	part := loaded.slices[0].maps[1]
	cm, err := loadChunkMap(loaded.reader, part.MapOffset, part.MapEnd)
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(vol)
	if err != nil {
		t.Fatal(err)
	}
	bitmap := data[volumeHeaderLen(t, vol)+cm.Chunks[0].Offset:]
	if bitmap[0]&0b1100 != 0b0100 {
		t.Fatalf("presence bitmap starts with %#08b, want block 2 stored and block 3 absent", bitmap[0])
	}
	bitmap[0] ^= 0b1100
	if err := os.WriteFile(vol, data, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = openArchive(t, vol).Verify(t.Context(), VerifyOptions{Jobs: 2})
	if err == nil || !strings.Contains(err.Error(), "partition 1: chunk at 0x") || !strings.Contains(err.Error(), "MD5 mismatch") {
		t.Errorf("Verify err = %v, want an MD5 mismatch in partition 1", err)
	}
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
			if _, err := newChunkVerifier().verifyMaps(t.Context(), loaded.reader, []SliceMap{sm}, 1, nil, warn); err != nil {
				t.Fatal(err)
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
