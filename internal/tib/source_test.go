package tib

import (
	"bytes"
	"compress/bzip2"
	"context"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

var sourceDisks sync.Map // file name -> func() ([]byte, error)

// sourceDisk returns the decompressed contents of a source-*.img.bz2 fixture.
func sourceDisk(t *testing.T, name string) []byte {
	t.Helper()
	load, _ := sourceDisks.LoadOrStore(name, sync.OnceValues(func() ([]byte, error) {
		f, err := os.Open(filepath.Join(fixturesDir(t), name))
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return io.ReadAll(bzip2.NewReader(f))
	}))
	data, err := load.(func() ([]byte, error))()
	if err != nil {
		t.Fatalf("source disk %s: %v", name, err)
	}
	return data
}

// omitted is an inclusive sector range, in rebuilt-image coordinates, that
// the archive does not store and that therefore rebuilds as zeros.
type omitted struct {
	first, last int
	what        string
}

// Sector layout of the source disks.
var (
	mbrOmitted = []omitted{
		{18494, 18494, "NTFS backup boot sector"},
		{18536, 18539, "second FAT, used part"},
	}
	fat16PartitionOmitted = []omitted{{41, 44, "second FAT, used part"}}
	gpt2014Omitted        = []omitted{
		{12936, 13039, "free NTFS clusters 1361-1373 holding stale data"},
		{14335, 14335, "NTFS backup boot sector"},
	}
	gpt2018Omitted = []omitted{
		{8192, 12287, "NTFS $LogFile"},
		{12936, 13039, "free NTFS clusters 1361-1373 holding stale data"},
		{14335, 14335, "NTFS backup boot sector"},
		{14372, 14373, "ext4 block bitmap"},
		{14404, 14405, "ext4 inode bitmap"},
	}
)

// TestRebuildMatchesSource rebuilds each disk-image fixture and compares it
// with the disk it was made from, sector by sector.
func TestRebuildMatchesSource(t *testing.T) {
	t.Parallel()
	const (
		mbr        = "source-disk.img.bz2"
		mbrChanged = "source-disk-changed.img.bz2"
		gpt        = "source-gpt-disk.img.bz2"
		gptChanged = "source-gpt-disk-changed.img.bz2"
		seSplit    = "source-se-split-disk.img.bz2"
	)
	cases := []struct {
		name, file, pw string
		slice          int
		source         string
		// Sector range of the source that the rebuild covers; sectors 0
		// means the whole disk.
		start, sectors int
		omitted        []omitted
	}{
		{"4468-whole-disk", "whole-disk.tib", "", 0, mbr, 0, 0, mbrOmitted},
		{"4468-split", "whole-disk-split-64kb-volume1.tib", "", 0, mbr, 0, 0, mbrOmitted},
		{"4468-incremental-s1", "whole-disk-incremental.tib", "", 1, mbr, 0, 0, mbrOmitted},
		{"4468-incremental-s2", "whole-disk-incremental.tib", "", 2, mbrChanged, 0, 0, mbrOmitted},
		{"4468-aes256", "whole-disk-aes256-password-tibpass.tib", "tibpass", 0, mbr, 0, 0, mbrOmitted},
		{"fat16-uncompressed", "fat16-partition-no-compression.tib", "", 0, mbr, 18495, 10240, fat16PartitionOmitted},
		{"fat16-max-compression", "fat16-partition-maximum-compression.tib", "", 0, mbr, 18495, 10240, fat16PartitionOmitted},
		{"fat16-pw-only", "fat16-partition-password-tibpass.tib", "", 0, mbr, 18495, 10240, fat16PartitionOmitted},
		{"ntfs-partition", "ntfs-partition.tib", "", 0, mbr, 63, 18432, []omitted{{18431, 18431, "NTFS backup boot sector"}}},
		{"8f5c-partition", "fat16-partition-se.tib", "", 0, mbr, 18495, 10240, fat16PartitionOmitted},
		{"8f5c-split", "disk-se-split-64kb1.tib", "", 0, seSplit, 0, 0, []omitted{{96, 96, "second FAT, used part"}}},
		{"win-whole-disk", "windows-whole-disk.tib", "", 0, mbr, 0, 0, mbrOmitted},
		{"win-whole-disk-inc-s1", "windows-whole-disk-incremental.tib", "", 1, mbr, 0, 0, mbrOmitted},
		{"win-whole-disk-inc-s2", "windows-whole-disk-incremental.tib", "", 2, mbrChanged, 0, 0, mbrOmitted},
		{"win-whole-disk-aes256", "windows-whole-disk-aes256-password-tibpass.tib", "tibpass", 0, mbr, 0, 0, mbrOmitted},
		{"win-wide-map", "windows-whole-disk-wide-map.tib", "", 0, mbr, 0, 0, mbrOmitted},
		{"win-sector-by-sector", "windows-whole-disk-sector-by-sector.tib", "", 0, mbr, 0, 0, nil},
		{"win-ntfs-partition", "windows-ntfs-partition.tib", "", 0, mbr, 0, 0, []omitted{
			{18494, 18494, "NTFS backup boot sector"},
			{18495, 28734, "FAT16 partition, not in the backup"},
		}},
		{"win-gpt-disk", "windows-gpt-disk.tib", "", 0, gpt, 0, 0, gpt2014Omitted},
		{"win-gpt-diff-s1", "windows-gpt-disk-differential.tib", "", 1, gpt, 0, 0, gpt2014Omitted},
		{"win-gpt-diff-s2", "windows-gpt-disk-differential.tib", "", 2, gptChanged, 0, 0, gpt2014Omitted},
		{"win-gpt-split", "windows-gpt-disk-split-64kb-volume1.tib", "", 0, gpt, 0, 0, gpt2018Omitted},
		{"win-gpt-aes256", "windows-gpt-disk-aes256-pbkdf2-password-tibpass.tib", "tibpass", 0, gpt, 0, 0, gpt2018Omitted},
		{"win-gpt-aes256-inc-s1", "windows-gpt-disk-aes256-pbkdf2-password-tibpass-incremental.tib", "tibpass", 1, gpt, 0, 0, gpt2018Omitted},
		{"win-gpt-aes256-inc-s2", "windows-gpt-disk-aes256-pbkdf2-password-tibpass-incremental.tib", "tibpass", 2, gptChanged, 0, 0, gpt2018Omitted},
		{"win-gpt-gost", "windows-gpt-disk-gost-pbkdf2-password-tibpass.tib", "tibpass", 0, gpt, 0, 0, gpt2018Omitted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			want := sourceDisk(t, tc.source)
			if tc.sectors != 0 {
				want = want[tc.start*512 : (tc.start+tc.sectors)*512]
			}

			arch, err := Open(filepath.Join(fixturesDir(t), tc.file))
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer arch.Close()
			opts := RebuildOptions{Output: filepath.Join(t.TempDir(), "disk.img"), Slice: tc.slice}
			if tc.pw != "" {
				opts.Password = StaticPassword(tc.pw)
			}
			if _, err := arch.(DiskArchive).Rebuild(context.Background(), opts); err != nil {
				t.Fatalf("Rebuild: %v", err)
			}
			got, err := os.ReadFile(opts.Output)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(want) {
				t.Fatalf("rebuilt %d bytes, source has %d", len(got), len(want))
			}

			sector := func(b []byte, s int) []byte { return b[s*512 : (s+1)*512] }
			zero := make([]byte, 512)
			skip := make([]bool, len(got)/512)
			for _, o := range tc.omitted {
				sourceHasData := false
				for s := o.first; s <= o.last; s++ {
					skip[s] = true
					if !bytes.Equal(sector(got, s), zero) {
						t.Errorf("sector %d (%s) is not zero", s, o.what)
					}
					sourceHasData = sourceHasData || !bytes.Equal(sector(want, s), zero)
				}
				if !sourceHasData {
					t.Errorf("sectors %d-%d (%s) are zero in the source too", o.first, o.last, o.what)
				}
			}
			for s := range skip {
				if !skip[s] && !bytes.Equal(sector(got, s), sector(want, s)) {
					t.Fatalf("sector %d differs from the source", s)
				}
			}
		})
	}
}
