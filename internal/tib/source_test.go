package tib

import (
	"bytes"
	"compress/bzip2"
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
	tibxGPTOmitted = []omitted{
		{12936, 13039, "free NTFS clusters 1361-1373 holding stale data"},
		{14335, 14335, "NTFS backup boot sector"},
		{14372, 14373, "ext4 block bitmap"},
		{14404, 14405, "ext4 inode bitmap"},
	}
	mbrNoPart2Omitted = []omitted{
		{18494, 18494, "NTFS backup boot sector"},
		{18495, 28734, "FAT16 partition, removed from partition table"},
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

	// Derived source disks for multi-slice .tibx fixtures.
	mbrDiff2 := func(t *testing.T) []byte {
		base := sourceDisk(t, mbr)
		changed := bytes.Clone(sourceDisk(t, mbrChanged))
		copy(changed[3531*512:3539*512], base[3531*512:3539*512])
		return changed
	}
	mbrNoPart2 := func(t *testing.T) []byte {
		changed := bytes.Clone(sourceDisk(t, mbrChanged))
		clear(changed[462:478])
		return changed
	}

	cases := []struct {
		name, file, pw string
		slice          int
		disk           int
		partition      int
		source         string
		sourceFn       func(t *testing.T) []byte
		// Sector range of the source that the rebuild covers; sectors 0
		// means the whole disk.
		start, sectors int
		omitted        []omitted
	}{
		{name: "4468-whole-disk", file: "whole-disk.tib", source: mbr, omitted: mbrOmitted},
		{name: "4468-split", file: "whole-disk-split-64kb-volume1.tib", source: mbr, omitted: mbrOmitted},
		{name: "4468-incremental-s1", file: "whole-disk-incremental.tib", slice: 1, source: mbr, omitted: mbrOmitted},
		{name: "4468-incremental-s2", file: "whole-disk-incremental.tib", slice: 2, source: mbrChanged, omitted: mbrOmitted},
		{name: "4468-aes256", file: "whole-disk-aes256-password-tibpass.tib", pw: "tibpass", source: mbr, omitted: mbrOmitted},
		{name: "fat16-uncompressed", file: "fat16-partition-no-compression.tib", source: mbr, start: 18495, sectors: 10240, omitted: fat16PartitionOmitted},
		{name: "fat16-max-compression", file: "fat16-partition-maximum-compression.tib", source: mbr, start: 18495, sectors: 10240, omitted: fat16PartitionOmitted},
		{name: "fat16-pw-only", file: "fat16-partition-password-tibpass.tib", source: mbr, start: 18495, sectors: 10240, omitted: fat16PartitionOmitted},
		{name: "ntfs-partition", file: "ntfs-partition.tib", source: mbr, start: 63, sectors: 18432, omitted: []omitted{{18431, 18431, "NTFS backup boot sector"}}},
		{name: "8f5c-partition", file: "fat16-partition-se.tib", source: mbr, start: 18495, sectors: 10240, omitted: fat16PartitionOmitted},
		{name: "8f5c-split", file: "disk-se-split-64kb1.tib", source: seSplit, omitted: []omitted{{96, 96, "second FAT, used part"}}},
		{name: "win-whole-disk", file: "windows-whole-disk.tib", source: mbr, omitted: mbrOmitted},
		{name: "win-whole-disk-inc-s1", file: "windows-whole-disk-incremental.tib", slice: 1, source: mbr, omitted: mbrOmitted},
		{name: "win-whole-disk-inc-s2", file: "windows-whole-disk-incremental.tib", slice: 2, source: mbrChanged, omitted: mbrOmitted},
		{name: "win-whole-disk-aes256", file: "windows-whole-disk-aes256-password-tibpass.tib", pw: "tibpass", source: mbr, omitted: mbrOmitted},
		{name: "win-wide-map", file: "windows-whole-disk-wide-map.tib", source: mbr, omitted: mbrOmitted},
		{name: "win-sector-by-sector", file: "windows-whole-disk-sector-by-sector.tib", source: mbr},
		{name: "win-ntfs-partition", file: "windows-ntfs-partition.tib", source: mbr, omitted: []omitted{
			{18494, 18494, "NTFS backup boot sector"},
			{18495, 28734, "FAT16 partition, not in the backup"},
		}},
		{name: "win-gpt-disk", file: "windows-gpt-disk.tib", source: gpt, omitted: gpt2014Omitted},
		{name: "win-gpt-diff-s1", file: "windows-gpt-disk-differential.tib", slice: 1, source: gpt, omitted: gpt2014Omitted},
		{name: "win-gpt-diff-s2", file: "windows-gpt-disk-differential.tib", slice: 2, source: gptChanged, omitted: gpt2014Omitted},
		{name: "win-gpt-split", file: "windows-gpt-disk-split-64kb-volume1.tib", source: gpt, omitted: gpt2018Omitted},
		{name: "win-gpt-aes256", file: "windows-gpt-disk-aes256-pbkdf2-password-tibpass.tib", pw: "tibpass", source: gpt, omitted: gpt2018Omitted},
		{name: "win-gpt-aes256-inc-s1", file: "windows-gpt-disk-aes256-pbkdf2-password-tibpass-incremental.tib", pw: "tibpass", slice: 1, source: gpt, omitted: gpt2018Omitted},
		{name: "win-gpt-aes256-inc-s2", file: "windows-gpt-disk-aes256-pbkdf2-password-tibpass-incremental.tib", pw: "tibpass", slice: 2, source: gptChanged, omitted: gpt2018Omitted},
		{name: "win-gpt-gost", file: "windows-gpt-disk-gost-pbkdf2-password-tibpass.tib", pw: "tibpass", source: gpt, omitted: gpt2018Omitted},

		// .tibx disk and partition fixtures.
		{name: "tibx-gpt-split-raw", file: "tibx-gpt-disk-aes256-uncompressed-split-2mb-password-tibpass.tibx", pw: "tibpass", source: gpt, omitted: tibxGPTOmitted},
		{name: "tibx-gpt-split-raw-from-vol2", file: "tibx-gpt-disk-aes256-uncompressed-split-2mb-password-tibpass-0002.tibx", pw: "tibpass", source: gpt, omitted: tibxGPTOmitted},
		{name: "tibx-gpt-aes192-lz4", file: "tibx-gpt-disk-aes192-lz4-password-tibpass.tibx", pw: "tibpass", source: gpt, omitted: tibxGPTOmitted},
		{name: "tibx-gpt-aes256-gcm", file: "tibx-gpt-disk-aes256-gcm-password-tibpass.tibx", pw: "tibpass", source: gpt, omitted: tibxGPTOmitted},
		{name: "tibx-gpt-aes128-lsm", file: "tibx-gpt-disk-aes128-lsm-password-tibpass.tibx", pw: "tibpass", source: gpt, omitted: tibxGPTOmitted},
		{name: "tibx-gpt-sector-by-sector", file: "tibx-gpt-disk-sector-by-sector.tibx", source: gpt},
		{name: "tibx-two-disks-d1", file: "tibx-two-disks.tibx", disk: 1, source: mbr, omitted: mbrOmitted},
		{name: "tibx-two-disks-d2", file: "tibx-two-disks.tibx", disk: 2, source: gpt, omitted: tibxGPTOmitted},
		{name: "tibx-two-disks-part2", file: "tibx-two-disks.tibx", partition: 2, source: mbr, start: 18495, sectors: 10240, omitted: fat16PartitionOmitted},
		{name: "tibx-mbr-arch-v7", file: "tibx-mbr-disk-arch-v7.tibx", source: mbr, omitted: mbrOmitted},
		{name: "tibx-fat16-disk", file: "tibx-fat16-partition.tibx", source: mbr, omitted: []omitted{
			{63, 18494, "NTFS partition, not in the backup"},
			{18536, 18539, "second FAT, used part"},
		}},
		{name: "tibx-fat16-part", file: "tibx-fat16-partition.tibx", partition: 1, source: mbr, start: 18495, sectors: 10240, omitted: fat16PartitionOmitted},
		{name: "tibx-mbr-inc-s1", file: "tibx-mbr-disk-incremental.tibx", slice: 1, source: mbr, omitted: mbrOmitted},
		{name: "tibx-mbr-inc-s2", file: "tibx-mbr-disk-incremental.tibx", slice: 2, source: mbrChanged, omitted: mbrOmitted},
		{name: "tibx-mbr-inc-s3", file: "tibx-mbr-disk-incremental.tibx", slice: 3, source: mbr, omitted: mbrOmitted},
		{name: "tibx-mbr-chain-s1", file: "tibx-mbr-disk-full-diff-diff-full.tibx", slice: 1, source: mbr, omitted: mbrOmitted},
		{name: "tibx-mbr-chain-s2", file: "tibx-mbr-disk-full-diff-diff-full.tibx", slice: 2, source: mbrChanged, omitted: mbrOmitted},
		{name: "tibx-mbr-chain-s3", file: "tibx-mbr-disk-full-diff-diff-full.tibx", slice: 3, sourceFn: mbrDiff2, omitted: mbrOmitted},
		{name: "tibx-mbr-chain-s4", file: "tibx-mbr-disk-full-diff-diff-full.tibx", slice: 4, source: mbrChanged, omitted: mbrOmitted},
		{name: "tibx-mbr-deleted-s1", file: "tibx-mbr-disk-full-diff-diff-full-diff1-deleted.tibx", slice: 1, source: mbr, omitted: mbrOmitted},
		{name: "tibx-mbr-deleted-s2", file: "tibx-mbr-disk-full-diff-diff-full-diff1-deleted-0003.tibx", slice: 2, sourceFn: mbrDiff2, omitted: mbrOmitted},
		{name: "tibx-mbr-deleted-s3", file: "tibx-mbr-disk-full-diff-diff-full-diff1-deleted.tibx", slice: 3, source: mbrChanged, omitted: mbrOmitted},
		{name: "tibx-mbr-combo-s1", file: "tibx-mbr-disk-aes192-gcm-combo-password-tibpass.tibx", pw: "tibpass", slice: 1, source: mbr, omitted: mbrOmitted},
		{name: "tibx-mbr-combo-s2", file: "tibx-mbr-disk-aes192-gcm-combo-password-tibpass.tibx", pw: "tibpass", slice: 2, sourceFn: mbrNoPart2, omitted: mbrNoPart2Omitted},
		{name: "tibx-mbr-combo-s3", file: "tibx-mbr-disk-aes192-gcm-combo-password-tibpass.tibx", pw: "tibpass", slice: 3, source: mbr, omitted: mbrOmitted},
		{name: "tibx-mbr-combo-s4", file: "tibx-mbr-disk-aes192-gcm-combo-password-tibpass.tibx", pw: "tibpass", slice: 4, sourceFn: mbrNoPart2, omitted: mbrNoPart2Omitted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var want []byte
			if tc.sourceFn != nil {
				want = tc.sourceFn(t)
			} else {
				want = sourceDisk(t, tc.source)
			}
			if tc.sectors != 0 {
				want = want[tc.start*512 : (tc.start+tc.sectors)*512]
			}

			arch, err := Open(filepath.Join(fixturesDir(t), tc.file))
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer arch.Close()
			opts := RebuildOptions{
				Output:    filepath.Join(t.TempDir(), "disk.img"),
				Slice:     tc.slice,
				Disk:      tc.disk,
				Partition: tc.partition,
			}
			if tc.pw != "" {
				opts.Password = StaticPassword(tc.pw)
			}
			if _, err := arch.(DiskArchive).Rebuild(t.Context(), opts); err != nil {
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
