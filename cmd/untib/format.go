package main

import (
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/atdt/untib/internal/tib"
)

func formatSize(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	value := float64(n) / 1024
	for _, unit := range []string{"KiB", "MiB", "GiB"} {
		if value < 1024 {
			return fmt.Sprintf("%.1f %s", value, unit)
		}
		value /= 1024
	}
	return fmt.Sprintf("%.1f TiB", value)
}

const timestampWidth = len(time.DateTime)

func formatTimestamp(t time.Time, loc *time.Location) string {
	return t.In(loc).Format(time.DateTime)
}

// formatListTimestamp formats a list timestamp column. Times with noZone
// hold wall-clock time in UTC and are printed without time zone conversion.
func formatListTimestamp(t time.Time, noZone bool, loc *time.Location) string {
	if t.IsZero() {
		return fmt.Sprintf("%*s", timestampWidth, "-")
	}
	if noZone {
		loc = time.UTC
	}
	return formatTimestamp(t, loc)
}

func formatProgress(done, total int, doneBytes, totalBytes int64, elapsed time.Duration) string {
	secs := max(elapsed.Seconds(), 1e-9)
	rate := float64(doneBytes) / secs / (1 << 20)
	var details []string
	if totalBytes > 0 {
		pct := min(100*float64(doneBytes)/float64(totalBytes), 100)
		details = append(details, fmt.Sprintf("%.0f%%", pct))
	} else if total > 0 {
		pct := min(100*float64(done)/float64(total), 100)
		details = append(details, fmt.Sprintf("%.0f%%", pct))
	}
	details = append(details, fmt.Sprintf("%.0f MiB/s", rate))
	if doneBytes > 0 && totalBytes > doneBytes && elapsed > 0 {
		remSecs := float64(totalBytes-doneBytes) * secs / float64(doneBytes)
		if remSecs < 1 {
			details = append(details, "ETA <1s")
		} else {
			eta := time.Duration(remSecs * float64(time.Second)).Round(time.Second)
			details = append(details, fmt.Sprintf("ETA %s", eta))
		}
	}
	return fmt.Sprintf("chunk %d/%d (%s)", done, total, strings.Join(details, ", "))
}

func formatExtractSummary(sum tib.ExtractSummary, verbose bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "extracted files: %d", sum.Extracted)
	if sum.Existing > 0 {
		fmt.Fprintf(&b, ", already existed: %d", sum.Existing)
		if !verbose {
			b.WriteString(" (pass -v to list)")
		}
	}
	fmt.Fprintf(&b, ", skipped: %d", sum.Skipped)
	if sum.Failed > 0 {
		fmt.Fprintf(&b, ", failed: %d", sum.Failed)
	}
	return b.String()
}

func formatRebuildSummary(sum tib.RebuildSummary) string {
	if sum.Written < sum.Size {
		return fmt.Sprintf("wrote %s (%s written, %s logical)", sum.Output, formatSize(sum.Written), formatSize(sum.Size))
	}
	return fmt.Sprintf("wrote %s (%s)", sum.Output, formatSize(sum.Size))
}

type skippedPartition struct {
	name   string
	fsType string
}

func formatSkippedPartitions(skipped []skippedPartition) string {
	parts := make([]string, len(skipped))
	for i, p := range skipped {
		if p.fsType != "" {
			parts[i] = fmt.Sprintf("%s, %s", printable(p.name), printable(p.fsType))
		} else {
			parts[i] = printable(p.name)
		}
	}
	return fmt.Sprintf("skipped partitions: %d (%s); use untib rebuild or untib serve", len(skipped), strings.Join(parts, "; "))
}

func formatVolumes(paths []string, sep string) string {
	names := make([]string, len(paths))
	for i, p := range paths {
		names[i] = filepath.Base(p)
	}
	label := "volumes"
	if len(names) == 1 {
		label = "volume"
	}
	return fmt.Sprintf("%s%s%s", label, sep, strings.Join(names, ", "))
}

func printSnapshotHeader(w io.Writer, s tib.SnapshotInfo, verbose bool, loc *time.Location) {
	var fields []string
	if s.BackupType != "" {
		fields = append(fields, s.BackupType)
	} else if s.Kind != "" {
		fields = append(fields, s.Kind)
	}
	if verbose && len(s.ID) > 0 {
		fields = append(fields, fmt.Sprintf("id %x", s.ID))
	}
	if !s.Timestamp.IsZero() {
		fields = append(fields, formatTimestamp(s.Timestamp, loc))
	}
	if len(s.Volumes) > 0 {
		fields = append(fields, formatVolumes(s.Volumes, " "))
	}
	fmt.Fprintf(w, "snapshot %d: %s\n", s.Number, strings.Join(fields, ", "))
}

func printChunkMapDetails(w io.Writer, m *tib.ChunkMap, indent string) {
	keys := slices.Sorted(maps.Keys(m.Tags))
	tagParts := make([]string, len(keys))
	for i, k := range keys {
		tagParts[i] = fmt.Sprintf("0x%x=%d", k, m.Tags[k])
	}
	fmt.Fprintf(w, "%sheader tags: %s\n", indent, strings.Join(tagParts, ", "))
	fmt.Fprintf(w, "%sblock size: %d, blocks per chunk: %d, stored chunks: %d\n",
		indent, m.BlockSize, m.PerChunk, len(m.Chunks))
	if end, ok := m.NominalEnd(); ok {
		fmt.Fprintf(w, "%slast chunk nominal end: %s (%d bytes)\n",
			indent, formatSize(end), end)
	}
}

// printable escapes control characters, which could otherwise start a new line
// or send commands to the terminal.
func printable(s string) string {
	if utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl) {
		return s
	}
	var b strings.Builder
	for len(s) > 0 {
		r, n := utf8.DecodeRuneInString(s)
		if r == utf8.RuneError && n == 1 || unicode.IsControl(r) && r != '\t' {
			q := strconv.Quote(s[:n])
			b.WriteString(q[1 : len(q)-1])
		} else {
			b.WriteString(s[:n])
		}
		s = s[n:]
	}
	return b.String()
}

// printableLines is like printable, but keeps line breaks and indents the lines
// after the first.
func printableLines(s string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		lines[i] = printable(line)
	}
	return strings.Join(lines, "\n  ")
}

func diskHead(d tib.DiskDescriptor) string {
	if d.Kind == "partition" {
		if d.Partition > 0 {
			return fmt.Sprintf("partition %d", d.Partition)
		}
		return "partition"
	}
	if d.Disk > 0 {
		return fmt.Sprintf("disk %d", d.Disk)
	}
	return "disk"
}

func diskDetails(d tib.DiskDescriptor) []string {
	var details []string
	for _, s := range []string{d.Drive, d.FSType, d.DisplayLabel()} {
		if s != "" {
			details = append(details, printable(s))
		}
	}
	return details
}

func formatDiskTarget(d tib.DiskDescriptor) string {
	head := diskHead(d)
	if details := diskDetails(d); len(details) > 0 {
		return fmt.Sprintf("%s (%s)", head, strings.Join(details, ", "))
	}
	return head
}

func formatVolumeLine(d tib.DiskDescriptor, suffix string) string {
	head := diskHead(d)
	var parts []string
	if d.HasSize {
		parts = append(parts, formatSize(d.Size))
	}
	var meta []string
	if d.HasUsedSize {
		meta = append(meta, formatSize(d.UsedSize)+" used")
	}
	meta = append(meta, diskDetails(d)...)
	if d.SectorBySector {
		meta = append(meta, "sector-by-sector")
	}
	if len(meta) > 0 {
		parts = append(parts, "("+strings.Join(meta, ", ")+")")
	}
	if suffix != "" {
		parts = append(parts, suffix)
	}
	if len(parts) == 0 {
		return fmt.Sprintf("  %s\n", head)
	}
	return fmt.Sprintf("  %s: %s\n", head, strings.Join(parts, " "))
}

func printSnapshotDisks(w io.Writer, disks []tib.DiskDescriptor, verbose bool) {
	for _, d := range disks {
		var suffix string
		if verbose {
			var geom []string
			if d.HasSectorSize {
				geom = append(geom, fmt.Sprintf("sector size %d", d.SectorSize))
			}
			if d.HasFirstSector {
				geom = append(geom, fmt.Sprintf("first sector %d", d.FirstSector))
			}
			if d.HasSectors {
				geom = append(geom, fmt.Sprintf("%d sectors", d.Sectors))
			}
			if len(geom) > 0 {
				suffix = "[" + strings.Join(geom, ", ") + "]"
			}
		}
		io.WriteString(w, formatVolumeLine(d, suffix))
	}
}

func printSnapshotMaps(w io.Writer, mapInfos []tib.MapInfo, verbose bool) {
	for _, entry := range mapInfos {
		var suffix string
		if verbose {
			suffix = fmt.Sprintf("[-map-offset 0x%x -map-end 0x%x]", entry.MapOffset, entry.MapEnd)
		}
		io.WriteString(w, formatVolumeLine(entry.DiskDescriptor, suffix))
		if verbose && entry.Detail != nil {
			printChunkMapDetails(w, entry.Detail, "    ")
		}
	}
}

func printConfigAttr(w io.Writer, key, value string) {
	trimmed := strings.TrimSpace(value)
	if !strings.Contains(trimmed, "\n") {
		fmt.Fprintf(w, "  config %s: %s\n", printable(key), printable(trimmed))
		return
	}
	fmt.Fprintf(w, "  config %s:\n", printable(key))
	for line := range strings.SplitSeq(trimmed, "\n") {
		fmt.Fprintf(w, "    %s\n", printable(strings.TrimRight(line, "\r")))
	}
}

func printInfoHeader(w io.Writer, rep *tib.InfoReport, verbose bool) {
	detail := ""
	if verbose && rep.Magic != 0 {
		detail = fmt.Sprintf(", magic 0x%08X", rep.Magic)
	}
	fmt.Fprintf(w, "format: %s%s\n", rep.Format, detail)

	if rep.HasHeaderCheck && verbose {
		status := "INVALID"
		if rep.HeaderChecksumOK {
			status = "valid"
		}
		fmt.Fprintf(w, "block size %d, header checksum %s\n", rep.BlockSize, status)
	}

	if len(rep.Volumes) > 0 {
		fmt.Fprintf(w, "volumes: %d\n", len(rep.Volumes))
		var total int64
		for _, v := range rep.Volumes {
			suffix := ""
			if v.Uncommitted {
				suffix = " (uncommitted)"
			}
			fmt.Fprintf(w, "  %3d  %10s  %s%s\n", v.Sequence, formatSize(v.Size), filepath.Base(v.Path), suffix)
			total += v.Size
		}
		fmt.Fprintf(w, "total: %s\n", formatSize(total))
	}
}

func printEncryption(w io.Writer, indent, method string, passwordOnly bool, hintTarget string) {
	if method != "" {
		if hintTarget != "" {
			fmt.Fprintf(w, "%sencryption: %s (pass -password <password> or -password-file <path> to list %s)\n", indent, method, hintTarget)
		} else {
			fmt.Fprintf(w, "%sencryption: %s\n", indent, method)
		}
	} else if passwordOnly {
		fmt.Fprintf(w, "%spassword-protected\n", indent)
	}
}

func printInfoSnapshots(w io.Writer, rep *tib.InfoReport, verbose, showPassHint bool, loc *time.Location) {
	if len(rep.UnmatchedVolumes) > 0 {
		fmt.Fprintf(w, "%s\n", formatVolumes(rep.UnmatchedVolumes, ": "))
		printEncryption(w, "", rep.Encryption, rep.PasswordOnly, "")
	} else if rep.Encryption != "" || rep.PasswordOnly {
		hint := ""
		if showPassHint && rep.SkippedEncryption() != "" {
			switch rep.Kind {
			case tib.KindFile:
				hint = "entries"
			case tib.KindDisk:
				hint = "partitions"
			default:
				hint = "contents"
			}
		}
		printEncryption(w, "", rep.Encryption, rep.PasswordOnly, hint)
	}

	for _, s := range rep.Snapshots {
		if rep.Layout == tib.LayoutSequential {
			fmt.Fprintf(w, "snapshot %d (%s): catalog volume %d, entries %d (%d files, %d directories)\n",
				s.Number, s.BackupType, s.CatalogVolume, s.EntryCount, s.FileCount, s.DirCount)
			continue
		}

		printSnapshotHeader(w, s, verbose, loc)
		hint := ""
		if s.EncryptionSkipped && showPassHint {
			hint = "entries"
			if s.Kind == "disk image" {
				hint = "partitions"
			}
		}
		printEncryption(w, "  ", s.Encryption, s.PasswordOnly, hint)
		if s.HasEntries {
			sizeStr := ""
			if s.TotalFileSize >= 0 {
				sizeStr = ", " + formatSize(s.TotalFileSize)
			}
			fmt.Fprintf(w, "  entries: %d (%d files%s, %d directories)\n",
				s.EntryCount, s.FileCount, sizeStr, s.DirCount)
		}
		if s.Err != nil {
			fmt.Fprintf(w, "  error: %s\n", printable(s.Err.Error()))
		}
		if len(s.Disks) > 0 {
			printSnapshotDisks(w, s.Disks, verbose)
		}
		if len(s.Maps) > 0 {
			printSnapshotMaps(w, s.Maps, verbose)
		}
		if verbose && strings.TrimSpace(s.XML) != "" {
			for line := range strings.SplitSeq(strings.TrimSpace(s.XML), "\n") {
				fmt.Fprintf(w, "  %s\n", printable(strings.TrimRight(line, "\r")))
			}
		}
		if verbose && s.RecordCount > 0 {
			fmt.Fprintf(w, "  metadata at 0x%x, %d records\n", s.MetaOffset, s.RecordCount)
			for _, cfg := range s.Configs {
				fmt.Fprintf(w, "  config version %d.%d\n", cfg.Major, cfg.Minor)
				for _, attr := range cfg.Attributes {
					printConfigAttr(w, attr.Key, attr.Value)
				}
			}
		}
	}
}

func formatSnapshotRanges(nums []int) string {
	var b strings.Builder
	for i := 0; i < len(nums); {
		if i > 0 {
			b.WriteString(", ")
		}
		start := nums[i]
		end := start
		for i+1 < len(nums) && nums[i+1] == end+1 {
			i++
			end = nums[i]
		}
		if start == end {
			fmt.Fprintf(&b, "%d", start)
		} else {
			fmt.Fprintf(&b, "%d-%d", start, end)
		}
		i++
	}
	return b.String()
}

func healthySnapshots(total int, affected []int) []int {
	var healthy []int
	for i := 1; i <= total; i++ {
		if !slices.Contains(affected, i) {
			healthy = append(healthy, i)
		}
	}
	return healthy
}

func printVerifyReport(w io.Writer, rep tib.VerifyReport) {
	status := "valid"
	if n := len(rep.Problems); n == 1 {
		status = "1 problem found"
	} else if n > 1 {
		status = fmt.Sprintf("%d problems found", n)
	}
	if rep.SnapshotNumber == 0 {
		fmt.Fprintf(w, "archive: %s\n", status)
		if len(rep.AffectedSnapshots) > 0 {
			detail := "affected: " + formatSnapshotRanges(rep.AffectedSnapshots)
			if healthy := healthySnapshots(rep.SnapshotCount, rep.AffectedSnapshots); len(healthy) > 0 {
				detail += "; healthy: " + formatSnapshotRanges(healthy)
			}
			fmt.Fprintf(w, "snapshots: %d (%s)\n", rep.SnapshotCount, detail)
		} else {
			fmt.Fprintf(w, "snapshots: %d\n", rep.SnapshotCount)
		}
	} else {
		fmt.Fprintf(w, "snapshot %d: %s\n", rep.SnapshotNumber, status)
	}
	if rep.EndVolume > 0 {
		fmt.Fprintf(w, "volumes: 1-%d\n", rep.EndVolume)
	}
	if rep.HasFiles {
		extra := ""
		if rep.BadFiles == 1 {
			extra = "; 1 affected file"
		} else if rep.BadFiles > 1 {
			extra = fmt.Sprintf("; %d affected files", rep.BadFiles)
		}
		fmt.Fprintf(w, "entries: %d (%d files, %d directories%s)\n", rep.Files+rep.Dirs, rep.Files, rep.Dirs, extra)
		if rep.Blobs > 0 {
			if rep.BadBlobs > 0 {
				fmt.Fprintf(w, "blobs: %d (%d damaged)\n", rep.Blobs, rep.BadBlobs)
			} else {
				fmt.Fprintf(w, "blobs: %d\n", rep.Blobs)
			}
		}
	}
	chunks := strconv.Itoa(rep.Chunks)
	if rep.BadChunks > 0 {
		chunks = fmt.Sprintf("%d (%d damaged)", rep.Chunks, rep.BadChunks)
	}
	if rep.Maps > 0 {
		if rep.HasFiles {
			fmt.Fprintf(w, "maps: %d, chunks: %s\n", rep.Maps, chunks)
		} else {
			fmt.Fprintf(w, "maps: %d, chunks: %s, blocks: %d\n", rep.Maps, chunks, rep.Blocks)
		}
	} else if rep.Chunks > 0 {
		fmt.Fprintf(w, "chunks: %s\n", chunks)
	}
}
