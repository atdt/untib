package main

import (
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/atdt/untib/internal/tib"
)

func formatSize(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	value := float64(n)
	for _, unit := range []string{"B", "KiB", "MiB", "GiB"} {
		if value < 1024 {
			return fmt.Sprintf("%.1f %s", value, unit)
		}
		value /= 1024
	}
	return fmt.Sprintf("%.1f TiB", value)
}

func formatTimestamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func formatRebuildProgress(done, total int, doneBytes, totalBytes int64, elapsed time.Duration) string {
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

func formatRebuildSummary(sum tib.RebuildSummary) string {
	if sum.Written < sum.Size {
		return fmt.Sprintf("wrote %s (%s written, %s logical)", sum.Output, formatSize(sum.Written), formatSize(sum.Size))
	}
	return fmt.Sprintf("wrote %s (%s)", sum.Output, formatSize(sum.Size))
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

func printSliceHeader(w io.Writer, s tib.SliceInfo) {
	var fields []string
	if s.Kind != "" {
		fields = append(fields, s.Kind)
	}
	if !s.Timestamp.IsZero() {
		fields = append(fields, formatTimestamp(s.Timestamp))
	}
	if len(s.Volumes) > 0 {
		fields = append(fields, formatVolumes(s.Volumes, " "))
	}
	fmt.Fprintf(w, "slice %d: %s\n", s.Number, strings.Join(fields, ", "))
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
	if minSize, ok := m.MinImageSize(); ok {
		fmt.Fprintf(w, "%simage size at least: %s (%d bytes)\n",
			indent, formatSize(minSize), minSize)
	}
}

func printSliceMaps(w io.Writer, mapInfos []tib.MapInfo, verbose bool) {
	for _, entry := range mapInfos {
		head := "disk"
		if entry.Kind == "partition" {
			head = fmt.Sprintf("partition %d", entry.Partition)
		}
		var parts []string
		if entry.HasSize {
			parts = append(parts, formatSize(entry.Size))
		}
		var meta []string
		if entry.HasUsedSize {
			meta = append(meta, formatSize(entry.UsedSize)+" used")
		}
		for _, s := range []string{entry.Drive, entry.FSType, entry.Label} {
			if s != "" {
				meta = append(meta, s)
			}
		}
		if len(meta) > 0 {
			parts = append(parts, "("+strings.Join(meta, ", ")+")")
		}
		if verbose {
			parts = append(parts, fmt.Sprintf("[-map-offset 0x%x -map-end 0x%x]", entry.MapOffset, entry.MapEnd))
		}
		fmt.Fprintf(w, "  %s: %s\n", head, strings.Join(parts, " "))
		if verbose && entry.Detail != nil {
			printChunkMapDetails(w, entry.Detail, "    ")
		}
	}
}

func printConfigAttr(w io.Writer, key, value string) {
	trimmed := strings.TrimSpace(value)
	if !strings.Contains(trimmed, "\n") {
		fmt.Fprintf(w, "  config %s: %s\n", key, trimmed)
		return
	}
	fmt.Fprintf(w, "  config %s:\n", key)
	for line := range strings.SplitSeq(trimmed, "\n") {
		fmt.Fprintf(w, "    %s\n", strings.TrimRight(line, "\r"))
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
			fmt.Fprintf(w, "  %3d  %10s  %s\n", v.Sequence, formatSize(v.Size), filepath.Base(v.Path))
			total += v.Size
		}
		fmt.Fprintf(w, "total: %s\n", formatSize(total))
	}
}

func printInfoReport(w io.Writer, rep *tib.InfoReport, verbose, showPassHint bool) {
	printInfoHeader(w, rep, verbose)
	printInfoSlices(w, rep, verbose, showPassHint)
}

func printInfoSlices(w io.Writer, rep *tib.InfoReport, verbose, showPassHint bool) {
	if len(rep.UnmatchedVolumes) > 0 {
		fmt.Fprintf(w, "%s\n", formatVolumes(rep.UnmatchedVolumes, ": "))
		if rep.Encryption != "" {
			fmt.Fprintf(w, "encryption: %s\n", rep.Encryption)
		} else if rep.PasswordOnly {
			fmt.Fprintln(w, "password-protected")
		}
	}

	for _, s := range rep.Slices {
		switch rep.Layout {
		case tib.LayoutMac:
			created := formatTimestamp(s.Timestamp)
			if verbose {
				fmt.Fprintf(w, "slice %d: id %x, created %s, %d entries\n",
					s.Number, s.ID, created, s.EntryCount)
				for line := range strings.SplitSeq(strings.TrimSpace(s.XML), "\n") {
					fmt.Fprintf(w, "  %s\n", strings.TrimRight(line, "\r"))
				}
			} else {
				fmt.Fprintf(w, "slice %d: %s, %d entries\n", s.Number, created, s.EntryCount)
			}
			continue
		case tib.LayoutSequential:
			fmt.Fprintf(w, "slice %d (%s): catalog volume %d, entries %d (%d files, %d directories)\n",
				s.Number, s.Kind, s.CatalogVolume, s.EntryCount, s.FileCount, s.DirCount)
			continue
		}

		printSliceHeader(w, s)
		if s.Encryption != "" {
			if s.EncryptionSkipped && showPassHint {
				contents := "entries"
				if s.Kind == "disk image" {
					contents = "partitions"
				}
				fmt.Fprintf(w, "  encryption: %s (pass -password to list %s)\n", s.Encryption, contents)
			} else {
				fmt.Fprintf(w, "  encryption: %s\n", s.Encryption)
			}
		} else if s.PasswordOnly {
			fmt.Fprintln(w, "  password-protected")
		}
		if s.HasEntries {
			sizeStr := ""
			if s.TotalFileSize >= 0 {
				sizeStr = ", " + formatSize(s.TotalFileSize)
			}
			fmt.Fprintf(w, "  entries: %d (%d files%s, %d directories)\n",
				s.EntryCount, s.FileCount, sizeStr, s.DirCount)
		}
		if len(s.Maps) > 0 {
			printSliceMaps(w, s.Maps, verbose)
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

	// Disk-only archive with no decrypted slices yet.
	if len(rep.UnmatchedVolumes) == 0 && (rep.Encryption != "" || rep.PasswordOnly) {
		if rep.Encryption != "" {
			if showPassHint {
				fmt.Fprintf(w, "  encryption: %s (pass -password to list partitions)\n", rep.Encryption)
			} else {
				fmt.Fprintf(w, "  encryption: %s\n", rep.Encryption)
			}
		} else {
			fmt.Fprintln(w, "  password-protected")
		}
	}
}

func printVerifyReport(w io.Writer, rep tib.VerifyReport) {
	if rep.SliceNumber == 0 {
		fmt.Fprintln(w, "archive: valid")
		fmt.Fprintf(w, "slices: %d\n", rep.SliceCount)
	} else {
		fmt.Fprintf(w, "slice %d: valid\n", rep.SliceNumber)
	}
	if rep.EndVolume > 0 {
		fmt.Fprintf(w, "volumes: 1-%d\n", rep.EndVolume)
	}
	if rep.HasFiles {
		fmt.Fprintf(w, "entries: %d (%d files, %d directories)\n", rep.Files+rep.Dirs, rep.Files, rep.Dirs)
		if rep.Blobs > 0 {
			fmt.Fprintf(w, "blobs: %d\n", rep.Blobs)
		}
		if rep.Chunks > 0 && rep.Maps == 0 {
			fmt.Fprintf(w, "chunks: %d\n", rep.Chunks)
		}
	}
	if rep.Maps > 0 {
		if rep.HasFiles {
			fmt.Fprintf(w, "maps: %d, chunks: %d\n", rep.Maps, rep.Chunks)
		} else {
			fmt.Fprintf(w, "maps: %d, chunks: %d, blocks: %d\n", rep.Maps, rep.Chunks, rep.Blocks)
		}
	}
}
