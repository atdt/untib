package main

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/atdt/untib/internal/tib"
)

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

func printSliceHeader(w io.Writer, number int, volumes []string, kind string, ts time.Time) {
	var fields []string
	if kind != "" {
		fields = append(fields, kind)
	}
	if !ts.IsZero() {
		fields = append(fields, tib.FormatTimestamp(ts))
	}
	if len(volumes) > 0 {
		fields = append(fields, formatVolumes(volumes, " "))
	}
	fmt.Fprintf(w, "slice %d: %s\n", number, strings.Join(fields, ", "))
}

func printChunkMapDetails(w io.Writer, m *tib.ChunkMap, indent string) {
	keys := m.SortedTagKeys()
	tagParts := make([]string, len(keys))
	for i, k := range keys {
		tagParts[i] = fmt.Sprintf("0x%x=%d", k, m.Tags[k])
	}
	fmt.Fprintf(w, "%sheader tags: %s\n", indent, strings.Join(tagParts, ", "))
	fmt.Fprintf(w, "%sblock size: %d, blocks per chunk: %d, stored chunks: %d\n",
		indent, m.BlockSize, m.PerChunk, len(m.Chunks))
	if minSize, ok := m.MinImageSize(); ok {
		fmt.Fprintf(w, "%simage size at least: %s (%d bytes)\n",
			indent, tib.FormatSize(minSize), minSize)
	}
}

func printSliceMaps(w io.Writer, maps []tib.SliceMap, details []*tib.ChunkMap, verbose bool) {
	part := 0
	for i, entry := range maps {
		head := "disk"
		if entry.Kind == "partition" {
			part++
			head = fmt.Sprintf("partition %d", part)
		}
		var parts []string
		if entry.HasSize {
			parts = append(parts, tib.FormatSize(entry.Size))
		}
		var meta []string
		if entry.HasUsedSize {
			meta = append(meta, tib.FormatSize(entry.UsedSize)+" used")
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
		if verbose && i < len(details) && details[i] != nil {
			printChunkMapDetails(w, details[i], "    ")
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
			fmt.Fprintf(w, "  %3d  %10s  %s\n", v.Sequence, tib.FormatSize(v.Size), filepath.Base(v.Path))
			total += v.Size
		}
		fmt.Fprintf(w, "total: %s\n", tib.FormatSize(total))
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
		switch {
		case rep.Format == "Mac":
			created := tib.FormatTimestamp(s.Timestamp)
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
		case rep.Format == "sequential file-level":
			fmt.Fprintf(w, "slice %d (%s): catalog volume %d, entries %d (%d files, %d directories)\n",
				s.Number, s.Kind, s.CatalogVolume, s.EntryCount, s.FileCount, s.DirCount)
			continue
		}

		printSliceHeader(w, s.Number, s.Volumes, s.Kind, s.Timestamp)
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
				sizeStr = ", " + tib.FormatSize(s.TotalFileSize)
			}
			fmt.Fprintf(w, "  entries: %d (%d files%s, %d directories)\n",
				s.EntryCount, s.FileCount, sizeStr, s.DirCount)
		}
		if len(s.Maps) > 0 {
			printSliceMaps(w, s.Maps, s.MapDetails, verbose)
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
