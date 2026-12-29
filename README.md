# untib

Read, extract, and mount Acronis `.tib` and `.tibx` backups
without Acronis software. `untib` opens archives read-only and never
modifies archive files.

Supports disk and partition images, file-level backups (Windows, Linux,
and macOS), split multi-volume archives, incremental and differential
chains, and encrypted archives.

## Install

On macOS with Homebrew:

```sh
brew install atdt/tap/untib
```

Or download a binary from
[GitHub Releases](https://github.com/atdt/untib/releases), or install
with Go 1.26+:

```sh
go install github.com/atdt/untib/cmd/untib@latest
```

## Quick start

```sh
untib info backup.tibx
untib list backup.tibx
untib list backup.tibx "**/*.jpg"
untib extract backup.tibx -d recovered
untib extract backup.tibx C:/Users/me -d recovered
```

`list` and `extract` read only the latest snapshot by default. If you
can't find a file, it may still be in an earlier snapshot. Run
`untib info backup.tibx` to see the snapshot numbers, then use the same
number for both commands:

```sh
untib list -snapshot 2 backup.tibx "**/report.pdf"
untib extract -snapshot 2 backup.tibx "**/report.pdf" -d recovered
```

## Commands

| Command | Purpose |
| --- | --- |
| `untib info <archive>` | Show backup type, volumes, snapshots, and partitions |
| `untib list <archive> [pattern...]` | List files in a file-level backup or an NTFS, FAT, or exFAT partition |
| `untib extract <archive> [pattern...] -d <folder>` | Extract files from a file-level backup or an NTFS, FAT, or exFAT partition |
| `untib rebuild <archive> <out.img\|out.vhdx>` | Write a disk or partition to a `.img` or `.vhdx` file |
| `untib serve <archive>` | Serve a disk or partition for mounting (HTTP or NBD) |
| `untib verify <archive>` | Check an archive for damage |
| `untib version` | Print the version |

Start with `untib info backup.tib` (or `backup.tibx`) to check whether
an archive is a disk image or a file-level backup and to find snapshot,
disk, and partition numbers. Pass any volume of a split archive, or the
latest `.tib` file in an incremental chain; `untib` finds the other
volumes automatically.

For disk images, `list` and `extract` read NTFS, FAT, and exFAT
partitions directly. For other filesystems, use `serve` on macOS or
Linux to browse without writing an image, or `rebuild` to write a
`.img` (or `.vhdx` on Windows) file.

## Extract files

`untib list` and `untib extract` work on file-level backups and on
NTFS, FAT, and exFAT partitions in disk images:

```sh
untib list backup.tib                        # top level (or partitions on a disk image)
untib list backup.tib C:/Users               # that folder and its direct contents
untib list backup.tib "C:/Users/*.txt"       # .txt files directly in C:/Users
untib list backup.tib "**/*.jpg"             # every .jpg file
untib list backup.tib "**"                   # everything
untib extract backup.tib -d recovered
untib extract backup.tib C:/Users/me/Documents -d recovered
untib extract backup.tib "**/*taxes*" -d recovered
```

`-d <folder>` chooses where to put the extracted files (it is required,
and is created only when something matches).

Patterns are optional and work the same way for `list` and `extract`, on
every kind of backup:

- A pattern is a path from the top, ignoring case, with `/` as the
  separator (a leading `/` is optional). `*` and `?` match within one
  name; only `**` crosses folders (for example `"C:/Users/me/**/*.pdf"`).
  Quote wildcards so the shell does not expand them against local files
  (double quotes work in bash, zsh, PowerShell, and Windows `cmd.exe`).
- `list` with no pattern shows the top level. It opens a folder only when
  named exactly (printing that folder and its direct contents); a wildcard
  prints just what it matches.
- `extract` takes everything inside any folder it matches. With no
  pattern, it extracts everything.

On disk images, each partition appears as a top-level folder (`C:`,
`D:`, or `partition-N` if it has no drive letter). Run `untib list`
with no pattern to see their names, sizes, and filesystems.

Times are shown in your local time zone. FAT doesn't record a time zone,
so its times are shown as stored.

If part of a backup is damaged, `extract` reports the files and folders
it cannot read, extracts the rest, and exits with status 1. It stops
instead if the list of files is damaged, or if a file-level `.tib` backup
is [sequential](TIB_FORMAT.md#sequential-file-level). Links, encrypted
files, and cloud files that were not downloaded are skipped.

On Linux and macOS, only you can access extracted files. Executable
files from Linux or macOS file-level backups stay executable. Other
permissions and alternate data streams are not restored.

Re-running `extract` into the same directory skips existing files, so an
interrupted extraction can be resumed. To extract another snapshot, use
an empty folder: files kept from the first snapshot are not replaced,
and `extract` reports an error and exits with status 1 if any existing
files differ in size or date from the backup.

## Rebuild a disk image

`untib rebuild` turns a disk or partition from a backup into a `.img`
file you can mount, open with `7z`, or write to a drive. On most
filesystems, empty space doesn't take up room, so the file takes
roughly the `used` size shown by `untib info`.

```sh
untib rebuild backup.tib disk.img
untib rebuild backup.tib disk.vhdx
untib rebuild -partition 2 backup.tib data.img
untib rebuild -disk 2 backup.tibx disk2.img
```

If the output filename ends in `.vhdx`, `untib` writes a virtual disk
you can mount directly on Windows — double-click it in File Explorer, or
run `Mount-DiskImage -Access ReadOnly C:\path\to\disk.vhdx` in PowerShell
as administrator. It skips empty space, so the file stays small. Single
partitions (`-partition` or partition-only backups) are wrapped in a GPT
so Windows can mount them.

Without `-disk` or `-partition`, `rebuild` writes the whole disk (or
the only partition if there is no disk image). For a backup that stores
only selected partitions, pass `-partition N` (or a drive letter such
as `-partition C:`) to write just that partition instead of a whole
disk filled with empty space for the missing ones. For a multi-disk
`.tibx` backup, pass `-disk N` (from `untib info`) to pick a disk. Both
`-disk` and `-partition` work with `serve` too.

To browse or extract files from a rebuilt image with `7z`, rebuild a
single partition (`-partition N`); on a whole-disk image, `7z l` lists
the partition images rather than the files inside them:

```sh
7z l data.img
7z x -orecovered data.img
```

If part of the backup is damaged, `rebuild` recovers what it can. It
warns about each range of bytes that can be missing or wrong, counted
from the start of the partition or disk named in the warning. It also
warns if it can't restore filesystem or partition structures elsewhere in
the image. After any of these warnings, it exits with status 3. Use
`untib verify` to check a backup without rebuilding it.

Mount rebuilt ext2, ext3, and ext4 images read-only. They can have zeroed
block bitmaps, so writing to one can overwrite existing files. If you
need to write to it, make a copy of the partition image and run
`e2fsck -fy` on the copy first.

## Serve a disk image

`untib serve` lets you mount a disk or partition from a backup without
writing a `.img` file first. It runs a local server that macOS and
Linux can attach as a drive.

### macOS (HTTP)

macOS can attach a raw image directly over HTTP and mount NTFS, FAT,
exFAT, HFS+, or APFS volumes natively:

```sh
# Terminal 1: start the read-only HTTP server
untib serve backup.tib

# Terminal 2: paste the printed hdiutil attach command
hdiutil attach -readonly -imagekey diskimage-class=CRawDiskImage http://127.0.0.1:<port>/<token>/disk.img
```

When finished, eject the disk in Finder (or run `diskutil eject /dev/diskN`)
before stopping `untib serve` (Ctrl-C).

### Linux (NBD)

Linux can attach the image as a block device using the `nbd` kernel
module and mount any filesystem the kernel supports:

```sh
# Terminal 1: start the read-only NBD server (listens on 127.0.0.1:10809)
untib serve backup.tib

# Terminal 2: attach the NBD device and mount a partition
sudo modprobe nbd max_part=16
sudo nbd-client -R 127.0.0.1 10809 /dev/nbd0
sudo fdisk -l /dev/nbd0
sudo mkdir -p /mnt/tib
sudo mount -o ro /dev/nbd0p1 /mnt/tib
```

When finished, unmount and disconnect before stopping `untib serve`
(Ctrl-C):

```sh
sudo umount /mnt/tib
sudo nbd-client -d /dev/nbd0
```

### Windows

Windows can't attach HTTP or NBD images directly. Use `list` and
`extract` for file-level backups and NTFS, FAT, or exFAT partitions, or
`rebuild` a disk or partition backup to `.vhdx` to mount it in File
Explorer. For other filesystems, `rebuild` to `.img` and open it with
`7z`.

## Options

- **Incremental chains:** `list`, `extract`, `rebuild`, and `serve` read
  the latest snapshot by default and, if the archive has more than one,
  print its number to stderr. Pass `-snapshot N` (from `untib info`) to
  read an earlier snapshot.
- **Passwords:** In a terminal, `untib` prompts for the password
  automatically. For non-interactive use, set `UNTIB_PASSWORD`, pass
  `-password-file PATH` (`-` reads stdin), or pass `-password PASSWORD`.

Run `untib <command> -h` for all command flags.

## Development

```sh
go build ./cmd/untib
go test ./...
go test -race -short ./...
```

[TIB_FORMAT.md](TIB_FORMAT.md) documents the on-disk `.tib` formats and
[TIBX_FORMAT.md](TIBX_FORMAT.md) documents the `.tibx` format.

## License

MIT License. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
