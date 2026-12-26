# untib

Read, extract, and mount Acronis `.tib` and `.tibx` backups
without Acronis software. `untib` opens archives read-only and never
modifies archive files.

Supports disk and partition images, file-level backups (Windows, Linux,
and macOS), split multi-volume archives, incremental and differential
chains, and encrypted archives.

## Install

Download a binary from
[GitHub Releases](https://github.com/atdt/untib/releases), or install
with Go 1.26+:

```sh
go install github.com/atdt/untib/cmd/untib@latest
```

## Quick start

```sh
untib info backup.tibx
untib list backup.tibx "*.jpg"
untib extract backup.tibx -d recovered
untib extract -partition C: backup.tibx -d recovered  # multi-partition disk image
```

## Commands

| Command | Purpose |
| --- | --- |
| `untib info <archive>` | Show backup type, snapshots, partitions, and volumes |
| `untib list <archive> [pattern...]` | List files in a file-level backup, or in an NTFS, FAT or exFAT partition |
| `untib extract <archive> [pattern...] -d <folder>` | Extract files from either |
| `untib rebuild <archive> <out.img>` | Write a disk or partition image to a sparse raw file |
| `untib serve <archive>` | Serve a disk or partition image read-only over NBD |
| `untib verify <archive>` | Verify headers, checksums, and compressed streams |
| `untib version` | Print the version string |

Start with `untib info backup.tib` (or `backup.tibx`) to check whether
an archive is a disk image or a file-level backup and to find snapshot,
disk, and partition numbers. Pass any volume of a split archive, or the
latest `.tib` file in an incremental chain; `untib` finds the other
volumes automatically. Passing any `.tibx` volume opens the whole
archive and reads the latest snapshot by default; use `-snapshot N` to
read an earlier snapshot.

For disk images, use `list` and `extract` to recover files from NTFS,
FAT and exFAT partitions. For other filesystems, use `rebuild` with `7z` if you
have disk space for the used data; use `serve` if you are on Linux (or a
Linux VM / WSL2) and want to browse files without writing an image file.

## Extract files

```sh
untib list backup.tib
untib list -depth 1 backup.tib              # top-level entries only
untib list -depth 1 backup.tib /Users       # one level inside /Users
untib list backup.tib "*.jpg"
untib extract backup.tib -d recovered
untib extract backup.tib C:/Users/me/Documents -d recovered  # Windows file-level backup
untib extract backup.tib "*taxes*" -d recovered
```

`-d <folder>` chooses where to put the extracted files (it is required,
and is created only when something matches).

Patterns are optional and work the same way for `list` and `extract`:

- Patterns match consecutive whole path components, ignoring case, with
  `/` as the separator. A folder includes everything inside it, and `/`
  means the root. Pass `-depth N` to `list` to list at most `N` levels
  below each anchored folder (or below `/` for unanchored patterns or no
  pattern).
- `*` and `?` match within one name; `**` matches zero or more folders
  (for example `"Users/me/**/*.pdf"`). Quote wildcards so the shell does
  not expand them against local files (double quotes work in bash, zsh,
  PowerShell, and Windows `cmd.exe`).
- Without a leading `/`, a pattern matches starting at any depth. With a
  leading `/`, it anchors to the path as `untib list` prints it (Linux
  `.tibx` backups start with a device such as `sda1/`, so omit the
  leading `/` there). On disk images, anchored patterns skip unrelated
  folders such as `Windows/`.

This works for file-level backups and for NTFS, FAT and exFAT
partitions in disk images. Files from a disk-image partition go into a
subfolder of the `-d` folder, named for the partition's drive letter,
such as `C`, or `partition-N` if it has no unique drive letter. If a
disk image has several partitions, pass `-partition N` or its drive
letter:

```sh
untib list -partition C: backup.tib
untib extract -partition 2 backup.tib /Users/me/Documents -d recovered
```

If part of a backup is damaged, `extract` reports the files and folders
it cannot read, extracts the rest, and exits with status 1. It stops
instead if the list of files is damaged, or if a file-level `.tib` backup
is [sequential](TIB_FORMAT.md#sequential-file-level). Links, encrypted
files and cloud files that were not downloaded are skipped.

On Linux and macOS, only you can access extracted files. Files that their
owner could execute stay executable if they come from a Linux or macOS
file-level backup. Other permissions and alternate data streams are not
restored.

Re-running `extract` into the same directory skips existing files, so an
interrupted extraction can be resumed. To extract another snapshot, use
an empty folder: files kept from the first snapshot are not replaced,
and `extract` reports an error and exits with status 1 if any existing
files differ in size or date from the backup.

## Rebuild a disk image

Write a sparse raw image of a disk or a single partition:

```sh
untib rebuild backup.tib disk.img
untib rebuild -partition 2 backup.tib data.img
untib rebuild -disk 2 backup.tibx disk2.img
```

Without `-disk` or `-partition`, `rebuild` writes the whole disk (or the
sole partition when no disk image is present). For a partial disk backup
that stores only selected partitions, pass `-partition N` (or a drive
letter such as `-partition C:`) to write just that partition instead of
the whole disk with omitted partitions zeroed.
For a multi-disk `.tibx` backup, pass `-disk N` (from `untib info`) to
choose which disk to rebuild or serve. On a filesystem that supports
sparse files (such as ext4, APFS, or NTFS; not FAT32 or exFAT), the
image occupies roughly the `used` size shown by `untib info`.

To browse or extract files from a rebuilt image with `7z`, rebuild a
single partition (`-partition N`); on a whole-disk image, `7z l` lists
the partition images rather than the files inside them. You can also
mount a rebuilt image with `hdiutil` or `losetup`:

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

Mount rebuilt ext2, ext3 and ext4 images read-only. They can have zeroed
block bitmaps, so writing to one can overwrite existing files. If you
need to write to it, make a copy of the partition image and run
`e2fsck -fy` on the copy first.

## Serve a disk image over NBD

Export a disk or partition image read-only over NBD to access it on
demand without allocating disk space for a full `.img` file. `untib
serve` runs on any OS, but browsing files without copying requires Linux
(locally, in a Linux VM, or in WSL2) with the `nbd` kernel module.
Userspace clients such as `nbdinfo`, `nbdcopy`, and `qemu-img` can
inspect or copy the export without the kernel module:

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

Pass `-C 4` to `nbd-client` (or `--connections=4` to `nbdcopy`) for
multi-core bulk reads.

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
