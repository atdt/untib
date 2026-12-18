# untib

Read, extract, and mount Acronis True Image `.tib` backups without
Acronis software. `untib` opens archives read-only and never modifies
`.tib` files.

Supports disk and partition images, file-level backups (Windows and
macOS), split multi-volume archives, incremental and differential
chains, and encrypted archives. `.tibx` archives are not supported.

## Install

Download a prebuilt binary for Linux, macOS, or Windows from
[GitHub Releases](https://github.com/atdt/untib/releases), or install
from source with Go 1.26 or later:

```sh
go install github.com/atdt/untib/cmd/untib@latest
```

## Commands

| Command | Purpose |
| --- | --- |
| `untib info <archive>` | Show backup type, slices, partitions, and volumes |
| `untib rebuild <archive> <out.img>` | Write a disk or partition image to a sparse raw file |
| `untib serve <archive>` | Serve a disk or partition image read-only over NBD |
| `untib list <archive>` | List files in a file-level backup |
| `untib extract <archive> <dir>` | Extract files from a file-level backup |
| `untib verify <archive>` | Verify headers, checksums, and compressed streams |
| `untib version` | Print the version string |

Start with `untib info backup.tib` to check whether an archive is a disk
image or a file-level backup and to find slice and partition numbers (a
*slice* is one point-in-time backup in a full/incremental chain). Pass
the `.tib` file for the backup you want (or volume 1 of a split backup);
`untib` discovers the remaining volumes of a split archive or earlier
slices in the chain automatically.

For disk images, use `rebuild` with `7z` if you have disk space for the
used data; use `serve` if you are on Linux (or a Linux VM / WSL2) and
want to browse files without writing an image file.

## Rebuild a disk image

Write a sparse raw image of a disk or a single partition:

```sh
untib rebuild backup.tib disk.img
untib rebuild -partition 2 backup.tib data.img
```

Without `-partition`, `rebuild` writes the whole disk (or the sole
partition in a single-partition backup). On a filesystem that supports
sparse files (such as ext4, APFS, or NTFS; not FAT32 or exFAT), the
image occupies roughly the `used` size shown by `untib info`.

List and extract files from the image with `7z`, or mount it with
`hdiutil` or `losetup`:

```sh
7z l data.img
7z x -orecovered data.img
```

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

## Extract files

For file-level backups:

```sh
untib list backup.tib
untib extract backup.tib out/
untib extract -match taxes backup.tib out/
```

Re-running `extract` into the same directory skips existing files, so an
interrupted extraction can be resumed.

## Options

- **Incremental chains:** `list`, `extract`, `rebuild`, and `serve` read
  the latest slice by default. Pass `-slice N` (from `untib info`) to
  read an earlier slice.
- **Passwords:** For non-interactive use, set `UNTIB_PASSWORD`, pass
  `-password-file PATH` (`-` reads stdin), or pass `-password PASSWORD`.

Run `untib <command> -h` for all command flags.

## Development

```sh
go build ./cmd/untib
go test -race -short ./...
go test ./...   # full suite including slow KDF tests
```

[FORMAT.md](FORMAT.md) documents the on-disk `.tib` formats.

## License

MIT License. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
