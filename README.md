# untib

Read, extract, and mount Acronis True Image `.tib` backups (via NBD)
without Acronis software.

Supports disk and partition images, file-level backups (Windows and
macOS), split multi-volume archives, incremental and differential
chains, and encrypted archives. `.tibx` archives are not supported.

## Install

Download a prebuilt binary for Linux, macOS, or Windows from
[GitHub Releases](https://github.com/atdt/untib/releases). Releases
include `checksums.txt` and GitHub build-provenance attestations
(verifiable with `gh attestation verify <file> --owner atdt`).

Or install from source with Go 1.26 or later:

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

Start with `untib info backup.tib` to check whether an archive is a disk
image or a file-level backup and to find slice and partition numbers.
Pass any `.tib` file in the backup directory; `untib` discovers the
remaining volumes of a split archive or chain automatically, accepts
flags before or after positional arguments (single or double dash), and
prompts for a password on a terminal when an archive is encrypted.

## Rebuild a disk image

Write a sparse raw image of a disk (or of the sole partition in a
single-partition backup):

```sh
untib rebuild backup.tib disk.img
untib rebuild -partition 2 backup.tib data.img
```

Open the image with a tool that understands its partition table or
filesystem, such as `7z` or `hdiutil`. In a whole-disk image, omitted
partitions still appear in the partition table but read as zeros, as do
free blocks and files excluded by Acronis.

## Mount a disk image (Linux NBD)

On Linux, browse or mount a disk or partition image without writing a
full `.img` file to disk:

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

- Pass `-partition N` (from `untib info`) to serve one partition
  directly as `/dev/nbd0` instead of a whole disk.
- Pass `-listen ADDR` to bind a different address or port.
- Pass `-C 4` to `nbd-client` (or `--connections=4` to `nbdcopy`) for
  multi-core bulk reads.
- Userspace clients (`nbdinfo`, `nbdcopy`, `qemu-img`) connect without
  loading the `nbd` kernel module.

## Extract files

For file-level backups:

```sh
untib list backup.tib
untib extract backup.tib out/
untib extract -match taxes backup.tib out/
```

- `-match SUBSTR` filters paths by a case-insensitive substring.
- `-limit N` caps the number of listed entries or extracted files.

## Verify an archive

Check headers, checksums, and compressed streams across all slices:

```sh
untib verify backup.tib
```

## Options and behavior

- **Incremental chains:** `list`, `extract`, `rebuild`, and `serve` read
  the latest slice by default. Pass `-slice N` (from `untib info`) to
  read an earlier slice.
- **Passwords:** For non-interactive use, set `UNTIB_PASSWORD`, pass
  `-password-file PATH` (`-` reads stdin), or pass `-password PASSWORD`.
  On a terminal, `untib info` prints the unencrypted summary before
  prompting (press Enter to skip).
- **Output safety:** `extract` and `rebuild` refuse to overwrite
  existing files. Extracted paths cannot escape the destination
  directory. Created files have mode `0600` and created directories have
  mode `0700`.
- **More flags:** Run `untib <command> -h` for all options, including
  `info -v`, `-bytes`, `-jobs`, and damaged-image recovery
  (`-map-offset`, `-map-end`, `-size`).

## Development

```sh
go build ./cmd/untib
go test -race -short ./...
go test ./...   # full suite including slow KDF tests
```

[FORMAT.md](FORMAT.md) documents the on-disk `.tib` formats, secondary
GPT reconstruction, and raw chunk-map recovery.

## License

MIT License. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
