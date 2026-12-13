# untib

Read and extract Acronis True Image `.tib` backups without Acronis
software.

Supports file-level backups (Windows and macOS), disk and
partition images, split multi-volume archives, incremental and
differential chains, and AES- and GOST-encrypted archives. `.tibx`
archives are not supported.

## Install

Requires Go 1.26 or later:

```sh
go install github.com/atdt/untib/cmd/untib@latest
```

Or build from a local checkout:

```sh
go build ./cmd/untib
```

## Usage

Pass any `.tib` file in the backup directory; `untib` discovers the
other volumes of a split archive or chain automatically. Flags may
appear before or after positional arguments (single or double dash
accepted). For encrypted archives, `untib` prompts for a password on a
terminal.

Check whether the archive is a file-level backup or a disk image, and
list its slices and partitions:

```sh
untib info backup.tib
```

### File-level backups

```sh
untib list backup.tib
untib extract backup.tib out/
untib extract -match taxes backup.tib out/
```

`-match` filters paths by a case-insensitive substring and `-limit` caps
the number of entries (`list`) or extracted files (`extract`).

### Disk and partition images

```sh
untib rebuild backup.tib disk.img
untib rebuild -partition 2 backup.tib data.img
```

`rebuild` writes a sparse raw image of the disk (or of the sole
partition in a single-partition backup), decoding chunks in parallel
across available CPU cores (`-jobs`). Pass `-partition` with a number
from `untib info` to rebuild one partition. Open the image with a tool
that understands its partition table or filesystem, such as `7z` or
`hdiutil`.

In a whole-disk image, partitions omitted from the backup still appear
in the partition table but read as zeros, as do free blocks and files
excluded by Acronis.

To browse or mount a disk or partition image on Linux without writing
the image to disk, serve it read-only over NBD (loopback TCP
`127.0.0.1:10809` by default):

```sh
# Terminal 1: start the read-only NBD server
untib serve backup.tib

# Terminal 2: attach the kernel NBD device and mount a partition
sudo modprobe nbd max_part=16
sudo nbd-client -R 127.0.0.1 10809 /dev/nbd0
sudo fdisk -l /dev/nbd0
sudo mkdir -p /mnt/tib
sudo mount -o ro /dev/nbd0p1 /mnt/tib
```

When finished, unmount and disconnect the client before stopping
`untib serve` (Ctrl-C):

```sh
sudo umount /mnt/tib
sudo nbd-client -d /dev/nbd0
```

Pass `-partition N` to serve one partition directly as `/dev/nbd0`
instead of a whole disk, `-listen ADDR` to bind another address or port,
and `-slice N` or password flags as with `rebuild`. For multi-core bulk
reads, pass `-C 4` to `nbd-client` (or `--connections=4` to `nbdcopy`).
Userspace NBD clients such as `nbdinfo`, `nbdcopy`, and `qemu-img` also
connect without loading the `nbd` kernel module.

### Chains and verification

By default, `list`, `extract`, `rebuild`, and `serve` read the latest
slice of an incremental or differential chain. Pass `-slice N` (from
`untib info`) to read an earlier slice:

```sh
untib extract -slice 1 backup.tib slice1/
untib rebuild -slice 1 backup.tib old-disk.img
```

Verify headers, checksums, and streams across all slices:

```sh
untib verify backup.tib
```

## More options

- **Non-interactive passwords:** Set `UNTIB_PASSWORD`, pass
  `-password-file PATH` (`-` reads standard input), or pass
  `-password PASSWORD`. On a terminal, `untib info` prints the
  unencrypted summary before prompting for a password (press Enter to
  skip).
- **Output files:** `extract` and `rebuild` refuse to overwrite existing
  files. Extracted paths are confined within the destination directory
  via `os.Root`. Created files have mode `0600` and created directories
  have mode `0700`.
- **Other flags:** Run `untib <command> -h` for remaining options,
  including `info -v`, `-bytes`, `-limit`, `-jobs`, and damaged-image
  recovery (`-map-offset`, `-map-end`, `-size`).
- **Format details:** [FORMAT.md](FORMAT.md) documents the on-disk
  formats, secondary GPT reconstruction, and raw chunk-map recovery.

## Tests

```sh
go test -race -short ./...
# Full suite including unmocked 2^18-iteration PBKDF2-GOST94 tests:
go test ./...
```

## License

MIT License. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
