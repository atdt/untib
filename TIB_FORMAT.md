# Acronis .tib formats

Identify the layout from the volume header and, for `0x44686EB4` and
`0x8F5C36C6`, the end of the last volume. All integers are little-endian.

| Layout | How to recognize it |
|--------|---------------------|
| [Trailer-based](#trailer-based-archives) | `ce 24 b9 a2` with variant 0, or `b4 6e 68 44` or `c6 36 5c 8f` with a `b4 31 96 17` volume trailer |
| [Container](#container-archives) | `ce 24 b9 a2` with bit 0 of the variant set |
| [Sequential file-level](#sequential-file-level) | `b4 6e 68 44` without a `b4 31 96 17` volume trailer |

The variant indicates the storage layout, not the source operating
system. Both Windows and Mac backups can use the container layout.

## Shared structures

### Volume headers

Volumes with magic `0xA2B924CE` start with the following fields.
Offsets and sizes are in bytes. Read only the declared header length.

| Offset | Size | Trailer-based | Container |
|--------|------|---------------|-----------|
| 0x00 | 4 | Magic 0xA2B924CE | Same |
| 0x04 | 2 | Header length, 24–32 | Header length, 32–36 |
| 0x06 | 2 | Variant 0 | Bit 0 set |
| 0x08 | 8 | Archive identifier shared by all volumes | Same |
| 0x10 | 4 | Random volume identifier | Same |
| 0x14 | 4 | Volume sequence number, starting at 1 | Same |
| 0x18 | 4 | Adler-32, absent from 24-byte headers | Adler-32 |
| 0x1c | 4 | Payload start offset in this volume | Block size *B* in bytes |
| 0x20 | 4 | Absent | Volume capacity *V* in blocks |

A 24-byte header has no checksum. For longer headers, compute Adler-32
over the declared header with the checksum field zeroed.

In trailer-based archives, the payload starts at the offset given by
the field at 0x1c. If the field is absent or zero, use the header length.

Bit 0 of the variant selects the container layout. The block size
*B* is a power of two (typically 4096). Zero-extend any missing bytes of
*V* beyond the declared header. A zero capacity means a single volume;
otherwise *V* is at least 3 (blocks 0–2 hold the header and roots).

Volumes with magic `0x44686EB4` have a 12-byte header consisting of
the magic, a u32 archive key common to all volumes and a u32 volume
sequence number starting at 1. Volumes with magic `0x8F5C36C6` have the
same header and are otherwise laid out as `0x44686EB4` volumes.

### Tagged fields

A field consists of a u16 tag, a length in bytes and the value. Read
one length byte *x*. If bit 7 is clear, the length is *x*. Otherwise
read a second byte *y* and use `((x & 0x7f) << 8) | y`. Numeric values
are unsigned little-endian integers.

### Disk and partition parameters

The [slice directory](#locating-the-map) and the resident value of
[container attribute 0xa0](#disk-information) both contain records
of tagged fields. Each record starts with a u16 byte count that
includes the count itself.

| Tag | Meaning |
|-----|---------|
| 0x02 | Sector size in bytes |
| See [below](#filesystem-tags) | Filesystem type |
| 0x11 | Partition's first sector |
| 0x12 | Disk or partition length in sectors |
| 0x14 | Cluster count |
| 0x15 | Free cluster count |
| 0x22 | Volume label in UTF-16LE for NTFS, 11-byte OEM text for FAT or 8-bit text (including UTF-8) for other filesystems |
| 0x48 | Marks a disk record |
| 0x58 | ASCII disk model or name |
| 0x5a | Sector-by-sector partition backup (zero-length value) |
| 0x69 | Marks a disk group record |
| 0x6b | Drive letter, sometimes empty |
| 0x81 | One-byte length followed by a device identifier such as `hda`, `sda`, `C`, `\Device\HarddiskVolume2`, `disk4` or `disk4s1` |
| 0xa0 | UUID, interpreted in the context of the record |
| 0xcb | UTF-16LE volume label, taking precedence over tag `0x22` |
| 0xe9 | Marks an auxiliary non-partition record |
| 0xcc/0xcd | On ext2, ext3 and ext4 partitions, stream offset and length of the [inode bitmap](#locating-the-map). Unknown on NTFS partitions |
| 0x5d/0x5e | Stream offset and length of the partition's [chunk MD5 table](#stored-chunk) |
| 0x93/0x94 | Offset and length of undecoded blobs |

A UTF-16LE label in tag `0x22` or `0xcb` can omit the high byte of
its last code unit when that byte is zero. If the value has odd
length, append one zero byte before decoding.

#### Filesystem tags

In a partition record, one zero-length field indicates the filesystem.

| Tag | Filesystem |
|-----|------------|
| 0x09 | None recognized; the partition is imaged sector by sector |
| 0x0a | ReiserFS |
| 0x0b | ext2 |
| 0x0c | ext3 |
| 0x0d | NTFS (tag `0x22` is UTF-16LE) |
| 0x0e | FAT12 or FAT16 (tag `0x22` is 11-byte 8-bit OEM text) |
| 0x0f | FAT32 (tag `0x22` is 11-byte 8-bit OEM text) |
| 0x10 | Linux swap |
| 0x65 | HPFS |
| 0x82 | XFS |
| 0x84 | JFS |
| 0x89 | Reiser4 |
| 0xc1 | HFS+ |
| 0xce | exFAT |
| 0xd5 | HFSX |
| 0xe0 | ext4 |
| 0xe8 | GFS2 |
| 0xeb | ReFS version 1 |
| 0xec | LVM physical volume |
| 0xf2 | Oracle ASM |
| 0xf3, 0xf9 | Vinum volume manager |
| 0xf4, 0xf8 | BitLocker |
| 0xfb | ReFS |
| 0x100 | APFS |

### File attributes

The [file-level listing](#file-level-backups) and [container
resident attribute 0x10](#resident-attributes) share item type codes
0 for a regular file, 0x80 for a directory, and 0x83 for a source root
(a volume root in a file-level listing). Container archives also
use 1 and 2 for device nodes, 3 and 4 for special nodes without device
numbers, 5 for a symbolic link, and 6 for a regular file. These codes
are separate from the DOS file attributes.

| Attribute ID | Value |
|--------------|-------|
| 1 | u32 DOS attributes, including 0x10 directory, 0x20 archive and 0x200 sparse |
| 2 | Windows backup streams (see below) |
| 4 | File contents |
| 5 | Two i64 Unix millisecond timestamps. The first is the modification time. The second is often zero |

Item modification times before 1970 can be stored 2^64 ticks of 100 ns
too large. Values from 1833029933770955 (1601-01-01) through
1844674407370955 (1970-01-01) have this offset. Subtract
1844674407370955 to recover the signed Unix millisecond time.

In trailer-based file backups the attribute ID is the record type.
In container archives these IDs identify
[nonresident attributes](#nonresident-attributes).

#### Windows backup streams

Attribute 2 is a sequence of `WIN32_STREAM_ID` records. Each starts
with a 20-byte header containing a u32 stream ID, u32 attributes, u64
payload size and u32 name size in bytes. The UTF-16LE name and payload
follow. The payload size excludes the name.

An unnamed stream with ID 1 holds file data. For a sparse stream
(bit 3 of the stream attributes), read the `BACKUP_SPARSE_BLOCK`
records with ID 9. Each payload starts with an i64 file offset followed
by `payload_size - 8` data bytes. Stream ID 3 is a security descriptor.

### Encryption header

Trailer-based and container archives use the same key information
format. The first byte is the protection scheme code.

| Byte | Scheme | Remaining bytes |
|------|--------|-----------------|
| 0x00 | Password only (MD5Crypt) | 4-byte salt and 16-byte `MD5Crypt` digest |
| 0x01 | AES-CBC | Encryption entries and checksum |
| 0x02 | Password only (CRC-32) | u32 CRC-32 of the password bytes |
| 0x03 | GOST 28147-89 CBC | Encryption entries and checksum |

The password-only forms are 21 bytes (0x00) or 5 bytes (0x02), including
the scheme byte, and the archive data is unencrypted. The following
rules apply to encrypted data (0x01 and 0x03).

AES has block size *b* = 16 and key length *k* = 16, 24 or 32 bytes.
GOST has *b* = 8 and *k* = 32 and uses the RFC 4357 CryptoPro-A S-box
without key meshing.

Each entry after the cipher byte consists of a u8 tag, a u8 *n* and
`(n + 1) × 4` bytes of payload. A single `0xff` byte ends the list.
The checksum covers the cipher byte through the terminator, inclusive.
Compute CRC-32, invert all 32 bits and encode the result little-endian.
Omit trailing zero bytes. To verify the checksum, zero-extend the
remaining zero to four bytes of the blob to a u32 before comparing.

The hash *H* is SHA-256 for AES and GOST R 34.11-94 with the
CryptoPro-A S-box (32-byte HMAC block size) for GOST. Write
*H*_1001(*x*, *s*) for 1001 iterations of `h ← H(h || s)` starting
from `h = x`.

- **Tag `0x04`** contains a *b*-byte challenge *c* and a 4-byte check
  value equal to the first 4 bytes of *H*_1001(`E_key(c)`, *c*), where
  `E_key(c)` is a single-block ECB encryption under the candidate data key.
- **Tag `0x02`** contains a *k*-byte salt and a *k*-byte wrapped key.
  The key-encrypting key is the first *k* bytes of
  *H*_1001(UTF-8 password, salt).
- **Tag `0x08`** contains a *k*-byte salt, a *k*-byte wrapped key
  and four parameter bytes (`log2_n`, `r`, `p`, `0`). When `r = p = 0`,
  the key-encrypting key is derived with PBKDF2-HMAC-*H* using
  `2^log2_n` iterations. Otherwise use scrypt (`N = 2^log2_n`, `r`, `p`)
  with HMAC-*H*.

For 16- and 32-byte AES keys and 32-byte GOST keys, the wrapped key is
decrypted in CBC mode using the last *b* bytes of the salt as the IV. For
24-byte AES-192 keys, unwrapping uses CBC-CS3 ciphertext stealing with the
last 16 bytes of the salt as the IV.

Each encrypted data region begins with a *b*-byte IV on a *b*-byte
boundary. To decrypt an aligned range in CBC mode, use the *b* bytes
immediately preceding the range as the IV.

## Trailer-based archives

### Volumes and slices

Each backup in a chain (full, incremental or differential) adds a
slice of one or more volumes. Only the last volume of each slice
has a volume trailer.

For `0xA2B924CE` archives, volumes are named
`NAME_TYPE_bB_sS_vV.tib`. Each backup in a chain can have its own
*NAME*. Match volumes by all eight bytes of the archive identifier
and order them by sequence number.

For `0x8F5C36C6` archives split into *n* volumes, volumes 1 through
*n* − 1 are named `NAME1.tib` through `NAME(n-1).tib` and volume *n* is
`NAME.tib`. Match volumes of `0x44686EB4` and `0x8F5C36C6` archives by
magic and archive key and order them by sequence number.

The volume trailer of volume *n* lists the data lengths of volumes 1
through *n* in sequence order. Padding can separate the data from the
table.

| Volume magic | Table entry per volume | Bytes after the table |
|--------------|------------------------|-----------------------|
| 0xA2B924CE | u32 volume identifier, u64 data length | This volume's header in reverse byte order |
| 0x44686EB4, 0x8F5C36C6 | u64 data length | u32 magic 0x179631B4 (`b4 31 96 17`) |

Use the volume trailer with the highest sequence number to concatenate
the volumes' data. For each volume, take the listed number of bytes from
its payload start (`0x1c` field for `0xA2B924CE`, byte 12 for
`0x44686EB4` and `0x8F5C36C6`). Exclude padding and volume trailers.
Stream offset 0 is the first payload byte of volume 1. Offsets in later
slices still count from that byte.

The last four data bytes of each slice identify its contents.

| Tag | Slice | Immediately preceding the tag |
|-----|-------|-------------------------------|
| `2b 8a e1 94` | [Disk image](#disk-image) | u32 length of the trailer tags |
| `2c 8a e1 94` | [File-level backup](#file-level-backups) | u64 stream offset of the metadata records |

### Disk image

#### Locating the map

1. **Trailer tags.** Read the [tagged fields](#tagged-fields) immediately
   before the eight-byte trailer, using the length in the trailer. Tags
   0 and 1 give the offset and length of the slice directory. Tag `0xc9`
   holds the [encryption header](#encryption-header) for an encrypted
   image. The trailer and tags remain plaintext. The slice directory,
   chunk maps and chunks are encrypted. For a password-protected,
   unencrypted image, tag `0x62` holds a 20-byte salted password hash.
2. **Slice directory.** The directory lists slices in order. Each
   slice has a header record containing tag `0x60` (Unix timestamp
   in seconds) and optionally tag `0xa0` (UUID), followed by its
   [disk and partition records](#disk-and-partition-parameters).
   Tags 0 and 1, when present in these records, give the stream offset
   and length of the disk/MBR or partition chunk map. Tag `0x69` marks
   a disk group and `0xe9` an auxiliary record. Each slice has its own maps.
   Entries for unchanged chunks refer to data in earlier slices.
   - **Reconstruction.** To reconstruct a disk, place the disk map at
     byte zero and each partition map at its first sector (tag `0x11`)
     times the disk sector size, after removing any leading padding
     (tag 5 in the chunk map header). The final chunk of a disk or
     partition can extend past its declared length; bytes beyond that
     length are trailing padding. Omitted partitions read as zeros. A
     slice directory can contain only partition records without a disk
     record, and a disk or partition record can omit its length.
   - **Secondary GPT.** Disk images can omit the secondary GPT at the
     end of the disk, leaving those sectors zeroed. If the primary GPT
     header and entry array are valid (valid header signature, header
     CRC, and entry array CRC) and the entire secondary GPT area is
     zero, reconstruct the secondary GPT from the primary copy.
   - **Secondary FATs.** Images of FAT volumes can omit the second FAT,
     leaving those sectors zeroed. If any FAT after the first is
     entirely zero, copy the first FAT over it. Skip this when FAT32
     mirroring is disabled (bit 7 of `BPB_ExtFlags`).
   - **ext inode bitmaps.** Images of ext2, ext3 and ext4 volumes can
     omit the inode bitmap blocks, leaving them zeroed. Tags `0xcc` and
     `0xcd` of the partition record are then the offset and length of an
     uncompressed copy of the bitmaps. The copy is the concatenation of
     every group's bitmap (`s_inodes_per_group / 8` bytes each), in
     group order. Zero bytes at the end of the copy are omitted. Copy
     each group's part over its inode bitmap block and fill the rest of
     the block with `0xff`. Skip groups marked `INODE_UNINIT` (bit 0 of
     `bg_flags`).

#### Chunk map header

One length byte precedes the [tagged fields](#tagged-fields).

| Tag | Meaning |
|-----|---------|
| 2, 3 | Sector size (tag 2) and sectors per block (tag 3, default 1 when absent, as in disk chunk maps). Their product is the block size |
| 4 | Blocks per chunk, *per* |
| 5 | Leading padding offset in sectors (default 0): partition byte *p* is stored at chunk-map byte `p + tag_5 × tag_2` (used, e.g., on FAT to align data clusters to chunk boundaries). |
| 6 | Number of entries, *n* |
| 7 | Total number of stored blocks across all chunks (informational) |
| 0x63 | The entry table and the chunks are stored uncompressed, each followed by its u32 Adler-32, not as zlib streams. |
| 0xc7 | Disk chunk map uses 64-bit block keys (20-byte entries instead of 16-byte entries). |
| 0xfa, 0xf4 | Blocks per chunk (*per*), overriding tag 4 when partition map entries are 20 bytes wide. |

#### Entry table

`w × n` bytes, stored as *w* planes of *n* bytes: plane *k* holds byte *k*
of every entry. Partition maps have *w* = 12 (or 20 with tag `0xfa`/`0xf4`).
Disk maps (no tag 3, `0xfa`, or `0xf4`) have *w* = 16 (or 20 with tag `0xc7`).

- **Bytes 0–7, offset:** a sign-magnitude delta (bit 0 is the sign) added
  to the running end. The running end starts at 0 and becomes offset +
  size after each entry. On a single volume, add the payload start
  offset to the stream offset to get the file offset.
- **Bytes 8–11, size:** the stored chunk's length. In a 12-byte map, 0
  means the chunk is absent.
- **Bytes 12–19 (20-byte partition maps), key:** the chunk's first block,
  stored as a difference: key = previous key + 1 + stored value, starting
  from the stored value. Absent chunks are omitted rather than recorded
  with size 0.
- **Bytes 12–15 or 12–19 (disk maps), key:** the chunk's absolute first
  block index (strictly increasing, u32 for 16-byte entries, u64 with tag
  `0xc7`). Absent chunks are omitted rather than recorded with size 0.

In a 12-byte map, entry *i* covers blocks `[i × per, (i + 1) × per)`.

#### Stored chunk

In a partition map, a chunk holds a presence bitmap of ⌈*per* / 8⌉ bytes
(bit *b* set: block *b* is stored), then a zlib stream of the stored blocks
in order. With tag `0x63`, the chunk instead stores the raw blocks and their
u32 Adler-32.

The optional MD5 table (tags `0x5d` and `0x5e`) contains one 16-byte
digest per stored chunk, in entry table order. The digest covers the
presence bitmap followed by the uncompressed blocks.

In a disk map, a chunk has no presence bitmap. The zlib stream (or
uncompressed data plus u32 Adler-32 with tag `0x63`) holds `(u32 index,
block)` pairs, where each block's full index is
`(entry_key & ~0xffffffff) | index`. Absent blocks and absent chunks read
as zeros. Images can omit redundant filesystem structures (such as the
NTFS backup boot sector and secondary FAT copies), free blocks, and
excluded files like `pagefile.sys`, so those regions read as zeros in
rebuilt images. Some archives also omit the NTFS `$LogFile` and the
ext2, ext3 and ext4 block bitmaps, inode bitmaps and unused inode table
blocks.

### File-level backups

Both `0xA2B924CE` and `0x44686EB4` volumes use this record format. The
version in config record 101 describes the file-level record format.

Record sequences begin at the start of the slice and at the metadata
offset in its trailer. The first byte of each record gives its type.

| Type | Content |
|------|---------|
| 101 config, 102 file metadata, 103 listing, 105 data end, 1–99 file attributes | Raw DEFLATE stream, then the CRC-32 of the inflated data |
| 108 block map, 109 blob, 110 end of a stream's blobs | zlib stream |
| 104 metadata end | Empty raw DEFLATE stream, then the CRC-32 of the empty string |

In a complete file-level slice, the seven bytes `68 03 00 00 00 00 00`
(`68` is type 104, `03 00` is the empty raw DEFLATE stream, and the last
four bytes are its CRC-32) immediately precede the 12-byte slice
trailer. The volume trailer follows the slice trailer and any padding.

- **Config (101):** u32 major and u32 minor version, 60 bytes, u64
  creation timestamp (ms since 1970), a UTF-16
  title string (u32 length in characters, then the text), u32 password
  hash (nonzero in password-protected pre-3.0 archives), u32 backup type
  (0 incremental, 1 differential, 2 full), u32 compression level (0 none,
  2 normal, 10 maximum), and u64 metadata offset. Versions 1.3 and 2.0
  end there. Versions 3.0 and 3.1 continue with u64 encrypted data start
  offset, u64 encrypted listing offset, an encryption flag byte and, if
  nonzero, a u32 length and encryption-header blob. Version 5.2 continues
  with 48 bytes (including a 16-byte UUID), the attributes (u32 count,
  pairs of UTF-16 strings for key and XML value), and one byte.
- **Config metainfo:** the `metainfo` attribute contains
  `<encryption value="aes256" />` (or `aes128`, `aes192`, `gost`) in an
  encrypted archive.
- **Listing (103), version 4.0 and later:** u32 count, then per entry a
  key and a value, each a u32 length in UTF-16 units and that many units.
  The key is the entry's full path with `/` separators and a terminating
  NUL, e.g. `C:/dir/file.txt` (older archives store the parent directory
  path as the key). The volume root's key is `C:`. The value consists of
  the name, a second string that starts with the short name, u64 time
  (ms since 1970), 4 bytes, u64 size, u64 allocated size (smaller than
  the size for sparse and NTFS-compressed files), u64 offset of the
  entry's 102 record, u32 [item type](#file-attributes), the offset
  again, u32 change state, 4 undecoded bytes
  (typically `f4 ff 6d 09`), then three strings, each a u32 length and
  UTF-16 units. In a hard link's first entry, the first of these three
  strings contains the other link's full path. Both links reference the
  same 102 record. The listing's `size` can differ from a file's stored
  data length (for example, when a file changes during a backup); the
  authoritative length comes from the block map's stream `size` or the
  inline attribute 2 or 4 stream. Each slice stores its listing in a
  single 103 record with no fixed upper bound on inflated size.
- **Listing (103), version < 4.0 (e.g. 1.3, 2.0, 3.0, and 3.1):** a
  recursive post-order tree. Each node begins with a u32 child count
  followed by its children, then (for every node other than the implicit
  root) an item: UTF-16 name, UTF-16 short name, u64 time (ms since
  1970), 4 bytes, u64 offset of the entry's 102 record, u64 allocated
  size (not logical size), u32 [item type](#file-attributes), u32
  change state, 4 bytes, u64 compressed byte span to the
  next item's 102 record (0 for the last item), plus in version 2.0 and
  later a u64 hard-link ID (nonzero for hard links, which share the same
  102-record offset), and in version 3.1 one trailing byte.
- **Change state:** in each slice's listing, 0 unchanged, 1 added, 2
  changed, 3 deleted, 4 deleted by an earlier backup, all relative to
  the previous slice. A differential slice's states are relative to the
  full backup. Each slice contains a complete listing. For an unchanged
  file, the entry's 102-record offset points to the 102 record in an
  earlier slice.
- **File attributes.** In archives without block maps, non-NTFS
  filesystems such as FAT store file content inline in
  [attribute 4](#file-attributes). NTFS uses
  [attribute 2](#windows-backup-streams) for inline content and other
  streams. Directories have an empty or metadata-only attribute 2.
- **Block map (108):** u8 version (1), u8 undecoded, u8 kind, u8 hash
  length, u16 stream count, then per stream: u16 name length, the name,
  u64 size, u32 blob count, then per blob: u64 offset in the stream, u64
  offset of the 109 record, hash of the blob's inflated data. Undecoded
  bytes follow the last stream. A block map has no fixed upper bound on
  inflated size.

A file's data is written first, as 109 records followed by one 110 record
per stream. Its 102 record comes next, then its attribute records and
block maps, up to the first record of any other type. Later block maps
replace a stream's size and the blobs at the same offsets. Byte ranges
within a stream's `size` not covered by any 109 blob read as zeros. The
stream with the empty name is the file's content. Named streams are NTFS
alternate data streams, with UTF-16 names such as
`:Zone.Identifier:$DATA`. When the hash length in record 108 is 16, each
blob hash is the MD5 digest of the blob's inflated data.

Two files whose names differ only in case can both have the contents of
one of them, and allocated regions of a sparse file can be missing.

#### File-level encryption

Config record 101 contains the [encryption header](#encryption-header).
File records, record 105 and the 103 listing at the encrypted listing
offset are encrypted. The 101 config records and the trailing 104
record are plaintext.

In a password-protected, unencrypted archive, the encryption-header
blob, when present, uses scheme `0x00` or `0x02`, and the 103 listing
at the listing offset is plaintext.

## Container archives

A container archive stores a logical data stream in a block
container (`NAME.tib`) and a separate metadata stream
(`NAME.tib.metadata`) holding the item tree and the data unit index.
Continuous backups use numbered `.data` volume files
(`cdp1.data`, `cdp2.data`, ...) alongside a single unnumbered metadata
sidecar (`cdp.metadata`).

Offsets use three different origins.

| Position | Origin and unit |
|----------|-----------------|
| Physical block number | Blocks from the start of the container, with block 0 reserved for the first volume header |
| Unit offset | Bytes from the start of the logical data stream or metadata file, including any encryption prefix |
| Offset within a unit | Bytes from the first unpacked byte after the four-byte unpacked length |

### Container

Block 0 of each volume contains the [volume header](#volume-headers).
All volumes share the same eight-byte archive identifier, block size
*B* and capacity *V*. Split volumes have a decimal sequence number
before the last extension, as in `NAME1.tib` and `NAME2.tib`.

To locate physical block *p* ≥ 1, use the volume capacity.

- For *V* = 0, the block starts at file offset `p × B`.
- For *V* ≥ 3, divide `p - 1` by `V - 1`. The quotient plus one is the
  volume sequence number. The remainder plus one is the block number
  within that volume.

Blocks 1 and 2 of the first volume hold alternate copies of the root.
Each occupies one full block.

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 4 | Adler-32 of bytes 4 through *B* − 1 |
| 0x04 | 4 | Nonzero unsigned sequence number |
| 0x08 | 8 | Unknown |
| 0x10 | 4 | Offset *H* of the first tree (typically 0x38) |
| 0x14 | 4 | Bytes *T* per tree root, normally `floor((B - H) / 3)` |
| 0x18 | 8 | Unknown |
| 0x20 | 8 | Logical data stream length in bytes |
| 0x28 | *H* − 0x28 | Unknown |

A valid root has a matching checksum, a nonzero sequence number, and
`H + 3T ≤ B`. The active root is the valid copy with the larger
sequence number.

The tree at *H* maps logical blocks to physical blocks. The remaining
two trees at `H + T` and `H + 2T` are not needed for reading.

### Allocation tree

Each tree root occupies *T* bytes. The first byte gives the level. The
remaining *T* − 1 bytes hold packed extents. Other nodes occupy a full
block of *B* bytes with no level byte.

Each extent is a triple `(L, P, N)` giving the logical block, physical
block and block count. Read fields consecutively without byte alignment,
least significant bit first within both bytes and fields. A zero-width
field has value zero.

1. Read `a:6`. If zero, the node is empty. Otherwise read `g:6`, `s:1`,
   `d:6`, `w:6`, where the number after each name is its width in bits.
2. Read the first extent as `L:a`, `P:a`, `(N - 1):w`. When *d* is zero,
   this is the only extent.
3. While at least `g + d + w` bits remain, read `gap:g` and `delta:d`.
   A zero delta ends the node. Otherwise read `r:w` and compute the
   next extent from the preceding one.

```
L' = L + N + gap
N' = r + 1
if s == 1 and delta >= 2^(d - 1)
    P' = P + delta - 2^d - r
else
    P' = P + N + delta - 1
```

At a nonzero level, select the last entry with `L ≤ requested block`
and descend one level to the node in physical block *P*. The next
entry's *L* bounds the search. At level zero, logical blocks
`[L, L + N)` map to consecutive physical blocks starting at *P*.
Holes read as zeros. Stop at the logical length at offset 0x20 in the
selected root.

### Encryption prefix

Each stream (container data and metadata) can begin independently with
an encryption prefix: byte `0xe0`, a u24 byte count, and that many bytes
of [key information](#encryption-header). Without a prefix, the first
unit starts at offset zero.

For an encrypted stream, round the end of the key information up to
a cipher block boundary. The next block is the IV. The first unit
starts immediately after it. Offsets include the prefix, padding and IV.
Each stream has its own key information and is unwrapped and verified
independently.

### Compression units

Each unit has a header, a stored body and a four-byte footer. The
short header is a single u32 word. Its low byte gives the unit type
(`word & 0xf0`) and compression (`word & 0x0f`). The upper 24 bits
give the stored size *S* (`word >> 8`), including the footer.

Metadata units (types 0x10 and 0x80) use either a 4-byte short header or
an extended header beginning with byte `0x77` and a u24 header length,
with the short header in its final 4 bytes. The 20-byte form has the
following layout.

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 4 | `77 14 00 00` |
| 0x04 | 4 | CRC-32 of the entire header with this field zeroed |
| 0x08 | 8 | Zero |
| 0x10 | 4 | Short header |

Let *q* be the stream offset of the short header, including when it
appears inside an extended header. The stored body occupies
`[q + 4, q + S)`. The footer at `q + S` has type 0x70 and repeats the
compression code and *S*. The next unit starts at `q + S + 4`. Padding
precedes the footer and counts toward *S*.

Plaintext streams usually align units to 128 bytes (alignment can also
be zero). Encrypted streams align units to the cipher block size (16
bytes for AES, 8 bytes for GOST).

Compression 0 stores bytes verbatim. Compression 8 stores a zlib stream.
The unpacked payload of a content unit starts with a u32 length *U*,
followed by *U* bytes of substreams and optional trailing padding. Each
substream within those bytes begins with a u32 word. Its upper 24 bits
give the number of bytes following the word, up to the next substream or
the end of the unit.

| Type | Stream | Meaning |
|------|--------|---------|
| 0x10 | Metadata | Rollback marker for the preceding unit |
| 0x80 | Metadata | Session commands |
| 0x40 | Metadata, Data | Empty alignment padding (metadata); purpose undecoded (data) |
| 0x50 | Data | Purpose undecoded |
| 0x60 | Data | Grouped small data payloads |
| 0x90 | Data | Standalone unit (such as hash blocks or sector payloads) |
| 0xa0, 0xb0, 0xc0 | Data | First, intermediate and final units of a multi-unit stream |

A `0x10` or `0x40` unit can have an empty unpacked payload with no
length prefix. `0x40` units do not appear in the data unit index.

### Metadata sessions

Metadata units start at offset 0 (unencrypted), at
`4 + key_info_size` (password-only), or immediately after the IV block
(encrypted). Between units, a stream can contain zero alignment padding,
short-header `0x40` padding units (even when `0x10` and `0x80` units use
`0x77` extended headers), or, in encrypted streams, a one-block CBC IV
preceding the next unit. A `0x10` unit marks a rolled-back preceding
unit. Concatenating the substream payloads of the non-reverted `0x80`
units in stream order yields a sequence of sessions, each containing
commands identified by u16 tags.

A *blob* consists of a u32 byte count followed by that many bytes.
The count excludes its own four bytes. Tags ≥ 0x40 carry a blob
payload. Tags below 0x40 have fixed-size payloads without a length
prefix.

| Tag | Payload |
|-----|---------|
| 0x42 | Session UUID, 16 bytes, distinct from the slice UUID |
| 0x01 | Version u16, time i64, timezone bias i16, u16 flags |
| 0x43 | 48-byte undecoded blob |
| 0x70 | Data unit index |
| 0x40 | Item tree or subtree |
| 0x50 | Item links |
| 0x60 | Two u64 cumulative unpacked byte counts for data and hashes |
| 0x80 | An undecoded blob followed by the deduplicated resident attribute store, keyed by 16-byte digests |
| 0x90 | Maximum end offset of the nonresident data ranges, u64 |
| 0x48 | Invalidated items, an array of u64 item IDs |
| 0x4a | Limits on valid nonresident parts, described below |
| 0x0e | Marker with no payload |
| 0x08 | Last item ID, u64. Ends a successful session |
| 0x0a, 0x0c | Last item ID, u64. Ends an incomplete session |
| 0x0b | No payload. Aborts the session |

Discard aborted sessions. Merge the remaining sessions in order,
combining subtrees with the same root, links and data unit indexes.

**Part limits (0x4a).** Each entry contains a u64 item ID, a u32
count and that many pairs of u32 values. The first value in a pair
is the attribute's index in the item's nonresident attribute list.
The second is the number of valid parts. Entries repeat to the end of
the blob. When multiple sessions limit the same item and attribute
index, the smallest count applies, retaining only the first *n* parts.

**Data unit index (0x70).** Two u64s give the first and last unit start
offsets in the batch, both inclusive. A blob of 16-byte entries follows.
Each entry contains a u64 data stream offset, the u32 header word and
the u32 unpacked length *U*.

### Item tree and links

Tag 0x40 begins with a u64 root item ID and a blob describing the
path to that root. Each path entry pairs a u64 item ID with a blob
of item attributes without children. Any remaining bytes after the
path describe the root's children. The archive root has ID 0 (empty
path). Its immediate children are slices.

A node's children occupy a blob of consecutive u64 IDs followed by
one item blob per ID in the same order. An empty item blob denotes
an unchanged child. A nonempty blob contains these fields in order.

1. A u32 resident attribute count, then that many records, each a u32
   attribute ID, u16 byte count and the value bytes. If bit 0x00800000
   of the ID is set and the count is 16, the value is a deduplication
   key. Clear that bit to get the attribute type.
2. A blob of nonresident attributes, described below.
3. A u32 offset to the [hash payload](#hashes) within a data unit.
   The value 0xffffffff means no hashes. Otherwise a u64 data stream
   offset of the unit and a u32 stored span follow.
4. If bytes remain, the child ID blob and child blobs, recursively.

Tag 0x50 begins with a u16 link type followed by three blobs.

1. Forward links, each a pair of u64 IDs `(from, to)` sorted by source.
2. Reverse links, each a pair of u64 IDs `(to, from)` sorted by destination.
3. Item positions, each a u64 item ID, u64 metadata unit offset and
   u32 offset within that unit.

Any bytes after the third blob are local positions, each a u64 item ID
and u32 offset within the metadata unit containing the link record.
Both kinds of position point to the four-byte length of the item blob.

Link type 1 associates slices, directories, and modified or deleted
items with their prior versions. A delta tree lists only changed items
and their ancestors. To reconstruct a slice from a delta tree, retain
unchanged children of each linked directory, replace linked children
with their new versions, add new children and remove children marked
deleted (state 5).

### Resident attributes

Attribute 0x10 begins with a 44-byte header. Times are Unix
milliseconds. String lengths count UTF-16LE code units.

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 2 | Name length |
| 0x02 | 2 | Display name length |
| 0x04 | 4 | [Item type](#file-attributes) |
| 0x08 | 8 | Size |
| 0x10 | 8 | Inode ID |
| 0x18 | 8 | Modification time |
| 0x20 | 8 | Status change time |
| 0x28 | 4 | DOS attributes |

The name and optional display name follow without terminators. Use the
name as the display name when the second length is zero.

| ID | Value |
|----|-------|
| 0x11 | Backup state, one byte: 2 partial, 3 or 4 complete, 5 deleted |
| 0x14 | Hard link ID, u64. Hard links to the same file share this ID |
| 0x15 | Short name, u16 length followed by UTF-16LE text |
| 0x16 | Item hash, u16 byte count followed by the hash bytes |
| 0x18 | Creation time, i64 |
| 0x21 | Statistics: three u32s (record size 44, child count, directory count) and four u64 byte totals (total size, size on disk, undecoded u64, backed-up size) |
| 0x40 | Source path length u16, separator u16, source type u32, then the UTF-16LE path |
| 0x50 | Backup time, i64. On a slice this is the start time |
| 0x60 | Time zone bias, i32 minutes |
| 0x80 | Slice UUID (16 bytes), finish time i64 and continuous-backup flag byte. The 25-byte form ends here. Version 2 appends a u32 version (2), a u16 description length and UTF-16LE text |
| 0x90 | Slice metadata in UTF-16LE without a length prefix (for example, XML describing backup sources) |
| 0xa0 | [Disk and partition records](#disk-information) |

Source types in attribute 0x40 include 0x83 (volume or disk root) and
0x89 (file backup root).

The backup state in attribute 0x11 differs from the change state in a
trailer-based listing. Deletion is 5 here and 3 in the listing.

### Nonresident attributes

The nonresident attribute blob contains consecutive records, each
with a u32 attribute ID, a blob of parts and a blob of key points.
Each key point consists of a u64 key, a u64 unit offset and a u32
offset within that unit. Apply any [tag 0x4a limits](#metadata-sessions)
before assembling the attribute value.

Each part occupies 20 bytes.

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 8 | Start of the first unit in the logical data stream |
| 0x08 | 4 | Offset within that unit's unpacked bytes |
| 0x0c | 4 | Number of value bytes to read |
| 0x10 | 4 | Stored range hint (u32): the unit's stored size when the part stays in one unit, or the distance from the first unit's start to the last unit's start |

Concatenate the parts in order. The offsets already point to value
bytes. A data substream begins with a `0xb0` length word, then byte
`0xc0` and a u32 attribute ID, so the first value starts at offset 9
within the unit. A part can start in the middle of a value or end
before the substream does. If a part continues into another unit, skip
that unit's unpacked length and substream word and resume with the
substream payload. Continue reading across multi-unit streams
(`0xa0` → `0xb0` → `0xc0`) until the requested byte count is read. Do
not bound reads by the stored range hint at offset `0x10`.

### Continuous backup updates

In a continuous backup, two nonresident attributes together
hold the cumulative updates to a file or directory. Attribute `0x70`
contains the payloads and attribute `0x71` indexes them. Payload offsets
count from the start of the concatenated parts of `0x70`. Key points
can provide random access to these payloads.

Apply the updates in index order to the base content in attribute 2
or 4. If neither is present, the default stream starts empty.

Attribute `0x71` consists of consecutive records. Each record has a
32-byte header followed by `2 × name_chars` bytes of UTF-16LE stream
name without a terminator.

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 8 | Destination byte offset in the target stream (`dst_offset`, used by operation 5) |
| 0x08 | 8 | Payload byte offset in attribute `0x70` (`data_offset`) |
| 0x10 | 8 | Payload length in bytes in attribute `0x70` (`length`) |
| 0x18 | 4 | Operation code (u32, 1–5) |
| 0x1c | 4 | Stream name length in UTF-16LE code units (`name_chars`, u32) |

A zero `name_chars` selects the default unnamed stream. For an alternate
data stream, the stored name omits the leading colon (`:`) of the
[Windows backup stream](#windows-backup-streams) name.

Payloads appear consecutively in `0x70` in index order.

| Operation | Payload in `0x70` | Effect |
|-----------|-------------------|--------|
| 1 | 28 bytes | Updates the Windows file attributes and timestamps described below. |
| 2 | u64 byte count | Sets the stream size. Shrinking discards data beyond the new end. Extending fills the new range with zeros. |
| 3 | `length` bytes | Replaces the stream's security descriptor (Windows stream ID 3). |
| 4 | `length` bytes | Replaces the stream's extended attributes (Windows stream ID 2). |
| 5 | `length` bytes | Copies the payload at `data_offset` to `dst_offset` in the target stream, overwriting existing bytes and extending the stream as needed. |

The payload for operation 1 begins with a u32 Windows file attribute
mask (bit `0x200` marks a sparse file), followed by three u64 Unix
millisecond timestamps: creation time (offset 4), last access time
(offset 12) and last modification time (offset 20).

### POSIX and macOS attributes

POSIX file metadata is stored in the following nonresident attributes.
Access control lists (ACLs) can appear in binary form in attribute 7
or as text in attribute 9.

| ID | Value |
|----|-------|
| 6 | Five u32s giving total record size, file type, UID, GID and mode, followed by a type-specific value |
| 7 | Extended attributes. Each entry has a u16 name length including the final NUL, a u64 value length, then the name and value bytes |
| 8 | Nonzero file flags for a regular file or directory, u32 |
| 9 | Text ACL, a u32 ACL type, u32 byte count and that many bytes of ACL text |

In attribute 6, types 1 and 2 append u32 major and minor device numbers
for a total of 28 bytes. Type 5 appends a u16 target length *n*, the
UTF-16LE symbolic link target and a terminating zero code unit. The
length excludes the terminator. The total size is `24 + 2 × n`.

On macOS, attribute 7 stores resource forks under `com.apple.ResourceFork`
and extended ACLs under `com.apple.system.Security`. The ACL name
occupies 26 bytes including the NUL. Its value is a binary ACL in the
format produced by `acl_copy_ext`.

### Hashes

The stored hash offset points to the first byte of the hash payload
within the unpacked unit. Subtract four to locate the substream word.
Like the stored range hint on a nonresident attribute part, the hash
locator's trailing u32 stored span does not bound reading. A hash
payload can span a multi-unit stream (`0xa0` → `0xb0` → `0xc0`).

The hash payload begins with byte `0x20`, the u64 ID of the item
being checked and a u32 attribute count. Each attribute has a u32 ID
and a u32 part count. Each part repeats the
[20-byte descriptor](#nonresident-attributes) (matched by unit offset,
in-unit offset, and byte count; offset `0x10` is ignored), followed by a
block size encoding byte, a u32 block count *n*, the block sizes and *n*
consecutive 16-byte digests.

| Encoding | Block sizes in bytes |
|----------|----------------------|
| 0x40 | One u32 per block |
| 0x80 | One u32 for all blocks |
| 0xc0 | One u32 for all but the last block, then a u32 for the last block |

Digests are MD5 hashes of their respective unpacked blocks. Hashes can
cover only part of an attribute.

### Disk information

A slice in a disk backup can have two attributes with ID 0xa0.
The resident value describes the disk and partitions. The nonresident
value holds selected sectors and boot data.

The resident value holds a sequence of
[length-prefixed disk and partition records](#disk-and-partition-parameters):
one disk record (`0x48`) per disk, optional disk group records (`0x69`),
and partition records, followed by a trailing record containing tag
`0xa0`, the slice UUID in GUID byte order. Resident attribute 0x80
stores the same UUID in standard UUID byte order. To convert between
them, reverse the first four bytes, the next two and the following two
separately. Leave the last eight bytes unchanged. The session UUID in
metadata tag `0x42` is a separate identifier.

The nonresident value contains one payload per disk or partition in
the order of the corresponding records. Each payload starts with a
u32 byte count followed by that many bytes. The disk payload contains
initial sectors including the MBR. Partition payloads contain boot
sectors. For an HFS+ partition on macOS, this entry can instead be the
blessed file path or zero bytes.

Additional length-prefixed records can follow the last payload.

In file-backed disk backups (such as macOS HFS+ volume backups), the
backed-up files are ordinary children of the source item, and the 0xa0
sector payload holds only partition-table and boot metadata rather than
full volume sectors.

## Sequential file-level

`0x44686EB4` file-level archives without a volume trailer (including
truncated streams) store a sequential stream of fields across volumes
named `NAMEn.tib`. Each volume starts with the 12-byte
[volume header](#volume-headers).

Fields follow and continue across volumes. A field is a tag byte, then
a raw DEFLATE stream and the Adler-32 or CRC-32 of the inflated data, or,
for tags 108–110, a zlib stream with nothing after it. The tag byte
corresponds to the [file-level record type](#file-level-backups).

| Tag | Content |
|-----|---------|
| 0x66 | Path record: u32 length, UTF-16 name, u8 kind (0 file, 1 directory), u32 depth |
| 0x02 | File payload for the preceding path record |
| 0x67 | Catalog of a complete snapshot |
| 0x68 | End of a section. Each backup run is one section, starting in a new volume |
| 108, 109, 110 | Block map, blob, and end of a stream's blobs (same payload format as in [file-level backups](#file-level-backups)) |

- **File payload.** The [Windows backup streams](#windows-backup-streams)
  can begin with a security descriptor (stream ID 3, attributes 2).
  The unnamed stream with ID 1 holds the file contents.
- **Catalog:** 32-byte header starting with u32 1, 2, 1, 1, then records
  in post-order: long and short UTF-16 names (u32 length each), then at
  least 36 bytes holding a u64 time in ms since 1970 at 0 and, at 12, the
  u64 logical offset of the entry's path record.
- **Logical offsets** are byte offsets across the field stream starting
  after volume 1's 12-byte header, including the 12-byte header of each
  subsequent section (but not continuation volume headers within a
  section).

## Not covered

- The undecoded fields named above.
- The `.tibx` format (see [TIBX_FORMAT.md](TIBX_FORMAT.md)).
