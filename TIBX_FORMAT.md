# Acronis .tibx format

A `.tibx` archive is a page-structured container storing versioned
items, data streams, and backup slices in log-structured merge-trees
(LSM trees) across one or more volume files.

All multi-byte integers in the container layers (pages, commit records,
archive headers, LSM trees, data segments, key slots, file-level item
metadata, POSIX/macOS extended attributes, and macOS ACLs) are
**big-endian**. Disk and partition metadata payloads (tagged fields in
stream 1 and sector range lists in stream 2) and Windows
`WIN32_STREAM_ID` payloads (streams 4 and 5 in Windows file-level
backups) are **little-endian**.

Recognize a `.tibx` volume by a valid header on its first
[page](#pages). That page can have any type; it is often, but not
always, an `ARCH` page (`41 01 00 00`, a 4-byte CRC-32C, then ASCII
`ARCH`).

Version fields are informational unless noted; don't reject unfamiliar
values.

## Pages

Every volume file is a sequence of 4096-byte (`0x1000`) pages.

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 1 | Magic byte `0x41` (`'A'`) |
| 0x01 | 1 | Page type |
| 0x02 | 2 | Unknown (`0x0000`) |
| 0x04 | 4 | CRC-32C (Castagnoli, reflected polynomial `0x82f63b78`) |
| 0x08 | 4088 | Payload (`0xff8` bytes) |

Compute CRC-32C over all 4096 bytes of the page with bytes `0x04`–`0x07`
zeroed. A page header is valid when byte `0x00` is `0x41`, bytes
`0x02`–`0x03` are zero, and the CRC-32C matches.

| Page type | Structure |
|-----------|-----------|
| 0x01 | Archive header (`ARCH`) |
| 0x02 | Commit record (`ARCI`) |
| 0x03 | LSM leaf node (`LEAF`) |
| 0x04 | LSM index node (`LDIR`) |
| 0xff | Data segment (`SG` or `SE`) |

A structure larger than 4088 bytes spans consecutive pages of the same
page type. Assemble its payload by concatenating each page's 4088-byte
payload in page order, excluding the 8-byte page headers. Storing *n*
payload bytes occupies `ceil(n / 4088)` pages.

## Volumes and global offsets

A single-volume archive consists of one file (volume 0), such as
`backup.tibx`. A split archive numbers additional volumes starting at 1
by inserting `-NNNN` (a four-digit, zero-padded decimal index) before
the file extension, or at the end of the name if there is no extension
(`backup-0001.tibx`, `backup-0002.tibx`, ...). Volume indices can be
sparse when an earlier volume has been removed (for example, volumes 0,
2, and 3).

Offsets stored inside headers, commit records, LSM superblocks, and
index nodes are **global byte offsets** in a single concatenated,
page-aligned address space spanning all volumes.

A volume table is a sequence of 12-byte entries ordered by ascending
volume index:

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 4 | Volume index (`u32`) |
| 0x04 | 8 | Global start byte offset (`u64`, multiple of 4096) |

Volume 0 starts at global offset 0. To translate a global byte offset
*G* into a volume and file offset, choose the entry with the largest
start offset `≤ G`; the offset within that volume is `G - start_offset`.

## Commit record (`ARCI`)

Each commit appends an archive header followed by a single type-2
commit record page. Offsets below are relative to the start of the
4088-byte page payload (page offset `0x08`).

| Payload offset | Size | Field |
|----------------|------|-------|
| 0x00 | 4 | Magic `ARCI` (`41 52 43 49`) |
| 0x04 | 2 | Format version (`u16`; observed values 2, 7, and 8) |
| 0x06 | 6 | Unknown |
| 0x0c | 4 | Archive header allocated size in bytes (`u32`, multiple of 4096) |
| 0x10 | 8 | Archive header global byte offset (`u64`) |
| 0x18 | 8 | Commit sequence number (`u64`) |
| 0x20 | 8 | Unknown |
| 0x28 | 8 | Commit record sequence number (`u64`) |
| 0x30 | 8 | First commit record global byte offset (`u64`) |
| 0x38 | 8 | Previous commit record global byte offset (`u64`) |
| 0x40 | 8 | CRC-64 checksum (`u64`) |
| 0x48 | 8 | Volume-relative byte offset of this page (`u64`) |
| 0x50 | 48 | Four 12-byte volume table entries; entry 0 describes this page's volume |
| 0x80 | 16 | Archive UUID |
| 0x90 | 16 | Session UUID |

The checksum at payload offset `0x40` (page offset `0x48`) is
CRC-64/Jones: reflected polynomial `0x95ac9329ac4bc9b5` (normal
`0xad93d23594c935a9`), initial value `0`, no final XOR. Compute it over
the first 512 bytes of the raw page (`0x00`–`0x1ff`) with both the page
CRC-32C (`0x04`–`0x07`) and the CRC-64 field (`0x48`–`0x4f`) zeroed.

### Locating the active header

1. Discover all sibling volume files in the directory and order them by
   descending volume index.
2. Starting from the highest-index volume, round its file size down to a
   multiple of 4096 and scan backward page by page for the first type-2
   page whose:
   - page header and CRC-32C are valid,
   - payload begins with `ARCI` and passes CRC-64 verification,
   - volume-relative offset (`+0x48`) equals the page's file offset in
     that volume, and
   - first volume-table entry index (`+0x50`) equals the volume index
     being scanned.
   If a volume contains no valid commit record, continue with the next
   lower volume index.
3. Read `header_alloc_size / 4096` consecutive type-1 pages starting at
   the global offset at `+0x10`. Use the volume entries at `+0x50` to
   locate those pages before loading the full volume table from header
   item 18.

Always load the `ARCH` referenced by the last valid `ARCI`. An
interrupted write can leave valid-CRC segment pages and even an
uncommitted `ARCH` header after the last valid `ARCI`; ignore them.

## Archive header (`ARCH`)

Concatenate the 4088-byte payloads of the type-1 pages referenced by the
active commit record, then truncate to the declared header size at
`+0x04` (at most `header_pages × 4088`). The header consists of a fixed
1024-byte (`0x400`) section followed by variable-length items.

### Fixed header fields

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 4 | Magic `ARCH` (`41 52 43 48`) |
| 0x04 | 4 | Header logical size in bytes (`u32`) |
| 0x08 | 2 | Format version (`u16`; observed values 2, 7, and 8) |
| 0x0a | 1 | Compression level (`u8`) |
| 0x0b | 1 | Encryption algorithm (`u8`; see [Encryption](#encryption)) |
| 0x0c | 1 | Unknown |
| 0x0d | 1 | Segment hash algorithm (`u8`; 1 is SHA-1) |
| 0x0e | 2 | Unknown |
| 0x10 | 8 | Creation time, Unix milliseconds (`u64`) |
| 0x18 | 8 | Modification time, Unix milliseconds (`u64`) |
| 0x20 | 16 | Archive UUID |
| 0x30 | 8 | Committed archive logical byte length (`u64`); bytes beyond this offset are uncommitted tail |
| 0x38 | 20 | Unknown |
| 0x4c | 4 | Slice count (`u32`) |
| 0x50 | 140 | Unknown |
| 0xdc | 4 | In-progress slice ID (`u32`; 0 when no slice is open for writing) |
| 0xe0 | 140 | Unknown |
| 0x16c | 4 | Last committed slice ID (`u32`) |
| 0x170 | 8 | Unknown |
| 0x178 | 8 | Commit sequence number (`u64`) |
| 0x180 | 8 | Unknown |
| 0x188 | 8 | Commit record sequence number (`u64`) |
| 0x190 | 8 | First commit record global byte offset (`u64`) |
| 0x198 | 616 | Unknown |

### Variable header items

Starting at offset `0x400`, the header holds sequential items (indices
0–18). Each present item begins with a `u32` payload length *L*,
followed by *L* payload bytes and 0–3 zero padding bytes so the next
item starts on a 4-byte boundary.

- Format versions `< 7`: omit item 8 and items 12–16 (13 items).
- Format version `7`: omit items 12–16 (14 items).
- Format versions `≥ 8`: include all 19 items.

| Index | Content |
|-------|---------|
| 0 | LSM superblock: [item index](#item-index) (tree ID `0x4e` `'N'`) |
| 1 | LSM superblock: [extent map](#extent-map) (tree ID `0x44` `'D'`) |
| 2 | LSM superblock: [segment index](#segment-index) (tree ID `0x53` `'S'`) |
| 3–4 | Auxiliary LSM superblocks (not needed for reading) |
| 5 | LSM superblock: [slice table](#slice-table) (tree ID `0x73` `'s'`) |
| 6 | Auxiliary LSM superblock (not needed for reading) |
| 7 | LSM superblock: [key store](#key-store) (tree ID `0x65` `'e'`) |
| 8 | Auxiliary LSM superblock (present in versions `≥ 7`; not needed for reading) |
| 9 | Archive metadata strings: NUL-terminated UTF-8 values (entry 0 identifies the backup scheme, e.g. `disk`, `file`, or `mobile`) |
| 10–17 | Auxiliary metadata (not needed for reading; items 12–16 present in versions `≥ 8`) |
| 18 | Full volume table (multiple of 12 bytes; see [Volumes and global offsets](#volumes-and-global-offsets)) |

## LSM trees

Each tree in header items 0–8 is a key-value store composed of an
optional inline entry set embedded in its superblock and zero to ten
on-disk B-trees (*levels*).

### Superblock (`L-SB`)

A superblock is at least 376 bytes (`0x178`).

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 4 | Magic `L-SB` (`4c 2d 53 42`) |
| 0x04 | 1 | Superblock version (`u8`; observed values `1` and `2`) |
| 0x05 | 1 | Active on-disk level count *N* (`u8`, 0–10) |
| 0x06 | 1 | Maximum on-disk level count (`u8`; not needed for reading) |
| 0x07 | 1 | Unknown |
| 0x08 | 4 | Flags (`u32`; not needed for reading) |
| 0x0c | 4 | Tree parameter (`u32`; for the extent map, maximum extent length, typically `0x100000`) |
| 0x10 | 4 | Fixed key length in bytes (`u32`; 0 for variable-length keys) |
| 0x14 | 4 | Fixed value length in bytes (`u32`; 0 for variable-length values) |
| 0x18 | 320 | Ten 32-byte on-disk level descriptors (indices `0` through `N - 1` active) |
| 0x158 | 1 | Inline payload encoding byte (`u8`) |
| 0x159 | 1 | Unknown |
| 0x15a | 2 | Inline entry count (`u16`) |
| 0x15c | 4 | Inline stored payload length in bytes (`u32`) |
| 0x160 | 4 | Inline uncompressed payload length in bytes (`u32`) |
| 0x164 | 20 | Unknown |
| 0x178 | *stored* | Inline entry payload (present when inline entry count > 0) |

Each 32-byte on-disk level descriptor at `0x18 + 32 × i`:

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 8 | Root node global byte offset (`u64`; `0xffffffffffffffff` denotes an empty level) |
| 0x08 | 8 | Total on-disk byte size of this level (`u64`) |
| 0x10 | 4 | Level sequence number (`u32`) |
| 0x14 | 4 | Unknown |
| 0x18 | 8 | Entry count (`u64`) |

### Tree nodes (`LEAF` and `LDIR`)

An on-disk B-tree node starts at a page-aligned global offset. If
`0x34 + stored_size > 4088`, the node spans consecutive pages of the
same page type. Its assembled payload begins with a 52-byte (`0x34`)
header:

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 4 | Magic `LEAF` (page type `0x03`) or `LDIR` (page type `0x04`) |
| 0x04 | 1 | Node version (`u8`; observed value `1`) |
| 0x05 | 1 | Encoding byte (`u8`) |
| 0x06 | 2 | Entry count (`u16`) |
| 0x08 | 4 | Uncompressed entry-stream length in bytes (`u32`) |
| 0x0c | 4 | Stored payload length in bytes (`u32`) |
| 0x10 | 4 | Level sequence number (`u32`; not needed for reading) |
| 0x14 | 1 | Tree ID (`u8`; not needed for reading) |
| 0x15 | 31 | Unknown |
| 0x34 | *stored* | Stored entry-stream payload |

### Payload encoding and streaming LZ4 blocks

Both the inline encoding byte (`L-SB +0x158`) and the node encoding
byte (`LEAF`/`LDIR +0x05`) have the same layout:

- Bit 7 (`0x80`): if set, the stored payload is encrypted with `key_id = 1`
  using the archive cipher (see [Encryption](#encryption)). Decrypt it
  before decompression.
- Bits 0–6 (`encoding & 0x7f`):
  - `0`: uncompressed (decrypted length equals uncompressed length).
  - `1`: streaming LZ4 blocks.

A streaming LZ4 payload is a sequence of consecutive blocks consuming
the compressed buffer:

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 4 | Compressed block length *C* (`u32`) |
| 0x04 | 4 | Uncompressed block length *U* (`u32`) |
| 0x08 | *C* | Raw LZ4 block |

Decompress the blocks in sequence with a sliding dictionary: each raw
LZ4 block may reference back-copy matches into the preceding up to
65,536 bytes of already-decompressed output from earlier blocks in the
same node or inline payload. The sum of *U* across all blocks equals
the declared uncompressed length.

### Entry stream layout

Each entry stream encodes `entry_count` entries sorted under the tree's
key comparator:

- `LEAF` nodes and inline superblock payloads include **deletion
  bitmaps**.
- `LDIR` index nodes do **not** include deletion bitmaps. Regardless of
  the tree's fixed value length, every `LDIR` value is an 8-byte `u64`
  big-endian child node global byte offset.

When deletion bitmaps are present, entries are grouped into batches of
1 to 24 entries. Each batch starts with a big-endian `u32` word *W*:

- `batch_count = W >> 24` (1–24).
- For entry *j* (`0 ≤ j < batch_count`), bit *j* of *W* (`(W >> j) & 1`)
  is `1` for a live entry and `0` for a deletion tombstone.

Decode each entry according to the superblock's fixed key length:

- **Fixed-length trees (`fixed_key_len > 0`):** read `fixed_key_len`
  key bytes. For a tombstone, no value bytes follow; otherwise read the
  value (`8` bytes in `LDIR` nodes; `fixed_val_len` bytes in `LEAF`
  nodes and inline payloads).
- **Variable-length trees (`fixed_key_len == 0`):** read `key_len` and
  `val_len` as unsigned LEB128 varints (7 data bits per byte, least
  significant group first, bit 7 set while more bytes follow), then
  read `key_len` key bytes followed by `val_len` value bytes. For a
  tombstone, discard the value (typically `val_len == 0`).

### Tree search and level precedence

In an `LDIR` index node, each entry `(separator_key, child_offset)`
stores the **maximum key** of its child subtree under the tree's
comparator. To look up key *K* in an on-disk level, descend from the
root node: at each `LDIR` node, follow the first entry with
`separator_key >= K` until reaching a `LEAF` node. If *K* is greater
than the last separator key, *K* is absent from that level.

Across levels of a tree, priority from **newest to oldest** is:

1. Inline superblock payload (if non-empty)
2. On-disk level 0, then level 1, ..., up to level *N* − 1

When the same key appears in multiple levels, the newest level wins. A
tombstone in a newer level suppresses any matching key in older levels.

## Tree schemas

### Slice table

- Header item 5, tree ID `0x73` (`'s'`), fixed key length 4, fixed value
  length 132.
- **Key:** `u32` slice ID (sorted ascending). Slice IDs are not backup
  numbers: the first backup can have an ID greater than 1, and IDs can
  have gaps.
- **Value (132 bytes, `0x84`):**

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 16 | Slice UUID |
| 0x10 | 8 | Creation time, Unix milliseconds (`u64`) |
| 0x18 | 8 | Finish time, Unix milliseconds (`u64`) |
| 0x20 | 8 | Uncompressed user size in bytes (`u64`) |
| 0x28 | 8 | Compressed size in bytes (`u64`) |
| 0x30 | 4 | Last full slice ID (`u32`) |
| 0x34 | 4 | Base full slice ID (`u32`; 0 if none) |
| 0x38 | 4 | Added item count (`u32`) |
| 0x3c | 4 | Changed item count (`u32`) |
| 0x40 | 4 | Removed item count (`u32`) |
| 0x44 | 1 | Slice type flags (`u8`) |
| 0x45 | 8 | Last segment ID (`u64`) |
| 0x4d | 4 | Unknown |
| 0x51 | 8 | Data size in bytes (`u64`) |
| 0x59 | 43 | Unknown |

In the flags byte at `+0x44`:

- Role (`flags & 0x03`): `1` for a full slice, `2` for a delta slice,
  `3` for a hidden internal slice (`0x0b`).
- Backup kind (`flags & 0x0c`): bit 2 (`0x04`) marks an incremental
  slice (`0x06`); bit 3 (`0x08`) marks a differential slice (`0x0a`, or
  `0x0b` for its hidden internal slice); neither set (`0x01`) marks a
  full backup slice.
- Upper bits (`flags & 0xf0`): `0` on visible slices.

List only slices with role `1` or `2` and upper bits clear (`0x01`,
`0x06`, or `0x0a` in observed archives), excluding the in-progress slice
(`ARCH +0xdc`). Removed slices are tombstoned.

### Item index

- Header item 0, tree ID `0x4e` (`'N'`), variable-length keys and
  values.

**Key layout:**

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 4 | Slice ID (`u32`) |
| 0x04 | 1 | Deleted flag (`u8`; `0` = live, nonzero = deleted in this slice) |
| 0x05 | 1 | Item flags (`u8`; bit 1 marks a shared/hard-linked item whose stream item IDs are referenced by multiple paths, such as partition aliases or hard links; other bits not needed for reading) |
| 0x06 | 1 | Item subtype (`u8`; `0` in disk backups and deleted entries; entry kind in file-level backups) |
| 0x07 | *len* | UTF-8 item path, without a NUL terminator |

**Key comparator:**

Compare item paths first, then `slice_id` in **descending** order (a
larger `slice_id` sorts before a smaller one). Split each path on `/`
into components `(c_0, c_1, ..., c_k)` and compare starting at `i = 0`:

1. If one path is at its final component (`i == k`) and the other has
   more components (`i < k`), the path at its final component sorts
   first (direct children of a directory sort before entries inside
   subdirectories; for example, `disk1` sorts before `.meta/.slice/.ati`
   and `disk1/part1`).
2. Otherwise compare component `c_i` of both paths case-insensitively
   (uppercasing each code point), breaking ties by the original code
   point value (for example, `CASE.txt` < `Case.txt` < `case.txt`). If
   equal, continue with `i + 1`.

**Value layout:**

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 1 | Stream count minus one (`u8`; `stream_count = byte[0] + 1`) |
| 0x01 | `18 × stream_count` | Stream descriptors, sorted by ascending stream ID |
| `1 + 18 × stream_count` | *optional* | User metadata: `u32` length *U* followed by *U* bytes (present in file-level backups; absent in disk backups, deleted entries, and `key[6] == 0x10` container entries) |

Skip the value of any deleted entry (`key[4] != 0`).

Ignore any trailing bytes beyond the user metadata.

Each 18-byte stream descriptor:

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 1 | Stream ID (`u8`) |
| 0x01 | 1 | Stream state (`u8`; observed values `0x01`, `0x02`, `0x03`; not needed for reading) |
| 0x02 | 8 | Stream item ID (`u64`, key prefix in the extent map) |
| 0x0a | 8 | Logical stream length in bytes (`u64`) |

**Resolving items in slice *S*:**

Because enumerating a slice inspects all live items, a reader can scan
all `LEAF` nodes across active levels (merging levels by exact raw key
bytes) rather than descending `LDIR` separator keys with the path
comparator.

Let `chain_start` be the slice's last full slice ID from the slice
table (`+0x30`). Consider all item-index entries with
`chain_start <= slice_id <= S`. For each distinct item path, select the
entry with the highest `slice_id` in that range. Omit any item whose
selected entry has a nonzero deleted flag (`key[4]`).

After an earlier slice is deleted, surviving slices keep their last full
slice ID, and the same range check resolves them. `chain_start` is only
a lower bound; the slice table need not contain a live slice with that
ID.

### Extent map

- Header item 1, tree ID `0x44` (`'D'`), fixed key length 31, fixed
  value length 10.

**Key layout (31 bytes):**

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 8 | Stream item ID (`u64`) |
| 0x08 | 8 | Byte offset within the stream (`u64`) |
| 0x10 | 3 | Extent length in bytes (`u24` big-endian; ≤ superblock `+0x0c`, typically `0x100000`) |
| 0x13 | 4 | Slice ID (`u32`) |
| 0x17 | 8 | Write sequence number (`u64`) |

**Key comparator:**

Compare fields in the following order (extent length is excluded from
comparison even though it precedes slice ID on disk):

1. Stream item ID ascending (`u64`)
2. Stream byte offset ascending (`u64`)
3. Slice ID **descending** (`u32`)
4. Write sequence number **descending** (`u64`)

**Value layout (10 bytes):**

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 8 | Segment ID (`u64`; `0` denotes an explicit zero-filled hole) |
| 0x08 | 2 | Offset within the decompressed segment in 16-byte units (`u16`; `0xffff` means byte offset 0) |

**Resolving stream bytes for `(stream_item_id, stream_size)` at slice
*S*:**

1. Collect all extent-map entries for `stream_item_id` with
   `slice_id <= S`. Don't apply `chain_start` here: a differential slice
   can use extents with lower slice IDs. Every extent covering *P*
   starts after `P - 0x1000000`, because lengths are `u24`.
2. Clamp every extent `[ext_start, ext_start + ext_len)` to
   `[0, stream_size)`, discarding extents with `ext_start >= stream_size`.
3. Where multiple extents overlap at stream offset *P*, the extent with
   the **highest slice ID** wins; within the same slice ID, the extent
   with the **highest write sequence number** wins.
4. If the winning extent has `segment_id == 0` (an explicit hole
   overriding earlier slices), or if no extent covers *P*, byte *P*
   reads as zero.
5. Otherwise let `seg_base = 0` when `seg_offset_16 == 0xffff`, else
   `seg_offset_16 × 16`. Byte *P* is at offset
   `seg_base + (P - ext_start)` in the decompressed payload of segment
   `segment_id`.

### Segment index

- Header item 2, tree ID `0x53` (`'S'`), fixed key length 8, fixed value
  length 32.
- **Key:** `u64` segment ID (sorted ascending).
- **Value (32 bytes):**

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 1 | Consecutive type-`0xff` page count occupied by the segment (`u8`) |
| 0x01 | 7 | 56-bit big-endian starting page index (`global_offset = page_index × 4096`) |
| 0x08 | 4 | Packed `u32`: bits 0–29 hold reference count; bits 30–31 unknown |
| 0x0c | 20 | SHA-1 digest of the uncompressed segment payload (when `ARCH +0x0d == 1`) |

### Key store

- Header item 7, tree ID `0x65` (`'e'`), variable-length keys and values,
  sorted unsigned lexicographically by key bytes. The key store is never
  encrypted.

Observed keys are the single byte `0x01`. Try every entry whose key
starts with `0x01`.

A password-wrapped key slot value (at least 21 bytes):

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 1 | Slot version (`u8`; observed value `1`) |
| 0x01 | 1 | Archive encryption algorithm ID (`u8`) |
| 0x02 | 1 | PBKDF2 iteration exponent *k* (`u8`; iteration count is `2^k`) |
| 0x03 | 1 | Unknown |
| 0x04 | 16 | PBKDF2 salt |
| 0x14 | *remaining* | Wrapped archive key ciphertext |

## Data segments (`SG` and `SE`)

Read `page_count` consecutive type-`0xff` pages starting at global byte
offset `page_index × 4096` (from the segment index) and concatenate
their 4088-byte payloads. The assembled buffer starts with a 36-byte
(`0x24`) header:

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 2 | Magic `SG` (`53 47`, unencrypted) or `SE` (`53 45`, encrypted) |
| 0x02 | 2 | Segment format version (`u16`; observed value `1`) |
| 0x04 | 4 | Uncompressed payload length (`u32`) |
| 0x08 | 4 | Stored payload length (`u32`) |
| 0x0c | 4 | Encryption key ID (`u32`; `0` for `SG`, `1` for password-encrypted `SE`) |
| 0x10 | 1 | Compression codec (`u8`) |
| 0x11 | 19 | Unknown |
| 0x24 | *stored* | Stored payload |

Compression codecs (`+0x10`):

| Value | Codec |
|-------|-------|
| 0 | Uncompressed (decrypted length equals uncompressed length) |
| 1 | Raw LZ4 block |
| 2 | zlib stream (RFC 1950) |
| 3 | Zstandard frame (RFC 8878) |

To decode a segment:

1. Slice `payload[0x24 : 0x24 + stored_len]`.
2. If the magic is `SE`, decrypt the slice using the archive cipher and
   the key for `key_id` (see [Encryption](#encryption)).
3. Decompress the result according to the codec byte (producing
   `uncompressed_len` bytes).
4. When `ARCH +0x0d == 1`, verify integrity by comparing
   `SHA-1(decompressed)` against the 20-byte digest in the segment
   index (`+0x0c`).

## Encryption

When the encryption algorithm byte at `ARCH +0x0b` is nonzero, data
segments use magic `SE` and LSM tree nodes and inline superblock
payloads may have bit 7 (`0x80`) set in their encoding byte.

| Algorithm ID | Cipher | Key length | Mode |
|--------------|--------|------------|------|
| 0 | None | — | — |
| 1 | AES-128-CBC | 16 bytes | CBC |
| 2 | AES-192-CBC | 24 bytes | CBC |
| 3 | AES-256-CBC | 32 bytes | CBC |
| 5 | AES-128-GCM | 16 bytes | GCM |
| 6 | AES-192-GCM | 24 bytes | GCM |
| 7 | AES-256-GCM | 32 bytes | GCM |

### Unwrapping a password key slot

1. Derive a 32-byte key-encrypting key from the UTF-8 password and the
   16-byte salt (`slot[0x04..0x14]`) using `PBKDF2-HMAC-SHA256` with
   `2^k` iterations.
2. Decrypt `slot[0x14..]` with AES-256-CBC, a 16-byte all-zero IV, and
   PKCS#7 padding.
3. Verify that PKCS#7 unpadding succeeds and that the plaintext length
   equals the archive cipher's key length (16, 24, or 32 bytes). The
   plaintext is the archive data key for `key_id = 1`.

### Encrypted payload framing

Encrypted `SE` segments, `LEAF`/`LDIR` nodes, and inline superblock
payloads all share the same framing:

- **AES-CBC (algorithms 1–3):**
  - `[0..16)`: random 16-byte IV.
  - `[16..end)`: ciphertext with PKCS#7 padding (`len > 16`).
- **AES-GCM (algorithms 5–7):**
  - `[0..16)`: **16-byte** nonce (not 12 bytes).
  - `[16..32)`: 16-byte GCM authentication tag.
  - `[32..end)`: ciphertext (`len >= 32`), authenticated with empty
    additional authenticated data (AAD).

## Disk and partition backups

Disk and partition backups store `"disk"` as entry 0 of header item 9.

### Item layout within a slice

| Path | Role |
|------|------|
| `.meta/.slice/.ati` | Empty marker item |
| `.meta/.slice/.ati/.source` or `file/.meta/.slice/.ati/.source` | Stream 0 holds UTF-8 JSON listing backup sources (`include`, `version`) |
| `meta` | Stream 0 holds UTF-8 XML archive and machine metadata |
| `diskN` (`disk1`, `disk2`, ...) | Disk metadata and non-partition sectors (MBR, GPT, gaps) |
| `diskN/partM` (`disk1/part1`, ...) | Partition image and metadata |
| `part/<32-hex-id>` | Alias referencing the same stream item IDs as `diskN/partM` |

Ignore `part/*` aliases and metadata items (`meta`, `.meta/*`,
`file/.meta/*`) when enumerating disks and partitions; use `diskN` and
`diskN/partM` directly.

### Disk and partition streams

Both `diskN` and `diskN/partM` store little-endian tagged fields in
**stream 1**, using the tag-length-value encoding in
[TIB_FORMAT.md](TIB_FORMAT.md#tagged-fields) (little-endian `u16` tag,
1- or 2-byte length, little-endian integer or byte value) **without** a
leading `u16` record-length prefix.

- **`diskN` streams:**
  - **Stream 0:** raw disk bytes starting at sector 0 (MBR, track 0,
    primary GPT header and partition entry array, and—in
    sector-by-sector backups—unallocated regions outside partitions).
  - **Stream 1:** disk tags.
  - **Stream 2:** sequence of 16-byte little-endian `(u64 start_sector,
    u64 sector_count)` pairs listing the disk sector ranges stored in
    stream 0.
- **`diskN/partM` streams:**
  - **Stream 0:** raw partition image. Its item-index `stream_size`
    normally equals `tag_0x12 × sector_size` and governs extent
    clamping. Omitted regions (free space, excluded files, and deleted
    blocks in incremental slices) read as zeros via the extent map.
  - **Stream 1:** partition tags.
  - **Streams 2+:** auxiliary filesystem bitmaps and metadata present in
    filesystem-aware backups (absent in sector-by-sector backups).
    Stream 4 of an ext2, ext3 or ext4 partition is a copy of its inode
    bitmaps. It can be absent. No other stream numbered 2 or higher is
    needed for reading or reconstructing partition images.

Key tags in stream 1 (in addition to the filesystem and partition tags
in [TIB_FORMAT.md](TIB_FORMAT.md#disk-and-partition-parameters)):

| Tag | Applies to | Meaning |
|-----|------------|---------|
| 0x02 | disk, part | Sector size in bytes (typically 512) |
| 0x07 | disk | Total stored sector count in stream 0 |
| 0x11 | part | Partition's first sector on disk |
| 0x12 | disk, part | Disk or partition length in sectors |
| 0x14 | part | Cluster count |
| 0x15 | part | Free cluster count |
| 0x22 | part | Volume label (UTF-16LE for NTFS, OEM for FAT, 8-bit otherwise) |
| 0x58 | disk | ASCII disk model string |
| 0x5a | part | Empty tag marking a sector-by-sector partition backup |
| 0x6a | part | 16-byte GPT partition unique GUID |
| 0x6b | part | Drive letter |
| 0x81 | disk, part | One-byte length followed by device identifier (e.g. `sda`) |
| 0x98 | disk | Empty tag marking a partial/partition-only backup |
| 0xb6 | part | 16-byte GPT partition type GUID |
| 0xcb | part | UTF-16LE volume label (takes precedence over `0x22`; pad odd length with one trailing zero byte) |
| 0x8005 | disk | 4-byte little-endian MBR disk signature |
| 0x8006 | disk | 16-byte GPT disk GUID |
| Filesystem tag | part | One empty tag naming the filesystem (e.g. `0x0d` NTFS, `0x0f` FAT32; see [TIB_FORMAT.md](TIB_FORMAT.md#filesystem-tags)) |

### Disk image reconstruction

To reconstruct disk `diskN` at slice *S*:

1. Set the logical disk size to `tag_0x12 × sector_size` from `diskN`
   stream 1.
2. Map `diskN` stream 0 at disk byte offset 0.
3. For each `diskN/partM` item present in slice *S*, map its stream 0 at
   disk byte offset `tag_0x11 × sector_size` (clamped to
   `disk_size - part_offset`; bytes beyond `stream_size` read as zeros).
4. Read uncovered regions as zeros.
5. **Secondary GPT:** filesystem-aware GPT backups omit the secondary
   GPT at the end of the disk, leaving those sectors zeroed. If the
   primary GPT header and entry array are valid and the entire secondary
   GPT area is zero, reconstruct the secondary GPT from the primary copy
   (same rule as [TIB_FORMAT.md](TIB_FORMAT.md#locating-the-map)).
6. **Secondary FATs:** images of FAT volumes can omit the second FAT.
   Fill it from the first FAT (same rule as
   [TIB_FORMAT.md](TIB_FORMAT.md#locating-the-map)). This also applies
   when reconstructing a single partition.
7. **ext inode bitmaps:** images of ext2, ext3 and ext4 volumes can omit
   the inode bitmap blocks. Fill them from stream 4 of `diskN/partM`
   (same layout and rule as
   [TIB_FORMAT.md](TIB_FORMAT.md#locating-the-map)). This also applies
   when reconstructing a single partition.

`diskN` stream 0 can hold sector 0 alone. On a GPT disk the image then
has a protective MBR but no GPT, and the partitions must be located from
their stream 1 tags.

Single-partition backups still include `disk1` (with tag `0x98` and
stream 0 holding the partition table) alongside only the backed-up
`disk1/partM` item(s).

## File-level backups

File-level backups store `"file"` as entry 0 of header item 9.

### Item paths, types, and hard links

Item paths are `/`-separated UTF-8 paths rooted at a volume, device, or
drive identifier (for example, `sda1/tree/hello.txt` on Linux,
`S:/tree/hello.txt` on Windows, `root/Users/test/tibxsrc/hello.txt` on
macOS). Filenames preserve the source filesystem's UTF-8 normalization
(for example, NFD on HFS+).

Within filename components, `\` is percent-encoded as `%5C` and `%` as
`%25` regardless of what follows (`back\slash.txt` → `back%5Cslash.txt`,
`percent%5C.txt` → `percent%255C.txt`, `percent%raw.txt` →
`percent%25raw.txt`). Other punctuation (`:<>|?*`), spaces, and UTF-8
characters are stored unchanged. Decode `%XX` hex escapes in a single
pass, leaving `%` literal if not followed by two hex digits.

Key byte `0x06` holds the entry kind (`S_IFMT >> 12` for POSIX entries):

| Value | Entry kind |
|-------|------------|
| 0x00 | Deleted entry (`key[4] != 0`) |
| 0x01 | FIFO (named pipe) |
| 0x02 | Character device |
| 0x04 | Directory |
| 0x06 | Block device |
| 0x08 | Regular file |
| 0x0a | POSIX symbolic link |
| 0x10 | Volume root or un-backed-up ancestor path container (no user metadata) |
| 0x11 | Windows reparse point (file symlink, directory symlink, or junction) |

Tolerate unrecognized `key[6]` values (for example, `0x0c` for a POSIX
Unix-domain socket, `S_IFSOCK >> 12`).

Deleting a directory in an incremental slice emits explicit deleted
entries (`key[4] = 1`, `key[6] = 0`) for the directory and for each
descendant path.

Hard-linked regular files have bit 1 set in `key[5]` (observed value
`0x03`), share the same inode or NTFS file ID (`+0x10` in their user
metadata), and reference the same stream-0 `stream_item_id`. An entry
with bit 1 set may have only one surviving link if sibling links were
deleted in later slices.

### Item metadata

Live entries other than container entries (`key[6] == 0x10`) carry a
big-endian user-metadata payload (`u32` length *U* followed by *U*
bytes) immediately after their stream descriptors. All three platforms
share a 26-byte prefix:

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 8 | Modification time (`mtime` / `LastWriteTime`), Unix nanoseconds (`u64`) |
| 0x08 | 8 | Change time (`ctime` / NTFS `ChangeTime`), Unix nanoseconds (`u64`) |
| 0x10 | 8 | Inode number or 64-bit NTFS file ID (`u64`) |
| 0x18 | 2 | Metadata format tag (`u16`; `0x0100` Windows, `0x0200` Linux/POSIX, `0x0300` macOS/Darwin) |

Ignore trailing bytes beyond the known layout for a tag, and tolerate
absent user metadata or unrecognized format tags.

#### Windows (`0x0100`, 30 bytes)

Parse when the payload is at least 30 bytes and offset `0x18` is
`0x0100`:

| Offset | Size | Field |
|--------|------|-------|
| 0x1a | 4 | Win32 file attributes (`dwFileAttributes`, `u32`) |

Windows creation and last-access timestamps are not stored.

#### Linux (`0x0200`) and macOS (`0x0300`) (50 bytes)

Parse when the payload is at least 50 bytes and offset `0x18` is
`0x0200` (Linux) or `0x0300` (macOS):

| Offset | Size | Field |
|--------|------|-------|
| 0x1a | 4 | Full POSIX mode (`st_mode`, `u32`, including file type and setuid/setgid/sticky bits) |
| 0x1e | 4 | User ID (`uid`, `u32`) |
| 0x22 | 4 | Group ID (`gid`, `u32`) |
| 0x26 | 4 | File flags (`u32`): Linux `FS_IOC_GETFLAGS` (`0x0200`) or macOS BSD `st_flags` (`0x0300`) |
| 0x2a | 8 | Device number (`st_rdev`, `u64`; nonzero on character and block devices) |

Decode `st_rdev` into `(major, minor)` according to the format tag:

- **Linux (`0x0200`):** `major = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & ~0xfff)`, `minor = (rdev & 0xff) | ((rdev >> 12) & ~0xff)`
- **macOS (`0x0300`):** `major = (rdev >> 24) & 0xff`, `minor = rdev & 0xffffff`

macOS access (`atime`) and birth (`birthtime`) timestamps are not
stored.

### File item streams

| Stream ID | Platforms | Content |
|-----------|-----------|---------|
| 0 | All | File data (`0x08`) or POSIX symlink target (`0x0a`) |
| 1 | macOS | Raw resource fork (`com.apple.ResourceFork`) |
| 2 | Linux, macOS | Extended attributes (big-endian records) |
| 3 | macOS | ACL (`kauth_filesec_t`, big-endian) |
| 4 | Windows | NTFS alternate data streams (`WIN32_STREAM_ID`, little-endian) |
| 5 | Windows | Security descriptor and reparse data (`WIN32_STREAM_ID`, little-endian) |

Ignore unrecognized stream IDs on file items.

#### Stream 0 (file content and POSIX symlinks)

- **Regular files (`0x08`):** raw file bytes of logical length
  `stream_size`. Initially sparse holes omit extents; holes punched into
  an existing file in an incremental slice emit explicit zero-hole
  extents (`segment_id == 0`); truncating a file shrinks `stream_size`
  while leaving earlier longer extents in the map (all handled by the
  [Extent map](#extent-map) resolution rules).
- **POSIX symbolic links (`0x0a`):** raw UTF-8 symlink target bytes
  without a NUL terminator.
- **Directories, FIFOs, device nodes, container entries (`0x10`), and
  observed Windows symlinks/junctions (`0x11`):** length `0` (NTFS
  reparse-point files can carry non-zero default data in general).
- **Metadata-only incrementals:** when a later slice updates only
  metadata, xattrs, or alternate data streams of an unchanged file, the
  new item-index entry reuses the prior slice's stream-0
  `stream_item_id` and `stream_size` without writing new stream-0
  extents.

#### Stream 1 (macOS resource fork)

Raw `com.apple.ResourceFork` bytes, stored separately from stream 2
extended attributes.

#### Stream 2 (Linux and macOS extended attributes)

Zero or more consecutive big-endian records spanning the stream
(omitted from the item-index entry when all xattrs are removed in an
incremental slice):

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 4 | Attribute name length *N* (`u32`) |
| 0x04 | 4 | Attribute value length *V* (`u32`) |
| 0x08 | *N* | Attribute name bytes (UTF-8, without a NUL terminator) |
| `0x08 + N` | *V* | Raw attribute value bytes |

#### Stream 3 (macOS ACL)

Big-endian Darwin `acl_copy_ext` (`kauth_filesec_t`) binary payload.
Parse when at least 44 bytes and offset `0x00` equals `0x012cc16d`
(`KAUTH_FILESEC_MAGIC`); tolerate absent or unrecognized payloads:

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 4 | Magic `0x012cc16d` (`KAUTH_FILESEC_MAGIC`, `u32`) |
| 0x04 | 16 | Owner GUID (all zeros when unset) |
| 0x14 | 16 | Group GUID (all zeros when unset) |
| 0x24 | 4 | Entry count `acl_entrycount` (`u32`; `0xffffffff` denotes no ACL entries) |
| 0x28 | 4 | ACL flags (`u32`) |
| 0x2c | `24 × acl_entrycount` | Access control entries (`kauth_ace`): 16-byte UUID, `u32` `ace_flags`, `u32` `ace_rights` |

#### Streams 4 and 5 (Windows `WIN32_STREAM_ID` streams)

Zero or more consecutive **little-endian** `WIN32_STREAM_ID` records
spanning the stream:

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 4 | `dwStreamId` (`u32`, little-endian) |
| 0x04 | 4 | `dwStreamAttributes` (`u32`, little-endian; bit 3 `0x08` = `STREAM_SPARSE_ATTRIBUTE`; other bits not needed for reading) |
| 0x08 | 8 | Payload length `Size` (`u64`, little-endian) |
| 0x10 | 4 | Stream name byte length `dwStreamNameSize` (`u32`, little-endian) |
| 0x14 | `dwStreamNameSize` | UTF-16LE stream name (present when `dwStreamNameSize > 0`) |
| `0x14 + dwStreamNameSize` | `Size` | Stream payload bytes |

Parse records uniformly by `dwStreamId` across streams 4 and 5,
skipping unrecognized `dwStreamId` values by advancing
`dwStreamNameSize + Size` bytes:

- **`dwStreamId == 3` (`BACKUP_SECURITY_DATA`, observed in stream 5):**
  self-relative binary Windows `SECURITY_DESCRIPTOR` (as returned by
  `BackupRead`, with `INHERITED_ACE` cleared on inherited ACEs).
- **`dwStreamId == 4` (`BACKUP_ALTERNATE_DATA`, observed in stream 4 on
  files and directories):** NTFS alternate data stream. The UTF-16LE
  name typically has the form `:stream_name:$DATA`; strip a leading `:`
  and trailing `:$DATA` (case-insensitively) when present. When
  `dwStreamAttributes & 0x08` (`STREAM_SPARSE_ATTRIBUTE`) is set,
  `Size` is `0` and the stream's data arrives in the immediately
  following `BACKUP_SPARSE_BLOCK` (`dwStreamId == 9`) records. When an
  incremental slice adds, modifies, or removes an alternate data
  stream, stream 4 is rewritten with the updated set of records, or
  omitted when none remain.
- **`dwStreamId == 8` (`BACKUP_REPARSE_DATA`, observed in stream 5):**
  raw NTFS `REPARSE_DATA_BUFFER` (for example, `IO_REPARSE_TAG_SYMLINK`
  `0xa000000c` or `IO_REPARSE_TAG_MOUNT_POINT` `0xa0000003`).
- **`dwStreamId == 9` (`BACKUP_SPARSE_BLOCK`):** sparse data block
  belonging to the immediately preceding sparse stream record. The
  payload (`Size >= 8`) begins with a little-endian `u64` byte offset
  within that stream followed by `Size - 8` data bytes. A trailing
  record with `Size == 8` (zero data bytes) sets the stream's logical
  length to `offset` when the stream ends in a hole; uncovered ranges
  within `[0, max(offset + data_len))` read as zeros.

## Not covered

- Auxiliary LSM trees and header items not needed for reading (header
  items 3, 4, 6, 8, and 10–17).
- Non-`disk`/non-`file` backup schemes (such as `mobile`), which share
  the container, LSM, and segment layers above but use their own item
  and stream conventions.
