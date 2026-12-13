package tib

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/adler32"
	"hash/crc32"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

var sourceFilesSHA256 = map[string]string{
	"C/BIG/LINES.TXT":                   "85e76e013820a402d2d960ccf518f3c32dbea2af1e3b62481102bb3f4acdf1d0",
	"C/BIG/TEXT.TXT":                    "78dd7b307e2d71394c133684b6262a28c86589833440b6c322a9a37eb3f496bc",
	"C/DEEP/A/B/C/BOTTOM.TXT":           "682598b17a41d8605da9941839f8e843eab34d5744b495071ca4f9c4e07d16d9",
	"C/EMPTY.TXT":                       "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	"C/HELLO.TXT":                       "eb2ab96cd08ffcf1f9e01453312deffcf9f2db4691374658761e288afad5451a",
	"C/SIZES/R4095.TXT":                 "98d5ce208d71130d6a08be390243f52ee1fd99847ebf138c2584a93c4fd0a081",
	"C/SIZES/R4097.TXT":                 "fba52890371e74a2b182eca236d6690c52ee4abae7a70df5aef742d9b29de085",
	"C/names/Long Name With Spaces.txt": "c8ae3af38fc0d2d62ffcad8e1aaacadd822ee82f0ed021850f3266fa2a0f0676",
	"C/names/עברית.txt":                 "e32b0a4b614fb2abaac4fd73ac41864465fc31085d5e4e48947f7b201e217715",
	"D/BIG/LINES.TXT":                   "14f59133895ae88b4383f60c85d99bafb0c19cccf36957ebd262005d463f6765",
	"D/BIG/TEXT.TXT":                    "725bdc5a61c2348ce59522a66ca21628cc70f7d2902fa982bbb172f0b2813b06",
	"D/DEEP/A/B/C/BOTTOM.TXT":           "682598b17a41d8605da9941839f8e843eab34d5744b495071ca4f9c4e07d16d9",
	"D/EMPTY.TXT":                       "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	"D/HELLO.TXT":                       "eb2ab96cd08ffcf1f9e01453312deffcf9f2db4691374658761e288afad5451a",
	"D/SIZES/R4095.TXT":                 "1b687950387d383d947eed5d57e7b6f7746160fec1d2b22fc734327e89dc3009",
	"D/SIZES/R4097.TXT":                 "518d0b52b06a21bc629a64c648e16b087deadd383c137167ba12ec47d937ad77",
}

func hashTree(t *testing.T, root string) map[string]string {
	t.Helper()
	got := make(map[string]string)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		got[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestRealFileLevelFixtures(t *testing.T) {
	fix := fixturesDir(t)

	changedSHA256 := maps.Clone(sourceFilesSHA256)
	delete(changedSHA256, "C/HELLO.TXT")
	changedSHA256["C/ADDED.TXT"] = "687f6f460eb0addba4ec5a11457626d70128b1088b252d9ffc35957da900a1e2"
	changedSHA256["C/BIG/LINES.TXT"] = "f56e0a07d70da2b46c195d1d665f8c555ae74c24ed9271ed2ef2cb77dee5db54"
	changedSHA256["D/ADDED.TXT"] = "687f6f460eb0addba4ec5a11457626d70128b1088b252d9ffc35957da900a1e2"

	cases := []struct {
		name     string
		file     string
		pw       string
		slice    int
		wantEnc  string
		wantHash map[string]string // exact check (nil = just verify non-empty)
		slow     bool
	}{
		{"files-base-s1", "files.tib", "", 1, "", sourceFilesSHA256, false},
		{"files-base-latest", "files.tib", "", 0, "", changedSHA256, false},
		{"files-max-comp", "files-maximum-compression.tib", "", 0, "", sourceFilesSHA256, false},
		{"files-split-4kb", "files-split-4kb-volume1.tib", "", 0, "", sourceFilesSHA256, false},
		{"files-pw-only", "files-password-tibpass.tib", "", 0, "", sourceFilesSHA256, false},
		{"files-aes128", "files-aes128-password-tibpass.tib", "tibpass", 0, "aes128", sourceFilesSHA256, false},
		{"files-aes192", "files-aes192-password-tibpass.tib", "tibpass", 0, "aes192", sourceFilesSHA256, false},
		{"files-aes256", "files-aes256-password-tibpass.tib", "tibpass", 0, "aes256", sourceFilesSHA256, false},
		{"files-inc-s1", "files-incremental.tib", "", 1, "", sourceFilesSHA256, false},
		{"files-inc-s2", "files-incremental.tib", "", 2, "", changedSHA256, false},
		{"files-diff-s2", "files-differential.tib", "", 2, "", changedSHA256, false},
		{"files-v5", "files-v5.tib", "", 1, "", nil, false},
		{"files-v5-inc-s2", "files-v5-incremental.tib", "", 2, "", nil, false},
		{"files-v5-aes256", "files-v5-aes256-password-tibpass.tib", "tibpass", 0, "aes256", nil, false},
		{"files-v5-aes256-pbkdf2-inc", "files-v5-aes256-pbkdf2-password-tibpass-incremental.tib", "tibpass", 2, "aes256", nil, false},
		{"files-v5-aes256-scrypt", "files-v5-aes256-scrypt-password-tibpass.tib", "tibpass", 0, "aes256", nil, false},
		{"files-v5-gost-pbkdf2", "files-v5-gost-pbkdf2-password-tibpass.tib", "tibpass", 0, "gost", nil, true},
		{"files-4468-s1", "files-4468.tib", "", 1, "", sourceFilesSHA256, false},
		{"files-4468-v2", "files-4468-v2.tib", "", 0, "", sourceFilesSHA256, false},
		{"files-4468-v3", "files-4468-v3.tib", "", 0, "", sourceFilesSHA256, false},
		{"files-4468-ntfs", "files-4468-ntfs.tib", "", 0, "", nil, false},
		{"files-4468-v3-ntfs", "files-4468-v3-ntfs.tib", "", 0, "", nil, false},
		{"files-4468-split", "files-4468-split-4kb-volume1.tib", "", 0, "", sourceFilesSHA256, false},
		{"files-4468-inc-s2", "files-4468-incremental.tib", "", 2, "", changedSHA256, false},
		{"files-4468-diff-s2", "files-4468-differential.tib", "", 2, "", changedSHA256, false},
		{"files-4468-v3-aes128", "files-4468-v3-aes128-password-tibpass.tib", "tibpass", 0, "aes128", sourceFilesSHA256, false},
		{"files-4468-v3-aes192", "files-4468-v3-aes192-password-tibpass.tib", "tibpass", 0, "aes192", sourceFilesSHA256, false},
		{"files-4468-v3-aes256", "files-4468-v3-aes256-password-tibpass.tib", "tibpass", 0, "aes256", sourceFilesSHA256, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.slow && testing.Short() {
				t.Skip("skipping 2^18 PBKDF2-GOST94 fixture in -short mode")
			}
			arch, err := Open(filepath.Join(fix, tc.file))
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer arch.Close()

			fa, ok := arch.(FileArchive)
			if !ok {
				t.Fatalf("expected FileArchive, got %T", arch)
			}

			var pwFn PasswordFunc
			if tc.pw != "" {
				pwFn = fixedPassword(tc.pw)
			}

			// Info without password must succeed and report encryption method.
			infoNoPw, err := arch.Info(InfoOptions{})
			if err != nil {
				t.Fatalf("Info(no pw): %v", err)
			}
			if len(infoNoPw.Slices) == 0 {
				t.Fatalf("Info returned 0 slices")
			}
			if tc.wantEnc != "" && infoNoPw.Slices[0].Encryption != tc.wantEnc {
				t.Fatalf("Info encryption = %q, want %q", infoNoPw.Slices[0].Encryption, tc.wantEnc)
			}

			// Verify
			rep, err := arch.Verify(context.Background(), VerifyOptions{Slice: tc.slice, Password: pwFn})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if !rep.HasFiles || rep.Files == 0 {
				t.Fatalf("Verify found 0 files: %+v", rep)
			}

			// List
			var listed int
			for _, err := range fa.List(ListOptions{Slice: tc.slice, Password: pwFn}) {
				if err != nil {
					t.Fatalf("List: %v", err)
				}
				listed++
			}
			if listed == 0 {
				t.Fatalf("List returned 0 items")
			}

			// Extract
			dest := t.TempDir()
			sum, err := fa.Extract(context.Background(), ExtractOptions{Dest: dest, Slice: tc.slice, Password: pwFn})
			if err != nil {
				t.Fatalf("Extract: %v", err)
			}
			if sum.Extracted == 0 {
				t.Fatalf("Extract extracted 0 files")
			}
			gotHashes := hashTree(t, dest)
			if tc.wantHash != nil && !maps.Equal(gotHashes, tc.wantHash) {
				t.Fatalf("extracted hashes mismatch:\ngot  %v\nwant %v", gotHashes, tc.wantHash)
			}
		})
	}
}

func encodeUTF16LEBytes(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[2*i:], c)
	}
	return out
}

func zlibCompress(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func rawDeflate(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	fw, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestSyntheticMacArchive(t *testing.T) {
	dir := t.TempDir()
	tibPath := filepath.Join(dir, "mac.tib")
	metaPath := tibPath + ".metadata"

	const blockSize = 4096
	fileData := []byte("hello from mac archive!")
	mtime := uint64(time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC).UnixMilli())

	// Build a Mac data record containing one blob box (0x04C0).
	blobBody := append([]byte{0, 0, 0}, fileData...)
	var chunkPayload bytes.Buffer
	chunkPayload.Write([]byte{0, 0, 0, 0}) // placeholder chunk size
	// Box: u8(0), u24(size = 2 + len(blobBody)), u16(0x04C0), blobBody
	boxSize := uint32(2 + len(blobBody))
	boxPos := chunkPayload.Len()
	chunkPayload.WriteByte(0)
	chunkPayload.Write([]byte{byte(boxSize), byte(boxSize >> 8), byte(boxSize >> 16)})
	binary.Write(&chunkPayload, binary.LittleEndian, macBoxBlob)
	chunkPayload.Write(blobBody)
	chunkBytes := chunkPayload.Bytes()
	binary.LittleEndian.PutUint32(chunkBytes[0:4], uint32(len(chunkBytes)-4))

	wrapMacRecord := func(flags byte, payload []byte) []byte {
		z := zlibCompress(t, payload)
		size := uint32(len(z) + 4)
		var rec []byte
		rec = append(rec, flags, byte(size), byte(size>>8), byte(size>>16))
		rec = append(rec, z...)
		rec = append(rec, 0x78, byte(size), byte(size>>8), byte(size>>16))
		return rec
	}

	dataRec := wrapMacRecord(macFlagBoxes, chunkBytes)

	// Build Mac volume header (36 bytes, variant 1).
	hdr := make([]byte, 36)
	binary.LittleEndian.PutUint32(hdr[0:4], magicA2B9)
	binary.LittleEndian.PutUint16(hdr[4:6], 36)
	binary.LittleEndian.PutUint16(hdr[6:8], variantMac)
	binary.LittleEndian.PutUint32(hdr[0x14:0x18], 1)
	binary.LittleEndian.PutUint32(hdr[0x1C:0x20], blockSize)
	binary.LittleEndian.PutUint32(hdr[0x18:0x1C], adler32.Checksum(hdr))

	tibBuf := make([]byte, macDataStartBlocks*blockSize)
	copy(tibBuf, hdr)
	tibBuf = append(tibBuf, dataRec...)
	if err := os.WriteFile(tibPath, tibBuf, 0o600); err != nil {
		t.Fatal(err)
	}

	// Build Mac entries: root (descendants=2) -> dir "docs" (descendants=1) -> file "note.txt".
	buildEntry := func(name string, typ byte, size uint64, desc uint32, handles []byte) []byte {
		nameBytes := encodeUTF16LEBytes(name)
		var body []byte
		body = binary.LittleEndian.AppendUint32(body, 0) // skip 0
		extentPos := len(body)
		body = binary.LittleEndian.AppendUint32(body, 0) // extent placeholder
		body = append(body, make([]byte, 8)...)          // 8B non-extended header
		// Common fields
		body = binary.LittleEndian.AppendUint16(body, uint16(44+len(nameBytes))) // bytes to end of name
		body = binary.LittleEndian.AppendUint16(body, uint16(len(nameBytes)/2))
		body = append(body, 0, 0, typ, 0, 0, 0)
		body = binary.LittleEndian.AppendUint64(body, size)
		body = append(body, make([]byte, 8)...)
		body = binary.LittleEndian.AppendUint64(body, mtime)
		body = binary.LittleEndian.AppendUint64(body, mtime)
		body = append(body, make([]byte, 4)...)
		body = append(body, nameBytes...)
		switch typ {
		case macRoot:
			tail := make([]byte, 41+4+4)
			binary.LittleEndian.PutUint32(tail[45:49], desc)
			body = append(body, tail...)
		case macDirectory:
			tail := make([]byte, 85)
			binary.LittleEndian.PutUint32(tail[45:49], desc)
			body = append(body, tail...)
			body = binary.LittleEndian.AppendUint32(body, 0) // handles_size
			body = append(body, make([]byte, 4)...)
		case macRegular:
			body = append(body, make([]byte, 35)...)
			body = binary.LittleEndian.AppendUint32(body, uint32(len(handles)))
			body = append(body, handles...)
			body = append(body, make([]byte, 4)...)
		}
		binary.LittleEndian.PutUint32(body[extentPos:], uint32(len(body)-extentPos))
		return body
	}

	var handleList []byte
	handleList = binary.LittleEndian.AppendUint32(handleList, macDataHandle)
	handleList = binary.LittleEndian.AppendUint32(handleList, 20)
	handleList = binary.LittleEndian.AppendUint64(handleList, 0) // record_start = 0
	handleList = binary.LittleEndian.AppendUint32(handleList, uint32(boxPos+macHandleBoxBias))
	handleList = binary.LittleEndian.AppendUint32(handleList, uint32(len(fileData)))
	handleList = binary.LittleEndian.AppendUint32(handleList, uint32(len(dataRec)))
	handleList = append(handleList, make([]byte, 4)...)

	xmlBytes := append([]byte{0xFF, 0xFE}, encodeUTF16LEBytes(`<?xml version="1.0"?><cfg/>`)...)
	var metaBox []byte
	metaBox = append(metaBox, 0, 0, 0) // u24 inner size placeholder
	metaBox = append(metaBox, make([]byte, 53)...)
	metaBox = append(metaBox, make([]byte, 16)...) // slice ID
	metaBox = binary.LittleEndian.AppendUint64(metaBox, mtime)
	// Pad so XML starts >= 103 bytes into box.
	for len(metaBox) < 105 {
		metaBox = append(metaBox, 0)
	}
	metaBox = binary.LittleEndian.AppendUint16(metaBox, uint16(len(xmlBytes)))
	metaBox = append(metaBox, xmlBytes...)
	metaBox = append(metaBox, make([]byte, 8)...) // 0 byte -> skip 8
	metaBox = append(metaBox, buildEntry("", macRoot, 0, 2, nil)...)
	metaBox = append(metaBox, buildEntry("docs", macDirectory, 0, 1, nil)...)
	metaBox = append(metaBox, buildEntry("note.txt", macRegular, uint64(len(fileData)), 0, handleList)...)
	metaBox = append(metaBox, 0, 0, 0) // 3 trailing bytes
	innerLen := uint32(len(metaBox) - 3)
	metaBox[0], metaBox[1], metaBox[2] = byte(innerLen), byte(innerLen>>8), byte(innerLen>>16)

	var metaChunk bytes.Buffer
	metaChunk.Write([]byte{0, 0, 0, 0})
	mBoxSize := uint32(2 + len(metaBox))
	metaChunk.WriteByte(0)
	metaChunk.Write([]byte{byte(mBoxSize), byte(mBoxSize >> 8), byte(mBoxSize >> 16)})
	binary.Write(&metaChunk, binary.LittleEndian, macBoxMetadata)
	metaChunk.Write(metaBox)
	mc := metaChunk.Bytes()
	binary.LittleEndian.PutUint32(mc[0:4], uint32(len(mc)-4))

	metaFileBuf := append(append([]byte{0x77, 0x14}, make([]byte, 14)...), wrapMacRecord(macFlagBoxes, mc)...)
	if err := os.WriteFile(metaPath, metaFileBuf, 0o600); err != nil {
		t.Fatal(err)
	}

	arch, err := Open(tibPath)
	if err != nil {
		t.Fatalf("Open Mac: %v", err)
	}
	defer arch.Close()

	info, err := arch.Info(InfoOptions{Verbose: true})
	if err != nil {
		t.Fatalf("Mac Info: %v", err)
	}
	if info.Format != "Mac" || !info.HeaderChecksumOK || len(info.Slices) != 1 {
		t.Fatalf("unexpected Mac info: %+v", info)
	}

	vrep, err := arch.Verify(context.Background(), VerifyOptions{})
	if err != nil {
		t.Fatalf("Mac Verify: %v", err)
	}
	if vrep.Files != 1 || vrep.Dirs != 1 || vrep.Chunks != 1 {
		t.Fatalf("unexpected Mac verify: %+v", vrep)
	}

	fa := arch.(FileArchive)
	var paths []string
	for item, err := range fa.List(ListOptions{}) {
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, item.Kind+":"+item.Path)
	}
	if strings.Join(paths, ",") != "dir:docs,file:docs/note.txt" {
		t.Fatalf("Mac List = %v", paths)
	}

	dest := t.TempDir()
	sum, err := fa.Extract(context.Background(), ExtractOptions{Dest: dest})
	if err != nil {
		t.Fatalf("Mac Extract: %v", err)
	}
	if sum.Extracted != 1 {
		t.Fatalf("Mac extracted = %d", sum.Extracted)
	}
	got, err := os.ReadFile(filepath.Join(dest, "docs", "note.txt"))
	if err != nil || !bytes.Equal(got, fileData) {
		t.Fatalf("Mac extracted content = %q, err = %v", got, err)
	}
}

func TestSyntheticSequentialArchive(t *testing.T) {
	dir := t.TempDir()
	vol1 := filepath.Join(dir, "backup1.tib")
	vol2 := filepath.Join(dir, "backup2.tib")

	packField := func(tag byte, payload []byte) []byte {
		comp := rawDeflate(t, payload)
		out := append([]byte{tag}, comp...)
		return binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(payload))
	}
	packPath := func(name string, kind byte, depth uint32) []byte {
		u := encodeUTF16LEBytes(name)
		var b []byte
		b = binary.LittleEndian.AppendUint32(b, uint32(len(u)/2))
		b = append(b, u...)
		b = append(b, kind)
		b = binary.LittleEndian.AppendUint32(b, depth)
		return packField(seqTagPath, b)
	}
	packPayload := func(content []byte) []byte {
		// WIN32_STREAM_ID type=1 (content), attrs=0, size=len, nameSize=0, data
		var b []byte
		b = binary.LittleEndian.AppendUint32(b, seqContentStream)
		b = binary.LittleEndian.AppendUint32(b, 0)
		b = binary.LittleEndian.AppendUint64(b, uint64(len(content)))
		b = binary.LittleEndian.AppendUint32(b, 0)
		b = append(b, content...)
		return packField(seqTagPayload, b)
	}

	var stream []byte
	offRoot := uint64(len(stream))
	stream = append(stream, packPath(`C:\`, seqKindDir, 0)...)
	offFile := uint64(len(stream))
	stream = append(stream, packPath("hello.txt", seqKindFile, 1)...)
	stream = append(stream, packPayload([]byte("sequential-stream-content"))...)

	// Build a minimal catalog referencing offFile and offRoot in post-order.
	var cat []byte
	cat = binary.LittleEndian.AppendUint32(cat, 1)
	cat = binary.LittleEndian.AppendUint32(cat, 2)
	cat = binary.LittleEndian.AppendUint32(cat, 1)
	cat = binary.LittleEndian.AppendUint32(cat, 1)
	cat = append(cat, make([]byte, 16)...)
	appendCatRec := func(name string, recOff uint64) {
		u := encodeUTF16LEBytes(name)
		for range 2 {
			cat = binary.LittleEndian.AppendUint32(cat, uint32(len(u)/2))
			cat = append(cat, u...)
		}
		meta := make([]byte, seqCatalogMinMeta)
		binary.LittleEndian.PutUint64(meta[0:8], uint64(time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC).UnixMilli()))
		binary.LittleEndian.PutUint64(meta[12:20], recOff)
		cat = append(cat, meta...)
	}
	appendCatRec("hello.txt", offFile)
	appendCatRec(`C:\`, offRoot)

	stream = append(stream, packField(seqTagCatalog, cat)...)
	stream = append(stream, packField(seqTagEnd, nil)...)

	// Split stream across two numbered volumes with 12-byte 0x44686EB4 headers.
	splitAt := len(stream) / 2
	makeLegHdr := func(seq uint32) []byte {
		h := make([]byte, header4468Size)
		binary.LittleEndian.PutUint32(h[0:4], magic4468)
		binary.LittleEndian.PutUint32(h[4:8], 0x12345678)
		binary.LittleEndian.PutUint32(h[8:12], seq)
		return h
	}
	if err := os.WriteFile(vol1, append(makeLegHdr(1), stream[:splitAt]...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vol2, append(makeLegHdr(2), stream[splitAt:]...), 0o600); err != nil {
		t.Fatal(err)
	}

	arch, err := Open(vol1)
	if err != nil {
		t.Fatalf("Open sequential: %v", err)
	}
	defer arch.Close()

	info, err := arch.Info(InfoOptions{})
	if err != nil {
		t.Fatalf("sequential Info: %v", err)
	}
	if info.Format != "sequential file-level" || len(info.Volumes) != 2 || len(info.Slices) != 1 {
		t.Fatalf("unexpected sequential info: %+v", info)
	}

	vrep, err := arch.Verify(context.Background(), VerifyOptions{})
	if err != nil {
		t.Fatalf("sequential Verify: %v", err)
	}
	if vrep.Files != 1 || vrep.Dirs != 1 || vrep.EndVolume != 2 {
		t.Fatalf("unexpected sequential verify: %+v", vrep)
	}

	fa := arch.(FileArchive)
	dest := t.TempDir()
	sum, err := fa.Extract(context.Background(), ExtractOptions{Dest: dest})
	if err != nil {
		t.Fatalf("sequential Extract: %v", err)
	}
	if sum.Extracted != 1 {
		t.Fatalf("sequential extracted = %d", sum.Extracted)
	}
	got, err := os.ReadFile(filepath.Join(dest, "C", "hello.txt"))
	if err != nil || string(got) != "sequential-stream-content" {
		t.Fatalf("sequential content = %q, err = %v", got, err)
	}
}
