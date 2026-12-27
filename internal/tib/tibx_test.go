package tib

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type tibxManifest struct {
	Slice   int                 `json:"slice"`
	Root    string              `json:"root"`
	Entries []tibxManifestEntry `json:"entries"`
}

type tibxManifestADS struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Hex    string `json:"hex"`
}

type tibxManifestEntry struct {
	Path                  string                     `json:"path"`
	Type                  string                     `json:"type"`
	Mode                  string                     `json:"mode"`
	UID                   *uint32                    `json:"uid"`
	GID                   *uint32                    `json:"gid"`
	Inode                 uint64                     `json:"inode"`
	FileIndex             uint64                     `json:"file_index"`
	BSDFlags              *uint32                    `json:"bsd_flags"`
	Attributes            *uint32                    `json:"attributes"`
	MtimeNs               uint64                     `json:"mtime_ns"`
	WriteTimeFT           uint64                     `json:"write_time_ft"`
	Size                  int64                      `json:"size"`
	SHA256                string                     `json:"sha256"`
	Target                string                     `json:"target"`
	Rdev                  []uint32                   `json:"rdev"`
	StRdev                *uint64                    `json:"st_rdev"`
	XattrsHex             map[string]string          `json:"xattrs_hex"`
	ACLText               string                     `json:"acl_text"`
	ADS                   map[string]tibxManifestADS `json:"ads"`
	ReparseHex            string                     `json:"reparse_hex"`
	SecurityDescriptorHex string                     `json:"security_descriptor_hex"`
}

func loadTibxManifest(t *testing.T, name string) tibxManifest {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fixturesDir(t), name))
	if err != nil {
		t.Fatal(err)
	}
	var m tibxManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return m
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func filetimeToUnixNs(ft uint64) uint64 {
	const epochDiff = 116444736000000000 // 100ns ticks between 1601 and 1970
	return (ft - epochDiff) * 100
}

const (
	testMetaTagLinux  uint16 = 0x0200
	testMetaTagMacOS  uint16 = 0x0300
	kauthFilesecMagic uint32 = 0x012cc16d
)

type testTibxUserMeta struct {
	present   bool
	mtimeNs   uint64
	ctimeNs   uint64
	inode     uint64
	tag       uint16
	winAttrs  uint32
	hasWin    bool
	mode      uint32
	uid       uint32
	gid       uint32
	fileFlags uint32
	rdev      uint64
	major     uint32
	minor     uint32
	hasPOSIX  bool
}

func decodeTestUserMeta(raw []byte) testTibxUserMeta {
	var pfx struct {
		MtimeNs uint64
		CtimeNs uint64
		Inode   uint64
		Tag     uint16
	}
	if _, err := binary.Decode(raw, binary.BigEndian, &pfx); err != nil {
		return testTibxUserMeta{}
	}
	m := testTibxUserMeta{
		present: true,
		mtimeNs: pfx.MtimeNs,
		ctimeNs: pfx.CtimeNs,
		inode:   pfx.Inode,
		tag:     pfx.Tag,
	}
	switch m.tag {
	case tibxMetaTagWindows:
		if len(raw) >= 30 {
			m.winAttrs = binary.BigEndian.Uint32(raw[0x1a:0x1e])
			m.hasWin = true
		}
	case testMetaTagLinux, testMetaTagMacOS:
		var pm struct {
			Mode      uint32
			UID       uint32
			GID       uint32
			FileFlags uint32
			Rdev      uint64
		}
		if _, err := binary.Decode(raw[0x1a:], binary.BigEndian, &pm); err == nil {
			m.mode = pm.Mode
			m.uid = pm.UID
			m.gid = pm.GID
			m.fileFlags = pm.FileFlags
			m.rdev = pm.Rdev
			if m.tag == testMetaTagLinux {
				m.major = uint32(((m.rdev >> 8) & 0xfff) | ((m.rdev >> 32) &^ 0xfff))
				m.minor = uint32((m.rdev & 0xff) | ((m.rdev >> 12) &^ 0xff))
			} else {
				m.major = uint32((m.rdev >> 24) & 0xff)
				m.minor = uint32(m.rdev & 0xffffff)
			}
			m.hasPOSIX = true
		}
	}
	return m
}

type testMacACL struct {
	entries []struct {
		UUID   [16]byte
		Flags  uint32
		Rights uint32
	}
}

func parseTestMacACL(raw []byte) (*testMacACL, bool) {
	var hdr struct {
		Magic      uint32
		OwnerGUID  [16]byte
		GroupGUID  [16]byte
		EntryCount uint32
		Flags      uint32
	}
	if _, err := binary.Decode(raw, binary.BigEndian, &hdr); err != nil || hdr.Magic != kauthFilesecMagic {
		return nil, false
	}
	acl := &testMacACL{}
	if hdr.EntryCount == 0xffffffff {
		return acl, true
	}
	need := uint64(0x2c) + uint64(hdr.EntryCount)*24
	if need > uint64(len(raw)) {
		return nil, false
	}
	acl.entries = make([]struct {
		UUID   [16]byte
		Flags  uint32
		Rights uint32
	}, hdr.EntryCount)
	if _, err := binary.Decode(raw[0x2c:need], binary.BigEndian, acl.entries); err != nil {
		return nil, false
	}
	return acl, true
}

type decodedWinStreams struct {
	ads        map[string][]byte
	security   []byte
	reparse    []byte
	hasSec     bool
	hasReparse bool
}

// parseWin32StreamRecords parses a little-endian WIN32_STREAM_ID sequence
// (streams 4 and 5) including sparse alternate data streams.
func parseWin32StreamRecords(raw []byte) (decodedWinStreams, error) {
	out := decodedWinStreams{ads: make(map[string][]byte)}
	pos := 0
	var sparseName string
	var sparseBuf []byte
	inSparse := false

	finishSparse := func() {
		if inSparse {
			out.ads[sparseName] = sparseBuf
			inSparse = false
			sparseName = ""
			sparseBuf = nil
		}
	}

	stripADSName := func(name string) string {
		name = strings.TrimPrefix(name, ":")
		if len(name) >= len(":$DATA") && strings.EqualFold(name[len(name)-len(":$DATA"):], ":$DATA") {
			name = name[:len(name)-len(":$DATA")]
		}
		return name
	}

	for pos < len(raw) {
		if len(raw)-pos < win32StreamHeaderSize {
			return out, io.ErrUnexpectedEOF
		}
		hdr := decodeWin32StreamHeader((*[win32StreamHeaderSize]byte)(raw[pos:]))
		pos += win32StreamHeaderSize
		if uint64(hdr.nameSize) > uint64(len(raw)-pos) {
			return out, io.ErrUnexpectedEOF
		}
		nameBytes := raw[pos : pos+int(hdr.nameSize)]
		pos += int(hdr.nameSize)
		if hdr.size > uint64(len(raw)-pos) {
			return out, io.ErrUnexpectedEOF
		}
		payload := raw[pos : pos+int(hdr.size)]
		pos += int(hdr.size)

		if inSparse && hdr.id != ntfsSparseBlock {
			finishSparse()
		}

		switch hdr.id {
		case 3: // BACKUP_SECURITY_DATA
			out.security = payload
			out.hasSec = true
		case ntfsAlternateData:
			name := stripADSName(decodeUTF16LE(nameBytes))
			if hdr.attrs&ntfsSparseFlag != 0 {
				inSparse = true
				sparseName = name
				sparseBuf = nil
			} else {
				out.ads[name] = payload
			}
		case 8: // BACKUP_REPARSE_DATA
			out.reparse = payload
			out.hasReparse = true
		case ntfsSparseBlock:
			if inSparse && len(payload) >= 8 {
				off := binary.LittleEndian.Uint64(payload[:8])
				data := payload[8:]
				end := int(off) + len(data)
				if end > len(sparseBuf) {
					grown := make([]byte, end)
					copy(grown, sparseBuf)
					sparseBuf = grown
				}
				copy(sparseBuf[off:], data)
			}
		}
	}
	finishSparse()
	return out, nil
}

func TestTibxFileManifests(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		archive    string
		password   string
		slice      int
		manifest   string
		rootPrefix string
		platform   string // "linux", "macos", "windows"
	}{
		{"linux-s1", "tibx-linux-files.tibx", "", 1, "tibx-linux-files-slice1.manifest.json", "sda1/tree", "linux"},
		{"linux-s2", "tibx-linux-files.tibx", "", 2, "tibx-linux-files-slice2.manifest.json", "sda1/tree", "linux"},
		{"linux-s3", "tibx-linux-files.tibx", "", 3, "tibx-linux-files-slice3.manifest.json", "sda1/tree", "linux"},
		{"linux-enc", "tibx-linux-files-aes256-password-tibpass.tibx", "tibpass", 1, "tibx-linux-files-slice1.manifest.json", "sda1/tree", "linux"},
		{"interrupted-tail", "tibx-interrupted-tail.tibx", "", 1, "tibx-interrupted-tail.manifest.json", "sda1/tree", "linux"},
		{"macos-s1", "tibx-macos-files.tibx", "", 1, "tibx-macos-files-slice1.manifest.json", "Users/test/tibxsrc", "macos"},
		{"macos-s2", "tibx-macos-files.tibx", "", 2, "tibx-macos-files-slice2.manifest.json", "Users/test/tibxsrc", "macos"},
		{"macos-s3", "tibx-macos-files.tibx", "", 3, "tibx-macos-files-slice3.manifest.json", "Users/test/tibxsrc", "macos"},
		{"macos-enc", "tibx-macos-files-aes256-password-tibpass.tibx", "tibpass", 1, "tibx-macos-files-slice1.manifest.json", "Users/test/tibxsrc", "macos"},
		{"win-s1", "tibx-windows-files.tibx", "", 1, "tibx-windows-files-slice1.manifest.json", "S:/tree", "windows"},
		{"win-s2", "tibx-windows-files.tibx", "", 2, "tibx-windows-files-slice2.manifest.json", "S:/tree", "windows"},
		{"win-s3", "tibx-windows-files.tibx", "", 3, "tibx-windows-files-slice3.manifest.json", "S:/tree", "windows"},
		{"win-enc", "tibx-windows-files-aes256-password-tibpass.tibx", "tibpass", 1, "tibx-windows-files-slice1.manifest.json", "S:/tree", "windows"},
		{"win-gcm128-s1", "tibx-windows-files-aes128-gcm-password-tibpass.tibx", "tibpass", 1, "tibx-windows-files-aes128-gcm-slice1.manifest.json", "S:/edge", "windows"},
		{"win-gcm128-s2", "tibx-windows-files-aes128-gcm-password-tibpass.tibx", "tibpass", 2, "tibx-windows-files-aes128-gcm-slice2.manifest.json", "S:/edge", "windows"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			manifest := loadTibxManifest(t, tc.manifest)

			a, err := openTibxArchive(filepath.Join(fixturesDir(t), tc.archive))
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer a.Close()

			if tc.password != "" {
				if err := a.store.unlock(tc.password); err != nil {
					t.Fatalf("unlock: %v", err)
				}
			}

			sls, err := a.slices()
			if err != nil {
				t.Fatalf("slices: %v", err)
			}
			sl, err := pickSlice(sls, tc.slice)
			if err != nil {
				t.Fatalf("pickSlice(%d): %v", tc.slice, err)
			}
			allItems, err := a.items()
			if err != nil {
				t.Fatalf("items: %v", err)
			}
			live := resolveTibxSliceItems(allItems, sl)
			files, _ := resolveTibxFileItems(live)

			byRel := make(map[string]tibxFileItem, len(files))
			for _, f := range files {
				var rel string
				if f.path == tc.rootPrefix {
					rel = ""
				} else if rest, ok := strings.CutPrefix(f.path, tc.rootPrefix+"/"); ok {
					rel = rest
				} else {
					t.Fatalf("unexpected path %q outside prefix %q", f.path, tc.rootPrefix)
				}
				byRel[rel] = f
			}

			if len(byRel) != len(manifest.Entries) {
				t.Fatalf("got %d entries, manifest has %d", len(byRel), len(manifest.Entries))
			}

			for _, want := range manifest.Entries {
				got, ok := byRel[want.Path]
				if !ok {
					t.Fatalf("missing entry %q", want.Path)
				}

				wantSubtype := func(typ string) uint8 {
					switch typ {
					case "dir":
						return tibxSubtypeDir
					case "file":
						return tibxSubtypeRegular
					case "symlink":
						if tc.platform == "windows" {
							return tibxSubtypeReparse
						}
						return tibxSubtypeSymlink
					case "junction":
						return tibxSubtypeReparse
					case "fifo":
						return tibxSubtypeFIFO
					case "char":
						return tibxSubtypeCharDev
					case "block":
						return tibxSubtypeBlockDev
					default:
						t.Fatalf("unexpected manifest type %q", typ)
						return 0
					}
				}(want.Type)
				if got.entry.subtype != wantSubtype {
					t.Errorf("%q: subtype 0x%02x, want 0x%02x (%s)", want.Path, got.entry.subtype, wantSubtype, want.Type)
				}

				meta := decodeTestUserMeta(got.entry.userMeta)
				if !meta.present {
					t.Errorf("%q: missing user metadata", want.Path)
					continue
				}

				switch tc.platform {
				case "linux", "macos":
					wantTag := testMetaTagLinux
					if tc.platform == "macos" {
						wantTag = testMetaTagMacOS
					}
					if meta.tag != wantTag || !meta.hasPOSIX {
						t.Errorf("%q: tag 0x%04x hasPOSIX=%v", want.Path, meta.tag, meta.hasPOSIX)
					}
					if want.Inode != 0 && meta.inode != want.Inode {
						t.Errorf("%q: inode %d, want %d", want.Path, meta.inode, want.Inode)
					}
					if want.MtimeNs != 0 && meta.mtimeNs != want.MtimeNs {
						t.Errorf("%q: mtimeNs %d, want %d", want.Path, meta.mtimeNs, want.MtimeNs)
					}
					if want.Mode != "" {
						wantPerm, err := strconv.ParseUint(want.Mode, 8, 32)
						if err != nil {
							t.Fatal(err)
						}
						if meta.mode&0o7777 != uint32(wantPerm) {
							t.Errorf("%q: mode %04o, want %04o", want.Path, meta.mode&0o7777, wantPerm)
						}
					}
					if want.UID != nil && meta.uid != *want.UID {
						t.Errorf("%q: uid %d, want %d", want.Path, meta.uid, *want.UID)
					}
					if want.GID != nil && meta.gid != *want.GID {
						t.Errorf("%q: gid %d, want %d", want.Path, meta.gid, *want.GID)
					}
					if want.BSDFlags != nil && meta.fileFlags != *want.BSDFlags {
						t.Errorf("%q: bsd_flags %d, want %d", want.Path, meta.fileFlags, *want.BSDFlags)
					}
					if len(want.Rdev) == 2 {
						if meta.major != want.Rdev[0] || meta.minor != want.Rdev[1] {
							t.Errorf("%q: rdev (%d,%d), want (%d,%d)", want.Path, meta.major, meta.minor, want.Rdev[0], want.Rdev[1])
						}
					}
					if want.StRdev != nil && meta.rdev != *want.StRdev {
						t.Errorf("%q: st_rdev %d, want %d", want.Path, meta.rdev, *want.StRdev)
					}

					// Check xattrs (stream 2) and macOS resource fork (stream 1).
					gotXattrs := make(map[string]string)
					if s1, ok := got.entry.stream(1); ok && s1.Size > 0 {
						sm, err := a.store.openStream(s1, sl.id)
						if err != nil {
							t.Fatalf("%q stream 1: %v", want.Path, err)
						}
						raw, err := sm.readAll(defaultMaxRecordSize)
						if err != nil {
							t.Fatalf("%q stream 1 read: %v", want.Path, err)
						}
						gotXattrs["com.apple.ResourceFork"] = hex.EncodeToString(raw)
					}
					if s2, ok := got.entry.stream(2); ok && s2.Size > 0 {
						xas, err := readTibxXattrs(a.store, s2, sl.id)
						if err != nil {
							t.Fatalf("%q stream 2 xattrs: %v", want.Path, err)
						}
						for _, xa := range xas {
							gotXattrs[xa.name] = hex.EncodeToString(xa.value)
						}
					}
					wantXattrs := make(map[string]string)
					for k, v := range want.XattrsHex {
						if tc.platform == "linux" && k == "system.posix_acl_access" {
							continue
						}
						wantXattrs[k] = v
					}
					if len(gotXattrs) != len(wantXattrs) {
						t.Errorf("%q: xattrs keys got %v, want %v", want.Path, gotXattrs, wantXattrs)
					}
					for k, wv := range wantXattrs {
						if gv, ok := gotXattrs[k]; !ok || gv != wv {
							t.Errorf("%q: xattr %q mismatch (present=%v)", want.Path, k, ok)
						}
					}

					// Check macOS ACL (stream 3).
					if want.ACLText != "" {
						s3, ok := got.entry.stream(3)
						if !ok || s3.Size == 0 {
							t.Errorf("%q: missing stream 3 ACL", want.Path)
						} else {
							sm, err := a.store.openStream(s3, sl.id)
							if err != nil {
								t.Fatalf("%q stream 3: %v", want.Path, err)
							}
							raw, err := sm.readAll(defaultMaxRecordSize)
							if err != nil {
								t.Fatalf("%q stream 3 read: %v", want.Path, err)
							}
							acl, ok := parseTestMacACL(raw)
							if !ok {
								t.Errorf("%q: invalid macOS ACL (%d bytes)", want.Path, len(raw))
							} else if len(acl.entries) != 2 {
								t.Errorf("%q: got %d ACL entries, want 2", want.Path, len(acl.entries))
							}
						}
					}

				case "windows":
					if meta.tag != tibxMetaTagWindows || !meta.hasWin {
						t.Errorf("%q: tag 0x%04x hasWin=%v", want.Path, meta.tag, meta.hasWin)
					}
					if want.FileIndex != 0 && meta.inode != want.FileIndex {
						t.Errorf("%q: file_index %d, want %d", want.Path, meta.inode, want.FileIndex)
					}
					if want.Attributes != nil && meta.winAttrs != *want.Attributes {
						t.Errorf("%q: attributes 0x%x, want 0x%x", want.Path, meta.winAttrs, *want.Attributes)
					}
					if want.WriteTimeFT != 0 {
						wantNs := filetimeToUnixNs(want.WriteTimeFT)
						if meta.mtimeNs != wantNs {
							t.Errorf("%q: mtimeNs %d, want %d", want.Path, meta.mtimeNs, wantNs)
						}
					}

					// Check streams 4 (ADS) and 5 (security descriptor, reparse data).
					gotADS := make(map[string][]byte)
					var gotReparse, gotSec []byte
					for _, sid := range []uint8{4, 5} {
						sd, ok := got.entry.stream(sid)
						if !ok || sd.Size == 0 {
							continue
						}
						sm, err := a.store.openStream(sd, sl.id)
						if err != nil {
							t.Fatalf("%q stream %d: %v", want.Path, sid, err)
						}
						raw, err := sm.readAll(defaultMaxRecordSize)
						if err != nil {
							t.Fatalf("%q stream %d read: %v", want.Path, sid, err)
						}
						ws, err := parseWin32StreamRecords(raw)
						if err != nil {
							t.Fatalf("%q stream %d parse: %v", want.Path, sid, err)
						}
						maps.Copy(gotADS, ws.ads)
						if ws.hasReparse {
							gotReparse = ws.reparse
						}
						if ws.hasSec {
							gotSec = ws.security
						}
					}
					if len(gotADS) != len(want.ADS) {
						t.Errorf("%q: ADS count %d, want %d", want.Path, len(gotADS), len(want.ADS))
					}
					for name, wads := range want.ADS {
						data, ok := gotADS[name]
						if !ok {
							t.Errorf("%q: missing ADS %q", want.Path, name)
							continue
						}
						if int64(len(data)) != wads.Size || sha256Hex(data) != wads.SHA256 {
							t.Errorf("%q: ADS %q len=%d sha=%s, want len=%d sha=%s",
								want.Path, name, len(data), sha256Hex(data), wads.Size, wads.SHA256)
						}
					}
					if want.ReparseHex != "" && hex.EncodeToString(gotReparse) != want.ReparseHex {
						t.Errorf("%q: reparse data mismatch", want.Path)
					}
					if want.SecurityDescriptorHex != "" && len(gotSec) == 0 {
						t.Errorf("%q: missing security descriptor", want.Path)
					}
				}

				// Verify stream 0 content for regular files and POSIX symlinks.
				switch want.Type {
				case "file":
					if got.size != want.Size {
						t.Errorf("%q: size %d, want %d", want.Path, got.size, want.Size)
					}
					var data []byte
					if s0, ok := got.entry.stream(0); ok {
						sm, err := a.store.openStream(s0, sl.id)
						if err != nil {
							t.Fatalf("%q stream 0: %v", want.Path, err)
						}
						data, err = sm.readAll(defaultMaxRecordSize)
						if err != nil {
							t.Fatalf("%q stream 0 read: %v", want.Path, err)
						}
					}
					if int64(len(data)) != want.Size || sha256Hex(data) != want.SHA256 {
						t.Errorf("%q: content len=%d sha=%s, want len=%d sha=%s",
							want.Path, len(data), sha256Hex(data), want.Size, want.SHA256)
					}
				case "symlink":
					if tc.platform != "windows" {
						s0, ok := got.entry.stream(0)
						if !ok {
							t.Errorf("%q: symlink missing stream 0", want.Path)
						} else {
							sm, err := a.store.openStream(s0, sl.id)
							if err != nil {
								t.Fatalf("%q symlink stream 0: %v", want.Path, err)
							}
							raw, err := sm.readAll(defaultMaxRecordSize)
							if err != nil {
								t.Fatalf("%q symlink read: %v", want.Path, err)
							}
							if string(raw) != want.Target {
								t.Errorf("%q: symlink target %q, want %q", want.Path, string(raw), want.Target)
							}
						}
					}
				}
			}
		})
	}
}

func TestTibxMobileV2Zlib(t *testing.T) {
	t.Parallel()
	rawManifest, err := os.ReadFile(filepath.Join(fixturesDir(t), "tibx-arch-v2-zlib.manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		ArchFormatVersion uint16 `json:"arch_format_version"`
		CompressionLevel  uint8  `json:"compression_level"`
		Scheme            string `json:"scheme"`
		Items             []struct {
			Path    string `json:"path"`
			Streams []struct {
				StreamID uint8  `json:"stream_id"`
				Size     uint64 `json:"size"`
				SHA256   string `json:"sha256"`
			} `json:"streams"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rawManifest, &m); err != nil {
		t.Fatal(err)
	}

	a, err := openTibxArchive(filepath.Join(fixturesDir(t), "tibx-arch-v2-zlib.tibx"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer a.Close()

	if a.store.header.Version != m.ArchFormatVersion {
		t.Fatalf("ARCH version = %d, want %d", a.store.header.Version, m.ArchFormatVersion)
	}
	if a.store.header.CompressionLevel != m.CompressionLevel {
		t.Fatalf("compressionLevel = %d, want %d", a.store.header.CompressionLevel, m.CompressionLevel)
	}
	if a.store.scheme != m.Scheme {
		t.Fatalf("scheme = %q, want %q", a.store.scheme, m.Scheme)
	}

	rep, err := a.Info(InfoOptions{})
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if rep.Format != "tibx mobile (info and verify only)" || len(rep.Snapshots) != 1 {
		t.Fatalf("unexpected Info: %+v", rep)
	}
	vrep, err := a.Verify(t.Context(), VerifyOptions{})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if vrep.SnapshotCount != 1 || vrep.Chunks != 3 {
		t.Fatalf("unexpected Verify: %+v", vrep)
	}

	// OpenSnapshot rejects mobile scheme cleanly.
	if _, err := a.OpenSnapshot(t.Context(), SnapshotOptions{}); err == nil || err.Error() != "mobile backups support only info and verify" {
		t.Fatalf("OpenSnapshot on mobile scheme = %v, want mobile error", err)
	}

	// Verify item streams match manifest digests.
	sls, err := a.slices()
	if err != nil {
		t.Fatal(err)
	}
	allItems, err := a.items()
	if err != nil {
		t.Fatal(err)
	}
	live := resolveTibxSliceItems(allItems, sls[0])
	byPath := make(map[string]tibxItemEntry)
	for _, it := range live {
		byPath[it.rawPath] = it
	}
	for _, wantItem := range m.Items {
		wantPath := strings.TrimPrefix(wantItem.Path, "mobile/")
		got, ok := byPath[wantPath]
		if !ok {
			t.Fatalf("missing mobile item %q", wantPath)
		}
		for _, ws := range wantItem.Streams {
			sd, ok := got.stream(ws.StreamID)
			if !ok {
				t.Fatalf("%q missing stream %d", wantItem.Path, ws.StreamID)
			}
			sm, err := a.store.openStream(sd, sls[0].id)
			if err != nil {
				t.Fatal(err)
			}
			data, err := sm.readAll(defaultMaxRecordSize)
			if err != nil {
				t.Fatal(err)
			}
			if uint64(len(data)) != ws.Size || sha256Hex(data) != ws.SHA256 {
				t.Errorf("%q stream %d: len=%d sha=%s, want len=%d sha=%s",
					wantItem.Path, ws.StreamID, len(data), sha256Hex(data), ws.Size, ws.SHA256)
			}
		}
	}
}

func TestTibxExtractAndUnsafePaths(t *testing.T) {
	t.Parallel()

	t.Run("linux extract backslash and xattrs", func(t *testing.T) {
		t.Parallel()
		arch := openArchive(t, filepath.Join(fixturesDir(t), "tibx-linux-files.tibx"))
		sl := openSlice(t, arch, SnapshotOptions{Number: 1})

		dest := t.TempDir()
		var xattrs []string
		sum, err := sl.Extract(t.Context(), ExtractOptions{
			Dest:     dest,
			Patterns: mustPatterns(t, `**/back\slash.txt`),
			OnXattr: func(path, name string) {
				xattrs = append(xattrs, path+":"+name)
			},
		})
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if sum.Extracted != 1 {
			t.Fatalf("Extracted = %d, want 1", sum.Extracted)
		}
		wantName := `back\slash.txt`
		if runtime.GOOS == "windows" {
			wantName = "back%5Cslash.txt"
		}
		got, err := os.ReadFile(filepath.Join(dest, "sda1", "tree", wantName))
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", wantName, err)
		}
		if sha256Hex(got) != "ce5ca946a1a4c422a0ecbd4d305ec1590ff6faab28d58c6bc8fa6b5da708510c" {
			t.Fatalf("extracted back\\slash.txt digest mismatch")
		}

		// Extract xattr-small.txt and verify skipped xattr reporting + resume skip.
		sum2, err := sl.Extract(t.Context(), ExtractOptions{
			Dest:     dest,
			Patterns: mustPatterns(t, "**/xattr-small.txt"),
			OnXattr: func(path, name string) {
				xattrs = append(xattrs, path+":"+name)
			},
		})
		if err != nil {
			t.Fatalf("Extract xattr: %v", err)
		}
		if sum2.Extracted != 1 || sum2.SkippedXattrs != 1 || len(xattrs) != 1 || !strings.HasSuffix(xattrs[0], ":user.test") {
			t.Fatalf("unexpected xattr summary: %+v %v", sum2, xattrs)
		}
		// Re-extracting skips existing file.
		sum3, err := sl.Extract(t.Context(), ExtractOptions{
			Dest:     dest,
			Patterns: mustPatterns(t, "**/xattr-small.txt"),
		})
		if err != nil || sum3.Extracted != 0 || sum3.Existing != 1 || sum3.Skipped != 0 {
			t.Fatalf("resume extract: sum=%+v err=%v", sum3, err)
		}
	})

	t.Run("macos extract resource fork and xattr", func(t *testing.T) {
		t.Parallel()
		arch := openArchive(t, filepath.Join(fixturesDir(t), "tibx-macos-files.tibx"))
		dest := t.TempDir()
		var xattrs []string
		sum, err := openSlice(t, arch, SnapshotOptions{Number: 1}).Extract(t.Context(), ExtractOptions{
			Dest:     dest,
			Patterns: mustPatterns(t, "/Users/test/tibxsrc/xattr/resfork.txt"),
			OnXattr: func(path, name string) {
				xattrs = append(xattrs, name)
			},
		})
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if sum.Extracted != 1 || sum.SkippedXattrs != 1 || !slices.Contains(xattrs, "com.apple.ResourceFork") {
			t.Fatalf("resfork extract: sum=%+v xattrs=%v", sum, xattrs)
		}
		if _, err := os.Stat(filepath.Join(dest, "Users", "test", "tibxsrc", "xattr", "resfork.txt")); err != nil {
			t.Fatalf("extracted file missing without root/ prefix: %v", err)
		}
	})

	t.Run("macos root stripping and implicit parent dirs", func(t *testing.T) {
		t.Parallel()
		makeMeta := func(tag uint16) []byte {
			b := make([]byte, 26)
			binary.BigEndian.PutUint16(b[24:26], tag)
			return b
		}
		macMeta := makeMeta(tibxMetaTagMacOS)
		linuxMeta := makeMeta(0x0200)

		// Single-root macOS slice strips root/.
		macItems := []tibxItemEntry{
			{subtype: tibxSubtypeDir, rawPath: "root/Users/ori/Documents", userMeta: macMeta},
			{subtype: tibxSubtypeRegular, rawPath: "root/Users/ori/Documents/a.txt", userMeta: macMeta},
			{subtype: tibxSubtypeRegular, rawPath: "root/Users/ori/Pictures/b.jpg", userMeta: macMeta},
			{subtype: tibxSubtypeRegular, rawPath: "root/Users/bob/notes.txt", userMeta: macMeta},
		}
		files, _ := resolveTibxFileItems(macItems)
		sl := &tibxFileSlice{files: files}
		var all []ListItem
		for item, err := range sl.List(t.Context(), ListOptions{Patterns: mustPatterns(t, "**")}) {
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, item)
		}
		var gotPaths []string
		for _, it := range all {
			gotPaths = append(gotPaths, it.Path)
			if it.Path == "Users" || it.Path == "Users/bob" || it.Path == "Users/ori" || it.Path == "Users/ori/Pictures" {
				if it.Kind != "dir" || it.Size != -1 || !it.Time.IsZero() {
					t.Errorf("implicit dir %q has fabricated metadata: %+v", it.Path, it)
				}
			}
		}
		wantPaths := []string{
			"Users",
			"Users/bob",
			"Users/bob/notes.txt",
			"Users/ori",
			"Users/ori/Documents",
			"Users/ori/Documents/a.txt",
			"Users/ori/Pictures",
			"Users/ori/Pictures/b.jpg",
		}
		if !slices.Equal(gotPaths, wantPaths) {
			t.Errorf("all paths = %q, want %q", gotPaths, wantPaths)
		}

		// Multi-volume macOS slice keeps volume prefixes to avoid collisions.
		multiVol, _ := resolveTibxFileItems([]tibxItemEntry{
			{subtype: tibxSubtypeRegular, rawPath: "root/Users/ori/a.txt", userMeta: macMeta},
			{subtype: tibxSubtypeRegular, rawPath: "External/Users/ori/a.txt", userMeta: macMeta},
		})
		if multiVol[0].path != "External/Users/ori/a.txt" || multiVol[1].path != "root/Users/ori/a.txt" {
			t.Errorf("multi-volume macOS paths = [%q, %q]", multiVol[0].path, multiVol[1].path)
		}

		// Non-macOS slice starting with root/ is not stripped.
		linuxFiles, _ := resolveTibxFileItems([]tibxItemEntry{
			{subtype: tibxSubtypeRegular, rawPath: "root/file.txt", userMeta: linuxMeta},
		})
		if linuxFiles[0].path != "root/file.txt" {
			t.Errorf("linux path = %q, want root/file.txt", linuxFiles[0].path)
		}
	})

	t.Run("windows extract named streams on file and dir", func(t *testing.T) {
		t.Parallel()
		arch := openArchive(t, filepath.Join(fixturesDir(t), "tibx-windows-files.tibx"))
		var streams []string
		sum, err := openSlice(t, arch, SnapshotOptions{Number: 1}).Extract(t.Context(), ExtractOptions{
			Dest:     t.TempDir(),
			Patterns: mustPatterns(t, "**/ads/"),
			OnNamedStream: func(path, name string) {
				streams = append(streams, path+"|"+name)
			},
		})
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if sum.Extracted != 2 || sum.SkippedNamedStreams != 4 {
			t.Fatalf("ads extract: sum=%+v streams=%v", sum, streams)
		}
	})

	t.Run("encodeWindowsComponent and unsafe path skipping", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			in      string
			want    string
			changed bool
		}{
			{"plain.txt", "plain.txt", false},
			{`back\slash.txt`, "back%5Cslash.txt", true},
			{"winchars:<>|?*.txt", "winchars%3A%3C%3E%7C%3F%2A.txt", true},
			{"percent%raw.txt", "percent%raw.txt", false},
			{"back%5Cslash.txt", "back%255Cslash.txt", true},
			{"back%255Cslash.txt", "back%25255Cslash.txt", true},
			{"%3a", "%253a", true},
			{"end.", "end%2E", true},
			{"end ", "end%20", true},
			{"ctrl\x01name", "ctrl%01name", true},
		}
		for _, tc := range cases {
			got, changed := encodeWindowsComponent(tc.in)
			if got != tc.want || changed != tc.changed {
				t.Errorf("encodeWindowsComponent(%q) = (%q, %v), want (%q, %v)", tc.in, got, changed, tc.want, tc.changed)
			}
		}

		if runtime.GOOS == "windows" {
			for _, name := range []string{"CON", "aux", "LPT1", "COM9"} {
				got, changed := encodeWindowsComponent(name)
				if !changed || !filepath.IsLocal(got) || decodeTibxComponent(got) != name {
					t.Errorf("device name %q encoded as %q", name, got)
				}
			}
		}

		// Backslash is allowed in non-Windows backups and rejected in Windows backups.
		if _, err := safeRelPath([]string{"dir", `back\slash.txt`}, false); err != nil {
			t.Errorf("safeRelPath non-Windows backslash failed: %v", err)
		}
		if _, err := safeRelPath([]string{"dir", `back\slash.txt`}, true); err == nil {
			t.Error("safeRelPath Windows backslash should fail")
		}

		// Unsafe path in extractEntries is skipped instead of aborting subsequent entries.
		dest := t.TempDir()
		var skipped []string
		x, err := newExtractor(ExtractOptions{
			Dest: dest,
			OnSkip: func(path, reason string) {
				skipped = append(skipped, path)
			},
		}, true, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer x.close()

		sum, err := x.extractEntries(t.Context(), slices.Values([]extractEntry{
			{
				components: []string{"..", "escape.txt"},
				path:       "../escape.txt",
				kind:       "file",
				write:      func(f *os.File) error { return nil },
			},
			{
				components: []string{"C:", `bad\comp.txt`},
				path:       `C:/bad\comp.txt`,
				kind:       "file",
				write:      func(f *os.File) error { return nil },
			},
			{
				components: []string{"C:", "ok.txt"},
				path:       "C:/ok.txt",
				kind:       "file",
				write: func(f *os.File) error {
					_, err := f.Write([]byte("good"))
					return err
				},
			},
		}))

		if err != nil {
			t.Fatalf("extractEntries: %v", err)
		}
		if sum.Extracted != 1 || sum.Skipped != 2 || len(skipped) != 2 {
			t.Fatalf("sum=%+v skipped=%v", sum, skipped)
		}
		got, err := os.ReadFile(filepath.Join(dest, "C", "ok.txt"))
		if err != nil || string(got) != "good" {
			t.Fatalf("ok.txt = %q, err=%v", got, err)
		}
	})
}

func TestTibxRequiredTrees(t *testing.T) {
	empty := make([]byte, tibxSuperblockMinSize)
	copy(empty, "L-SB")
	items := map[int][]byte{0: empty, 1: empty, 2: empty, 5: empty}
	st := &tibxStore{header: &tibxHeader{items: items}}
	if err := st.loadTrees(); err != nil {
		t.Fatalf("empty trees: %v", err)
	}
	for i, name := range map[int]string{0: "item index", 1: "extent map", 2: "segment index", 5: "slice table"} {
		items[i] = nil
		if err := st.loadTrees(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("missing %s: got %v", name, err)
		}
		items[i] = empty
	}
}

func TestTibxUnknownSegmentHash(t *testing.T) {
	a, err := openTibxArchive(filepath.Join(fixturesDir(t), "tibx-linux-files.tibx"))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	a.store.header.SegmentHashAlg = 99
	if _, err := a.Info(InfoOptions{}); err != nil {
		t.Fatal(err)
	}
	var warnings []string
	warn := func(msg string) { warnings = append(warnings, msg) }
	rep, err := a.Verify(t.Context(), VerifyOptions{Warn: warn})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Info(InfoOptions{Warn: warn}); err != nil {
		t.Fatal(err)
	}
	if rep.Chunks < 2 || len(warnings) != 1 || !strings.Contains(warnings[0], "unknown segment hash algorithm 99") {
		t.Fatalf("%d chunks, warnings %q", rep.Chunks, warnings)
	}
}

func TestTibxOverlappingPartitions(t *testing.T) {
	st := &tibxStore{extentTree: &tibxTree{}}
	entry := tibxItemEntry{streams: []tibxStreamDesc{{Size: 1024}}}
	part := func(n int, first uint64) tibxPartItem {
		return tibxPartItem{number: n, entry: entry, desc: DiskDescriptor{HasFirstSector: true, FirstSector: first}}
	}
	disks := []tibxDiskItem{{
		hasDisk: true, entry: entry,
		desc:  DiskDescriptor{HasSize: true, Size: 4096, HasSectorSize: true, SectorSize: 512},
		parts: []tibxPartItem{part(1, 2), part(2, 1)},
	}}
	img := &tibxDiskImage{store: st, sliceID: 1, disks: disks}
	if _, err := img.planLayout(0, 0, nil); err == nil || !strings.Contains(err.Error(), "overlapping partitions") {
		t.Fatalf("overlapping partitions: %v", err)
	}
	if _, err := img.planLayout(0, 2, nil); err != nil {
		t.Fatalf("single partition: %v", err)
	}
	disks[0].parts[0] = part(1, 3)
	if _, err := img.planLayout(0, 0, nil); err != nil {
		t.Fatalf("adjacent partitions: %v", err)
	}
}

func TestTibxOpenDiskAndErrors(t *testing.T) {
	t.Parallel()

	t.Run("concurrent ReadAt matches Rebuild with GPT repair", func(t *testing.T) {
		t.Parallel()
		arch := openArchive(t, filepath.Join(fixturesDir(t), "tibx-gpt-disk-aes128-lsm-password-tibpass.tibx"))
		if !SupportsEncryption(arch) {
			t.Fatal("SupportsEncryption returned false for .tibx")
		}
		sl, err := arch.OpenSnapshot(t.Context(), SnapshotOptions{Password: StaticPassword("tibpass")})
		if err != nil {
			t.Fatal(err)
		}
		if sl.Number() != 1 {
			t.Fatalf("sl.Number() = %d, want 1", sl.Number())
		}
		ds, ok := sl.(DiskSnapshot)
		if !ok {
			t.Fatalf("expected DiskSnapshot, got %T", sl)
		}

		imgPath := filepath.Join(t.TempDir(), "ref.img")
		if _, err := ds.Rebuild(t.Context(), RebuildOptions{Output: imgPath, Jobs: 4}); err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(imgPath)
		if err != nil {
			t.Fatal(err)
		}

		disk, err := ds.OpenDisk(DiskOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if disk.Size() != int64(len(want)) {
			t.Fatalf("disk.Size() = %d, want %d", disk.Size(), len(want))
		}
		// Check secondary GPT was reconstructed in OpenDisk too.
		lastSector := make([]byte, 512)
		if n, err := disk.ReadAt(lastSector, disk.Size()-512); n != 512 || err != nil {
			t.Fatalf("lastSector ReadAt = (%d, %v)", n, err)
		}
		if !bytes.HasPrefix(lastSector, []byte("EFI PART")) {
			t.Fatalf("expected reconstructed secondary GPT header, got %x", lastSector[:8])
		}

		var wg sync.WaitGroup
		for id := range 8 {
			wg.Go(func() {
				rng := rand.New(rand.NewPCG(uint64(id+1), 42))
				buf := make([]byte, 32<<10)
				for range 20 {
					off := rng.Int64N(disk.Size() - int64(len(buf)))
					n, err := disk.ReadAt(buf, off)
					if err != nil || n != len(buf) {
						t.Errorf("ReadAt(0x%x): n=%d err=%v", off, n, err)
						return
					}
					if !bytes.Equal(buf, want[off:off+int64(len(buf))]) {
						t.Errorf("ReadAt(0x%x): data mismatch", off)
						return
					}
				}
			})
		}
		wg.Wait()
	})

	t.Run("two-disk selection and errors", func(t *testing.T) {
		t.Parallel()
		arch := openArchive(t, filepath.Join(fixturesDir(t), "tibx-two-disks.tibx"))
		sl, err := arch.OpenSnapshot(t.Context(), SnapshotOptions{})
		if err != nil {
			t.Fatal(err)
		}
		ds := sl.(DiskSnapshot)

		// Without -disk or -partition, OpenDisk returns ErrNoDiskChosen.
		_, err = ds.OpenDisk(DiskOptions{})
		var chooseDisk *ErrNoDiskChosen
		if !errors.As(err, &chooseDisk) || len(chooseDisk.Disks) != 2 || chooseDisk.Disks[0].Disk != 1 || chooseDisk.Disks[1].Disk != 2 {
			t.Fatalf("OpenDisk = %v, want ErrNoDiskChosen with 2 disks", err)
		}
		if _, err := ds.OpenDisk(DiskOptions{Disk: 1, Partition: 1}); err == nil || !strings.Contains(err.Error(), "cannot combine") {
			t.Fatalf("expected combine error, got: %v", err)
		}
		if _, err := ds.OpenDisk(DiskOptions{Disk: 3}); err == nil || !strings.Contains(err.Error(), "no disk 3") {
			t.Fatalf("expected no disk 3 error, got: %v", err)
		}

		// List with no pattern returns top-level partitions; Extract extracts all supported partitions and warns on unsupported ones.
		var partPaths []string
		for item, err := range sl.List(t.Context(), ListOptions{}) {
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			partPaths = append(partPaths, item.Path)
		}
		if !slices.Equal(partPaths, []string{"C:", "D:", "E:", "partition-4"}) {
			t.Fatalf("List top-level partitions = %q", partPaths)
		}
		var extWarns []string
		slWarn := openSlice(t, arch, SnapshotOptions{Warn: func(msg string) { extWarns = append(extWarns, msg) }})
		if sum, err := slWarn.Extract(t.Context(), ExtractOptions{Dest: t.TempDir()}); err != nil || sum.Extracted == 0 || len(extWarns) != 1 || !strings.Contains(extWarns[0], "partition-4") {
			t.Fatalf("Extract two-disks = (%+v, %v), warns=%q", sum, err, extWarns)
		}

		// -map-offset/-map-end rejected cleanly on .tibx.
		p := filepath.Join(fixturesDir(t), "tibx-two-disks.tibx")
		if _, err := InspectRawMap(p, MapRange{Offset: 0, End: 16}, nil); err == nil || !strings.Contains(err.Error(), ".tibx") {
			t.Fatalf("InspectRawMap on .tibx = %v", err)
		}
		if _, err := RebuildRawDisk(t.Context(), p, MapRange{Offset: 0, End: 16}, nil, nil, RebuildOptions{Output: filepath.Join(t.TempDir(), "x.img")}); err == nil || !strings.Contains(err.Error(), ".tibx") {
			t.Fatalf("RebuildRawDisk on .tibx = %v", err)
		}

		// -disk rejected on .tib archives.
		tibArch := openArchive(t, filepath.Join(fixturesDir(t), "whole-disk.tib"))
		if _, err := openDiskSlice(t, tibArch, SnapshotOptions{}).OpenDisk(DiskOptions{Disk: 1}); err == nil || !strings.Contains(err.Error(), ".tibx") {
			t.Fatalf("OpenDisk -disk on .tib = %v", err)
		}
	})

	t.Run("OpenSnapshot capabilities and visible numbering", func(t *testing.T) {
		t.Parallel()
		// File-level .tibx slice does not implement DiskSnapshot and stays reusable across slices.
		fa := openArchive(t, filepath.Join(fixturesDir(t), "tibx-windows-files.tibx"))
		f3, err := fa.OpenSnapshot(t.Context(), SnapshotOptions{})
		if err != nil {
			t.Fatalf("file OpenSnapshot(0): %v", err)
		}
		if f3.Number() != 3 {
			t.Fatalf("f3.Number() = %d, want 3", f3.Number())
		}
		if _, ok := f3.(DiskSnapshot); ok {
			t.Fatal("file-level .tibx slice should not implement DiskSnapshot")
		}
		f1, err := fa.OpenSnapshot(t.Context(), SnapshotOptions{Number: 1})
		if err != nil {
			t.Fatalf("file OpenSnapshot(1): %v", err)
		}
		if f1.Number() != 1 {
			t.Fatalf("f1.Number() = %d, want 1", f1.Number())
		}
		extractEvolving := func(sl Snapshot) []byte {
			t.Helper()
			dest := t.TempDir()
			sum, err := sl.Extract(t.Context(), ExtractOptions{
				Dest:     dest,
				Patterns: mustPatterns(t, "**/evolving.txt"),
			})
			if err != nil || sum.Extracted != 1 {
				t.Fatalf("slice %d Extract(evolving.txt) = (%+v, %v)", sl.Number(), sum, err)
			}
			b, err := os.ReadFile(filepath.Join(dest, "S", "tree", "evolving.txt"))
			if err != nil {
				t.Fatalf("slice %d read evolving.txt: %v", sl.Number(), err)
			}
			return b
		}
		got3 := extractEvolving(f3)
		got1 := extractEvolving(f1)
		if len(got1) != 19 || len(got3) != 13 || bytes.Equal(got1, got3) {
			t.Fatalf("evolving.txt len=(%d, %d), want (19, 13) with distinct contents", len(got1), len(got3))
		}

		// Disk .tibx with hidden slices keeps visible Number() separate from internal slice IDs.
		da := openArchive(t, filepath.Join(fixturesDir(t), "tibx-mbr-disk-full-diff-diff-full.tibx"))
		d4, err := da.OpenSnapshot(t.Context(), SnapshotOptions{})
		if err != nil {
			t.Fatalf("disk OpenSnapshot(0): %v", err)
		}
		d3, err := da.OpenSnapshot(t.Context(), SnapshotOptions{Number: 3})
		if err != nil {
			t.Fatalf("disk OpenSnapshot(3): %v", err)
		}
		d2, err := da.OpenSnapshot(t.Context(), SnapshotOptions{Number: 2})
		if err != nil {
			t.Fatalf("disk OpenSnapshot(2): %v", err)
		}
		if d4.Number() != 4 || d3.Number() != 3 || d2.Number() != 2 {
			t.Fatalf("disk slice numbers = (%d, %d, %d), want (4, 3, 2)", d4.Number(), d3.Number(), d2.Number())
		}
		readSector3531 := func(sl Snapshot) []byte {
			t.Helper()
			disk, err := sl.(DiskSnapshot).OpenDisk(DiskOptions{})
			if err != nil {
				t.Fatalf("slice %d OpenDisk: %v", sl.Number(), err)
			}
			buf := make([]byte, 512)
			if n, err := disk.ReadAt(buf, 3531*512); n != len(buf) || err != nil {
				t.Fatalf("slice %d ReadAt(sector 3531) = (%d, %v)", sl.Number(), n, err)
			}
			return buf
		}
		// Read slice 3 after opening slice 2; sector 3531 differs between them.
		sec3 := readSector3531(d3)
		sec2 := readSector3531(d2)
		if bytes.Equal(sec3, sec2) {
			t.Fatal("sector 3531 matched between disk slices 2 and 3, want distinct contents")
		}
	})

	t.Run("locked info and wrong password", func(t *testing.T) {
		t.Parallel()
		ciphers := []struct {
			file   string
			cipher string
		}{
			{"tibx-gpt-disk-aes128-lsm-password-tibpass.tibx", "aes128"},
			{"tibx-gpt-disk-aes192-lz4-password-tibpass.tibx", "aes192"},
			{"tibx-linux-files-aes256-password-tibpass.tibx", "aes256"},
			{"tibx-windows-files-aes128-gcm-password-tibpass.tibx", "aes128-gcm"},
			{"tibx-mbr-disk-aes192-gcm-combo-password-tibpass.tibx", "aes192-gcm"},
			{"tibx-gpt-disk-aes256-gcm-password-tibpass.tibx", "aes256-gcm"},
		}
		for _, tc := range ciphers {
			arch, err := Open(filepath.Join(fixturesDir(t), tc.file))
			if err != nil {
				t.Fatalf("%s: Open: %v", tc.file, err)
			}
			rep, err := arch.Info(InfoOptions{})
			if err != nil {
				arch.Close()
				t.Fatalf("%s: Info locked: %v", tc.file, err)
			}
			if rep.Encryption != tc.cipher || rep.SkippedEncryption() != tc.cipher || len(rep.Snapshots) == 0 {
				arch.Close()
				t.Fatalf("%s: locked Info = enc:%q skipped:%q slices:%d", tc.file, rep.Encryption, rep.SkippedEncryption(), len(rep.Snapshots))
			}
			if _, err := arch.Info(InfoOptions{Password: StaticPassword("wrong")}); !errors.Is(err, ErrWrongPassword) {
				arch.Close()
				t.Fatalf("%s: wrong password err = %v, want ErrWrongPassword", tc.file, err)
			}
			arch.Close()
		}
	})
}

func TestTibxSyntheticLZ4LSMExtentsAndErrors(t *testing.T) {
	t.Parallel()

	t.Run("streaming LZ4 sliding dictionary across blocks", func(t *testing.T) {
		t.Parallel()
		// Block 1: 16 literal bytes "0123456789ABCDEF".
		var b1 []byte
		b1 = append(b1, 0xf0, 0x01) // litLen = 15+1 = 16, no match
		b1 = append(b1, "0123456789ABCDEF"...)

		// Block 2: 0 literals, back-copy offset 16 (into block 1!), matchLen 16 (4 + 12 = 16, token 0x0c).
		b2 := []byte{0x0c, 16, 0}

		var stream []byte
		stream = binary.BigEndian.AppendUint32(stream, uint32(len(b1)))
		stream = binary.BigEndian.AppendUint32(stream, 16)
		stream = append(stream, b1...)
		stream = binary.BigEndian.AppendUint32(stream, uint32(len(b2)))
		stream = binary.BigEndian.AppendUint32(stream, 16)
		stream = append(stream, b2...)

		got, err := decodeStreamingLZ4(stream, 32)
		if err != nil {
			t.Fatalf("decodeStreamingLZ4: %v", err)
		}
		if string(got) != "0123456789ABCDEF0123456789ABCDEF" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("synthetic multi-level LSM with tombstones", func(t *testing.T) {
		t.Parallel()
		buildPage := func(pageType byte, payload []byte) []byte {
			page := make([]byte, tibxPageSize)
			page[0] = tibxPageMagic
			page[1] = pageType
			copy(page[tibxPageHdrSize:], payload)
			binary.BigEndian.PutUint32(page[4:8], tibxCRC32C(page))
			return page
		}
		encodeLeaf := func(entries []tibxKV) []byte {
			var body []byte
			var word uint32 = uint32(len(entries)) << 24
			for i, e := range entries {
				if e.live {
					word |= 1 << uint(i)
				}
			}
			body = binary.BigEndian.AppendUint32(body, word)
			for _, e := range entries {
				body = append(body, e.key...)
				if e.live {
					body = append(body, e.val...)
				}
			}
			hdr := make([]byte, tibxNodeHeaderSize)
			copy(hdr[0:4], "LEAF")
			hdr[4] = 1
			hdr[5] = 0 // uncompressed, unencrypted
			binary.BigEndian.PutUint16(hdr[6:8], uint16(len(entries)))
			binary.BigEndian.PutUint32(hdr[8:12], uint32(len(body)))
			binary.BigEndian.PutUint32(hdr[12:16], uint32(len(body)))
			return buildPage(tibxPageLEAF, append(hdr, body...))
		}
		encodeDir := func(entries []tibxDirEntry) []byte {
			var body []byte
			for _, e := range entries {
				body = append(body, e.sepKey...)
				body = binary.BigEndian.AppendUint64(body, e.childOff)
			}
			hdr := make([]byte, tibxNodeHeaderSize)
			copy(hdr[0:4], "LDIR")
			hdr[4] = 1
			hdr[5] = 0
			binary.BigEndian.PutUint16(hdr[6:8], uint16(len(entries)))
			binary.BigEndian.PutUint32(hdr[8:12], uint32(len(body)))
			binary.BigEndian.PutUint32(hdr[12:16], uint32(len(body)))
			return buildPage(tibxPageLDIR, append(hdr, body...))
		}
		u32b := func(v uint32) []byte {
			b := make([]byte, 4)
			binary.BigEndian.PutUint32(b, v)
			return b
		}

		// Level 1: LDIR -> two LEAFs covering keys 1, 2 (leaf A) and 3, 4 (leaf B).
		leafA := encodeLeaf([]tibxKV{
			{key: u32b(1), val: u32b(10), live: true},
			{key: u32b(2), val: u32b(20), live: true},
		})
		leafB := encodeLeaf([]tibxKV{
			{key: u32b(3), val: u32b(30), live: true},
			{key: u32b(4), val: u32b(40), live: true},
		})
		dir1 := encodeDir([]tibxDirEntry{
			{sepKey: u32b(2), childOff: 0},
			{sepKey: u32b(4), childOff: tibxPageSize},
		})
		// Level 0: LEAF updates key 2 -> 200, tombstones key 3.
		leaf0 := encodeLeaf([]tibxKV{
			{key: u32b(2), val: u32b(200), live: true},
			{key: u32b(3), live: false},
		})

		img := append(append(append(leafA, leafB...), dir1...), leaf0...)
		f := filepath.Join(t.TempDir(), "lsm.bin")
		if err := os.WriteFile(f, img, 0o600); err != nil {
			t.Fatal(err)
		}
		ranges := newFileRanges()
		defer ranges.Close()
		ranges.appendAt(0, f, 0, int64(len(img)))

		// Inline payload tombstones key 1 and adds key 5 -> 500.
		var inlineBody []byte
		inlineBody = binary.BigEndian.AppendUint32(inlineBody, (2<<24)|(1<<1)) // entry 0 tombstone, entry 1 live
		inlineBody = append(inlineBody, u32b(1)...)
		inlineBody = append(inlineBody, u32b(5)...)
		inlineBody = append(inlineBody, u32b(500)...)

		sb := make([]byte, tibxSuperblockMinSize+len(inlineBody))
		copy(sb[0:4], "L-SB")
		sb[4] = 2
		sb[5] = 2 // active levels 0 and 1
		binary.BigEndian.PutUint32(sb[0x10:0x14], 4)
		binary.BigEndian.PutUint32(sb[0x14:0x18], 4)
		binary.BigEndian.PutUint64(sb[0x18:0x20], 3*tibxPageSize) // level 0 root = leaf0
		binary.BigEndian.PutUint64(sb[0x38:0x40], 2*tibxPageSize) // level 1 root = dir1
		sb[0x158] = 0
		binary.BigEndian.PutUint16(sb[0x15a:0x15c], 2)
		binary.BigEndian.PutUint32(sb[0x15c:0x160], uint32(len(inlineBody)))
		binary.BigEndian.PutUint32(sb[0x160:0x164], uint32(len(inlineBody)))
		copy(sb[tibxSuperblockMinSize:], inlineBody)

		st := &tibxStore{
			ranges:    ranges,
			header:    &tibxHeader{},
			nodeCache: newFIFOCache[uint64, *tibxNode](1<<20, func(n *tibxNode) int64 { return n.approxBytes }),
		}
		tree, err := parseTibxSuperblock(st, sb)
		if err != nil {
			t.Fatal(err)
		}

		// Point lookups: 1 tombstoned, 2->200, 3 tombstoned, 4->40, 5->500, 6 absent.
		wantVals := map[uint32]*uint32{
			1: nil,
			2: new(uint32(200)),
			3: nil,
			4: new(uint32(40)),
			5: new(uint32(500)),
			6: nil,
		}
		for k, want := range wantVals {
			val, ok, err := tree.get(u32b(k))
			if err != nil {
				t.Fatalf("get(%d): %v", k, err)
			}
			if want == nil {
				if ok {
					t.Errorf("get(%d) = %x, want absent/tombstoned", k, val)
				}
			} else if !ok || binary.BigEndian.Uint32(val) != *want {
				t.Errorf("get(%d) = (%x, %v), want %d", k, val, ok, *want)
			}
		}

		// scanAll should return only live keys 2, 4, 5.
		all, err := tree.scanAll()
		if err != nil {
			t.Fatal(err)
		}
		if len(all) != 3 {
			t.Fatalf("scanAll returned %d entries, want 3", len(all))
		}
	})

	t.Run("extent overlap and hole resolution", func(t *testing.T) {
		t.Parallel()
		runs := resolveTibxExtents([]tibxRawExtent{
			{start: 0, end: 100, sliceID: 1, writeSeq: 1, segID: 10, segBase: 0},
			{start: 20, end: 50, sliceID: 2, writeSeq: 1, segID: 0, segBase: 0},   // hole punches [20,50)
			{start: 30, end: 60, sliceID: 3, writeSeq: 1, segID: 20, segBase: 16}, // overrides [30,60)
			{start: 40, end: 50, sliceID: 3, writeSeq: 5, segID: 30, segBase: 0},  // higher writeSeq in slice 3
		})
		want := []tibxExtentRun{
			{start: 0, length: 20, segID: 10, segOffset: 0},
			{start: 30, length: 10, segID: 20, segOffset: 16},
			{start: 40, length: 10, segID: 30, segOffset: 0},
			{start: 50, length: 10, segID: 20, segOffset: 36},
			{start: 60, length: 40, segID: 10, segOffset: 60},
		}
		if !slices.Equal(runs, want) {
			t.Fatalf("runs = %+v, want %+v", runs, want)
		}
	})

	t.Run("fileRanges gap read returns error", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		f0 := filepath.Join(dir, "v0")
		f2 := filepath.Join(dir, "v2")
		if err := os.WriteFile(f0, bytes.Repeat([]byte{0x11}, 4096), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f2, bytes.Repeat([]byte{0x22}, 4096), 0o600); err != nil {
			t.Fatal(err)
		}
		r := newFileRanges()
		defer r.Close()
		r.appendAt(0, f0, 0, 4096)
		r.appendAt(8192, f2, 0, 4096)

		buf := make([]byte, 16)
		if err := readFullAt(r, buf, 4096); err == nil || !strings.Contains(err.Error(), "missing volume range") {
			t.Fatalf("expected gap read error, got: %v", err)
		}
		if err := readFullAt(r, buf, 8192); err != nil || buf[0] != 0x22 {
			t.Fatalf("read after gap: err=%v byte=0x%x", err, buf[0])
		}
	})

	t.Run("corrupt segment SHA-1 and missing split volume", func(t *testing.T) {
		t.Parallel()
		// Missing volume -0001 from split archive.
		dir := t.TempDir()
		for _, name := range []string{
			"tibx-gpt-disk-aes256-uncompressed-split-2mb-password-tibpass.tibx",
			"tibx-gpt-disk-aes256-uncompressed-split-2mb-password-tibpass-0002.tibx",
		} {
			data, err := os.ReadFile(filepath.Join(fixturesDir(t), name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		_, err := Open(filepath.Join(dir, "tibx-gpt-disk-aes256-uncompressed-split-2mb-password-tibpass.tibx"))
		if err == nil || !strings.Contains(err.Error(), "split archive") || !strings.Contains(err.Error(), "-0001.tibx is missing") {
			t.Fatalf("expected missing split volume error, got: %v", err)
		}

		// Corrupt a byte in active segment page 3 and confirm Verify fails on page CRC-32C.
		orig, err := os.ReadFile(filepath.Join(fixturesDir(t), "tibx-arch-v2-zlib.tibx"))
		if err != nil {
			t.Fatal(err)
		}
		corrupt := bytes.Clone(orig)
		corrupt[3*tibxPageSize+20] ^= 0xff
		cPath := filepath.Join(dir, "corrupt-crc.tibx")
		if err := os.WriteFile(cPath, corrupt, 0o600); err != nil {
			t.Fatal(err)
		}
		arch, err := Open(cPath)
		if err != nil {
			t.Fatalf("Open corrupt-crc: %v", err)
		}
		if _, err := arch.Verify(t.Context(), VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "CRC-32C") {
			arch.Close()
			t.Fatalf("expected CRC-32C error from Verify, got: %v", err)
		}
		arch.Close()

		// Recompute page CRC-32C after corrupting segment payload so Verify reaches codec/SHA-1 check.
		corrupt2 := bytes.Clone(orig)
		segPage := corrupt2[3*tibxPageSize : 4*tibxPageSize]
		segPage[tibxPageHdrSize+tibxSegHeaderSize+5] ^= 0xff
		binary.BigEndian.PutUint32(segPage[4:8], tibxCRC32C(segPage))
		cPath2 := filepath.Join(dir, "corrupt-seg.tibx")
		if err := os.WriteFile(cPath2, corrupt2, 0o600); err != nil {
			t.Fatal(err)
		}
		arch2 := openArchive(t, cPath2)
		if _, err := arch2.Verify(t.Context(), VerifyOptions{}); err == nil {
			t.Fatal("expected Verify to fail on corrupted segment payload")
		}
	})

	t.Run("interrupted tail warns without failing verify", func(t *testing.T) {
		t.Parallel()
		arch := openArchive(t, filepath.Join(fixturesDir(t), "tibx-interrupted-tail.tibx"))
		var warns []string
		rep, err := arch.Verify(t.Context(), VerifyOptions{
			Warn: func(msg string) { warns = append(warns, msg) },
		})
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if rep.SnapshotCount != 1 || len(warns) == 0 || !strings.Contains(warns[0], "newer snapshots may be missing") {
			t.Fatalf("unexpected verify result: rep=%+v warns=%v", rep, warns)
		}
	})
}

func TestTibxPathPercentDecode(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want []string
	}{
		{"sda1/tree/back%5Cslash.txt", []string{"sda1", "tree", `back\slash.txt`}},
		{"sda1/tree/percent%255C.txt", []string{"sda1", "tree", "percent%5C.txt"}},
		{"sda1/tree/percent%25raw.txt", []string{"sda1", "tree", "percent%raw.txt"}},
		{"sda1/tree/literal%ZZ.txt", []string{"sda1", "tree", "literal%ZZ.txt"}},
		{"sda1/tree/trailing%", []string{"sda1", "tree", "trailing%"}},
		{"sda1/tree/bad%2Fslash.txt", []string{"sda1", "tree", "bad/slash.txt"}},
	}
	for _, tc := range cases {
		got := decodeTibxPathComponents(tc.in)
		if !slices.Equal(got, tc.want) {
			t.Errorf("decodeTibxPathComponents(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// Ensure %2F inside a component is rejected by safeRelPath rather than acting as a separator.
	if _, err := safeRelPath(decodeTibxPathComponents("sda1/tree/bad%2Fslash.txt"), false); err == nil {
		t.Error("expected safeRelPath to reject decoded slash in component")
	}
}

func TestTibxVolumeDiscoveryEdgeCases(t *testing.T) {
	t.Parallel()
	fix := fixturesDir(t)
	linuxBytes, err := os.ReadFile(filepath.Join(fix, "tibx-linux-files.tibx"))
	if err != nil {
		t.Fatal(err)
	}
	mobileBytes, err := os.ReadFile(filepath.Join(fix, "tibx-arch-v2-zlib.tibx"))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("case-insensitive input path", func(t *testing.T) {
		path := filepath.Join(fix, "TIBX-MBR-DISK-FULL-DIFF-DIFF-FULL.TIBX")
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			t.Skip("case-sensitive filesystem")
		}
		a := openArchive(t, path)
		rep, err := a.Info(InfoOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Volumes) != 4 || len(rep.Snapshots) != 4 {
			t.Fatalf("got %d volumes and %d slices, want 4 of each", len(rep.Volumes), len(rep.Snapshots))
		}
	})

	t.Run("interrupted split volume", func(t *testing.T) {
		dir := t.TempDir()
		const stem = "tibx-mbr-disk-full-diff-diff-full"
		for _, suffix := range []string{"", "-0001", "-0002", "-0003"} {
			data, err := os.ReadFile(filepath.Join(fix, stem+suffix+".tibx"))
			if err != nil {
				t.Fatal(err)
			}
			if suffix == "-0003" {
				data = data[:3*tibxPageSize] // Stop before the first ARCI.
			}
			if err := os.WriteFile(filepath.Join(dir, "split"+suffix+".tibx"), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"split.tibx", "split-0003.tibx"} {
			a, err := Open(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			var warnings []string
			rep, err := a.Verify(t.Context(), VerifyOptions{Warn: func(msg string) { warnings = append(warnings, msg) }})
			a.Close()
			if err != nil {
				t.Fatal(err)
			}
			if rep.SnapshotCount != 3 || len(warnings) != 1 || !strings.Contains(warnings[0], "12288 bytes follow the last valid commit record") {
				t.Fatalf("%s: %d slices, warnings %q", name, rep.SnapshotCount, warnings)
			}
		}
	})

	t.Run("dated archive next to base archive", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		basePath := filepath.Join(dir, "backup.tibx")
		datedPath := filepath.Join(dir, "backup-2024.tibx")
		if err := os.WriteFile(basePath, mobileBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(datedPath, linuxBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		// Opening backup-2024.tibx must open the Linux archive, not backup.tibx.
		a1 := openArchive(t, datedPath)
		rep1, err := a1.Info(InfoOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if rep1.Format != "tibx file-level" {
			t.Fatalf("backup-2024.tibx opened wrong archive: format=%q", rep1.Format)
		}

		// Opening backup.tibx must open the mobile archive with no false trailing-data warning.
		a2 := openArchive(t, basePath)
		var warns []string
		rep2, err := a2.Info(InfoOptions{Warn: func(msg string) { warns = append(warns, msg) }})
		if err != nil {
			t.Fatal(err)
		}
		if rep2.Format != "tibx mobile (info and verify only)" || len(warns) != 0 {
			t.Fatalf("backup.tibx: format=%q warns=%v", rep2.Format, warns)
		}
	})

	t.Run("two dated archives in same directory", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		p2023 := filepath.Join(dir, "backup-2023.tibx")
		p2024 := filepath.Join(dir, "backup-2024.tibx")
		if err := os.WriteFile(p2023, mobileBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p2024, linuxBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		a := openArchive(t, p2024)
		rep, err := a.Info(InfoOptions{})
		if err != nil || rep.Format != "tibx file-level" {
			t.Fatalf("Info(backup-2024.tibx) = %+v, err=%v", rep, err)
		}
	})

	t.Run("corrupt dated archive does not silently open base archive", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		basePath := filepath.Join(dir, "backup.tibx")
		badDated := filepath.Join(dir, "backup-2024.tibx")
		if err := os.WriteFile(basePath, mobileBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		// Valid first page (ARCH), no ARCI commit record.
		if err := os.WriteFile(badDated, mobileBytes[:tibxPageSize], 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(badDated); err == nil {
			t.Fatal("expected Open(corrupt backup-2024.tibx) to fail instead of opening backup.tibx")
		}
	})

	t.Run("opening intermediate data-only split volume with no ARCI", func(t *testing.T) {
		t.Parallel()
		midVol := filepath.Join(fix, "tibx-gpt-disk-aes256-uncompressed-split-2mb-password-tibpass-0001.tibx")
		a := openArchive(t, midVol)
		rep, err := a.Info(InfoOptions{Password: StaticPassword("tibpass")})
		if err != nil {
			t.Fatalf("Info: %v", err)
		}
		if len(rep.Volumes) != 3 || len(rep.Snapshots) != 1 {
			t.Fatalf("unexpected Info: %+v", rep)
		}
	})

	t.Run("missing final split volume", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		const srcStem = "tibx-gpt-disk-aes256-uncompressed-split-2mb-password-tibpass"
		for _, suffix := range []string{"", "-0001"} {
			data, err := os.ReadFile(filepath.Join(fix, srcStem+suffix+".tibx"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "laptop"+suffix+".tibx"), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"laptop.tibx", "laptop-0001.tibx"} {
			a, err := Open(filepath.Join(dir, name))
			if err != nil {
				t.Fatalf("Open(%s): %v", name, err)
			}
			var warns []string
			rep, err := a.Info(InfoOptions{Warn: func(msg string) { warns = append(warns, msg) }})
			if err != nil {
				a.Close()
				t.Fatalf("Info(%s): %v", name, err)
			}
			if len(rep.Volumes) != 2 || !rep.Volumes[1].Uncommitted {
				a.Close()
				t.Fatalf("%s: volumes = %+v, want 2 with second uncommitted", name, rep.Volumes)
			}
			if len(warns) == 0 || !strings.Contains(warns[0], "laptop-0002.tibx") || !strings.Contains(warns[0], "laptop-0001.tibx") {
				a.Close()
				t.Fatalf("%s: warns = %q, want mention of laptop-0001.tibx and laptop-0002.tibx", name, warns)
			}
			if rep.Err == nil || !strings.Contains(rep.Err.Error(), "laptop-0002.tibx") {
				a.Close()
				t.Fatalf("%s: rep.Err = %v, want missing laptop-0002.tibx", name, rep.Err)
			}
			if _, err := a.OpenSnapshot(t.Context(), SnapshotOptions{}); err == nil || !strings.Contains(err.Error(), "laptop-0002.tibx") {
				a.Close()
				t.Fatalf("%s: OpenSnapshot = %v, want missing laptop-0002.tibx", name, err)
			}
			if _, err := a.Verify(t.Context(), VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "laptop-0002.tibx") {
				a.Close()
				t.Fatalf("%s: Verify = %v, want missing laptop-0002.tibx", name, err)
			}
			a.Close()
		}
	})

	t.Run("standalone middle split volume", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		data, err := os.ReadFile(filepath.Join(fix, "tibx-gpt-disk-aes256-uncompressed-split-2mb-password-tibpass-0001.tibx"))
		if err != nil {
			t.Fatal(err)
		}
		alone := filepath.Join(dir, "laptop-0001.tibx")
		if err := os.WriteFile(alone, data, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = Open(alone)
		if err == nil || !strings.Contains(err.Error(), "split archive") || !strings.Contains(err.Error(), "laptop.tibx") || !strings.Contains(err.Error(), "laptop-0002.tibx") {
			t.Fatalf("Open(alone) = %v, want split archive hint naming laptop.tibx and laptop-0002.tibx", err)
		}
	})
}

func TestTibxCraftedLDIROverflowNoPanic(t *testing.T) {
	t.Parallel()
	// kLen = math.MaxUint64 - 3, vLen = 8; kLen+8 would wrap if added directly.
	var data []byte
	data = binary.AppendUvarint(data, math.MaxUint64-3)
	data = binary.AppendUvarint(data, 8)
	data = append(data, make([]byte, 16)...)
	if _, err := decodeTibxDirStream(data, 1, 0); err == nil {
		t.Fatal("expected error for huge varint key length")
	}
}

func TestTibUnsafePathSkipsInTrailerAndSequential(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, p string) {
		t.Helper()
		arch := openArchive(t, p)
		dest := t.TempDir()
		var skipped []string
		sum, err := openSlice(t, arch, SnapshotOptions{Number: 1}).Extract(t.Context(), ExtractOptions{
			Dest: dest,
			OnSkip: func(path, reason string) {
				skipped = append(skipped, path)
			},
		})
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if sum.Extracted != 1 || sum.Skipped != 1 || len(skipped) != 1 {
			t.Fatalf("sum=%+v skipped=%v", sum, skipped)
		}
		got, err := os.ReadFile(filepath.Join(dest, "C", "good.txt"))
		if err != nil || string(got) != "ok" {
			t.Fatalf("good.txt = %q, err=%v", got, err)
		}
	}

	t.Run("trailer archive skips unsafe path and continues", func(t *testing.T) {
		t.Parallel()
		p := buildSyntheticWinFileArchive(t, t.TempDir(), "unsafe.tib", []synthWinFile{
			{path: `C:\..\`, name: "escape.txt", data: []byte("bad")},
			{path: `C:\`, name: "good.txt", data: []byte("ok")},
		})
		check(t, p)
	})

	t.Run("sequential archive skips unsafe path and continues", func(t *testing.T) {
		t.Parallel()
		packPayload := func(content []byte) []byte {
			var b []byte
			b = binary.LittleEndian.AppendUint32(b, seqContentStream)
			b = binary.LittleEndian.AppendUint32(b, 0)
			b = binary.LittleEndian.AppendUint64(b, uint64(len(content)))
			b = binary.LittleEndian.AppendUint32(b, 0)
			b = append(b, content...)
			return packSeqField(t, seqTagPayload, b)
		}
		var sec []byte
		sec = append(sec, packSeqPath(t, `C:\`, seqKindDir, 0)...)
		sec = append(sec, packSeqPath(t, "..", seqKindFile, 1)...)
		sec = append(sec, packPayload([]byte("bad"))...)
		sec = append(sec, packSeqPath(t, "good.txt", seqKindFile, 1)...)
		sec = append(sec, packPayload([]byte("ok"))...)
		sec = append(sec, packSeqField(t, seqTagEnd, nil)...)

		vol := append(build4468Header(0x11223344, 1), sec...)
		p := filepath.Join(t.TempDir(), "seq-unsafe.tib")
		if err := os.WriteFile(p, vol, 0o600); err != nil {
			t.Fatal(err)
		}
		check(t, p)
	})
}

func TestTibxSliceVisibilityDeletedItemsKeySlotsAndStream5ADS(t *testing.T) {
	t.Parallel()

	t.Run("slice visibility filters hidden, deleted, upper bits, role 0, and in-progress", func(t *testing.T) {
		t.Parallel()
		makeSliceKV := func(id uint32, flags uint8) tibxKV {
			key := binary.BigEndian.AppendUint32(nil, id)
			val := make([]byte, 0x84)
			val[0x44] = flags
			return tibxKV{key: key, val: val, live: true}
		}
		st := &tibxStore{
			header: &tibxHeader{rawTibxArch: rawTibxArch{InProgressSlice: 9}},
			sliceTree: &tibxTree{
				inlineCount:   9,
				inlineDecoded: true,
				inlineEntries: []tibxKV{
					makeSliceKV(1, 0x01), // full (visible)
					makeSliceKV(2, 0x06), // inc (visible)
					makeSliceKV(3, 0x0b), // hidden internal
					makeSliceKV(4, 0x0a), // diff (visible)
					makeSliceKV(5, 0x81), // upper bit 7 set
					makeSliceKV(6, 0x86), // upper bit 7 set
					makeSliceKV(7, 0x11), // nonzero upper bits
					makeSliceKV(8, 0x00), // role 0
					makeSliceKV(9, 0x06), // in-progress
				},
			},
		}
		got, err := loadTibxSlices(st)
		if err != nil {
			t.Fatalf("loadTibxSlices: %v", err)
		}
		var gotIDs []uint32
		for _, sl := range got {
			gotIDs = append(gotIDs, sl.id)
		}
		wantIDs := []uint32{1, 2, 4}
		if !slices.Equal(gotIDs, wantIDs) {
			t.Fatalf("visible slice IDs = %v, want %v", gotIDs, wantIDs)
		}
	})

	t.Run("deleted item-index entry skips malformed value", func(t *testing.T) {
		t.Parallel()
		liveKey := append(binary.BigEndian.AppendUint32(nil, 1), 0, 0, tibxSubtypeRegular)
		liveKey = append(liveKey, "a/keep.txt"...)
		liveVal := make([]byte, 19) // 1 stream descriptor

		delKey := append(binary.BigEndian.AppendUint32(nil, 2), 1, 0, 0)
		delKey = append(delKey, "a/keep.txt"...)

		st := &tibxStore{
			itemTree: &tibxTree{
				inlineCount:   2,
				inlineDecoded: true,
				inlineEntries: []tibxKV{
					{key: liveKey, val: liveVal, live: true},
					{key: delKey, val: []byte{0x05}, live: true}, // would fail stream-table decode if parsed
				},
			},
		}
		items, err := loadTibxItems(st)
		if err != nil {
			t.Fatalf("loadTibxItems: %v", err)
		}
		if live := resolveTibxSliceItems(items, tibxSlice{id: 2}); len(live) != 0 {
			t.Fatalf("resolved %d live items after deletion, want 0", len(live))
		}
	})

	t.Run("key store distinguishes missing password slot and skips bad 0x01 slot", func(t *testing.T) {
		t.Parallel()
		// Non-password slot only -> distinct error, not ErrWrongPassword.
		stNoPw := &tibxStore{
			header: &tibxHeader{rawTibxArch: rawTibxArch{EncryptionAlg: 5}},
			keys:   make(map[uint32][]byte),
			keyTree: &tibxTree{
				inlineCount:   1,
				inlineDecoded: true,
				inlineEntries: []tibxKV{
					{key: []byte{0x02}, val: make([]byte, 40), live: true},
				},
			},
		}
		if err := stNoPw.unlock("tibpass"); err == nil || errors.Is(err, ErrWrongPassword) {
			t.Fatalf("unlock without 0x01 slot = %v, want non-ErrWrongPassword error", err)
		}

		// Wrap a 16-byte key into a valid 0x01 slot with iterExp=1.
		wantKey := bytes.Repeat([]byte{0x42}, 16)
		salt := bytes.Repeat([]byte{0x11}, 16)
		kek, err := pbkdf2.Key(sha256.New, "tibpass", salt, 1<<1, 32)
		if err != nil {
			t.Fatal(err)
		}
		blk, err := aes.NewCipher(kek)
		if err != nil {
			t.Fatal(err)
		}
		padded := append(bytes.Clone(wantKey), bytes.Repeat([]byte{16}, 16)...)
		wrapped := make([]byte, len(padded))
		var zeroIV [aes.BlockSize]byte
		cipher.NewCBCEncrypter(blk, zeroIV[:]).CryptBlocks(wrapped, padded)

		validSlot := make([]byte, 0, 20+len(wrapped))
		validSlot = append(validSlot, 1, 5, 1, 0)
		validSlot = append(validSlot, salt...)
		validSlot = append(validSlot, wrapped...)

		badSlot := make([]byte, 36)
		badSlot[0] = 1
		badSlot[2] = 40 // iterExp exceeds limit

		stMulti := &tibxStore{
			header: &tibxHeader{rawTibxArch: rawTibxArch{EncryptionAlg: 5}},
			keys:   make(map[uint32][]byte),
			keyTree: &tibxTree{
				inlineCount:   2,
				inlineDecoded: true,
				inlineEntries: []tibxKV{
					{key: []byte{0x01, 0x00}, val: badSlot, live: true},
					{key: []byte{0x01, 0x01}, val: validSlot, live: true},
				},
			},
		}
		if err := stMulti.unlock("tibpass"); err != nil {
			t.Fatalf("unlock with bad + valid 0x01 slots: %v", err)
		}
		if got, err := stMulti.getKey(1); err != nil || !bytes.Equal(got, wantKey) {
			t.Fatalf("unwrapped key = (%x, %v), want %x", got, err, wantKey)
		}
	})

	t.Run("reportSkippedFileMeta reports named streams in stream 5", func(t *testing.T) {
		t.Parallel()
		// Build a WIN32_STREAM_ID BACKUP_ALTERNATE_DATA record for ":alt:$DATA".
		const adsName = ":alt:$DATA"
		var nameUTF16 []byte
		for _, r := range adsName {
			nameUTF16 = binary.LittleEndian.AppendUint16(nameUTF16, uint16(r))
		}
		payload := []byte("hello")
		var rec []byte
		rec = binary.LittleEndian.AppendUint32(rec, ntfsAlternateData)
		rec = binary.LittleEndian.AppendUint32(rec, 0)
		rec = binary.LittleEndian.AppendUint64(rec, uint64(len(payload)))
		rec = binary.LittleEndian.AppendUint32(rec, uint32(len(nameUTF16)))
		rec = append(rec, nameUTF16...)
		rec = append(rec, payload...)

		extKey := make([]byte, 31)
		binary.BigEndian.PutUint64(extKey[0:8], 99) // streamItemID = 99
		extKey[16] = byte(len(rec) >> 16)
		extKey[17] = byte(len(rec) >> 8)
		extKey[18] = byte(len(rec))
		binary.BigEndian.PutUint32(extKey[19:23], 1) // sliceID = 1

		extVal := make([]byte, 10)
		binary.BigEndian.PutUint64(extVal[0:8], 7)       // segID = 7
		binary.BigEndian.PutUint16(extVal[8:10], 0xffff) // segOffset = 0

		segCache := newFIFOCache[uint64, []byte](1<<20, func(b []byte) int64 { return int64(len(b)) + 64 })
		segCache.put(7, rec)

		st := &tibxStore{
			segCache: segCache,
			extentTree: &tibxTree{
				fixedKeyLen:   31,
				fixedValLen:   10,
				inlineCount:   1,
				inlineDecoded: true,
				inlineEntries: []tibxKV{{key: extKey, val: extVal, live: true}},
			},
		}
		sl := &tibxFileSlice{store: st, sliceID: 1}
		var reported []string
		x, err := newExtractor(ExtractOptions{
			Dest: t.TempDir(),
			OnNamedStream: func(path, name string) {
				reported = append(reported, path+"|"+name)
			},
		}, true, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer x.close()

		f := tibxFileItem{
			path: "C:/file.txt",
			entry: tibxItemEntry{
				streams: []tibxStreamDesc{
					{ID: 4, ItemID: 99, Size: uint64(len(rec))},
					{ID: 5, ItemID: 99, Size: uint64(len(rec))},
				},
			},
		}
		sl.reportSkippedFileMeta(x, f)
		if !slices.Equal(reported, []string{"C:/file.txt|:alt:$DATA"}) {
			t.Fatalf("reported named streams = %v, want single deduplicated entry", reported)
		}
	})
}

func TestTibxPayloadDecryption(t *testing.T) {
	plain := bytes.Repeat([]byte("tibx payload "), 1000)
	for alg, spec := range tibxCipherSpecs {
		t.Run(spec.name, func(t *testing.T) {
			key := bytes.Repeat([]byte{alg}, spec.keyLen)
			blk, err := aes.NewCipher(key)
			if err != nil {
				t.Fatal(err)
			}
			iv := []byte("0123456789abcdef")
			var stored []byte
			if spec.gcm {
				gcm, err := cipher.NewGCMWithNonceSize(blk, 16)
				if err != nil {
					t.Fatal(err)
				}
				sealed := gcm.Seal(nil, iv, plain, nil)
				stored = slices.Concat(iv, sealed[len(plain):], sealed[:len(plain)])
			} else {
				pad := aes.BlockSize - len(plain)%aes.BlockSize
				body := slices.Concat(plain, bytes.Repeat([]byte{byte(pad)}, pad))
				cipher.NewCBCEncrypter(blk, iv).CryptBlocks(body, body)
				stored = slices.Concat(iv, body)
			}

			st := &tibxStore{header: &tibxHeader{}, keys: map[uint32][]byte{1: key}}
			st.header.EncryptionAlg = alg
			tree := &tibxTree{store: st}
			for range 2 {
				got, err := tree.decodePayload(0x80, stored, uint32(len(plain)))
				if err != nil || !bytes.Equal(got, plain) {
					t.Fatalf("decodePayload: got %d bytes, err %v", len(got), err)
				}
			}

			if spec.gcm {
				for _, i := range []int{0, 16, 32, len(stored) - 1} {
					bad := bytes.Clone(stored)
					bad[i] ^= 1
					if _, err := decryptTibxPayload(alg, key, bad); err == nil {
						t.Fatalf("no error with byte %d changed", i)
					}
				}
			}
			if _, err := decryptTibxPayload(alg, key, bytes.Clone(stored[:16])); err == nil {
				t.Fatal("no error for truncated payload")
			}
		})
	}
}

func TestTibxDamagedLastCommit(t *testing.T) {
	const name = "tibx-linux-files.tibx"
	raw, err := os.ReadFile(filepath.Join(fixturesDir(t), name))
	if err != nil {
		t.Fatal(err)
	}
	// The last page holds the last commit record.
	raw[len(raw)-tibxPageSize+100] ^= 0xa5
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var warnings []string
	rep, err := openArchive(t, path).Info(InfoOptions{Warn: func(msg string) { warnings = append(warnings, msg) }})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Snapshots) != 2 || len(warnings) != 1 || !strings.Contains(warnings[0], "newer snapshots may be missing") {
		t.Errorf("got %d slices, warnings %q", len(rep.Snapshots), warnings)
	}
}

func TestTibxDamagedMetaXML(t *testing.T) {
	const name = "tibx-mbr-disk-arch-v7.tibx"
	raw, err := os.ReadFile(filepath.Join(fixturesDir(t), name))
	if err != nil {
		t.Fatal(err)
	}
	// Page 59 holds only the XML.
	raw[59*tibxPageSize+100] ^= 0xa5
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var warnings []string
	rep, err := openArchive(t, path).Info(InfoOptions{
		Verbose: true,
		Warn:    func(msg string) { warnings = append(warnings, msg) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Snapshots) != 1 || rep.Snapshots[0].Err != nil || len(rep.Snapshots[0].Disks) != 3 || rep.Snapshots[0].XML != "" {
		t.Errorf("unexpected report: %+v", rep.Snapshots)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "snapshot 1: metadata XML could not be read") {
		t.Errorf("warnings %q", warnings)
	}
}

// Damaging any one page either stops extraction before the first file, or
// affects only the files that it reports.
func TestTibxExtractDamagedFiles(t *testing.T) {
	const name = "tibx-linux-files.tibx"
	src := filepath.Join(fixturesDir(t), name)
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	goodDir := t.TempDir()
	good, err := openSlice(t, openArchive(t, src), SnapshotOptions{}).Extract(t.Context(), ExtractOptions{Dest: goodDir})
	if err != nil {
		t.Fatal(err)
	}
	want := hashTree(t, goodDir)

	partial := 0
	for page := 1; page < len(raw)/tibxPageSize; page++ {
		damaged := bytes.Clone(raw)
		for i := range 64 {
			damaged[page*tibxPageSize+100+i] ^= 0xa5
		}
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, damaged, 0o600); err != nil {
			t.Fatal(err)
		}
		arch, err := Open(path)
		if err != nil {
			continue
		}
		// Without the last commit record, the latest slice is an older one.
		sl, err := arch.OpenSnapshot(t.Context(), SnapshotOptions{Number: 3})
		if err != nil {
			arch.Close()
			continue
		}
		dest := t.TempDir()
		reported := 0
		sum, err := sl.Extract(t.Context(), ExtractOptions{
			Dest:    dest,
			OnError: func(string, error) { reported++ },
		})
		arch.Close()
		if err != nil {
			if sum != (ExtractSummary{}) {
				t.Errorf("page %d: stopped after %d files: %v", page, sum.Extracted, err)
			}
			continue
		}
		// A file that is skipped for a name conflict can fail instead.
		if sum.Failed != reported || sum.Extracted+sum.Skipped+sum.Failed != good.Extracted+good.Skipped {
			t.Errorf("page %d: got %+v with %d reported, undamaged %+v", page, sum, reported, good)
		}
		for p, h := range hashTree(t, dest) {
			if want[p] != h {
				t.Errorf("page %d: %s has wrong contents", page, p)
			}
		}
		if sum.Failed > 0 && sum.Extracted > 0 {
			partial++
		}
	}
	if partial == 0 {
		t.Error("no damaged page affected only some of the files")
	}
}

func TestTibxVerifyContinuesPastDamage(t *testing.T) {
	t.Parallel()
	src := filepath.Join(fixturesDir(t), "tibx-windows-files.tibx")
	orig, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}

	// Find two distinct file data segments referenced in the archive, including
	// one referenced only by slice 3.
	a0 := openArchive(t, src).(*tibxArchive)
	sls, err := a0.slices()
	if err != nil {
		t.Fatal(err)
	}
	items, err := a0.items()
	if err != nil {
		t.Fatal(err)
	}
	segSlices := make(map[uint64]map[int]bool)
	segOffsets := make(map[uint64]uint64)
	for _, sl := range sls {
		for _, item := range resolveTibxSliceItems(items, sl) {
			if isTibxMetaPath(item.rawPath) || item.subtype != tibxSubtypeRegular {
				continue
			}
			s0, ok := item.stream(0)
			if !ok {
				continue
			}
			sm, err := a0.store.openStream(s0, sl.id)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range sm.runs {
				if segSlices[r.segID] == nil {
					segSlices[r.segID] = make(map[int]bool)
				}
				segSlices[r.segID][sl.number] = true
				if _, ok := segOffsets[r.segID]; !ok {
					idx, err := a0.store.lookupSegment(r.segID)
					if err != nil {
						t.Fatal(err)
					}
					segOffsets[r.segID] = idx.globalOffset
				}
			}
		}
	}
	var allSliceSeg, slice3OnlySeg uint64
	for id, slMap := range segSlices {
		if len(slMap) == 3 && allSliceSeg == 0 {
			allSliceSeg = id
		}
		if len(slMap) == 1 && slMap[3] && slice3OnlySeg == 0 {
			slice3OnlySeg = id
		}
	}
	if allSliceSeg == 0 || slice3OnlySeg == 0 {
		t.Fatalf("did not find expected segments (all=%d slice3=%d)", allSliceSeg, slice3OnlySeg)
	}

	// Corrupt both segments: Verify must report both instead of stopping at the first.
	both := bytes.Clone(orig)
	both[segOffsets[allSliceSeg]+100] ^= 0xa5
	both[segOffsets[slice3OnlySeg]+100] ^= 0xa5
	bothPath := filepath.Join(t.TempDir(), "both.tibx")
	if err := os.WriteFile(bothPath, both, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := openArchive(t, bothPath).Verify(t.Context(), VerifyOptions{})
	if err == nil {
		t.Fatal("expected Verify error")
	}
	if rep.BadChunks != 2 || rep.BadFiles < 2 || len(rep.Problems) < 2 || !slices.Equal(rep.AffectedSnapshots, []int{1, 2, 3}) {
		t.Fatalf("both damaged: rep=%+v err=%v", rep, err)
	}

	// Corrupt only the slice-3 segment: slices 1 and 2 remain unaffected.
	s3 := bytes.Clone(orig)
	s3[segOffsets[slice3OnlySeg]+100] ^= 0xa5
	s3Path := filepath.Join(t.TempDir(), "slice3.tibx")
	if err := os.WriteFile(s3Path, s3, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err = openArchive(t, s3Path).Verify(t.Context(), VerifyOptions{})
	if err == nil {
		t.Fatal("expected Verify error")
	}
	if rep.BadChunks != 1 || rep.BadFiles < 1 || !slices.Equal(rep.AffectedSnapshots, []int{3}) {
		t.Fatalf("slice3 damaged: rep=%+v err=%v", rep, err)
	}

	// Disk .tibx: partition numbers match info (disk2/part1 -> partition 3) and
	// each damaged segment produces one problem even if internal items share it.
	twoSrc := filepath.Join(fixturesDir(t), "tibx-two-disks.tibx")
	twoOrig, err := os.ReadFile(twoSrc)
	if err != nil {
		t.Fatal(err)
	}
	aTwo := openArchive(t, twoSrc).(*tibxArchive)
	twoSls, err := aTwo.slices()
	if err != nil {
		t.Fatal(err)
	}
	twoItems, err := aTwo.items()
	if err != nil {
		t.Fatal(err)
	}
	var part3Off uint64
	for _, item := range resolveTibxSliceItems(twoItems, twoSls[0]) {
		if item.rawPath != "disk2/part1" {
			continue
		}
		s0, ok := item.stream(0)
		if !ok {
			continue
		}
		sm, err := aTwo.store.openStream(s0, twoSls[0].id)
		if err != nil {
			t.Fatal(err)
		}
		idx, err := aTwo.store.lookupSegment(sm.runs[0].segID)
		if err != nil {
			t.Fatal(err)
		}
		part3Off = idx.globalOffset
		break
	}
	if part3Off == 0 {
		t.Fatal("did not find disk2/part1 segment offset")
	}
	twoBad := bytes.Clone(twoOrig)
	twoBad[part3Off+100] ^= 0xa5
	twoBadPath := filepath.Join(t.TempDir(), "two-bad.tibx")
	if err := os.WriteFile(twoBadPath, twoBad, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err = openArchive(t, twoBadPath).Verify(t.Context(), VerifyOptions{})
	if err == nil || rep.BadChunks != 1 || len(rep.Problems) != 1 || !strings.Contains(rep.Problems[0].Path, "partition 3") {
		t.Fatalf("two-disks damaged: rep=%+v err=%v", rep, err)
	}

	// Incremental disk .tibx: internal part/<uuid> aliases do not duplicate the problem line.
	incSrc := filepath.Join(fixturesDir(t), "tibx-mbr-disk-incremental.tibx")
	incBad, err := os.ReadFile(incSrc)
	if err != nil {
		t.Fatal(err)
	}
	for p := 2; p < len(incBad)/tibxPageSize-4; p++ {
		if incBad[p*tibxPageSize+1] == tibxPageSeg {
			incBad[p*tibxPageSize+100] ^= 0xa5
			break
		}
	}
	incBadPath := filepath.Join(t.TempDir(), "inc-bad.tibx")
	if err := os.WriteFile(incBadPath, incBad, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err = openArchive(t, incBadPath).Verify(t.Context(), VerifyOptions{})
	if err == nil || rep.BadChunks != 1 || len(rep.Problems) != 1 || rep.Problems[0].Path != "partition 1" {
		t.Fatalf("inc-disk damaged: rep=%+v err=%v", rep, err)
	}
}
