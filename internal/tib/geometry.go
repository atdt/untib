package tib

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	tagSectorSize     uint16 = 0x02
	tagClusterSectors uint16 = 0x03
	tagFirstSector    uint16 = 0x11
	tagSectors        uint16 = 0x12
	tagClusters       uint16 = 0x14
	tagFreeClusters   uint16 = 0x15
	tagLabel          uint16 = 0x22
	tagDisk           uint16 = 0x48
	tagDiskName       uint16 = 0x58
	tagSectorBySector uint16 = 0x5A
	tagDiskGroup      uint16 = 0x69
	tagDriveLetter    uint16 = 0x6B
	tagDevice         uint16 = 0x81
	tagUUID           uint16 = 0xA0
	tagLabelUTF16     uint16 = 0xCB
	tagAuxRecord      uint16 = 0xE9
)

// Archives record FAT12 volumes with the FAT16 tag (0x0E).
var fsTypes = []struct {
	tag  uint16
	name string
}{
	{0x09, "unrecognized"},
	{0x0A, "ReiserFS"},
	{0x0B, "ext2"},
	{0x0C, "ext3"},
	{0x0D, "NTFS"},
	{0x0E, "FAT12/16"},
	{0x0F, "FAT32"},
	{0x10, "Linux swap"},
	{0x65, "HPFS"},
	{0x82, "XFS"},
	{0x84, "JFS"},
	{0x89, "Reiser4"},
	{0xC1, "HFS+"},
	{0xCE, "exFAT"},
	{0xD5, "HFSX"},
	{0xE0, "ext4"},
	{0xE8, "GFS2"},
	{0xEB, "ReFS v1"},
	{0xEC, "LVM PV"},
	{0xF2, "Oracle ASM"},
	{0xF3, "Vinum"},
	{0xF4, "BitLocker"},
	{0xF8, "BitLocker"},
	{0xF9, "Vinum"},
	{0xFB, "ReFS"},
	{0x100, "APFS"},
}

// DiskDescriptor holds the decoded disk or partition parameters from one
// tagged record.
type DiskDescriptor struct {
	Kind           string // "disk" or "partition"
	Disk           int    // 1-based disk number within its slice (0 if unnumbered)
	Partition      int    // 1-based partition number within its slice (0 for disk)
	SectorSize     int64
	HasSectorSize  bool
	Sectors        uint64
	HasSectors     bool
	Size           int64
	HasSize        bool
	FirstSector    uint64
	HasFirstSector bool
	UsedSize       int64
	HasUsedSize    bool
	SectorBySector bool // partition only (tag 0x5a)
	FSType         string
	Drive          string
	Label          string // volume label (tag 0xcb or tag 0x22)
	Model          string // disk model or name (tag 0x58)
	Device         string // device identifier (tag 0x81)
}

// DisplayLabel joins the non-empty volume label, disk model, and device name
// into a concise label, omitting a device identifier that duplicates Drive.
func (d DiskDescriptor) DisplayLabel() string {
	var parts []string
	if d.Label != "" {
		parts = append(parts, d.Label)
	}
	if d.Model != "" {
		parts = append(parts, d.Model)
	}
	if d.Device != "" && d.Device != strings.TrimSuffix(d.Drive, ":") {
		parts = append(parts, d.Device)
	}
	return strings.Join(parts, ", ")
}

// DiskParameters holds the decoded entries from a length-prefixed sequence of
// disk and partition parameter records, such as container attribute 0xa0.
type DiskParameters struct {
	Entries   []DiskDescriptor
	SliceUUID []byte // standard UUID byte order
}

// guidToUUID converts a 16-byte GUID (mixed-endian, as stored in attribute
// 0xa0's trailing tag 0xa0 record) to standard UUID byte order.
func guidToUUID(guid []byte) []byte {
	if len(guid) != 16 {
		return slices.Clone(guid)
	}
	out := make([]byte, 16)
	out[0], out[1], out[2], out[3] = guid[3], guid[2], guid[1], guid[0]
	out[4], out[5] = guid[5], guid[4]
	out[6], out[7] = guid[7], guid[6]
	copy(out[8:], guid[8:])
	return out
}

func decode8BitLabel(raw []byte) string {
	if utf8.Valid(raw) {
		return string(raw)
	}
	runes := make([]rune, len(raw))
	for i, b := range raw {
		runes[i] = rune(b)
	}
	return string(runes)
}

func decodeASCIIReplace(raw []byte) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, c := range raw {
		if c < 0x80 {
			b.WriteByte(c)
		} else {
			b.WriteRune(utf8.RuneError)
		}
	}
	return b.String()
}

func decodeDrive(tags map[uint16][]byte) string {
	letter := bytes.TrimRight(tags[tagDriveLetter], "\x00")
	if len(letter) == 1 && ((letter[0] >= 'a' && letter[0] <= 'z') || (letter[0] >= 'A' && letter[0] <= 'Z')) {
		return string(letter) + ":"
	}
	return ""
}

func decodeDevice(tags map[uint16][]byte) (string, error) {
	raw, ok := tags[tagDevice]
	if !ok || len(raw) == 0 {
		return "", nil
	}
	n := int(raw[0])
	if 1+n > len(raw) {
		return "", fmt.Errorf("device tag length %d exceeds %d-byte payload", n, len(raw)-1)
	}
	return strings.TrimRight(decodeASCIIReplace(raw[1:1+n]), "\x00"), nil
}

func decodeDiskModel(tags map[uint16][]byte) string {
	raw := tags[tagDiskName]
	if len(raw) == 0 {
		return ""
	}
	return strings.TrimRight(decodeASCIIReplace(raw), "\x00")
}

func volumeLabel(tags map[uint16][]byte, fsType string) string {
	if label := decodeUTF16LELabel(tags[tagLabelUTF16]); label != "" {
		return label
	}
	raw := tags[tagLabel]
	if fsType == "NTFS" {
		return decodeUTF16LELabel(raw)
	}
	if strings.HasPrefix(fsType, "FAT") {
		if len(raw) > 11 {
			raw = raw[:11]
		}
		replaced := bytes.ReplaceAll(raw, []byte{0}, []byte{' '})
		return strings.TrimRight(decode8BitLabel(replaced), " ")
	}
	return strings.TrimRight(decode8BitLabel(raw), "\x00 ")
}

func usedSize(tags map[uint16][]byte, sectorSize uint64, hasSectorSize bool) (int64, bool, error) {
	total, okT, err := tagUint(tags, tagClusters)
	if err != nil {
		return 0, false, err
	}
	free, okF, err := tagUint(tags, tagFreeClusters)
	if err != nil {
		return 0, false, err
	}
	if !okT || !okF || free > total || !hasSectorSize || sectorSize == 0 {
		return 0, false, nil
	}
	spc, ok, err := tagUint(tags, tagClusterSectors)
	if err != nil {
		return 0, false, err
	}
	if !ok {
		spc = 1
	}
	if spc == 0 {
		return 0, false, nil
	}
	clusterBytes, ok := checkedMulInt64(sectorSize, spc)
	if !ok {
		return 0, false, nil
	}
	used, ok := checkedMulInt64(total-free, uint64(clusterBytes))
	return used, ok, nil
}

func isNonDiskRecord(tags map[uint16][]byte) bool {
	if _, ok := tags[tagDiskGroup]; ok {
		return true
	}
	if _, ok := tags[tagAuxRecord]; ok {
		return true
	}
	return false
}

func hasDiskDescriptorTags(tags map[uint16][]byte) bool {
	for _, t := range []uint16{
		tagDisk,
		tagSectorSize,
		tagSectors,
		tagFirstSector,
		tagClusters,
		tagFreeClusters,
		tagLabel,
		tagLabelUTF16,
		tagDiskName,
		tagDriveLetter,
		tagDevice,
	} {
		if _, ok := tags[t]; ok {
			return true
		}
	}
	for _, ft := range fsTypes {
		if _, ok := tags[ft.tag]; ok {
			return true
		}
	}
	return false
}

func decodeDiskDescriptor(tags map[uint16][]byte, kind string) (DiskDescriptor, error) {
	sectorSize, hasSectorSize, err := tagUint(tags, tagSectorSize)
	if err != nil {
		return DiskDescriptor{}, err
	}
	if hasSectorSize && sectorSize > math.MaxInt64 {
		return DiskDescriptor{}, fmt.Errorf("sector size %d overflows", sectorSize)
	}
	sectors, hasSectors, err := tagUint(tags, tagSectors)
	if err != nil {
		return DiskDescriptor{}, err
	}
	var size int64
	hasSize := hasSectorSize && hasSectors
	if hasSize {
		var ok bool
		size, ok = checkedMulInt64(sectorSize, sectors)
		if !ok {
			return DiskDescriptor{}, fmt.Errorf("image size (%d * %d) overflows", sectorSize, sectors)
		}
	}

	if kind == "" {
		kind = "partition"
		if _, ok := tags[tagDisk]; ok {
			kind = "disk"
		}
	}
	var drive string
	var used int64
	var hasUsed, sectorBySector bool
	if kind == "partition" {
		drive = decodeDrive(tags)
		_, sectorBySector = tags[tagSectorBySector]
		used, hasUsed, err = usedSize(tags, sectorSize, hasSectorSize)
		if err != nil {
			return DiskDescriptor{}, err
		}
	}
	var fsType string
	for _, ft := range fsTypes {
		if _, ok := tags[ft.tag]; ok {
			fsType = ft.name
			break
		}
	}
	firstSector, hasFirst, err := tagUint(tags, tagFirstSector)
	if err != nil {
		return DiskDescriptor{}, err
	}
	device, err := decodeDevice(tags)
	if err != nil {
		return DiskDescriptor{}, err
	}

	return DiskDescriptor{
		Kind:           kind,
		SectorSize:     int64(sectorSize),
		HasSectorSize:  hasSectorSize,
		Sectors:        sectors,
		HasSectors:     hasSectors,
		Size:           size,
		HasSize:        hasSize,
		FirstSector:    firstSector,
		HasFirstSector: hasFirst,
		UsedSize:       used,
		HasUsedSize:    hasUsed,
		SectorBySector: sectorBySector,
		FSType:         fsType,
		Drive:          drive,
		Label:          volumeLabel(tags, fsType),
		Model:          decodeDiskModel(tags),
		Device:         device,
	}, nil
}

func parseDiskParameters(data []byte) (DiskParameters, error) {
	var out DiskParameters
	partNum := 0
	var seenSliceUUID bool
	err := forEachTaggedRecord(data, func(tags map[uint16][]byte) error {
		if seenSliceUUID {
			return errors.New("unexpected record after trailing slice UUID")
		}
		if isNonDiskRecord(tags) {
			return nil
		}
		if hasDiskDescriptorTags(tags) {
			desc, err := decodeDiskDescriptor(tags, "")
			if err != nil {
				return err
			}
			if desc.Kind == "partition" {
				partNum++
				desc.Partition = partNum
			}
			out.Entries = append(out.Entries, desc)
			return nil
		}
		raw, ok := tags[tagUUID]
		if !ok {
			return errors.New("unrecognized disk parameter record")
		}
		if len(raw) != 16 {
			return fmt.Errorf("invalid slice UUID length %d", len(raw))
		}
		out.SliceUUID = guidToUUID(raw)
		seenSliceUUID = true
		return nil
	})
	if err != nil {
		return DiskParameters{}, fmt.Errorf("malformed disk parameters: %w", err)
	}
	if len(out.Entries) == 0 {
		return DiskParameters{}, errors.New("malformed disk parameters: no disk or partition records")
	}
	if !seenSliceUUID {
		return DiskParameters{}, errors.New("malformed disk parameters: missing trailing slice UUID record")
	}
	return out, nil
}
