package tib

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

// lz4ReferenceBlock is lz4ReferenceText compressed by
// github.com/pierrec/lz4/v4 v4.2.0 (CompressBlockHC, Level9).
const lz4ReferenceBlock = "sWVudHJ5IDA6IAplCgBTMTogYWIMABA0DAAFDgASOQ4ABRAAJDE2EQAFEwAmMjUT" +
	"AAUVABczKAAHFwAlNDl0ABE2aQADDQAROIIABmYALDAweAATMiIACBQAEzSsAAui" +
	"AAW0AAoYACU5NnwAEjK0AAXBAAOtAAQQABw49gAnMzJqAAXiAAeSAAbhAAa6AAoY" +
	"ACU0MX4AKDQ4+wAjNTJuAAQQABU3OwEEKgEIYgEEFAAGJgAHFgAUN0wADBgAAHIA" +
	"BGsBAIoABuABBLAABBAABtYABYwBD/0AACYxMCQBCBcAFDFLAQwZAAFyAQUNAACL" +
	"AQYcABQzsgEG2AEFcgAEEwAZNQACHwABAP///9fwBXRoZSBlbmQgb2YgdGhlIGJs" +
	"b2Nr"

func lz4ReferenceText() []byte {
	var sb strings.Builder
	for i := range 40 {
		fmt.Fprintf(&sb, "entry %d: %s\n", i*i, strings.Repeat("ab", i%7))
	}
	sb.WriteString(strings.Repeat("\x00", 1000))
	sb.WriteString("the end of the block")
	return []byte(sb.String())
}

// appendLZ4Sequence appends one LZ4 sequence. A matchLen of 0 writes the
// final, literals-only sequence of a block.
func appendLZ4Sequence(block, literals []byte, offset, matchLen int) []byte {
	appendLen := func(n int) {
		for ; n >= 255; n -= 255 {
			block = append(block, 255)
		}
		block = append(block, byte(n))
	}
	token := byte(min(len(literals), 15)) << 4
	if matchLen > 0 {
		token |= byte(min(matchLen-4, 15))
	}
	block = append(block, token)
	if len(literals) >= 15 {
		appendLen(len(literals) - 15)
	}
	block = append(block, literals...)
	if matchLen == 0 {
		return block
	}
	block = binary.LittleEndian.AppendUint16(block, uint16(offset))
	if matchLen-4 >= 15 {
		appendLen(matchLen - 4 - 15)
	}
	return block
}

// randomLZ4Block returns a valid block and the bytes it appends to history.
func randomLZ4Block(r *rand.Rand, history []byte) (block, appended []byte) {
	out := bytes.Clone(history)
	// Favor lengths around the points where another length byte is needed.
	length := func() int {
		return []int{r.IntN(4), 14 + r.IntN(3), 268 + r.IntN(4), r.IntN(2000)}[r.IntN(4)]
	}
	literals := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return b
	}
	for range r.IntN(12) {
		lit := literals(length())
		if len(out)+len(lit) == 0 {
			lit = literals(1)
		}
		out = append(out, lit...)
		farthest := min(len(out), 65535)
		offset := []int{1 + r.IntN(farthest), 1 + r.IntN(min(farthest, 16)), farthest}[r.IntN(3)]
		matchLen := 4 + length()
		block = appendLZ4Sequence(block, lit, offset, matchLen)
		for range matchLen {
			out = append(out, out[len(out)-offset])
		}
	}
	lit := literals(length())
	block = appendLZ4Sequence(block, lit, 0, 0)
	out = append(out, lit...)
	return block, out[len(history):]
}

func TestDecodeLZ4Block(t *testing.T) {
	t.Parallel()

	reference, err := base64.StdEncoding.DecodeString(lz4ReferenceBlock)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		history string
		block   []byte
		want    string
	}{
		{"reference compressor", "", reference, string(lz4ReferenceText())},
		{"empty block", "", nil, ""},
		{"zero token", "", []byte{0x00}, ""},
		{"literals only", "", []byte{0x30, 'a', 'b', 'c'}, "abc"},
		{"repeated byte", "", []byte{0x14, 'a', 1, 0, 0x10, 'z'}, "aaaaaaaaaz"},
		{"overlapping match", "", []byte{0x32, 'a', 'b', 'c', 3, 0, 0x00}, "abcabcabc"},
		{"match in history", "wxyz", []byte{0x00, 4, 0, 0x10, '!'}, "wxyz!"},
		{"match from history into output", "xy", []byte{0x11, 'z', 3, 0, 0x00}, "zxyzxy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeLZ4Block([]byte(tc.history), tc.block, len(tc.history)+len(tc.want))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.history+tc.want {
				t.Fatalf("got %q, want %q", got, tc.history+tc.want)
			}
		})
	}
}

func TestDecodeLZ4BlockCorrupt(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		block []byte
		want  int
	}{
		{"empty block with nonzero length", nil, 1},
		{"truncated literal length", []byte{0xf0, 255}, 1000},
		{"truncated literals", []byte{0x30, 'a', 'b'}, 3},
		{"truncated offset", []byte{0x10, 'a', 1}, 5},
		{"truncated match length", []byte{0x1f, 'a', 1, 0, 255}, 1000},
		{"zero offset", []byte{0x10, 'a', 0, 0}, 5},
		{"offset before output", []byte{0x10, 'a', 2, 0}, 5},
		{"literals too long", []byte{0x30, 'a', 'b', 'c'}, 2},
		{"extended literals too long", append([]byte{0xf0, 5}, make([]byte, 20)...), 19},
		{"match too long", []byte{0x10, 'a', 1, 0}, 4},
		{"extended match too long", []byte{0x1f, 'a', 1, 0, 200}, 100},
		{"output too short", []byte{0x30, 'a', 'b', 'c'}, 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := decodeLZ4Block(nil, tc.block, tc.want); err == nil {
				t.Fatalf("decoded %q, want an error", got)
			}
		})
	}
	if _, err := decodeLZ4Block([]byte("abc"), []byte{0x00}, 2); err == nil {
		t.Error("target shorter than history: want an error")
	}
}

func TestDecodeStreamingLZ4(t *testing.T) {
	t.Parallel()

	frame := func(stream, block []byte, uncompLen int) []byte {
		stream = binary.BigEndian.AppendUint32(stream, uint32(len(block)))
		stream = binary.BigEndian.AppendUint32(stream, uint32(uncompLen))
		return append(stream, block...)
	}

	r := rand.New(rand.NewPCG(1, 2))
	for range 300 {
		var stream, want []byte
		for range 1 + r.IntN(5) {
			// The first block sometimes exceeds the 65535-byte match range.
			if len(want) == 0 && r.IntN(4) == 0 {
				lit := make([]byte, 70000)
				for i := range lit {
					lit[i] = byte(r.Uint32())
				}
				stream = frame(stream, appendLZ4Sequence(nil, lit, 0, 0), len(lit))
				want = append(want, lit...)
			}
			block, appended := randomLZ4Block(r, want)
			stream = frame(stream, block, len(appended))
			want = append(want, appended...)
		}
		got, err := decodeStreamingLZ4(stream, len(want))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("decoded output differs")
		}
		if _, err := decodeStreamingLZ4(stream[:r.IntN(len(stream))], len(want)); err == nil && len(want) > 0 {
			t.Fatal("truncated stream: want an error")
		}
	}

	abc := []byte{0x30, 'a', 'b', 'c'}
	corrupt := []struct {
		name     string
		stream   []byte
		totalLen int
	}{
		{"truncated header", frame(nil, abc, 3)[:7], 3},
		{"block length past end", frame(nil, abc, 3)[:11], 3},
		{"block exceeds total", frame(nil, abc, 3), 2},
		{"blocks fall short of total", frame(nil, abc, 3), 4},
		{"block length mismatch", frame(nil, abc, 2), 3},
		{"negative total", nil, -1},
		{"total over limit", nil, int(defaultMaxRecordSize) + 1},
	}
	for _, tc := range corrupt {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := decodeStreamingLZ4(tc.stream, tc.totalLen); err == nil {
				t.Fatalf("decoded %q, want an error", got)
			}
		})
	}
}

func FuzzDecodeLZ4Block(f *testing.F) {
	reference, err := base64.StdEncoding.DecodeString(lz4ReferenceBlock)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte{}, reference, uint16(len(lz4ReferenceText())))
	f.Add([]byte("wxyz"), []byte{0x00, 4, 0, 0x10, '!'}, uint16(5))
	f.Fuzz(func(t *testing.T, history, block []byte, n uint16) {
		want := len(history) + int(n)
		got, err := decodeLZ4Block(bytes.Clone(history), block, want)
		if err != nil {
			return
		}
		if len(got) != want {
			t.Fatalf("decoded length %d, want %d", len(got), want)
		}
		if !bytes.HasPrefix(got, history) {
			t.Fatal("decoding changed the history")
		}
	})
}
