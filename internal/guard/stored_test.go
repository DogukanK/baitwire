package guard

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os/exec"
	"strings"
	"testing"
)

// storedSizes are lengths on each side of the blocks' limits.
var storedSizes = []int{0, 1, 100, 65535, 65536, 65537, 131071, 131072, 131073, 300000}

func storedBody(n int) []byte {
	b := make([]byte, n)
	r := rand.New(rand.NewPCG(uint64(n), 7))
	for i := range b {
		b[i] = byte(r.IntN(256))
	}
	return b
}

// The forms a stored stream is written in: Brotli's windows, and zstd's
// frames as one segment, as Caddy's stream, with a size and a checksum.
var (
	brWindows  = []int{22, 16, 17, 18, 19, 24, 10, 15, 0}
	zstdFrames = []zstdFrame{
		{},
		{known: true, window: (20 - 10) << 3, noSize: true, checksum: true},
		{known: true, window: (17-10)<<3 | 3, checksum: true},
		{known: true, checksum: true},
		{known: true, window: (24 - 10) << 3}, // more than a browser takes: one segment, as with none
	}
)

// The streams decode, with the decoders of the brotli and zstd tools where
// they are installed, to what was written; zstd's in 8 MiB, as a browser
// decodes them, and with its checksum checked.
func TestStoredStreamsDecode(t *testing.T) {
	type code struct {
		name string
		do   func([]byte) []byte
	}
	var codes []code
	for _, w := range brWindows {
		codes = append(codes, code{fmt.Sprintf("brotli window %d", w), func(b []byte) []byte { return storedBrotli(b, w) }})
	}
	for _, f := range zstdFrames {
		codes = append(codes, code{fmt.Sprintf("zstd %+v", f), func(b []byte) []byte { return storedZstd(b, f) }})
	}
	for _, c := range codes {
		tool, args := "brotli", []string{"-d", "-c"}
		if strings.HasPrefix(c.name, "zstd") {
			tool, args = "zstd", []string{"-d", "-c", "--memory=8MB"}
		}
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Logf("%s is not installed: its stream is read here alone", tool)
			continue
		}
		for _, n := range append(storedSizes, 8<<20+1) {
			want := storedBody(n)
			cmd := exec.Command(path, args...)
			cmd.Stdin = bytes.NewReader(c.do(want))
			got, err := cmd.Output()
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s, %d bytes: %v, %d bytes back", c.name, n, err, len(got))
			}
		}
	}
}

// The window a stored Brotli stream names is the one asked for, and read
// back so; zstd's frame header is the app's.
func TestStoredStreamsHaveTheAppsHeader(t *testing.T) {
	for _, w := range brWindows {
		want := w
		if w == 0 {
			want = 22
		}
		if got := brotliWindow(storedBrotli([]byte("x"), w)); got != want {
			t.Errorf("brotli window %d: read as %d", w, got)
		}
	}
	for _, f := range zstdFrames[:4] {
		if got := readZstdFrame(storedZstd([]byte("x"), f)); f.known && got != f {
			t.Errorf("zstd %+v: read as %+v", f, got)
		}
	}
	if got := readZstdFrame(storedZstd([]byte("x"), zstdFrame{})); got != (zstdFrame{known: true}) {
		t.Errorf("zstd of no frame known: read as %+v", got)
	}
}

func TestWindowSize(t *testing.T) {
	for desc, want := range map[byte]int{0: 1 << 10, (17-10)<<3 | 3: 1<<17 + 3<<14, (23 - 10) << 3: 8 << 20, (20-10)<<3 | 7: 1<<20 + 7<<17} {
		if got := windowSize(desc); got != want {
			t.Errorf("window %08b: %d, want %d", desc, got, want)
		}
	}
}

// XXH64, as its authors give it.
func TestXXH64(t *testing.T) {
	for in, want := range map[string]uint64{"": 0xef46db3751d8e999, "a": 0xd24ec4f1a98c6e5b, "abc": 0x44bc2cf5ad770999} {
		if got := xxh64([]byte(in)); got != want {
			t.Errorf("xxh64(%q) = %x, want %x", in, got, want)
		}
	}
}

// What the formats say, read here: the header, each block's length and
// kind, the data as it was, and nothing after the end.
func TestStoredStreamsAsTheFormatsSay(t *testing.T) {
	for _, n := range storedSizes {
		want := storedBody(n)
		// Brotli: WBITS 22 in four bits, then per meta-block ISLAST 0,
		// MNIBBLES 0, MLEN-1 in 16 bits, ISUNCOMPRESSED 1, padding, data;
		// then ISLAST 1, ISLASTEMPTY 1.
		br := storedBrotli(want, 22)
		if br[0]&0x0f != 0x0b {
			t.Fatalf("brotli, %d bytes: window bits %04b", n, br[0]&0x0f)
		}
		var got []byte
		pos := 0 // in bits
		bit := func(k int) int {
			v := 0
			for i := range k {
				v |= int(br[(pos+i)/8]>>((pos+i)%8)&1) << i
			}
			pos += k
			return v
		}
		bit(4)
		for {
			if bit(1) == 1 {
				if bit(1) != 1 {
					t.Fatalf("brotli, %d bytes: a last meta-block with data", n)
				}
				break
			}
			if bit(2) != 0 {
				t.Fatalf("brotli, %d bytes: not four nibbles", n)
			}
			m := bit(16) + 1
			if bit(1) != 1 || m > 1<<16 {
				t.Fatalf("brotli, %d bytes: a meta-block of %d bytes not stored", n, m)
			}
			pos = (pos + 7) / 8 * 8
			got = append(got, br[pos/8:pos/8+m]...)
			pos += 8 * m
		}
		if !bytes.Equal(got, want) || (pos+7)/8 != len(br) {
			t.Errorf("brotli, %d bytes: %d back, %d of %d bytes read", n, len(got), (pos+7)/8, len(br))
		}

		// zstd: magic, descriptor, content size, raw blocks.
		zs := storedZstd(want, zstdFrame{})
		if binary.LittleEndian.Uint32(zs) != 0xFD2FB528 || zs[4] != 0xA0 || binary.LittleEndian.Uint32(zs[5:]) != uint32(n) {
			t.Fatalf("zstd, %d bytes: header % x", n, zs[:9])
		}
		got, at := nil, 9
		for {
			h := uint32(zs[at]) | uint32(zs[at+1])<<8 | uint32(zs[at+2])<<16
			at += 3
			size := int(h >> 3)
			if h>>1&3 != 0 || size > 128<<10 {
				t.Fatalf("zstd, %d bytes: a block of kind %d and %d bytes", n, h>>1&3, size)
			}
			got = append(got, zs[at:at+size]...)
			at += size
			if h&1 == 1 {
				break
			}
		}
		if !bytes.Equal(got, want) || at != len(zs) {
			t.Errorf("zstd, %d bytes: %d back, %d of %d bytes read", n, len(got), at, len(zs))
		}
	}
}
