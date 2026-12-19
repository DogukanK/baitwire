package guard

import (
	"encoding/binary"
	"math/bits"
)

// Go's standard library writes gzip and no other coding a browser asks
// for. Brotli and zstd can both carry data stored as it is, which every
// decoder reads: a trap goes out in the app's coding so, larger than the
// app's own answer would be, but in the coding a browser was given by the
// app, with the header the app's own stream has.

// brotliWindow reads the window size a Brotli stream names in its first
// bits (RFC 7932, 9.1), as its log; 0 where it names none of those.
func brotliWindow(b []byte) int {
	if len(b) < 2 {
		return 0
	}
	v := uint(b[0]) | uint(b[1])<<8
	switch {
	case v&1 == 0:
		return 16
	case v>>1&7 != 0:
		return 17 + int(v>>1&7)
	case v>>4&7 == 1:
		return 0 // large-window Brotli, which no browser takes
	case v>>4&7 != 0:
		return 8 + int(v>>4&7)
	default:
		return 17
	}
}

// storedBrotli is a Brotli stream (RFC 7932) of b, in uncompressed
// meta-blocks of at most 64 KiB, naming a window of 1<<window bytes, 10 to
// 24: Node's encoder writes 22, nginx's module 19 and Apache's 18 by
// default. Another value names 22.
func storedBrotli(b []byte, window int) []byte {
	var w bitWriter
	switch {
	case window == 16:
		w.bits(0, 1)
	case window == 17:
		w.bits(1, 1)
		w.bits(0, 3)
		w.bits(0, 3)
	case window >= 18 && window <= 24:
		w.bits(1, 1)
		w.bits(uint(window-17), 3)
	case window >= 10 && window <= 15:
		w.bits(1, 1)
		w.bits(0, 3)
		w.bits(uint(window-8), 3)
	default:
		w.bits(1, 1)
		w.bits(5, 3) // 22
	}
	for len(b) > 0 {
		n := min(len(b), 1<<16)
		w.bits(0, 1)          // ISLAST: an uncompressed meta-block is never the last
		w.bits(0, 2)          // MNIBBLES: four nibbles
		w.bits(uint(n-1), 16) // MLEN - 1
		w.bits(1, 1)          // ISUNCOMPRESSED
		w.align()
		w.out = append(w.out, b[:n]...)
		b = b[n:]
	}
	w.bits(1, 1) // ISLAST
	w.bits(1, 1) // ISLASTEMPTY
	w.align()
	return w.out
}

// bitWriter writes bits from the least significant on, as Brotli reads them.
type bitWriter struct {
	out  []byte
	acc  uint
	nacc uint
}

func (w *bitWriter) bits(v, n uint) {
	w.acc |= v << w.nacc
	w.nacc += n
	for w.nacc >= 8 {
		w.out = append(w.out, byte(w.acc))
		w.acc >>= 8
		w.nacc -= 8
	}
}

// align writes out the last bits, padded with zeros to a whole byte.
func (w *bitWriter) align() {
	if w.nacc > 0 {
		w.out = append(w.out, byte(w.acc))
		w.acc, w.nacc = 0, 0
	}
}

// zstdFrame is the header of the app's own zstd frames, as far as a
// stored one copies it: Caddy's encoder streams, with no content size, a
// window of its own and a checksum.
type zstdFrame struct {
	known    bool // read off one of the app's frames
	window   byte // its Window_Descriptor; 0 for a single segment
	noSize   bool // it names no content size
	checksum bool // it ends with a checksum of the content
}

// zstdMaxWindow is the most a browser's decoder takes (RFC 9659): a single
// segment's window is its content's size, so a larger one names this.
const zstdMaxWindow = 8 << 20

// readZstdFrame reads the frame header of the app's own zstd stream.
func readZstdFrame(b []byte) zstdFrame {
	if len(b) < 6 || binary.LittleEndian.Uint32(b) != 0xFD2FB528 {
		return zstdFrame{}
	}
	d := b[4]
	if d&3 != 0 || d&0x18 != 0 { // a dictionary, or bits that must be zero
		return zstdFrame{}
	}
	f := zstdFrame{known: true, checksum: d&4 != 0}
	if d&0x20 == 0 {
		f.window = b[5]
		f.noSize = d>>6 == 0
	}
	return f
}

// windowSize is the size a Window_Descriptor names (RFC 8878, 3.1.1.1.2).
func windowSize(desc byte) int {
	log := 10 + int(desc>>3)
	base := 1 << log
	return base + base/8*int(desc&7)
}

// storedZstd is a zstd frame (RFC 8878) of b in raw blocks, with the
// header of the app's frames: by default one segment and its content size
// in four bytes, no checksum, and no window larger than 8 MiB.
func storedZstd(b []byte, like zstdFrame) []byte {
	out := binary.LittleEndian.AppendUint32(nil, 0xFD2FB528)
	check := byte(0)
	if like.checksum {
		check = 4
	}
	window := len(b)
	switch {
	case like.window != 0 && windowSize(like.window) <= zstdMaxWindow:
		window = windowSize(like.window)
		if like.noSize {
			out = append(out, check, like.window)
		} else {
			out = append(out, 2<<6|check, like.window) // its content size in four bytes
			out = binary.LittleEndian.AppendUint32(out, uint32(len(b)))
		}
	case len(b) > zstdMaxWindow:
		window = zstdMaxWindow
		out = append(out, 2<<6|check, byte(23-10)<<3) // a window of 8 MiB
		out = binary.LittleEndian.AppendUint32(out, uint32(len(b)))
	default:
		out = append(out, 2<<6|1<<5|check) // Frame_Content_Size in 4 bytes, Single_Segment
		out = binary.LittleEndian.AppendUint32(out, uint32(len(b)))
	}
	block := min(window, 128<<10) // Block_Maximum_Size
	all := b
	for {
		n := min(len(b), block)
		last := uint32(0)
		if n == len(b) {
			last = 1
		}
		h := last | 0<<1 | uint32(n)<<3 // Raw_Block
		out = append(out, byte(h), byte(h>>8), byte(h>>16))
		out = append(out, b[:n]...)
		b = b[n:]
		if last == 1 {
			break
		}
	}
	if like.checksum {
		out = binary.LittleEndian.AppendUint32(out, uint32(xxh64(all)))
	}
	return out
}

// xxh64 is XXH64 of b with seed 0, whose low four bytes are a zstd frame's
// checksum.
func xxh64(b []byte) uint64 {
	const (
		p1 uint64 = 11400714785074694791
		p2 uint64 = 14029467366897019727
		p3 uint64 = 1609587929392839161
		p4 uint64 = 9650029242287828579
		p5 uint64 = 2870177450012600261
	)
	round := func(acc, v uint64) uint64 {
		acc += v * p2
		acc = bits.RotateLeft64(acc, 31)
		return acc * p1
	}
	merge := func(acc, v uint64) uint64 {
		acc ^= round(0, v)
		return acc*p1 + p4
	}
	n := uint64(len(b))
	var h uint64
	if len(b) >= 32 {
		one, two := p1, p2 // as variables, so that their sum wraps as XXH64's does
		v1, v2, v3, v4 := one+two, two, uint64(0), -one
		for len(b) >= 32 {
			v1 = round(v1, binary.LittleEndian.Uint64(b))
			v2 = round(v2, binary.LittleEndian.Uint64(b[8:]))
			v3 = round(v3, binary.LittleEndian.Uint64(b[16:]))
			v4 = round(v4, binary.LittleEndian.Uint64(b[24:]))
			b = b[32:]
		}
		h = bits.RotateLeft64(v1, 1) + bits.RotateLeft64(v2, 7) + bits.RotateLeft64(v3, 12) + bits.RotateLeft64(v4, 18)
		h = merge(h, v1)
		h = merge(h, v2)
		h = merge(h, v3)
		h = merge(h, v4)
	} else {
		h = p5
	}
	h += n
	for len(b) >= 8 {
		h ^= round(0, binary.LittleEndian.Uint64(b))
		h = bits.RotateLeft64(h, 27)*p1 + p4
		b = b[8:]
	}
	if len(b) >= 4 {
		h ^= uint64(binary.LittleEndian.Uint32(b)) * p1
		h = bits.RotateLeft64(h, 23)*p2 + p3
		b = b[4:]
	}
	for _, c := range b {
		h ^= uint64(c) * p5
		h = bits.RotateLeft64(h, 11) * p1
	}
	h ^= h >> 33
	h *= p2
	h ^= h >> 29
	h *= p3
	h ^= h >> 32
	return h
}
