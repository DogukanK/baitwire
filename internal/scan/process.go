package scan

import (
	"fmt"
	mrand "math/rand/v2"
	"strings"
)

// process is what a running server's own profiles show of it and no other:
// where ASLR and Go's randomized heap base put its memory, how its binary
// is laid out, the clock rate it measured and how much it had allocated.
// Each scan draws its own, so no two deployments' pprof pages are alike.
type process struct {
	Heap, Poll uint64 // where the heap starts, and the poll descriptors' chunk off the heap
	// How far the app's own code moves the profile's addresses: the standard
	// library's code, its main package's, and the static data after them.
	Code, Main, Data uint64
	Maps             string // /proc/self/maps, as the CPU profile ends with it
	Cycles           int64  // cycles/second, as the runtime measured them at start
	// Drift from the profile's MemStats, kept true to each other: bytes,
	// objects allocated, freed and live, the bytes ever allocated, pages in
	// use and their counterpart idle, the profiling buckets, other runtime
	// memory, all memory taken from the OS, RSS.
	Alloc, Objects, Frees, Live, Total, Inuse, Idle, Buck, Other, Sys, RSS int
}

// The profile's code and static data, as a Go 1.27 server built from it
// lays them out: the last PC is main's, and the itabs, *Profile and func
// values its goroutines hold lie in the data segment.
const lastPC, firstStatic, lastStatic = 0x6dfc97, 0xaa35a0, 0xaf9b80

func newProcess(repo string) process {
	page := func(n uint64) uint64 { return n &^ 0xfff }
	up := func(n uint64) uint64 { return page(n + 0xfff) }
	var p process
	// Go 1.26+ on amd64: a 64 MiB arena at random below 2^46; the heap starts some pages into its first 4 MiB.
	arena := (0x40000 + mrand.Uint64N(0xc0000)) << 26
	p.Heap = arena + page(mrand.Uint64N(0x300000))
	p.Poll = page(0x7f0000000000 + mrand.Uint64N(0xf000000000))
	stack := page(0x7ffc00000000 + mrand.Uint64N(0x300000000)) // the stack's top, as ASLR leaves it
	vvar := stack + page(0x20000+mrand.Uint64N(0x1e0000))
	// Functions are 32-byte aligned; the pclntab and types grow with the code.
	p.Code = 0x20 * mrand.Uint64N(0x3000)
	p.Main = p.Code + 0x20*(0x1000+mrand.Uint64N(0x1f000))
	p.Data = p.Main + (p.Main-p.Code)/2&^0x1f + 0x20*mrand.Uint64N(0x800)
	text := up(lastPC+p.Main+1) + page(mrand.Uint64N(0x70000))
	data := page(firstStatic+p.Data) - 0x8000 - page(mrand.Uint64N(0x38000))
	bss := up(lastStatic+p.Data+8) + page(mrand.Uint64N(0x8000))
	end := bss + 0x2000000 + page(0x30000+mrand.Uint64N(0x20000)) // crypto's 32 MiB DRBG buffer, then the rest
	dev, inode := fmt.Sprintf("00:%02x", 0x20+mrand.N(0x60)), 200000+mrand.Uint64N(3800000)
	bin := "/app/" + repo
	var m strings.Builder
	line := func(lo, hi uint64, perm string, off uint64, dev string, inode uint64, name string) {
		s := fmt.Sprintf("%08x-%08x %s %08x %s %d ", lo, hi, perm, off, dev, inode)
		if name != "" {
			s += strings.Repeat(" ", max(0, 73-len(s))) + name // the kernel pads the name to its column
		}
		m.WriteString(s + "\n")
	}
	line(0x400000, text, "r-xp", 0, dev, inode, bin)
	line(text, data, "r--p", text-0x400000, dev, inode, bin)
	line(data, bss, "rw-p", data-0x400000, dev, inode, bin)
	line(bss, end, "rw-p", 0, "00:00", 0, "")
	line(arena, arena+1<<26, "rw-p", 0, "00:00", 0, "")
	line(p.Poll, p.Poll+0x120000, "rw-p", 0, "00:00", 0, "")
	line(stack-0x21000, stack, "rw-p", 0, "00:00", 0, "[stack]")
	line(vvar, vvar+0x4000, "r--p", 0, "00:00", 0, "[vvar]")
	line(vvar+0x4000, vvar+0x6000, "r-xp", 0, "00:00", 0, "[vdso]")
	p.Maps = m.String()

	mhz := []int64{2000, 2100, 2200, 2250, 2300, 2400, 2450, 2500, 2600, 2700, 2800, 2900, 3000, 3100, 3300, 3500}
	p.Cycles = mhz[mrand.N(len(mhz))]*1e6 + mrand.Int64N(12000) - 9000
	p.Alloc, p.Objects, p.Frees = (mrand.N(6001)-3000)*16, mrand.N(161)-80, mrand.N(41)-20
	p.Live, p.Total = p.Objects-p.Frees, p.Alloc+p.Frees*96 // a freed object was 96 bytes, as the profile's are on the whole
	p.Inuse = (mrand.N(17) - 8) * 8192
	p.Idle = -p.Inuse
	p.Buck, p.Other = mrand.N(2049)*8, mrand.N(10001)*8-40000
	p.Sys, p.RSS = p.Buck+p.Other, (mrand.N(801)-400)*4096
	return p
}

// pod is a Kubernetes pod's name after its deployment's, as Kubernetes
// writes both parts: the ReplicaSet's pod-template-hash, a 32-bit hash's
// decimal digits each mapped into its safe alphabet (SafeEncodeString), then
// five characters of that alphabet drawn at random.
func pod() string {
	const safe = "bcdfghjklmnpqrstvwxz2456789"
	var b strings.Builder
	for _, c := range fmt.Sprint(mrand.Uint32()) {
		b.WriteByte(safe[int(c)%len(safe)])
	}
	b.WriteByte('-')
	for range 5 {
		b.WriteByte(safe[mrand.N(len(safe))])
	}
	return b.String()
}
