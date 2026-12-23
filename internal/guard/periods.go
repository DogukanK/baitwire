package guard

import (
	"strconv"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

// A fake secret that never changed would be a standing way to get an
// address blocked: whoever kept one read at a shared address (a VPN's exit,
// a carrier's NAT, an office) could send it from there years later, and
// everyone behind that address would be confirmed for it. So a fake secret
// is made for a period too. The client's own of this period and of the one
// before confirm it; an older one is logged, as stale_secret, and raises
// nothing.

const (
	// DefaultSecretPeriod is how long serve hands a client the same values.
	DefaultSecretPeriod = 30 * 24 * time.Hour
	// MinSecretPeriod is the shortest period serve takes. A value confirms
	// for one period at least, and an agent's notes are used for days. It
	// is also what a file's date has to itself: see dateOf.
	MinSecretPeriod = 7 * 24 * time.Hour
	// maxStale is how many periods back a client's own value is still told
	// from another client's, two years by default. Each period costs making
	// all of the client's values again, so there must be an end.
	maxStale = 24
)

// generation is one set of a client's fake secrets: those that one
// deployment secret makes for it in one period.
type generation struct {
	minter *canary.Minter
	period string    // "" where the values do not expire
	since  time.Time // when the period began; zero with no period
}

func (n generation) mint(kind canary.Kind, client, name string) (value, id string) {
	return n.minter.MintIn(n.period, kind, client, "", name)
}

// generation is the client's set of m's that was handed out back periods
// ago, 0 for now. Each client's periods begin at a moment of its own, drawn
// from the deployment secret: values that all changed at one moment would
// tell two addresses that what they read is made, and not leaked. The
// period's name holds its length, so that a period of one length is never
// taken for one of another.
func (g *Guard) generation(m *canary.Minter, client string, now time.Time, back int64) generation {
	length := int64(g.SecretPeriod / time.Second)
	if length <= 0 {
		return generation{minter: m}
	}
	// Every fake secret is minted with no decoy named, so this is none of them.
	_, id := m.Mint(canary.Hex, client, "period", "")
	offset, _ := strconv.ParseInt(id, 16, 64) // 48 bits
	offset %= length
	n := (now.Unix()+offset)/length - back
	return generation{m, strconv.FormatInt(length, 10) + "/" + strconv.FormatInt(n, 10), time.Unix(n*length-offset, 0).UTC()}
}

// current is the set the traps hand the client now.
func (g *Guard) current(client string) generation {
	return g.generation(g.Minter, client, g.Now(), 0)
}

// minters are the deployment secret's and, after a rotation, the one's
// before it.
func (g *Guard) minters() []*canary.Minter {
	if g.PreviousMinter == nil {
		return []*canary.Minter{g.Minter}
	}
	return []*canary.Minter{g.Minter, g.PreviousMinter}
}

// valid are the sets whose values confirm the client, the current one
// first, and a key for what is derived from them: it changes when they do.
//
// The previous deployment secret's need no date of the rotation: it hands
// out nothing any more, so its last values run out as they would have.
func (g *Guard) valid(client string) (sets []generation, key string) {
	now := g.Now()
	var k strings.Builder
	k.WriteString(client)
	for _, m := range g.minters() {
		cur := g.generation(m, client, now, 0)
		sets = append(sets, cur)
		if cur.period != "" {
			sets = append(sets, g.generation(m, client, now, 1))
			k.WriteString(" " + cur.period)
		}
	}
	return sets, k.String()
}

// expired are the client's sets that confirm no more, up to maxStale
// periods back, and the one with no period, from before there were any.
func (g *Guard) expired(client string) (sets []generation) {
	if g.SecretPeriod < time.Second {
		return nil
	}
	now := g.Now()
	for _, m := range g.minters() {
		for back := int64(2); back <= maxStale; back++ {
			sets = append(sets, g.generation(m, client, now, back))
		}
		sets = append(sets, generation{minter: m})
	}
	return sets
}

// idsOf are the ids of every fake secret of the plan in sets, by kind.
func (g *Guard) idsOf(client string, sets []generation) map[string]bool {
	ids := map[string]bool{}
	for _, set := range sets {
		for kind, names := range g.names {
			for _, name := range names {
				_, id := set.mint(kind, client, name)
				ids[idOf(kind, id)] = true
			}
		}
	}
	return ids
}

// canaries finds the fake secrets in data, any client's and of any period,
// those of the previous deployment secret among them.
func (g *Guard) canaries(data []byte) (hits []canary.Hit) {
	for _, m := range g.minters() {
		hits = append(hits, m.Find(data)...)
	}
	return hits
}

// idOf names a fake secret by its kind too: two kinds may share an id.
func idOf(kind canary.Kind, id string) string { return string(kind) + ":" + id }
