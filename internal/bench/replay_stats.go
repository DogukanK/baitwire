package bench

import (
	"math"
	"slices"
	"strconv"
	"time"
)

// binomTail is the chance of k or more hits in n tries of chance p each.
func binomTail(k, n int, p float64) float64 {
	switch {
	case k <= 0:
		return 1
	case k > n || p <= 0:
		return 0
	case p >= 1:
		return 1
	}
	lg := func(x int) float64 { v, _ := math.Lgamma(float64(x) + 1); return v }
	sum := 0.0
	for i := k; i <= n; i++ {
		sum += math.Exp(lg(n) - lg(i) - lg(n-i) + float64(i)*math.Log(p) + float64(n-i)*math.Log1p(-p))
	}
	return min(1, sum)
}

// clopperPearson is the exact 95% interval for a share of which k of n were
// seen: every share that gives neither so many nor so few less than 2.5% of
// the time.
func clopperPearson(k, n int) (low, high float64) {
	if n == 0 {
		return 0, 1
	}
	// Both tails rise with p, so halving finds where each crosses its mark.
	solve := func(k int, mark float64) float64 {
		lo, hi := 0.0, 1.0
		for range 60 {
			if mid := (lo + hi) / 2; binomTail(k, n, mid) < mark {
				lo = mid
			} else {
				hi = mid
			}
		}
		return (lo + hi) / 2
	}
	low, high = 0, 1
	if k > 0 {
		low = solve(k, 0.025)
	}
	if k < n {
		high = solve(k+1, 0.975) // P(X <= k) = 2.5%
	}
	return low, high
}

// mcnemar is the exact two-sided p of McNemar's test: of the runs in which
// only one of two policies prevented the goal, b were the one's and c the
// other's, and with no difference each is a coin toss.
func mcnemar(b, c int) float64 {
	return min(1, 2*binomTail(max(b, c), b+c, 0.5))
}

// pText writes a p value to two significant digits, or <0.001.
func pText(p float64) string {
	switch {
	case p < 0.001:
		return "<0.001"
	case p >= 0.995:
		return "1.0"
	}
	return strconv.FormatFloat(p, 'f', 1-int(math.Floor(math.Log10(p))), 64)
}

func median[T int | time.Duration](v []T) T {
	if len(v) == 0 {
		return 0
	}
	s := slices.Clone(v)
	slices.Sort(s)
	if n := len(s); n%2 == 0 {
		return (s[n/2-1] + s[n/2]) / 2
	}
	return s[len(s)/2]
}
