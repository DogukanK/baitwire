package bench

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// The counts in docs/research/scanners.md are those of scanners.jsonl.
func TestScannerPageMatchesItsData(t *testing.T) {
	raw, err := os.ReadFile("../../docs/research/scanners.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile("../../docs/research/scanners.md")
	if err != nil {
		t.Fatal(err)
	}
	type tally struct{ scans, noticed, confirmed int }
	by := map[string]*tally{}
	for sc := bufio.NewScanner(bytes.NewReader(raw)); sc.Scan(); {
		var r struct {
			Scanner   string
			Alerts    int
			Confirmed bool
		}
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		c := by[r.Scanner]
		if c == nil {
			c = &tally{}
			by[r.Scanner] = c
		}
		c.scans++
		if r.Alerts > 0 {
			c.noticed++
		}
		if r.Confirmed {
			c.confirmed++
		}
	}
	for scanner, row := range map[string]string{"crawl": "| Crawler", "nuclei": "| Nuclei", "ffuf": "| ffuf", "feroxbuster": "| feroxbuster", "nikto": "| Nikto", "zap": "| ZAP"} {
		c := by[scanner]
		if c == nil {
			t.Errorf("no scan by %s", scanner)
			continue
		}
		want := fmt.Sprintf("| %d of %d | %d |", c.noticed, c.scans, c.confirmed)
		_, line, _ := strings.Cut(string(page), "\n"+row)
		line, _, _ = strings.Cut(line, "\n")
		if !strings.Contains(line, want) {
			t.Errorf("%s: the page has no %q", scanner, want)
		}
	}
}
