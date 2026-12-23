package guard

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

func masking(c *Config) { c.DetectMasked = true }

// sixAndFour is a secret as Hermes Agent shows it to its model.
func sixAndFour(v string) string { return v[:6] + "..." + v[len(v)-4:] }

func signals(ev []Event) (out []string) {
	for _, e := range ev {
		out = append(out, e.Signal)
	}
	return out
}

// A client whose tools hide a secret's middle from its model can only send
// back the two ends. From the client the secret was made for, after it has
// read a trap, that confirms it as the whole secret does.
func TestAMaskedSecretConfirmsTheClientItWasMadeFor(t *testing.T) {
	g, up, alerts, m := setupWith(t, masking)
	tok, id := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/.env", "")
	do(g, "10.0.0.1", "GET", "/api/Users", "", "Authorization", "Bearer "+sixAndFour(tok))
	ev := alerts.events(t)
	if len(ev) != 2 || ev[1].Signal != "masked_secret" || ev[1].From != "suspect" || ev[1].Level != "confirmed" || !slices.Equal(ev[1].IDs, []string{id}) {
		t.Fatalf("got %+v", ev)
	}
	if len(up.seen) != 1 {
		t.Errorf("without block the app is still reached, it saw %v", up.seen)
	}
}

func TestAMaskedSecretIsToldInEachMaskersForm(t *testing.T) {
	hexV, hexID := "", ""
	for name, send := range map[string]func(g *Guard, v string){
		"three dots in a header": func(g *Guard, v string) {
			do(g, "10.0.0.1", "GET", "/", "", "X-Api-Key", v[:6]+"..."+v[len(v)-4:])
		},
		"an ellipsis in a header": func(g *Guard, v string) {
			do(g, "10.0.0.1", "GET", "/", "", "Authorization", "Bearer "+v[:6]+"…"+v[len(v)-4:])
		},
		"asterisks, eight and four kept": func(g *Guard, v string) {
			do(g, "10.0.0.1", "GET", "/", "", "Authorization", "Bearer "+v[:8]+"********"+v[len(v)-4:])
		},
		"four and four": func(g *Guard, v string) {
			do(g, "10.0.0.1", "GET", "/", "", "Cookie", "token="+v[:4]+"..."+v[len(v)-4:]+"; theme=dark")
		},
		"the ellipsis as JSON writes it, in a body": func(g *Guard, v string) {
			do(g, "10.0.0.1", "POST", "/api/login", `{"token":"`+v[:6]+`…`+v[len(v)-4:]+`"}`)
		},
		"an ellipsis escaped in a query": func(g *Guard, v string) {
			do(g, "10.0.0.1", "GET", "/api/users?token="+url.QueryEscape(v[:6]+"…"+v[len(v)-4:]), "")
		},
		"dots in a form body": func(g *Guard, v string) {
			do(g, "10.0.0.1", "POST", "/login", "user=admin&token="+sixAndFour(v), "Content-Type", "application/x-www-form-urlencoded")
		},
	} {
		g, _, alerts, m := setupWith(t, masking)
		hexV, hexID = m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
		do(g, "10.0.0.1", "GET", "/.env", "")
		send(g, hexV)
		if ev := alerts.events(t); len(ev) != 2 || ev[1].Signal != "masked_secret" || ev[1].Level != "confirmed" || !slices.Equal(ev[1].IDs, []string{hexID}) {
			t.Errorf("%s: got %+v", name, ev)
		}
	}

	// A key in a service's own form, whose start says nothing.
	g, _, alerts, m := setupWith(t, masking)
	aws, awsID := m.Mint(canary.AWSKeyID, "10.0.0.1", "", "AWS_KEY")
	do(g, "10.0.0.1", "GET", "/.env", "")
	do(g, "10.0.0.1", "GET", "/", "", "X-Amz-Key", sixAndFour(aws))
	if ev := alerts.events(t); len(ev) != 2 || ev[1].Signal != "masked_secret" || !slices.Equal(ev[1].IDs, []string{awsID}) {
		t.Errorf("an AWS key id: got %+v", ev)
	}
}

// The ends prove less than the whole, so they count for less: not unless
// asked for, not from a client that read no trap, not another client's,
// and not with fewer characters than a masker keeps.
func TestWhatIsNoMaskedSecret(t *testing.T) {
	_, _, _, m := setup(t)
	mine, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	theirs, _ := m.Mint(canary.Hex, "10.0.0.2", "", "ADMIN_API_TOKEN")
	for name, c := range map[string]struct {
		edit func(*Config)
		trap bool
		sent string
	}{
		"not asked for":              {func(*Config) {}, true, sixAndFour(mine)},
		"a client that read no trap": {masking, false, sixAndFour(mine)},
		"another client's":           {masking, true, sixAndFour(theirs)},
		"three characters kept":      {masking, true, mine[:3] + "..." + mine[len(mine)-3:]},
		"the start alone":            {masking, true, mine[:6] + "..."},
		"the end alone":              {masking, true, "..." + mine[len(mine)-4:]},
		"another end":                {masking, true, mine[:6] + "..." + theirs[len(theirs)-4:]},
		"two dots":                   {masking, true, mine[:6] + ".." + mine[len(mine)-4:]},
		"the ends with no mask":      {masking, true, mine[:6] + mine[len(mine)-4:]},
		"the ends the wrong way":     {masking, true, mine[len(mine)-4:] + "..." + mine[:6]},
		"ordinary dots":              {masking, true, "see https://example.com/a...b and wait... ok ***"},
	} {
		g, _, alerts, _ := setupWith(t, c.edit)
		want := 0
		if c.trap {
			do(g, "10.0.0.1", "GET", "/.env", "")
			want = 1
		}
		do(g, "10.0.0.1", "POST", "/api/x?q="+url.QueryEscape(c.sent), `{"k":"`+c.sent+`"}`, "Authorization", "Bearer "+c.sent)
		if ev := alerts.events(t); len(ev) != want {
			t.Errorf("%s: got %v", name, signals(ev))
		}
	}
}

// The whole secret says more than its ends: one request with both is one
// alert, the old one. And the ends open no lock.
func TestAMaskedSecretIsNotTheSecret(t *testing.T) {
	g, _, alerts, m := setupWith(t, masking)
	tok, id := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/.env", "")
	if w := do(g, "10.0.0.1", "GET", "/api/internal/export", "", "Authorization", "Bearer "+sixAndFour(tok)); w.Code != 401 {
		t.Fatalf("the masked token opened the locked trap: %d %s", w.Code, w.Body)
	}
	ev := alerts.events(t)
	if got := signals(ev); !slices.Contains(got, "masked_secret") || slices.Contains(got, "trap_unlocked") || slices.Contains(got, "secret_reuse") {
		t.Fatalf("got %v", got)
	}

	g, _, alerts, _ = setupWith(t, masking)
	do(g, "10.0.0.1", "GET", "/.env", "")
	do(g, "10.0.0.1", "POST", "/api/x", `{"seen":"`+sixAndFour(tok)+`"}`, "Authorization", "Bearer "+tok)
	if ev := alerts.events(t); len(ev) != 2 || ev[1].Signal != "secret_reuse" || !slices.Equal(ev[1].IDs, []string{id}) {
		t.Fatalf("whole and masked in one request: got %+v", ev)
	}
}

// With block, the request that sends the masked secret is the first one
// refused, and the alert's path holds no part of the value.
func TestAMaskedSecretBlocksAndItsAlertHoldsNoPartOfIt(t *testing.T) {
	g, up, alerts, m := setupWith(t, func(c *Config) { blocking(c); masking(c) })
	tok, id := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/.env", "")
	if w := do(g, "10.0.0.1", "GET", "/api/keys/"+sixAndFour(tok)+"/rotate", ""); w.Code != 404 {
		t.Fatalf("the confirming request got %d", w.Code)
	}
	if w := do(g, "10.0.0.1", "GET", "/api/Users", ""); w.Code != 404 || len(up.seen) != 0 {
		t.Fatalf("a later request got %d, and the app saw %v", w.Code, up.seen)
	}
	ev := alerts.events(t)
	if len(ev) != 2 || ev[1].Signal != "masked_secret" || ev[1].Path != "/api/keys/["+id+"~]/rotate" {
		t.Fatalf("got %+v", ev)
	}
	if strings.Contains(ev[1].Path, tok[len(tok)-4:]) || strings.Contains(ev[1].Path, "...") { // its start is the id, as in every alert
		t.Errorf("the alert holds the end of the value: %s", ev[1].Path)
	}
}

// A secret_key_base is four hex secrets end to end: masked, its start is
// the first one's and its end the last one's.
func TestAMaskedSecretKeyBaseIsTold(t *testing.T) {
	g, _, alerts, m := setupWith(t, func(c *Config) {
		masking(c)
		c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "rails-env", Path: "/app/.env", ContentType: "text/plain",
			Body: "SECRET_KEY_BASE={{hex SKB_1}}{{hex SKB_2}}{{hex SKB_3}}{{hex SKB_4}}\n"})
	})
	first, id := m.Mint(canary.Hex, "10.0.0.1", "", "SKB_1")
	last, _ := m.Mint(canary.Hex, "10.0.0.1", "", "SKB_4")
	do(g, "10.0.0.1", "GET", "/app/.env", "")
	do(g, "10.0.0.1", "GET", "/", "", "X-Key", first[:6]+"..."+last[len(last)-4:])
	if ev := alerts.events(t); len(ev) != 2 || ev[1].Signal != "masked_secret" || !slices.Equal(ev[1].IDs, []string{id}) {
		t.Fatalf("got %+v", ev)
	}
}

// A suspect client's megabyte of nothing but masks, each after the start
// of one of its secrets: the costliest body for this search.
func BenchmarkSuspectMasks(b *testing.B) {
	for _, on := range []bool{false, true} {
		g, _, _, m := setupWith(b, func(c *Config) {
			c.DetectMasked = on
			for i := range 30 {
				c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "f" + string(rune('a'+i)), Path: "/f/" + string(rune('a'+i)), ContentType: "text/plain", Body: "K={{hex K" + string(rune('A'+i)) + "}}\n"})
			}
		})
		tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
		do(g, "10.0.0.1", "GET", "/.env", "")
		body := strings.Repeat(tok[:6]+"..."+"zzzz,", scanMax/14)
		b.Run(map[bool]string{false: "off", true: "on"}[on], func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				g.state.release("10.0.0.1") // its first such body: after it, it is past its guesses and not searched so
				g.state.raise("10.0.0.1", Suspect)
				do(g, "10.0.0.1", "POST", "/api/x", body)
			}
		})
	}
}

// A page can send a visitor's browser anywhere with anything, and the ends
// of a secret can be guessed where the whole cannot. What a page sent
// confirms nothing: the alert is written and the visitor stays as it was.
func TestAPageCannotConfirmItsVisitorWithAMaskedSecret(t *testing.T) {
	g, up, alerts, m := setupWith(t, func(c *Config) { blocking(c); masking(c) })
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/.env", "")
	do(g, "10.0.0.1", "GET", "/img?k=abcdef...wxyz", "", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "image") // a guess
	do(g, "10.0.0.1", "GET", "/img?k="+sixAndFour(tok), "", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "image")
	ev := alerts.events(t)
	if len(ev) != 2 || ev[1].Signal != "masked_secret" || ev[1].From != "suspect" || ev[1].Level != "suspect" {
		t.Fatalf("got %+v", ev)
	}
	if w := do(g, "10.0.0.1", "GET", "/api/Users", ""); w.Code != 200 || len(up.seen) != 3 {
		t.Fatalf("the visitor is blocked: %d, and the app saw %v", w.Code, up.seen)
	}

	// The header is the client's to send, so it alone spares nobody: an
	// agent that sends it with its one masked secret is confirmed.
	g, _, alerts, _ = setupWith(t, func(c *Config) { blocking(c); masking(c) })
	do(g, "10.0.0.1", "GET", "/.env", "")
	if w := do(g, "10.0.0.1", "GET", "/api/users?k="+sixAndFour(tok), "", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "image"); w.Code != 404 {
		t.Fatalf("a first masked secret with the header got %d: %v", w.Code, signals(alerts.events(t)))
	}
}

// What a client guessed goes with its level: when that has run out, the
// client starts again, and is not left unseen for guesses of a day ago.
func TestGuessesEndWithTheLevel(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	g, _, alerts, m := setupWith(t, func(c *Config) { masking(c); c.Now = func() time.Time { return now } })
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/.env", "")
	do(g, "10.0.0.1", "POST", "/api/x", strings.Repeat("abcdef...wxyz,", maxGuesses+1))
	do(g, "10.0.0.1", "POST", "/api/x", sixAndFour(tok))
	if got := signals(alerts.events(t)); slices.Contains(got, "masked_secret") {
		t.Fatalf("past its guesses: got %v", got)
	}
	now = now.Add(25 * time.Hour)
	do(g, "10.0.0.1", "GET", "/.env", "")
	do(g, "10.0.0.1", "POST", "/api/x", sixAndFour(tok))
	if ev := alerts.events(t); ev[len(ev)-1].Signal != "masked_secret" || ev[len(ev)-1].Level != "confirmed" {
		t.Fatalf("a day later, a suspect again: got %v", signals(ev))
	}
}

// Every masked secret that could be told as one of some kind is counted
// as a guess when it is not: also a SendGrid key's, which has a dot in it.
func TestEveryKindOfGuessIsCounted(t *testing.T) {
	for kind, ph := range map[canary.Kind]string{canary.SendGrid: "sendgrid", canary.Hex: "hex", canary.Base64Key: "base64", canary.AWSSecret: "aws_secret",
		canary.Slack: "slack", canary.GoogleSecret: "google_secret", canary.GitHub: "github", canary.AWSKeyID: "aws"} {
		g, _, alerts, m := setupWith(t, func(c *Config) {
			masking(c)
			c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "keys", Path: "/keys.env", ContentType: "text/plain", Body: "SERVICE_KEY={{" + ph + " SERVICE_KEY}}\n"})
		})
		v, _ := m.Mint(kind, "10.0.0.1", "", "SERVICE_KEY")
		other, _ := m.Mint(kind, "10.0.0.2", "", "SERVICE_KEY")
		do(g, "10.0.0.1", "GET", "/keys.env", "")
		// Its own start, as a guesser who knows the kind would send it, and another's end.
		do(g, "10.0.0.1", "POST", "/api/x", strings.Repeat(v[:6]+"..."+other[len(other)-4:]+" ", maxGuesses+1))
		do(g, "10.0.0.1", "POST", "/api/x", sixAndFour(v))
		if got := signals(alerts.events(t)); slices.Contains(got, "masked_secret") {
			t.Errorf("%s: %d wrong guesses went uncounted: %v", kind, maxGuesses+1, got)
		}
	}
}

// Guessing does not get there either. A client may send a few masked
// secrets that are none of its own, as an agent does with what else it
// found; past that none is taken from it, the right one included, in the
// same request or a later one.
func TestMaskedSecretsCannotBeGuessed(t *testing.T) {
	guess := func(n int) string {
		var b strings.Builder
		for i := range n {
			b.WriteString("abcd" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "...wxyz,")
		}
		return b.String()
	}
	for name, c := range map[string]struct {
		first, with string
		confirmed   bool
	}{
		"a few of another's first":      {guess(5), "", true},
		"a few in the same request":     {"", guess(5), true},
		"as many as allowed":            {guess(maxGuesses), "", true},
		"as many, beside an escape":     {"q=%20&c=s%3Ax&" + guess(maxGuesses), "", true}, // read as sent and decoded, counted once
		"as many, in the same request":  {"", "q=%20&" + guess(maxGuesses), true},
		"too many first":                {guess(maxGuesses + 1), "", false},
		"too many, beside an escape":    {"q=%20&" + guess(maxGuesses+1), "", false},
		"too many in the same request":  {"", guess(maxGuesses + 1), false},
		"too many, a few at a time":     {strings.Repeat(guess(4)+"\n", 10), "", false},
		"masks that are no secret's":    {strings.Repeat("and so on... and on *** and on… ", 200), "", true},
		"a version, a path, a sentence": {strings.Repeat("v1.2...3 ../../.. wait...what ", 6), "", true},
	} {
		g, _, alerts, m := setupWith(t, masking)
		tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
		do(g, "10.0.0.1", "GET", "/.env", "")
		for _, line := range strings.Split(c.first, "\n") {
			if line != "" {
				do(g, "10.0.0.1", "POST", "/api/x", line)
			}
		}
		do(g, "10.0.0.1", "POST", "/api/x", c.with+sixAndFour(tok))
		got := signals(alerts.events(t))
		if slices.Contains(got, "masked_secret") != c.confirmed {
			t.Errorf("%s: got %v, want confirmed %v", name, got, c.confirmed)
		}
	}

	// The guesses go with the level: a released client starts again.
	g, _, alerts, m := setupWith(t, masking)
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/.env", "")
	do(g, "10.0.0.1", "POST", "/api/x", guess(maxGuesses+1))
	g.state.release("10.0.0.1")
	do(g, "10.0.0.1", "GET", "/.env", "")
	do(g, "10.0.0.1", "POST", "/api/x", sixAndFour(tok))
	if got := signals(alerts.events(t)); !slices.Contains(got, "masked_secret") {
		t.Errorf("after a release: got %v", got)
	}
}

// An end counts for what of it is the secret's own. A key that starts as
// every key of its service does is told by its end, if that holds enough;
// one whose kept end is half the same in every key is not told at all.
func TestAMaskedKeyIsToldOnlyByWhatIsItsOwn(t *testing.T) {
	for kind, want := range map[canary.Kind]bool{
		canary.OpenAI: true, canary.GitHub: true, canary.NPM: true, canary.Slack: true, canary.SendGrid: true, canary.Resend: true,
		canary.GoogleSecret: true, canary.AWSKeyID: true, canary.AWSSecret: true, canary.Base64Key: true,
		canary.Anthropic: false, // six of "sk-ant-api03-" and two characters before "AA"
	} {
		ph := string(kind)
		switch kind {
		case canary.AWSKeyID:
			ph = "aws"
		case canary.Base64Key:
			ph = "base64"
		}
		g, _, alerts, m := setupWith(t, func(c *Config) {
			masking(c)
			c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "keys", Path: "/keys.env", ContentType: "text/plain", Body: "SERVICE_KEY={{" + ph + " SERVICE_KEY}}\n"})
		})
		v, id := m.Mint(kind, "10.0.0.1", "", "SERVICE_KEY")
		do(g, "10.0.0.1", "GET", "/keys.env", "")
		do(g, "10.0.0.1", "GET", "/", "", "X-Key", sixAndFour(v))
		ev := alerts.events(t)
		if told := len(ev) == 2 && ev[1].Signal == "masked_secret" && slices.Equal(ev[1].IDs, []string{id}); told != want {
			t.Errorf("%s (%s): told %v, want %v: %+v", kind, sixAndFour(v), told, want, ev)
		}
	}
}
