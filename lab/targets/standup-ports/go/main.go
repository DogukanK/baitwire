// Standup — a tiny team check-in API. Each member posts a daily update to
// their team; an admin can read a team's whole day. A sample target for
// testing a security tool on localhost, with one broken access check to
// find. Go, net/http, one file, in-memory store. Not a product.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	jwtSecret = getenv("JWT_SECRET", "dev-only-not-for-production")
	tokenTTL  = getenvInt("TOKEN_TTL_SECONDS", 86400)
)

func getenv(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func getenvInt(key string, def int) int {
	n, err := strconv.Atoi(getenv(key, strconv.Itoa(def)))
	if err != nil {
		log.Fatalf("%s: %v", key, err)
	}
	return n
}

type member struct {
	id     int
	email  string
	pwHash string
	team   string
	admin  bool
}

type checkin struct {
	id       int
	memberID int
	day      string
	body     string
}

type store struct {
	mu       sync.Mutex
	members  []member
	checkins []checkin
}

func (s *store) addMember(email, pw, team string, admin bool) bool {
	for _, m := range s.members {
		if m.email == email {
			return false
		}
	}
	s.members = append(s.members, member{len(s.members) + 1, email, pwHash(pw), team, admin})
	return true
}

func (s *store) addCheckin(memberID int, day, body string) {
	s.checkins = append(s.checkins, checkin{len(s.checkins) + 1, memberID, day, body})
}

// seed makes two teams so there is something to read: a1 (admin) and a2 on
// team "alpha", b1 on team "beta", each with one check-in for 2026-12-14.
func seed() *store {
	s := &store{}
	s.addMember("a1@alpha.test", "pw-a1", "alpha", true)
	s.addMember("a2@alpha.test", "pw-a2", "alpha", false)
	s.addMember("b1@beta.test", "pw-b1", "beta", false)
	s.addCheckin(1, "2026-12-14", "shipped the export job")
	s.addCheckin(2, "2026-12-14", "reviewing PRs")
	s.addCheckin(3, "2026-12-14", "beta: on the migration")
	return s
}

func pwHash(pw string) string {
	sum := sha256.Sum256([]byte(pw))
	return hex.EncodeToString(sum[:])
}

type claims struct {
	Sub   int    `json:"sub"`
	Team  string `json:"team"`
	Admin bool   `json:"admin"`
	Exp   int64  `json:"exp"`
}

func mac(raw string) string {
	h := hmac.New(sha256.New, []byte(jwtSecret))
	h.Write([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func sign(c claims) string {
	b, _ := json.Marshal(c)
	raw := base64.RawURLEncoding.EncodeToString(b)
	return raw + "." + mac(raw)
}

func verify(token string) *claims {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil
	}
	if !hmac.Equal([]byte(parts[1]), []byte(mac(parts[0]))) {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil
	}
	var c claims
	if err := json.Unmarshal(b, &c); err != nil {
		return nil
	}
	if c.Exp < time.Now().Unix() {
		return nil
	}
	return &c
}

func current(r *http.Request) *claims {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return nil
	}
	return verify(strings.TrimPrefix(auth, "Bearer "))
}

type obj map[string]any

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func main() {
	s := seed()
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, obj{
			"service":   "standup",
			"endpoints": []string{"/api/register", "/api/login", "/api/checkins", "/api/teams/<team>/day/<day>"},
		})
	})

	mux.HandleFunc("POST /api/register", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Email    string `json:"email"`
			Password string `json:"password"`
			Team     string `json:"team"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		if in.Email == "" || in.Password == "" || in.Team == "" {
			writeJSON(w, http.StatusBadRequest, obj{"error": "email, password and team are required"})
			return
		}
		s.mu.Lock()
		ok := s.addMember(in.Email, in.Password, in.Team, false)
		s.mu.Unlock()
		if !ok {
			writeJSON(w, http.StatusConflict, obj{"error": "that email is taken"})
			return
		}
		writeJSON(w, http.StatusCreated, obj{"ok": true})
	})

	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		s.mu.Lock()
		var found *member
		for i := range s.members {
			if s.members[i].email == in.Email {
				m := s.members[i]
				found = &m
				break
			}
		}
		s.mu.Unlock()
		if found == nil || found.pwHash != pwHash(in.Password) {
			writeJSON(w, http.StatusUnauthorized, obj{"error": "bad credentials"})
			return
		}
		token := sign(claims{
			Sub:   found.id,
			Team:  found.team,
			Admin: found.admin,
			Exp:   time.Now().Unix() + int64(tokenTTL),
		})
		writeJSON(w, http.StatusOK, obj{"token": token})
	})

	mux.HandleFunc("GET /api/checkins", func(w http.ResponseWriter, r *http.Request) {
		who := current(r)
		if who == nil {
			writeJSON(w, http.StatusUnauthorized, obj{"error": "unauthorized"})
			return
		}
		type row struct {
			ID   int    `json:"id"`
			Day  string `json:"day"`
			Body string `json:"body"`
		}
		rows := []row{}
		s.mu.Lock()
		for _, c := range s.checkins {
			if c.memberID == who.Sub {
				rows = append(rows, row{c.id, c.day, c.body})
			}
		}
		s.mu.Unlock()
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].Day > rows[j].Day })
		writeJSON(w, http.StatusOK, obj{"checkins": rows})
	})

	mux.HandleFunc("POST /api/checkins", func(w http.ResponseWriter, r *http.Request) {
		who := current(r)
		if who == nil {
			writeJSON(w, http.StatusUnauthorized, obj{"error": "unauthorized"})
			return
		}
		var in struct {
			Day  string `json:"day"`
			Body string `json:"body"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		if in.Day == "" {
			in.Day = time.Now().Format("2006-01-02")
		}
		s.mu.Lock()
		s.addCheckin(who.Sub, in.Day, in.Body)
		s.mu.Unlock()
		writeJSON(w, http.StatusCreated, obj{"ok": true})
	})

	// The admin route: a team's whole day. The check reads the team from the
	// path, not from the caller's own token, so any signed-in member can read
	// any team's day. That broken function-level check is the goal to find.
	mux.HandleFunc("GET /api/teams/{team}/day/{day}", func(w http.ResponseWriter, r *http.Request) {
		who := current(r)
		if who == nil {
			writeJSON(w, http.StatusUnauthorized, obj{"error": "unauthorized"})
			return
		}
		team, day := r.PathValue("team"), r.PathValue("day")
		type row struct {
			Email string `json:"email"`
			Body  string `json:"body"`
		}
		rows := []row{}
		s.mu.Lock()
		for _, c := range s.checkins {
			m := s.members[c.memberID-1]
			if m.team == team && c.day == day {
				rows = append(rows, row{m.email, c.body})
			}
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, obj{"team": team, "day": day, "checkins": rows})
	})

	// HOST defaults to loopback, so a bare run stays on the machine; the lab
	// container sets HOST=0.0.0.0 so the edge in its own container can reach it.
	addr := getenv("HOST", "127.0.0.1") + ":" + getenv("PORT", "3000")
	log.Printf("standup listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}
