package main

import (
	"crypto/rand"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"superpower/master/gateway"
	"superpower/master/shared"
)

// Short install links: the Deploy page's command is "curl … https://host/i/CODE"
// instead of the full installer URL. CODE is a random alias of one org token +
// group + options; /i/CODE serves exactly the installer the full URL serves (it
// is answered by the same handlers), so nothing about verification changes.
// Codes are long enough not to be guessed; failed lookups are throttled per IP.

const shortAlphabet = "abcdefghjkmnpqrstuvwxyz23456789" // no 0/o, 1/l/i
const shortLen = 10                                     // ~49 bits

type shortLink struct {
	Token   string    `json:"token"`
	Kind    string    `json:"kind"` // "sh" (Linux/macOS) or "ps1" (Windows)
	Query   string    `json:"query"`
	Created time.Time `json:"created"`
}

type shortLinks struct {
	mu     sync.Mutex
	path   string
	links  map[string]shortLink
	misses map[string][]time.Time // per IP, for throttling guesses
}

func loadShortLinks(path string) *shortLinks {
	sl := &shortLinks{path: path, links: map[string]shortLink{}, misses: map[string][]time.Time{}}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &sl.links)
	}
	return sl
}

// codeFor returns the code for these installer settings, reusing an existing one.
func (sl *shortLinks) codeFor(token, kind, query string) string {
	sl.mu.Lock()
	defer sl.mu.Unlock()
	for c, l := range sl.links {
		if l.Token == token && l.Kind == kind && l.Query == query {
			return c
		}
	}
	code := randomCode()
	sl.links[code] = shortLink{Token: token, Kind: kind, Query: query, Created: time.Now().UTC()}
	if b, err := json.MarshalIndent(sl.links, "", "  "); err == nil {
		_ = os.MkdirAll(filepath.Dir(sl.path), 0o700)
		if err := os.WriteFile(sl.path, b, 0o600); err != nil {
			log.Printf("short links: %v", err)
		}
	}
	return code
}

func randomCode() string {
	b := make([]byte, shortLen)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = shortAlphabet[int(b[i])%len(shortAlphabet)]
	}
	return string(b)
}

// lookup finds a code; false also when this IP guessed wrong too often lately.
func (sl *shortLinks) lookup(code, ip string) (shortLink, bool, bool) {
	sl.mu.Lock()
	defer sl.mu.Unlock()
	cut := time.Now().Add(-10 * time.Minute)
	recent := sl.misses[ip][:0]
	for _, t := range sl.misses[ip] {
		if t.After(cut) {
			recent = append(recent, t)
		}
	}
	sl.misses[ip] = recent
	if len(recent) >= 20 {
		return shortLink{}, false, true
	}
	l, ok := sl.links[strings.ToLower(code)]
	if !ok {
		sl.misses[ip] = append(recent, time.Now())
	}
	return l, ok, false
}

// shortInstall serves GET /i/{code}: the installer the code stands for.
func (s *apiServer) shortInstall(w http.ResponseWriter, r *http.Request) {
	ip := gateway.RemoteIP(r)
	l, ok, throttled := s.short.lookup(r.PathValue("code"), ip)
	if throttled {
		http.Error(w, "# too many unknown codes, try again later", http.StatusTooManyRequests)
		return
	}
	if !ok {
		http.Error(w, "# unknown install link (copy the command again from the Deploy page)", http.StatusNotFound)
		return
	}
	r2 := r.Clone(r.Context())
	r2.URL.RawQuery = l.Query
	r2.SetPathValue("token", l.Token)
	if l.Kind == "ps1" {
		s.installWindows(w, r2)
	} else {
		s.installScript(w, r2)
	}
}

// shortCommands builds the short one-liners for a code. pinned: the host
// presents the SuperPower certificate, so the fetch is pinned to its key;
// otherwise it presents the public certificate and needs nothing extra.
func shortCommand(kind, host, code, pin, proxy string, pinned bool) string {
	u := "https://" + host + "/i/" + code
	if kind == "ps1" {
		// Windows' built-in curl.exe (10 1803+) checks the pin; irm cannot without a big callback.
		c := "curl.exe -fsSL"
		if pinned {
			c += "k --pinnedpubkey " + pin
		}
		if proxy != "" {
			c += " --proxy " + proxy
		}
		return "iex (" + c + " " + u + " | Out-String)"
	}
	c := "curl -fsSL"
	if pinned {
		c += "k --pinnedpubkey '" + pin + "'"
	}
	if proxy != "" {
		c += " --proxy '" + proxy + "'"
	}
	return c + " " + u + " | sudo bash"
}

// hostsOf lists the hosts of master endpoints, in order.
func hostsOf(eps []shared.Endpoint) []string {
	var out []string
	for _, e := range eps {
		if u, err := url.Parse(e.Master); err == nil && u.Host != "" {
			out = append(out, u.Host)
		}
	}
	return out
}
