// Package auth provides operator login for the master API: bcrypt-hashed users
// persisted to disk, opaque bearer session tokens (only their SHA-256 is kept,
// also on disk so logins survive a master restart), and a per-client login throttle.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	SessionTTL       = 7 * 24 * time.Hour // console + superpower CLI logins
	MinPasswordLen   = 12
	maxFailures      = 5
	failureWindow    = 15 * time.Minute
	lockoutDuration  = 15 * time.Minute
	bcryptCost       = 12
	initialAdminName = "admin"
)

var ErrInvalidCredentials = errors.New("invalid username or password")

type User struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
	Role         string `json:"role"` // "admin" (only role in the MVP)
	// ApprovalHash is the separate approval password that confirms sensitive
	// actions (remove/restore/update/decommission agents …); empty = not set yet,
	// and then sensitive actions are refused until the user sets one.
	ApprovalHash string    `json:"approval_hash,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

type session struct {
	username string
	expires  time.Time
	from     string    // IP it was used from last
	client   string    // browser or tool (from the User-Agent)
	created  time.Time // login time
	lastSeen time.Time
	elevated time.Time // password re-confirmed until (sensitive actions)
}

// ElevationTTL is how long a re-entered password unlocks sensitive actions.
const ElevationTTL = 5 * time.Minute

// ErrElevationNeeded: the action needs the operator's password again.
var ErrElevationNeeded = errors.New("confirm your password to continue")

// SessionInfo describes a live login for the console's "Who is connected" list.
// ID is a short, non-secret handle (a prefix of the token hash).
type SessionInfo struct {
	ID       string    `json:"id"`
	User     string    `json:"user"`
	From     string    `json:"from"`
	Client   string    `json:"client"`
	Created  time.Time `json:"created"`
	LastSeen time.Time `json:"last_seen"`
	Expires  time.Time `json:"expires"`
	Current  bool      `json:"current"`
}

type failures struct {
	count       int
	first       time.Time
	lockedUntil time.Time
}

type Auth struct {
	path string

	mu       sync.Mutex
	users    map[string]*User
	sessions map[string]session // sha256(token) hex -> session
	fails    map[string]*failures

	dummyHash []byte // compared against for unknown users so timing does not reveal them
}

// New loads users from path (created on first save).
func New(path string) (*Auth, error) {
	a := &Auth{path: path, users: map[string]*User{}, sessions: map[string]session{}, fails: map[string]*failures{}}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &a.users); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	a.loadSessions()
	h, err := bcrypt.GenerateFromPassword([]byte("timing-equalizer"), bcryptCost)
	if err != nil {
		return nil, err
	}
	a.dummyHash = h
	return a, nil
}

// Bootstrap creates the first admin when no users exist and writes its generated
// password to passwordFile (0600). It returns true when an admin was created.
func (a *Auth) Bootstrap(passwordFile string) (bool, error) {
	a.mu.Lock()
	empty := len(a.users) == 0
	a.mu.Unlock()
	if !empty {
		return false, nil
	}
	pw := randomToken(18)
	if err := a.SetPassword(initialAdminName, pw, true); err != nil {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(passwordFile), 0o700); err != nil {
		return false, err
	}
	content := "SuperPower initial admin login\nusername: " + initialAdminName + "\npassword: " + pw +
		"\n\nChange this password after first login, then delete this file.\n"
	return true, os.WriteFile(passwordFile, []byte(content), 0o600)
}

// SetPassword creates or updates a user. create=false requires the user to exist.
func (a *Auth) SetPassword(username, password string, create bool) error {
	if len(password) < MinPasswordLen {
		return errors.New("password must be at least 12 characters")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	u, ok := a.users[username]
	if !ok {
		if !create {
			return errors.New("no such user")
		}
		u = &User{Username: username, Role: "admin", CreatedAt: time.Now().UTC()}
		a.users[username] = u
	}
	u.PasswordHash = string(h)
	// A password change ends every existing session of that user.
	for k, s := range a.sessions {
		if s.username == username {
			delete(a.sessions, k)
		}
	}
	a.saveSessionsLocked()
	return a.saveLocked()
}

type savedSession struct {
	Username string    `json:"username"`
	Expires  time.Time `json:"expires"`
	From     string    `json:"from,omitempty"`
	Client   string    `json:"client,omitempty"`
	Created  time.Time `json:"created,omitempty"`
	LastSeen time.Time `json:"last_seen,omitempty"`
}

// sessionsPath holds the live sessions: token hashes only, never tokens.
func (a *Auth) sessionsPath() string {
	return filepath.Join(filepath.Dir(a.path), "auth-sessions.json")
}

func (a *Auth) loadSessions() {
	b, err := os.ReadFile(a.sessionsPath())
	if err != nil {
		return
	}
	var saved map[string]savedSession
	if json.Unmarshal(b, &saved) != nil {
		return
	}
	now := time.Now()
	for k, s := range saved {
		if _, ok := a.users[s.Username]; ok && now.Before(s.Expires) {
			a.sessions[k] = session{username: s.Username, expires: s.Expires, from: s.From, client: s.Client, created: s.Created, lastSeen: s.LastSeen}
		}
	}
}

func (a *Auth) saveSessionsLocked() {
	now := time.Now()
	saved := map[string]savedSession{}
	for k, s := range a.sessions {
		if now.Before(s.expires) {
			saved[k] = savedSession{Username: s.username, Expires: s.expires, From: s.from, Client: s.client, Created: s.created, LastSeen: s.lastSeen}
		}
	}
	b, err := json.MarshalIndent(saved, "", "  ")
	if err != nil {
		return
	}
	p := a.sessionsPath()
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	if os.WriteFile(p+".tmp", b, 0o600) == nil {
		_ = os.Rename(p+".tmp", p)
	}
}

func (a *Auth) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(a.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(a.users, "", "  ")
	if err != nil {
		return err
	}
	tmp := a.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.path)
}

// Login checks credentials (throttled per client key) and returns a new session token.
func (a *Auth) Login(username, password, clientKey, clientName string) (string, time.Time, error) {
	now := time.Now()
	a.mu.Lock()
	f := a.fails[clientKey]
	if f != nil && now.Before(f.lockedUntil) {
		a.mu.Unlock()
		return "", time.Time{}, errors.New("too many failed logins; try again later")
	}
	u := a.users[username]
	a.mu.Unlock()

	hash := a.dummyHash
	if u != nil {
		hash = []byte(u.PasswordHash)
	}
	ok := bcrypt.CompareHashAndPassword(hash, []byte(password)) == nil && u != nil

	a.mu.Lock()
	defer a.mu.Unlock()
	if !ok {
		if f == nil || now.Sub(f.first) > failureWindow {
			f = &failures{first: now}
			a.fails[clientKey] = f
		}
		f.count++
		if f.count >= maxFailures {
			f.lockedUntil = now.Add(lockoutDuration)
		}
		return "", time.Time{}, ErrInvalidCredentials
	}
	delete(a.fails, clientKey)
	tok := randomToken(32)
	exp := now.Add(SessionTTL)
	a.sessions[hashToken(tok)] = session{username: username, expires: exp, from: clientKey, client: clientName, created: now, lastSeen: now}
	a.saveSessionsLocked()
	return tok, exp, nil
}

func (a *Auth) Logout(token string) {
	a.mu.Lock()
	delete(a.sessions, hashToken(token))
	a.saveSessionsLocked()
	a.mu.Unlock()
}

// UserForToken returns the session's user, or "" when the token is missing/expired.
func (a *Auth) UserForToken(token string) string {
	if token == "" {
		return ""
	}
	k := hashToken(token)
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[k]
	if !ok {
		return ""
	}
	if time.Now().After(s.expires) {
		delete(a.sessions, k)
		return ""
	}
	return s.username
}

// touch records that a session was just used, and from where.
func (a *Auth) touch(token, from string) {
	k := hashToken(token)
	a.mu.Lock()
	if s, ok := a.sessions[k]; ok {
		s.lastSeen, s.from = time.Now(), from
		a.sessions[k] = s
	}
	a.mu.Unlock()
}

// Sessions lists the live logins, most recently active first; current marks
// the caller's own.
func (a *Auth) Sessions(callerToken string) []SessionInfo {
	mine := hashToken(callerToken)
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]SessionInfo, 0, len(a.sessions))
	for k, s := range a.sessions {
		if now.After(s.expires) {
			continue
		}
		out = append(out, SessionInfo{ID: k[:12], User: s.username, From: s.from, Client: s.client,
			Created: s.created, LastSeen: s.lastSeen, Expires: s.expires, Current: k == mine})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

// Revoke ends the login with the given SessionInfo.ID; it returns its user.
func (a *Auth) Revoke(id string) (string, error) {
	if len(id) != 12 {
		return "", errors.New("unknown session")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, s := range a.sessions {
		if strings.HasPrefix(k, id) {
			delete(a.sessions, k)
			a.saveSessionsLocked()
			return s.username, nil
		}
	}
	return "", errors.New("unknown session")
}

// ClientName is a short label for the caller's browser or tool.
func ClientName(r *http.Request) string {
	ua := r.UserAgent()
	switch {
	case strings.HasPrefix(ua, "superpower-mcp"):
		return "Claude (superpower MCP)" + device(r)
	case strings.HasPrefix(ua, "superpower-cli"):
		return "superpower CLI" + device(r)
	case strings.Contains(ua, "Edg/"):
		return "Edge" + osOf(ua)
	case strings.Contains(ua, "OPR/"):
		return "Opera" + osOf(ua)
	case strings.Contains(ua, "Firefox/"):
		return "Firefox" + osOf(ua)
	case strings.Contains(ua, "Chrome/"):
		return "Chrome" + osOf(ua)
	case strings.Contains(ua, "Safari/"):
		return "Safari" + osOf(ua)
	case ua == "":
		return "unknown"
	}
	if len(ua) > 40 {
		ua = ua[:40]
	}
	return ua
}

// device is " on <computer> (<os user>)" from the headers the superpower CLI sends
// (1.2.0+), so the audit shows which machine a terminal session came from.
func device(r *http.Request) string {
	clean := func(s string) string {
		s = strings.Map(func(c rune) rune {
			if c < 32 || c == 127 || c == '"' {
				return -1
			}
			return c
		}, strings.TrimSpace(s))
		if len(s) > 64 {
			s = s[:64]
		}
		return s
	}
	host, user := clean(r.Header.Get("X-SuperPower-Device")), clean(r.Header.Get("X-SuperPower-Os-User"))
	switch {
	case host != "" && user != "":
		return " on " + host + " (" + user + ")"
	case host != "":
		return " on " + host
	}
	return ""
}

func osOf(ua string) string {
	switch {
	case strings.Contains(ua, "Windows"):
		return " on Windows"
	case strings.Contains(ua, "Android"):
		return " on Android"
	case strings.Contains(ua, "iPhone"), strings.Contains(ua, "iPad"):
		return " on iOS"
	case strings.Contains(ua, "Mac OS"):
		return " on macOS"
	case strings.Contains(ua, "Linux"):
		return " on Linux"
	}
	return ""
}

// Elevate re-checks the session owner's password (throttled per client, like
// logins) and unlocks sensitive actions for ElevationTTL.
func (a *Auth) Elevate(token, password, clientKey string) error {
	k := hashToken(token)
	a.mu.Lock()
	s, ok := a.sessions[k]
	a.mu.Unlock()
	if !ok {
		return errors.New("not logged in")
	}
	if !windowAllowed(s.client) {
		return ErrApprovalEachTime
	}
	if err := a.approve(s.username, password, clientKey); err != nil {
		return err
	}
	a.mu.Lock()
	if s, ok := a.sessions[k]; ok {
		s.elevated = time.Now().Add(ElevationTTL)
		a.sessions[k] = s
	}
	a.mu.Unlock()
	return nil
}

// ErrApprovalEachTime: this login (the superpower CLI, which Claude can also use)
// gets no 5-minute unlock; each sensitive request carries the approval password.
var ErrApprovalEachTime = errors.New("from the CLI each sensitive action needs the approval password (no 5-minute unlock)")

// windowAllowed: only browser logins get the 5-minute unlock. CLI logins (whose
// token Claude can use through the MCP tool) and logins of unknown origin must
// send the approval password with every sensitive request.
func windowAllowed(client string) bool {
	if client == "" || strings.HasPrefix(client, "superpower") || strings.HasPrefix(client, "Claude") || client == "unknown" {
		return false
	}
	return true
}

// approve checks a user's approval password, throttled per client like logins.
func (a *Auth) approve(username, password, clientKey string) error {
	now := time.Now()
	a.mu.Lock()
	f := a.fails[clientKey]
	locked := f != nil && now.Before(f.lockedUntil)
	a.mu.Unlock()
	if locked {
		return errors.New("too many failed attempts; try again later")
	}
	if !a.HasApproval(username) {
		return ErrApprovalNotSet
	}
	if !a.checkApproval(username, password) {
		a.mu.Lock()
		if f == nil || now.Sub(f.first) > failureWindow {
			f = &failures{first: now}
			a.fails[clientKey] = f
		}
		f.count++
		if f.count >= maxFailures {
			f.lockedUntil = now.Add(lockoutDuration)
		}
		a.mu.Unlock()
		return ErrInvalidCredentials
	}
	a.mu.Lock()
	delete(a.fails, clientKey)
	a.mu.Unlock()
	return nil
}

// Elevated reports whether the session re-confirmed its password recently.
func (a *Auth) Elevated(token string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[hashToken(token)]
	return ok && time.Now().Before(s.elevated)
}

// RequireElevated wraps a sensitive handler: without a recent password
// re-confirmation it answers 403 with code "elevate" (the GUI then asks for it).
func (a *Auth) RequireElevated(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := BearerToken(r)
		a.mu.Lock()
		s := a.sessions[hashToken(tok)]
		a.mu.Unlock()
		if !windowAllowed(s.client) {
			// CLI / unknown logins: the approval password comes with this request.
			pw := r.Header.Get("X-SuperPower-Approval")
			if pw == "" {
				deny(w, http.StatusForbidden, ErrApprovalEachTime.Error(), "approval_each")
				return
			}
			if err := a.approve(s.username, pw, ClientKey(r)); err != nil {
				log.Printf("audit: password confirmation failed user=%q from=%s client=%q action=%q: %v", s.username, ClientKey(r), ClientName(r), r.Method+" "+r.URL.Path, err)
				code := "elevate"
				if err == ErrApprovalNotSet {
					code = "approval_not_set"
				}
				deny(w, http.StatusForbidden, err.Error(), code)
				return
			}
			log.Printf("audit: password confirmed user=%q from=%s client=%q action=%q (this request only)", s.username, ClientKey(r), ClientName(r), r.Method+" "+r.URL.Path)
			h(w, r)
			return
		}
		if !a.Elevated(tok) {
			deny(w, http.StatusForbidden, ErrElevationNeeded.Error(), "elevate")
			return
		}
		h(w, r)
	}
}

// MinApprovalLen is the shortest accepted approval password.
const MinApprovalLen = 8

// HasApproval reports whether the user set a separate approval password.
func (a *Auth) HasApproval(username string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	u := a.users[username]
	return u != nil && u.ApprovalHash != ""
}

// checkApproval verifies the approval password (never the login password).
func (a *Auth) checkApproval(username, password string) bool {
	a.mu.Lock()
	u := a.users[username]
	a.mu.Unlock()
	if u == nil || u.ApprovalHash == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(u.ApprovalHash), []byte(password)) == nil
}

// SetApproval sets or changes the user's approval password. It needs the login
// password and, once an approval password exists, that one too — so a stolen
// login password alone cannot replace it. It must differ from the login password.
func (a *Auth) SetApproval(username, loginPassword, currentApproval, newApproval string) error {
	if !a.CheckPassword(username, loginPassword) {
		return errors.New("login password is incorrect")
	}
	if a.HasApproval(username) && !a.checkApproval(username, currentApproval) {
		return errors.New("current approval password is incorrect")
	}
	if len(newApproval) < MinApprovalLen {
		return fmt.Errorf("approval password must be at least %d characters", MinApprovalLen)
	}
	if newApproval == loginPassword {
		return errors.New("the approval password must be different from the login password")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(newApproval), bcryptCost)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	u := a.users[username]
	if u == nil {
		return errors.New("no such user")
	}
	u.ApprovalHash = string(h)
	for k, s := range a.sessions { // a new approval password needs a new confirmation
		s.elevated = time.Time{}
		a.sessions[k] = s
	}
	return a.saveLocked()
}

// ResetApproval clears a user's approval password (run on the master machine
// when it is forgotten; sensitive actions then use the login password again).
func (a *Auth) ResetApproval(username string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	u := a.users[username]
	if u == nil {
		return errors.New("no such user")
	}
	u.ApprovalHash = ""
	return a.saveLocked()
}

func deny(w http.ResponseWriter, status int, msg, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	b, _ := json.Marshal(map[string]any{"error": map[string]string{"message": msg, "code": code}})
	_, _ = w.Write(b)
}

// CheckPassword verifies a user's current password (for password change).
func (a *Auth) CheckPassword(username, password string) bool {
	a.mu.Lock()
	u := a.users[username]
	a.mu.Unlock()
	if u == nil {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) == nil
}

type ctxKey struct{}

// Require rejects requests without a valid bearer session and puts the username in the context.
func (a *Auth) Require(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := a.UserForToken(BearerToken(r))
		if user == "" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("WWW-Authenticate", `Bearer realm="superpower"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"authentication required"}}`))
			return
		}
		a.touch(BearerToken(r), ClientKey(r))
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, user)))
	}
}

// Username returns the authenticated operator for a request passed through Require.
func Username(r *http.Request) string {
	u, _ := r.Context().Value(ctxKey{}).(string)
	return u
}

func BearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// ClientKey identifies the caller for login throttling (remote IP, not port).
func ClientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(t string) string {
	s := sha256.Sum256([]byte(t))
	return hex.EncodeToString(s[:])
}
