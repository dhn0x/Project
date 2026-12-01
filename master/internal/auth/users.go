package auth

import (
	"errors"
	"net/http"
	"regexp"
	"sort"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Roles. Admins also manage users and the Claude settings; operators do all the
// day-to-day work (including sensitive actions, with their approval password).
const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
)

// ErrApprovalNotSet: sensitive actions need a separate approval password, and
// this user has not set one yet (Account page).
var ErrApprovalNotSet = errors.New("set your approval password first (Account & passwords): sensitive actions need a password different from your login password")

var usernameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,31}$`)

// UserInfo is a user as listed in the console (no hashes).
type UserInfo struct {
	Username    string    `json:"username"`
	Role        string    `json:"role"`
	CreatedAt   time.Time `json:"created_at"`
	ApprovalSet bool      `json:"approval_set"`
	Sessions    int       `json:"sessions"` // live logins
}

// Role returns the user's role ("" if unknown).
func (a *Auth) Role(username string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if u := a.users[username]; u != nil {
		if u.Role == "" {
			return RoleAdmin
		}
		return u.Role
	}
	return ""
}

// Users lists the accounts.
func (a *Auth) Users() []UserInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	live := map[string]int{}
	now := time.Now()
	for _, s := range a.sessions {
		if now.Before(s.expires) {
			live[s.username]++
		}
	}
	out := make([]UserInfo, 0, len(a.users))
	for _, u := range a.users {
		role := u.Role
		if role == "" {
			role = RoleAdmin
		}
		out = append(out, UserInfo{Username: u.Username, Role: role, CreatedAt: u.CreatedAt, ApprovalSet: u.ApprovalHash != "", Sessions: live[u.Username]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

// CreateUser adds an account with its login and approval passwords (they must differ).
func (a *Auth) CreateUser(username, role, password, approval string) error {
	if !usernameRE.MatchString(username) {
		return errors.New("username: 2–32 characters, lowercase letters, digits, dot, dash or underscore")
	}
	if role != RoleAdmin && role != RoleOperator {
		return errors.New("role must be admin or operator")
	}
	if len(password) < MinPasswordLen {
		return errors.New("login password must be at least 12 characters")
	}
	if len(approval) < MinApprovalLen {
		return errors.New("approval password must be at least 8 characters")
	}
	if approval == password {
		return errors.New("the approval password must be different from the login password")
	}
	ph, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return err
	}
	ah, err := bcrypt.GenerateFromPassword([]byte(approval), bcryptCost)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.users[username]; ok {
		return errors.New("a user with that name already exists")
	}
	a.users[username] = &User{Username: username, PasswordHash: string(ph), ApprovalHash: string(ah), Role: role, CreatedAt: time.Now().UTC()}
	return a.saveLocked()
}

// DeleteUser removes an account and ends its logins. The last admin cannot be removed.
func (a *Auth) DeleteUser(username string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	u := a.users[username]
	if u == nil {
		return errors.New("no such user")
	}
	if u.Role == "" || u.Role == RoleAdmin {
		admins := 0
		for _, x := range a.users {
			if x.Role == "" || x.Role == RoleAdmin {
				admins++
			}
		}
		if admins <= 1 {
			return errors.New("cannot delete the last admin")
		}
	}
	delete(a.users, username)
	for k, s := range a.sessions {
		if s.username == username {
			delete(a.sessions, k)
		}
	}
	a.saveSessionsLocked()
	return a.saveLocked()
}

// AdminSetPassword: an admin resets another user's login password (their logins end).
func (a *Auth) AdminSetPassword(username, password string) error {
	a.mu.Lock()
	_, ok := a.users[username]
	a.mu.Unlock()
	if !ok {
		return errors.New("no such user")
	}
	return a.SetPassword(username, password, false)
}

// RequireAdmin wraps an admin-only handler.
func (a *Auth) RequireAdmin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.Role(Username(r)) != RoleAdmin {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"message":"only an admin can do this"}}`))
			return
		}
		h(w, r)
	}
}

// NewRandomApproval sets a random approval password (on the master machine, via
// `master new-approval-password`) and returns it once.
func (a *Auth) NewRandomApproval(username string) (string, error) {
	pw := randomToken(12) // 16 characters of base64url
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	u := a.users[username]
	if u == nil {
		return "", errors.New("no such user")
	}
	u.ApprovalHash = string(h)
	return pw, a.saveLocked()
}
