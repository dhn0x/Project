package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestAuth(t *testing.T) (*Auth, string) {
	t.Helper()
	dir := t.TempDir()
	a, err := New(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	pwFile := filepath.Join(dir, "initial.txt")
	created, err := a.Bootstrap(pwFile)
	if err != nil || !created {
		t.Fatalf("bootstrap: created=%v err=%v", created, err)
	}
	b, _ := os.ReadFile(pwFile)
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "password: ") {
			return a, strings.TrimPrefix(line, "password: ")
		}
	}
	t.Fatal("no password in bootstrap file")
	return nil, ""
}

func TestLoginLogoutAndPersistence(t *testing.T) {
	a, pw := newTestAuth(t)
	tok, _, err := a.Login("admin", pw, "1.2.3.4", "test")
	if err != nil {
		t.Fatal(err)
	}
	if got := a.UserForToken(tok); got != "admin" {
		t.Fatalf("UserForToken = %q", got)
	}
	a.Logout(tok)
	if a.UserForToken(tok) != "" {
		t.Fatal("token still valid after logout")
	}
	// Users survive a reload; a second bootstrap must not create another admin.
	b, err := New(a.path)
	if err != nil {
		t.Fatal(err)
	}
	if created, _ := b.Bootstrap(filepath.Join(t.TempDir(), "x")); created {
		t.Fatal("bootstrap ran again with existing users")
	}
	if _, _, err := b.Login("admin", pw, "1.2.3.4", "test"); err != nil {
		t.Fatalf("login after reload: %v", err)
	}
}

func TestLockoutAfterRepeatedFailures(t *testing.T) {
	a, pw := newTestAuth(t)
	for i := 0; i < maxFailures; i++ {
		if _, _, err := a.Login("admin", "wrong-password!!", "9.9.9.9", "test"); err != ErrInvalidCredentials {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, _, err := a.Login("admin", pw, "9.9.9.9", "test"); err == nil || err == ErrInvalidCredentials {
		t.Fatalf("locked-out client got err=%v, want lockout", err)
	}
	// Lockout is per client: another address can still log in.
	if _, _, err := a.Login("admin", pw, "8.8.8.8", "test"); err != nil {
		t.Fatalf("other client blocked: %v", err)
	}
}

func TestPasswordChangeEndsSessions(t *testing.T) {
	a, pw := newTestAuth(t)
	tok, _, _ := a.Login("admin", pw, "1.1.1.1", "test")
	if err := a.SetPassword("admin", "short", false); err == nil {
		t.Fatal("short password accepted")
	}
	if err := a.SetPassword("admin", "a-much-longer-password", false); err != nil {
		t.Fatal(err)
	}
	if a.UserForToken(tok) != "" {
		t.Fatal("old session survived password change")
	}
	if _, _, err := a.Login("admin", pw, "1.1.1.1", "test"); err == nil {
		t.Fatal("old password still works")
	}
}

func TestUnknownUserRejected(t *testing.T) {
	a, _ := newTestAuth(t)
	if _, _, err := a.Login("nobody", "whatever-password", "2.2.2.2", "test"); err != ErrInvalidCredentials {
		t.Fatalf("err = %v", err)
	}
}
