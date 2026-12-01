package auth

import (
	"testing"
	"time"
)

func TestElevate(t *testing.T) {
	a, pw := newTestAuth(t)
	tok, _, err := a.Login("admin", pw, "1.2.3.4", "test")
	if err != nil {
		t.Fatal(err)
	}
	if a.Elevated(tok) {
		t.Fatal("elevated without confirming")
	}
	if err := a.Elevate(tok, pw, "1.2.3.4"); err != ErrApprovalNotSet {
		t.Fatalf("no approval password set: the login password must not confirm (%v)", err)
	}
	if err := a.SetApproval("admin", pw, "", "approve-1234"); err != nil {
		t.Fatal(err)
	}
	if err := a.Elevate(tok, pw, "1.2.3.4"); err != ErrInvalidCredentials {
		t.Fatalf("login password accepted as approval: %v", err)
	}
	if err := a.Elevate(tok, "wrong-password!!", "1.2.3.4"); err != ErrInvalidCredentials || a.Elevated(tok) {
		t.Fatalf("wrong approval password: %v", err)
	}
	if err := a.Elevate(tok, "approve-1234", "1.2.3.4"); err != nil || !a.Elevated(tok) {
		t.Fatalf("right approval password: %v", err)
	}
	// expiry
	a.mu.Lock()
	s := a.sessions[hashToken(tok)]
	s.elevated = time.Now().Add(-time.Second)
	a.sessions[hashToken(tok)] = s
	a.mu.Unlock()
	if a.Elevated(tok) {
		t.Fatal("confirmation did not expire")
	}
	// lockout after repeated failures, even with the right password afterwards
	for i := 0; i < maxFailures; i++ {
		_ = a.Elevate(tok, "wrong-password!!", "6.6.6.6")
	}
	if err := a.Elevate(tok, "approve-1234", "6.6.6.6"); err == nil || err == ErrInvalidCredentials {
		t.Fatalf("not locked out: %v", err)
	}
	// a confirmation belongs to one login only
	tok2, _, _ := a.Login("admin", pw, "1.2.3.4", "test")
	_ = a.Elevate(tok, "approve-1234", "1.2.3.4")
	if a.Elevated(tok2) {
		t.Fatal("confirmation leaked to another login")
	}
}

func TestApprovalPassword(t *testing.T) {
	a, pw := newTestAuth(t)
	tok, _, _ := a.Login("admin", pw, "1.2.3.4", "test")
	if err := a.SetApproval("admin", "wrong-login-pw", "", "approve-1234"); err == nil {
		t.Fatal("set without the login password")
	}
	if err := a.SetApproval("admin", pw, "", pw); err == nil {
		t.Fatal("approval password equal to the login password accepted")
	}
	if err := a.SetApproval("admin", pw, "", "short"); err == nil {
		t.Fatal("short approval password accepted")
	}
	if err := a.SetApproval("admin", pw, "", "approve-1234"); err != nil {
		t.Fatal(err)
	}
	if err := a.Elevate(tok, "approve-1234", "1.2.3.4"); err != nil || !a.Elevated(tok) {
		t.Fatalf("approval password: %v", err)
	}
	// a stolen login password alone cannot replace the approval password
	if err := a.SetApproval("admin", pw, "guess", "attacker-pw-99"); err == nil {
		t.Fatal("approval password changed without the current one")
	}
	if err := a.SetApproval("admin", pw, "approve-1234", "approve-5678"); err != nil {
		t.Fatal(err)
	}
	if a.Elevated(tok) {
		t.Fatal("old confirmation survived an approval password change")
	}
	// reset on the master machine: sensitive actions refused until a new one is set
	if err := a.ResetApproval("admin"); err != nil || a.HasApproval("admin") {
		t.Fatal("reset", err)
	}
	if err := a.Elevate(tok, pw, "1.2.3.4"); err != ErrApprovalNotSet {
		t.Fatal("after a reset the login password must still not confirm:", err)
	}
}

func TestUsers(t *testing.T) {
	a, _ := newTestAuth(t)
	if err := a.CreateUser("alice", RoleOperator, "operator-login-pw1", "operator-login-pw1"); err == nil {
		t.Fatal("same login and approval password accepted")
	}
	if err := a.CreateUser("Bad Name", RoleOperator, "operator-login-pw1", "approve-alice1"); err == nil {
		t.Fatal("bad username accepted")
	}
	if err := a.CreateUser("alice", RoleOperator, "operator-login-pw1", "approve-alice1"); err != nil {
		t.Fatal(err)
	}
	if err := a.CreateUser("alice", RoleOperator, "operator-login-pw1", "approve-alice1"); err == nil {
		t.Fatal("duplicate user accepted")
	}
	if a.Role("alice") != RoleOperator || a.Role("admin") != RoleAdmin || !a.HasApproval("alice") {
		t.Fatal("roles / approval")
	}
	tok, _, err := a.Login("alice", "operator-login-pw1", "5.5.5.5", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Elevate(tok, "operator-login-pw1", "5.5.5.5"); err != ErrInvalidCredentials {
		t.Fatal("operator's login password accepted as approval:", err)
	}
	if err := a.Elevate(tok, "approve-alice1", "5.5.5.5"); err != nil || !a.Elevated(tok) {
		t.Fatal("operator approval:", err)
	}
	if err := a.DeleteUser("admin"); err == nil {
		t.Fatal("deleted the last admin")
	}
	if err := a.DeleteUser("alice"); err != nil || a.UserForToken(tok) != "" {
		t.Fatal("delete user / logins ended:", err)
	}
}
