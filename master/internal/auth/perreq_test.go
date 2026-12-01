package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCLIApprovalEachRequest(t *testing.T) {
	a, pw := newTestAuth(t)
	_ = a.SetApproval("admin", pw, "", "approve-1234")
	cli, _, _ := a.Login("admin", pw, "1.2.3.4", "superpower CLI on PC1 (me)")
	web, _, _ := a.Login("admin", pw, "1.2.3.4", "Chrome on Windows")

	// The CLI login cannot open a 5-minute window (Claude shares that login).
	if err := a.Elevate(cli, "approve-1234", "1.2.3.4"); err != ErrApprovalEachTime || a.Elevated(cli) {
		t.Fatalf("CLI got a window: %v", err)
	}
	// The browser login can.
	if err := a.Elevate(web, "approve-1234", "1.2.3.4"); err != nil || !a.Elevated(web) {
		t.Fatalf("browser window: %v", err)
	}

	called := 0
	h := a.RequireElevated(func(w http.ResponseWriter, r *http.Request) { called++ })
	do := func(tok, approval string) int {
		r := httptest.NewRequest("POST", "/api/v1/agents/X/uninstall-code", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		if approval != "" {
			r.Header.Set("X-SuperPower-Approval", approval)
		}
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, "admin"))
		w := httptest.NewRecorder()
		h(w, r)
		return w.Code
	}
	if code := do(cli, ""); code != http.StatusForbidden || called != 0 {
		t.Fatalf("CLI without approval: %d", code)
	}
	if code := do(cli, pw); code != http.StatusForbidden || called != 0 {
		t.Fatalf("CLI with the LOGIN password: %d", code)
	}
	if code := do(cli, "approve-1234"); code != http.StatusOK || called != 1 {
		t.Fatalf("CLI with the approval password: %d", code)
	}
	if code := do(cli, ""); code != http.StatusForbidden || called != 1 {
		t.Fatalf("CLI approval leaked to the next request: %d", code)
	}
	if code := do(web, ""); code != http.StatusOK || called != 2 {
		t.Fatalf("browser inside its window: %d", code)
	}
}
