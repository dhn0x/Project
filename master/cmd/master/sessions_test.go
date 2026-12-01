package main

import (
	"strings"
	"testing"
	"time"
)

func TestTicketsAreOneTimeAndBound(t *testing.T) {
	var ts ticketStore
	tok := ts.issue(sessionTicket{user: "admin", agentID: "AGT-1", kind: "shell"})
	if _, ok := ts.redeem(tok, "AGT-2"); ok {
		t.Fatal("ticket accepted for another agent")
	}
	tok = ts.issue(sessionTicket{user: "admin", agentID: "AGT-1", kind: "shell"})
	st, ok := ts.redeem(tok, "AGT-1")
	if !ok || st.user != "admin" || st.kind != "shell" {
		t.Fatalf("valid ticket refused: %+v", st)
	}
	if _, ok := ts.redeem(tok, "AGT-1"); ok {
		t.Fatal("ticket reused")
	}
	tok = ts.issue(sessionTicket{agentID: "AGT-1"})
	ts.mu.Lock()
	e := ts.m[tok]
	e.expires = time.Now().Add(-time.Second)
	ts.m[tok] = e
	ts.mu.Unlock()
	if _, ok := ts.redeem(tok, "AGT-1"); ok {
		t.Fatal("expired ticket accepted")
	}
}

func TestPinCallbackHasKeyOnly(t *testing.T) {
	cb := psPinCallback("sha256//g0YX=")
	if want := "[SuperPowerPin]::Use('g0YX=')"; !strings.Contains(cb, want) {
		t.Fatalf("callback missing %s", want)
	}
}
