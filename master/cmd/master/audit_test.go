package main

import "testing"

func TestParseAudit(t *testing.T) {
	r := parseAudit(`exec user="admin" from=192.168.1.101 agent=AGT-X-001 class=READ_ONLY cmd="df -h /var"`)
	if r.Action != "exec" || r.User != "admin" || r.From != "192.168.1.101" || r.Agent != "AGT-X-001" ||
		r.Details["cmd"] != "df -h /var" || r.Details["class"] != "READ_ONLY" {
		t.Fatalf("exec: %+v", r)
	}
	r = parseAudit(`login failed user="bob" from=10.0.0.5: invalid username or password`)
	if r.Action != "login failed" || r.User != "bob" || r.From != "10.0.0.5" || r.Note != "invalid username or password" {
		t.Fatalf("login failed: %+v", r)
	}
	r = parseAudit(`session open user="admin" from=::1 agent=AGT-1 kind=desktop id=SES-0123456789abcdef01234567`)
	if r.Session != "SES-0123456789abcdef01234567" || r.Details["kind"] != "desktop" || r.From != "::1" {
		t.Fatalf("session open: %+v", r)
	}
	r = parseAudit(`password changed user="admin" (all sessions ended)`)
	if r.Action != "password changed" || r.Note != "(all sessions ended)" {
		t.Fatalf("password changed: %+v", r)
	}
}
