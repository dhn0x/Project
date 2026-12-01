package session

import (
	"strings"
	"sync"
	"testing"
	"time"

	"superpower/agent/internal/config"
	"superpower/master/shared"
)

type recorder struct {
	mu     sync.Mutex
	frames []shared.SessionPayload
	types  []shared.MessageType
}

func (r *recorder) send(t shared.MessageType, p shared.SessionPayload) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.types = append(r.types, t)
	r.frames = append(r.frames, p)
	return nil
}

func (r *recorder) waitFor(t *testing.T, want shared.MessageType) shared.SessionPayload {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		for i, got := range r.types {
			if got == want {
				p := r.frames[i]
				r.mu.Unlock()
				return p
			}
		}
		r.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no %s frame", want)
	return shared.SessionPayload{}
}

// A CLI-edition agent must refuse remote desktop even if the master asks for it.
func TestCLIEditionRefusesDesktop(t *testing.T) {
	r := &recorder{}
	m := NewManager(&config.AgentConfig{})
	m.SetSender(r.send)
	m.Handle(shared.MsgSessionOpen, shared.SessionPayload{SessionID: "S1", Kind: shared.SessionDesktop})
	p := r.waitFor(t, shared.MsgSessionClosed)
	if p.SessionID != "S1" || !strings.Contains(p.Reason, "not enabled") {
		t.Fatalf("want refusal, got %+v", p)
	}
	if len(m.open) != 0 {
		t.Fatal("refused session must not stay registered")
	}
}

func TestUnknownKindAndMissingID(t *testing.T) {
	r := &recorder{}
	m := NewManager(&config.AgentConfig{})
	m.SetSender(r.send)
	m.Handle(shared.MsgSessionOpen, shared.SessionPayload{SessionID: "S2", Kind: "vnc"})
	if p := r.waitFor(t, shared.MsgSessionClosed); !strings.Contains(p.Reason, "unknown") {
		t.Fatalf("got %+v", p)
	}
	m.Handle(shared.MsgSessionOpen, shared.SessionPayload{Kind: shared.SessionShell})
	if len(m.open) != 0 {
		t.Fatal("session without id must be refused")
	}
}

// The live shell runs commands and reports when it exits.
func TestShellRoundTrip(t *testing.T) {
	r := &recorder{}
	m := NewManager(&config.AgentConfig{})
	m.SetSender(r.send)
	m.Handle(shared.MsgSessionOpen, shared.SessionPayload{SessionID: "S3", Kind: shared.SessionShell, Cols: 100, Rows: 30})
	r.waitFor(t, shared.MsgSessionOpened)
	m.Handle(shared.MsgSessionData, shared.SessionPayload{SessionID: "S3", Data: []byte("echo SUPERPOWER_$((6*7))\r")})
	deadline := time.Now().Add(20 * time.Second)
	for {
		r.mu.Lock()
		var out strings.Builder
		for i, ty := range r.types {
			if ty == shared.MsgSessionData {
				out.Write(r.frames[i].Data)
			}
		}
		r.mu.Unlock()
		if strings.Contains(out.String(), "SUPERPOWER_42") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("shell output missing SUPERPOWER_42: %q", out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	m.Handle(shared.MsgSessionData, shared.SessionPayload{SessionID: "S3", Data: []byte("exit\r")})
	r.waitFor(t, shared.MsgSessionClosed)
}
