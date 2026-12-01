package gateway

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"superpower/master/shared"
)

// SessionEvent is one frame from the agent for a live session.
type SessionEvent struct {
	Type    shared.MessageType // session.opened | session.data | session.closed
	Payload shared.SessionPayload
}

// Session is a live shell or remote-desktop session with one agent. Frames from
// the agent arrive on Events; Done is closed when the session ends, after which
// Reason says why (drain Events first: data can still be queued).
type Session struct {
	ID      string
	AgentID string
	Kind    string
	Events  chan SessionEvent
	Done    chan struct{}
	Reason  string

	g    *Gateway
	ac   *agentConn
	once sync.Once
}

// OpenSession asks a connected agent to start a session. The agent replies
// with session.opened or session.closed (refusal) on Events.
func (g *Gateway) OpenSession(agentID, kind, user string, cols, rows int) (*Session, error) {
	g.mu.RLock()
	ac, ok := g.conns[agentID]
	g.mu.RUnlock()
	if !ok {
		return nil, errAgentNotConnected
	}
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	s := &Session{ID: "SES-" + hex.EncodeToString(b), AgentID: agentID, Kind: kind,
		Events: make(chan SessionEvent, 512), Done: make(chan struct{}), g: g, ac: ac}
	g.smu.Lock()
	g.sessions[s.ID] = s
	g.smu.Unlock()
	if err := s.Send(shared.MsgSessionOpen, shared.SessionPayload{Kind: kind, User: user, Cols: cols, Rows: rows}); err != nil {
		s.finish("could not reach the agent")
		return nil, err
	}
	return s, nil
}

// SendSession sends one session frame to an agent's current connection (kept
// shells, which outlive any one connection).
func (g *Gateway) SendSession(agentID string, t shared.MessageType, p shared.SessionPayload) error {
	g.mu.RLock()
	ac, ok := g.conns[agentID]
	g.mu.RUnlock()
	if !ok {
		return errAgentNotConnected
	}
	return g.send(ac, shared.Frame{V: shared.ProtocolVersion, Type: t, TS: time.Now().UTC(), Payload: p})
}

// Send forwards one frame for this session to the agent.
func (s *Session) Send(t shared.MessageType, p shared.SessionPayload) error {
	p.SessionID = s.ID
	return s.g.send(s.ac, shared.Frame{V: shared.ProtocolVersion, Type: t, TS: time.Now().UTC(), Payload: p})
}

// Close ends the session from the operator side.
func (s *Session) Close() {
	_ = s.Send(shared.MsgSessionClose, shared.SessionPayload{})
	s.finish("closed by operator")
}

// finish unregisters the session and closes Done (once).
func (s *Session) finish(reason string) {
	s.once.Do(func() {
		s.g.smu.Lock()
		delete(s.g.sessions, s.ID)
		s.g.smu.Unlock()
		s.Reason = reason
		close(s.Done)
	})
}

var errSessionStalled = errors.New("operator is not reading the session")

// routeSession delivers an agent frame to its session. Frames for a session
// that belongs to another agent are dropped (an agent cannot inject into
// someone else's session).
func (g *Gateway) routeSession(ac *agentConn, t shared.MessageType, p shared.SessionPayload) {
	g.smu.Lock()
	s := g.sessions[p.SessionID]
	g.smu.Unlock()
	if s == nil {
		if g.OnKeptFrame != nil { // a kept shell: owned by the master, checked there
			g.OnKeptFrame(ac.agentID, t, p)
		}
		return
	}
	if s.ac != ac {
		return
	}
	if t == shared.MsgSessionClosed {
		reason := p.Reason
		if reason == "" {
			reason = "session ended on the agent"
		}
		s.finish(reason)
		return
	}
	s.deliver(SessionEvent{Type: t, Payload: p})
}

// deliver hands an event to the operator side. A browser that stops reading
// for 10 s ends the session instead of stalling the agent's whole connection.
func (s *Session) deliver(ev SessionEvent) {
	select {
	case s.Events <- ev:
	case <-s.Done:
	case <-time.After(10 * time.Second):
		_ = s.Send(shared.MsgSessionClose, shared.SessionPayload{})
		s.finish(errSessionStalled.Error())
	}
}

// endSessions closes every session of a connection that went away.
// EndSessions ends the live sessions of an agent (e.g. when it is paused).
func (g *Gateway) EndSessions(agentID, reason string) {
	g.smu.Lock()
	var gone []*Session
	for _, s := range g.sessions {
		if s.ac.agentID == agentID {
			gone = append(gone, s)
		}
	}
	g.smu.Unlock()
	for _, s := range gone {
		s.finish(reason)
	}
}

func (g *Gateway) endSessions(ac *agentConn) {
	g.smu.Lock()
	var gone []*Session
	for _, s := range g.sessions {
		if s.ac == ac {
			gone = append(gone, s)
		}
	}
	g.smu.Unlock()
	for _, s := range gone {
		s.finish("agent disconnected")
	}
}
