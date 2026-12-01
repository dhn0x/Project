// Package session runs the agent's live sessions — the interactive Shell (every
// edition) and Remote Desktop (Windows CLI + Remote Desktop edition only) —
// multiplexed by session_id over the existing mTLS channel. The agent checks
// its own install-time features before opening anything, so an operator cannot
// switch on remote desktop for a CLI-only install from the master.
//
// A shell opened as persistent outlives the connection: when the master goes
// away the shell keeps running and its output is buffered, and the master
// resumes it after reconnecting (session.attach). Long jobs such as upgrades
// therefore survive network drops and master restarts (not agent restarts).
package session

import (
	"errors"
	"log"
	"sync"
	"time"

	"superpower/agent/internal/config"
	"superpower/agent/internal/desktop"
	"superpower/agent/internal/pty"
	"superpower/master/shared"
)

// Sender writes one session frame to the master.
type Sender func(t shared.MessageType, p shared.SessionPayload) error

const (
	maxSessions = 8 // concurrent sessions per agent

	keepBytes    = 1 << 20        // output a kept shell buffers while the master is away
	detachedTTL  = 24 * time.Hour // a kept shell nobody resumes is ended after this
	exitedTTL    = 2 * time.Hour  // an ended kept shell waits this long to deliver its last output
	janitorEvery = 5 * time.Minute
)

type live interface {
	write(data []byte)
	resize(cols, rows int)
	input(ev shared.InputEvent)
	close()
}

// Manager owns the agent's sessions. It lives as long as the agent process;
// SetSender switches it to each new connection.
type Manager struct {
	cfg  *config.AgentConfig
	mu   sync.Mutex
	send Sender // nil while disconnected
	open map[string]live
}

// NewManager returns a manager; call SetSender when a connection is up.
func NewManager(cfg *config.AgentConfig) *Manager {
	m := &Manager{cfg: cfg, open: map[string]live{}}
	go m.janitor()
	return m
}

// SetSender attaches the manager to a new connection.
func (m *Manager) SetSender(send Sender) {
	m.mu.Lock()
	m.send = send
	m.mu.Unlock()
}

// sendFrame sends through the current connection (an error when there is none).
func (m *Manager) sendFrame(t shared.MessageType, p shared.SessionPayload) error {
	m.mu.Lock()
	send := m.send
	m.mu.Unlock()
	if send == nil {
		return errors.New("not connected")
	}
	return send(t, p)
}

// Handle processes one session.* frame from the master.
func (m *Manager) Handle(t shared.MessageType, p shared.SessionPayload) {
	if t == shared.MsgSessionOpen {
		if err := m.start(p); err != nil {
			log.Printf("session %s (%s) refused: %v", p.SessionID, p.Kind, err)
			_ = m.sendFrame(shared.MsgSessionClosed, shared.SessionPayload{SessionID: p.SessionID, Reason: err.Error()})
		}
		return
	}
	m.mu.Lock()
	s := m.open[p.SessionID]
	m.mu.Unlock()
	if s == nil {
		if t == shared.MsgSessionAttach {
			_ = m.sendFrame(shared.MsgSessionClosed, shared.SessionPayload{SessionID: p.SessionID, Reason: "the shell is no longer running on the agent"})
		}
		return
	}
	switch t {
	case shared.MsgSessionData:
		s.write(p.Data)
	case shared.MsgSessionResize:
		s.resize(p.Cols, p.Rows)
	case shared.MsgSessionInput:
		if p.Input != nil {
			s.input(*p.Input)
		}
	case shared.MsgSessionAttach:
		if k, ok := s.(*shellSession); ok && k.persistent {
			k.attach(m, p.Offset)
		}
	case shared.MsgSessionClose:
		s.close()
		if k, ok := s.(*shellSession); ok && k.persistent {
			k.mu.Lock()
			exited := k.exited
			k.mu.Unlock()
			if exited {
				m.drop(k.id) // an exited kept shell is gone for good once closed
			}
		}
	}
}

// Disconnected is called when the connection drops: ordinary sessions end,
// kept shells carry on and buffer their output until the master is back.
func (m *Manager) Disconnected() {
	m.mu.Lock()
	m.send = nil
	var end []live
	for _, s := range m.open {
		if k, ok := s.(*shellSession); !ok || !k.persistent {
			end = append(end, s)
		}
	}
	m.mu.Unlock()
	for _, k := range m.kept() {
		k.detach()
	}
	for _, s := range end {
		s.close()
	}
}

// kept snapshots the kept shells. Lock order is shell.mu → Manager.mu (output
// sends while holding its shell's lock), so callers lock shells only after this.
func (m *Manager) kept() []*shellSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*shellSession
	for _, s := range m.open {
		if k, ok := s.(*shellSession); ok && k.persistent {
			out = append(out, k)
		}
	}
	return out
}

// Kept lists the kept shells for the register frame.
func (m *Manager) Kept() []shared.LiveSession {
	var out []shared.LiveSession
	for _, k := range m.kept() {
		k.mu.Lock()
		out = append(out, shared.LiveSession{ID: k.id, Kind: shared.SessionShell, Offset: k.total, Exited: k.exited})
		k.mu.Unlock()
	}
	return out
}

func (m *Manager) drop(id string) {
	m.mu.Lock()
	delete(m.open, id)
	m.mu.Unlock()
}

// janitor ends kept shells that nobody resumed for a long time.
func (m *Manager) janitor() {
	for range time.Tick(janitorEvery) {
		var stale []*shellSession
		for _, k := range m.kept() {
			k.mu.Lock()
			idle := time.Since(k.detachedAt)
			if !k.attached && (k.exited && idle > exitedTTL || idle > detachedTTL) {
				stale = append(stale, k)
			}
			k.mu.Unlock()
		}
		for _, k := range stale {
			log.Printf("session %s: kept shell not resumed, ending it", k.id)
			k.close()
			m.drop(k.id)
		}
	}
}

func (m *Manager) start(p shared.SessionPayload) error {
	if p.SessionID == "" {
		return errors.New("missing session id")
	}
	m.mu.Lock()
	n := len(m.open)
	_, dup := m.open[p.SessionID]
	m.mu.Unlock()
	if dup {
		return errors.New("session already open")
	}
	if n >= maxSessions {
		return errors.New("too many open sessions on this agent")
	}
	var (
		s   live
		err error
	)
	ready := make(chan struct{}) // a session cannot report "closed" before it is registered
	defer close(ready)
	switch p.Kind {
	case shared.SessionShell:
		s, err = m.startShell(p, ready)
	case shared.SessionDesktop:
		if !m.cfg.HasFeature(shared.FeatureDesktop) {
			return errors.New("remote desktop is not enabled on this agent (installed as the " + m.cfg.Edition() + " edition)")
		}
		s, err = m.startDesktop(p, ready)
	default:
		return errors.New("unknown session kind")
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.open[p.SessionID] = s
	m.mu.Unlock()
	kept := ""
	if p.Persistent && p.Kind == shared.SessionShell {
		kept = " (kept across reconnects)"
	}
	log.Printf("session %s (%s) opened for %s%s", p.SessionID, p.Kind, p.User, kept)
	_ = m.sendFrame(shared.MsgSessionOpened, shared.SessionPayload{SessionID: p.SessionID, Kind: p.Kind, Persistent: kept != ""})
	return nil
}

// finished removes a session and tells the master, exactly once per session.
func (m *Manager) finished(id, reason string, ready <-chan struct{}) {
	<-ready
	m.mu.Lock()
	_, ok := m.open[id]
	delete(m.open, id)
	m.mu.Unlock()
	if ok {
		log.Printf("session %s closed: %s", id, reason)
		_ = m.sendFrame(shared.MsgSessionClosed, shared.SessionPayload{SessionID: id, Reason: reason})
	}
}

// --- shell ---

type shellSession struct {
	id         string
	term       pty.Terminal
	once       sync.Once
	persistent bool

	// kept shells only (guarded by mu): output ring, connection state
	mu         sync.Mutex
	ring       []byte // newest output, at most keepBytes
	total      int64  // bytes produced since the start
	attached   bool
	exited     bool
	detachedAt time.Time
}

func (m *Manager) startShell(p shared.SessionPayload, ready <-chan struct{}) (live, error) {
	term, err := pty.Start(p.Cols, p.Rows)
	if err != nil {
		return nil, err
	}
	s := &shellSession{id: p.SessionID, term: term, persistent: p.Persistent, attached: true}
	go func() { _ = term.Wait() }()
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := term.Read(buf)
			if n > 0 {
				data := append([]byte(nil), buf[:n]...)
				if s.persistent {
					s.output(m, data)
				} else if m.sendFrame(shared.MsgSessionData, shared.SessionPayload{SessionID: p.SessionID, Data: data}) != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		s.close()
		if s.persistent {
			s.mu.Lock()
			s.exited = true
			attached := s.attached
			s.mu.Unlock()
			if !attached { // keep the last output until the master comes back for it
				log.Printf("session %s: shell exited while the master was away", p.SessionID)
				return
			}
		}
		m.finished(p.SessionID, "shell exited", ready)
	}()
	return s, nil
}

// output buffers kept-shell output and forwards it while attached.
func (s *shellSession) output(m *Manager, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	off := s.total
	s.total += int64(len(data))
	s.ring = append(s.ring, data...)
	if len(s.ring) > keepBytes {
		s.ring = append([]byte(nil), s.ring[len(s.ring)-keepBytes:]...)
	}
	if s.attached && m.sendFrame(shared.MsgSessionData, shared.SessionPayload{SessionID: s.id, Data: data, Offset: off}) != nil {
		s.attached, s.detachedAt = false, time.Now()
	}
}

func (s *shellSession) detach() {
	s.mu.Lock()
	if s.attached {
		s.attached, s.detachedAt = false, time.Now()
	}
	s.mu.Unlock()
}

// attach resumes a kept shell: output from offset (as far as still buffered),
// then live output again. A shell that ended meanwhile reports closed after.
func (s *shellSession) attach(m *Manager, from int64) {
	s.mu.Lock()
	start := s.total - int64(len(s.ring))
	if from < start {
		from = start // older output is gone; the master sees the gap from the offset
	}
	if from > s.total {
		from = s.total
	}
	backlog := s.ring[from-start:]
	for len(backlog) > 0 {
		n := min(len(backlog), 64*1024)
		if m.sendFrame(shared.MsgSessionData, shared.SessionPayload{SessionID: s.id, Data: backlog[:n], Offset: from}) != nil {
			s.mu.Unlock()
			return
		}
		backlog, from = backlog[n:], from+int64(n)
	}
	s.attached = true
	exited := s.exited
	s.mu.Unlock()
	log.Printf("session %s resumed by the master", s.id)
	if exited {
		m.drop(s.id)
		_ = m.sendFrame(shared.MsgSessionClosed, shared.SessionPayload{SessionID: s.id, Reason: "shell exited"})
	}
}

func (s *shellSession) write(data []byte)       { _, _ = s.term.Write(data) }
func (s *shellSession) resize(cols, rows int)   { _ = s.term.Resize(cols, rows) }
func (s *shellSession) input(shared.InputEvent) {}
func (s *shellSession) close()                  { s.once.Do(func() { _ = s.term.Close() }) }

// --- remote desktop ---

type desktopSession struct{ d *desktop.Session }

func (m *Manager) startDesktop(p shared.SessionPayload, ready <-chan struct{}) (live, error) {
	d, err := desktop.Start(
		func(frame []byte) {
			_ = m.sendFrame(shared.MsgSessionData, shared.SessionPayload{SessionID: p.SessionID, Data: frame})
		},
		func(text string) { // copied on the remote machine → the operator's browser
			_ = m.sendFrame(shared.MsgSessionData, shared.SessionPayload{SessionID: p.SessionID, Kind: shared.SessionClipboard, Data: []byte(text)})
		},
		func(reason string) { m.finished(p.SessionID, reason, ready) },
	)
	if err != nil {
		return nil, err
	}
	return &desktopSession{d: d}, nil
}

func (s *desktopSession) write([]byte)               {}
func (s *desktopSession) resize(int, int)            {}
func (s *desktopSession) input(ev shared.InputEvent) { s.d.Input(ev) }
func (s *desktopSession) close()                     { s.d.Close() }
