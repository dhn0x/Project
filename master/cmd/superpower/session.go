package main

import (
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// shellSession is an interactive terminal over a WebSocket: a one-off shell
// (superpower shell) or a kept shell joined with superpower attach.
type shellSession struct {
	ID      string
	Agent   agentInfo
	Started time.Time

	ws   *websocket.Conn
	wmu  sync.Mutex
	mu   sync.Mutex
	buf  []byte        // output not read yet
	more chan struct{} // signalled when output arrives
	done chan struct{} // closed when the session ends
	why  string        // why it ended
}

func openShell(a *api, ag agentInfo, id string) (*shellSession, error) {
	ws, err := a.dialShell(ag.AgentID, 200, 50)
	if err != nil {
		return nil, err
	}
	return wsShell(ws, ag, id), nil
}

func wsShell(ws *websocket.Conn, ag agentInfo, id string) *shellSession {
	s := &shellSession{ID: id, Agent: ag, Started: time.Now(), ws: ws,
		more: make(chan struct{}, 1), done: make(chan struct{})}
	go s.readLoop()
	go s.keepAlive()
	return s
}

func (s *shellSession) readLoop() {
	defer close(s.done)
	for {
		kind, data, err := s.ws.ReadMessage()
		if err != nil {
			s.mu.Lock()
			if s.why == "" {
				s.why = "connection lost: " + err.Error()
			}
			s.mu.Unlock()
			return
		}
		if kind == websocket.TextMessage {
			var st struct{ Type, Reason string }
			if json.Unmarshal(data, &st) == nil && st.Type == "closed" {
				s.mu.Lock()
				s.why = "closed: " + st.Reason
				s.mu.Unlock()
			}
			if st.Type == "detached" {
				s.mu.Lock()
				s.buf = append(s.buf, "\r\n[agent offline: the shell is kept and resumes when it reconnects]\r\n"...)
				s.mu.Unlock()
				select {
				case s.more <- struct{}{}:
				default:
				}
			}
			continue
		}
		s.mu.Lock()
		s.buf = append(s.buf, data...)
		if len(s.buf) > 4<<20 { // keep the newest 4 MB if nobody reads
			s.buf = s.buf[len(s.buf)-(4<<20):]
		}
		s.mu.Unlock()
		select {
		case s.more <- struct{}{}:
		default:
		}
	}
}

// keepAlive pings so idle sessions survive NAT and firewall idle timeouts.
func (s *shellSession) keepAlive() {
	t := time.NewTicker(25 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			s.wmu.Lock()
			_ = s.ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(10*time.Second))
			s.wmu.Unlock()
		}
	}
}

func (s *shellSession) alive() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

func (s *shellSession) reason() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.why
}

func (s *shellSession) write(b []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_ = s.ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return s.ws.WriteMessage(websocket.BinaryMessage, b)
}

func (s *shellSession) resize(cols, rows int) {
	b, _ := json.Marshal(map[string]any{"type": "resize", "cols": cols, "rows": rows})
	s.wmu.Lock()
	_ = s.ws.WriteMessage(websocket.TextMessage, b)
	s.wmu.Unlock()
}

// collect waits for output: it returns once the shell has been quiet for idle
// after printing something, or when max has passed.
func (s *shellSession) collect(idle, max time.Duration) []byte {
	deadline := time.After(max)
	quiet := time.NewTimer(idle)
	defer quiet.Stop()
	for {
		select {
		case <-s.more:
			if !quiet.Stop() {
				select {
				case <-quiet.C:
				default:
				}
			}
			quiet.Reset(idle)
		case <-quiet.C:
			s.mu.Lock()
			n := len(s.buf)
			s.mu.Unlock()
			if n > 0 {
				return s.take()
			}
			quiet.Reset(idle)
		case <-deadline:
			return s.take()
		case <-s.done:
			return s.take()
		}
	}
}

func (s *shellSession) take() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.buf
	s.buf = nil
	return out
}

// leave disconnects without ending a kept shell.
func (s *shellSession) leave() {
	s.mu.Lock()
	if s.why == "" {
		s.why = "left the shell; it keeps running on the master"
	}
	s.mu.Unlock()
	_ = s.ws.Close()
}

func (s *shellSession) close() {
	s.mu.Lock()
	if s.why == "" {
		s.why = "closed by operator"
	}
	s.mu.Unlock()
	s.wmu.Lock()
	_ = s.ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(2*time.Second))
	s.wmu.Unlock()
	_ = s.ws.Close()
}

var (
	ansiCSI = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
	ansiOSC = regexp.MustCompile(`\x1b\][^\x07\x1b]*(\x07|\x1b\\)`)
	ansiEsc = regexp.MustCompile(`\x1b[()][0-9A-Za-z]|\x1b[=>78DEHMNOZc]`)
)

// plainText turns terminal output into readable text: escape sequences are
// dropped and a carriage return (progress bars, prompt redraws) keeps only
// the text written last on that line.
func plainText(b []byte) string {
	s := ansiOSC.ReplaceAllString(string(b), "")
	s = ansiCSI.ReplaceAllString(s, "")
	s = ansiEsc.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if j := strings.LastIndex(strings.TrimRight(l, "\r"), "\r"); j >= 0 {
			l = l[j+1:]
		}
		l = strings.Map(func(r rune) rune {
			if r == '\t' || r >= ' ' && r != 0x7f {
				return r
			}
			return -1
		}, l)
		lines[i] = strings.TrimRight(l, " ")
	}
	return strings.Join(lines, "\n")
}
