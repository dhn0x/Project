package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"superpower/master/internal/auth"
	"superpower/master/policy"
	"superpower/master/shared"
)

// Kept shells: live shells owned by the master instead of by one browser tab
// or one AI conversation. They keep running when the operator (or Claude)
// goes away, anyone with access can pick them up again — the CLI, a new AI
// chat, the GUI to watch — and with agents 1.7.0+ they also survive network
// drops and master restarts: the agent keeps the shell and its recent output,
// and the master resumes it when the agent reconnects. Their full output is
// in the session history like any other shell session.

const (
	shellsPath   = "data/shells.json"
	shellKeepMem = 2 << 20            // newest output held in memory per shell
	closedKeep   = 7 * 24 * time.Hour // closed shells stay listed this long
)

type keptShell struct {
	ID         string    `json:"id"` // SES-… (also the session-history ID)
	AgentID    string    `json:"agent_id"`
	Hostname   string    `json:"hostname"`
	Name       string    `json:"name"`
	User       string    `json:"user"`
	Created    time.Time `json:"created"`
	LastOutput time.Time `json:"last_output"`
	State      string    `json:"state"` // starting | running | detached | closed
	Reason     string    `json:"reason,omitempty"`
	Ended      time.Time `json:"ended,omitempty"`
	End        int64     `json:"end"`      // output bytes received so far
	LogSize    int64     `json:"log_size"` // transcript size when End was saved

	mu   sync.Mutex
	base int64  // offset of buf[0]
	buf  []byte // newest output
	wake chan struct{}
	log  *os.File
}

// signal wakes everyone waiting for output or a state change (caller holds mu).
func (k *keptShell) signal() {
	close(k.wake)
	k.wake = make(chan struct{})
}

type shellManager struct {
	s  *apiServer
	mu sync.Mutex
	m  map[string]*keptShell
}

func newShellManager(s *apiServer) *shellManager {
	sm := &shellManager{s: s, m: map[string]*keptShell{}}
	if b, err := os.ReadFile(shellsPath); err == nil {
		var list []*keptShell
		if json.Unmarshal(b, &list) == nil {
			for _, k := range list {
				k.wake = make(chan struct{})
				// End is saved every 30 s; output received after that is already in
				// the transcript, so catch up from its size (no duplicates on resume).
				if st, err := os.Stat(filepath.Join(sessionDir, k.ID+".log")); err == nil && st.Size() > k.LogSize {
					k.End += st.Size() - k.LogSize
					k.LogSize = st.Size()
				}
				k.base = k.End
				if k.State != "closed" {
					k.State = "detached" // until its agent reconnects and reports it
					k.openLog()
				}
				sm.m[k.ID] = k
			}
		}
	}
	go func() { // offsets and timestamps change all the time: save them now and then
		for range time.Tick(30 * time.Second) {
			sm.save()
		}
	}()
	return sm
}

func (k *keptShell) openLog() {
	_ = os.MkdirAll(sessionDir, 0o700)
	k.log, _ = os.OpenFile(filepath.Join(sessionDir, k.ID+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
}

func (sm *shellManager) save() {
	sm.mu.Lock()
	list := make([]*keptShell, 0, len(sm.m))
	for id, k := range sm.m {
		k.mu.Lock()
		if k.State == "closed" && time.Since(k.Ended) > closedKeep {
			delete(sm.m, id)
		} else {
			c := keptShell{ID: k.ID, AgentID: k.AgentID, Hostname: k.Hostname, Name: k.Name, User: k.User,
				Created: k.Created, LastOutput: k.LastOutput, State: k.State, Reason: k.Reason, Ended: k.Ended, End: k.End, LogSize: k.LogSize}
			list = append(list, &c)
		}
		k.mu.Unlock()
	}
	sm.mu.Unlock()
	_ = os.MkdirAll(filepath.Dir(shellsPath), 0o700)
	if b, err := json.MarshalIndent(list, "", "  "); err == nil {
		_ = os.WriteFile(shellsPath, b, 0o600)
	}
}

func (sm *shellManager) get(id string) (*keptShell, bool) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	k, ok := sm.m[id]
	return k, ok
}

// create starts a kept shell on an agent and waits until it is running.
func (sm *shellManager) create(agentID, name, user, from, client string) (*keptShell, error) {
	a, ok := sm.s.store.GetAgent(agentID)
	if !ok {
		return nil, errors.New("no such agent")
	}
	if !sm.s.gw.IsOnline(agentID) {
		return nil, errors.New("agent is not connected")
	}
	if !hasFeature(a.Features, shared.SessionShell) {
		return nil, errors.New("this agent is older than 1.1.0 and has no live shell; update the agent")
	}
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	k := &keptShell{ID: "SES-" + hex.EncodeToString(b), AgentID: agentID, Hostname: a.Hostname, Name: name, User: user,
		Created: time.Now().UTC(), State: "starting", wake: make(chan struct{})}
	k.openLog()
	sm.mu.Lock()
	sm.m[k.ID] = k
	sm.mu.Unlock()
	sm.s.newSessionRecord(k.ID, agentID, shared.SessionShell, user, from)
	k.mu.Lock()
	wake := k.wake
	k.mu.Unlock()
	if err := sm.s.gw.SendSession(agentID, shared.MsgSessionOpen, shared.SessionPayload{
		SessionID: k.ID, Kind: shared.SessionShell, User: user, Cols: 200, Rows: 50, Persistent: true}); err != nil {
		sm.closed(k, "could not reach the agent")
		return nil, err
	}
	select {
	case <-wake:
	case <-time.After(20 * time.Second):
		sm.closeShell(k, "agent did not open the shell in time")
		return nil, errors.New("agent did not open the shell in time")
	}
	k.mu.Lock()
	state, reason := k.State, k.Reason
	k.mu.Unlock()
	if state == "closed" {
		return nil, fmt.Errorf("agent refused the shell: %s", reason)
	}
	log.Printf("audit: kept shell open user=%q from=%s client=%q agent=%s id=%s name=%q", user, from, client, agentID, k.ID, name)
	if newerVersion("1.7.0", a.Version) {
		log.Printf("kept shell %s: agent %s runs %s; the shell ends if its connection drops (1.7.0+ keeps it)", k.ID, agentID, a.Version)
	}
	sm.save()
	return k, nil
}

// onFrame handles a frame of a kept shell from its agent.
func (sm *shellManager) onFrame(agentID string, t shared.MessageType, p shared.SessionPayload) {
	k, ok := sm.get(p.SessionID)
	if !ok || k.AgentID != agentID { // an agent cannot write into another agent's shell
		return
	}
	switch t {
	case shared.MsgSessionOpened:
		k.mu.Lock()
		k.State = "running"
		k.signal()
		k.mu.Unlock()
	case shared.MsgSessionData:
		k.append(p.Offset, p.Data)
	case shared.MsgSessionClosed:
		reason := p.Reason
		if reason == "" {
			reason = "shell ended on the agent"
		}
		sm.closed(k, reason)
	}
}

// append adds output at offset off, dropping what was already received and
// starting over after a gap (output the agent could no longer keep).
func (k *keptShell) append(off int64, data []byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if off == 0 && k.End > 0 {
		off = k.End // agents before 1.7.0 send no offsets
	}
	if off < k.End {
		skip := k.End - off
		if skip >= int64(len(data)) {
			return
		}
		data, off = data[skip:], k.End
	}
	if off > k.End {
		note := fmt.Sprintf("\r\n[… %d bytes of output were lost while disconnected …]\r\n", off-k.End)
		if k.log != nil {
			n, _ := k.log.WriteString(note)
			k.LogSize += int64(n)
		}
		k.buf, k.base, k.End = nil, off, off
	}
	k.buf = append(k.buf, data...)
	k.End += int64(len(data))
	if len(k.buf) > shellKeepMem {
		cut := len(k.buf) - shellKeepMem
		k.buf = append([]byte(nil), k.buf[cut:]...)
		k.base += int64(cut)
	}
	if k.log != nil {
		n, _ := k.log.Write(data)
		k.LogSize += int64(n)
	}
	k.LastOutput = time.Now().UTC()
	if k.State == "detached" || k.State == "starting" {
		k.State = "running"
	}
	k.signal()
}

// onKept resumes the agent's kept shells after it (re)connects, and closes the
// ones it no longer runs (the agent restarted, or is older than 1.7.0).
func (sm *shellManager) onKept(agentID string, live []shared.LiveSession) {
	alive := map[string]shared.LiveSession{}
	for _, l := range live {
		alive[l.ID] = l
	}
	sm.mu.Lock()
	var mine []*keptShell
	for _, k := range sm.m {
		if k.AgentID == agentID {
			mine = append(mine, k)
		}
	}
	for id := range alive { // still running but unknown here (master data lost): adopt it
		if _, ok := sm.m[id]; !ok && strings.HasPrefix(id, "SES-") {
			k := &keptShell{ID: id, AgentID: agentID, Name: "recovered", User: "(unknown)", Created: time.Now().UTC(),
				State: "detached", wake: make(chan struct{})}
			if a, ok := sm.s.store.GetAgent(agentID); ok {
				k.Hostname = a.Hostname
			}
			k.openLog()
			sm.m[id] = k
			mine = append(mine, k)
		}
	}
	sm.mu.Unlock()
	for _, k := range mine {
		k.mu.Lock()
		state, from := k.State, k.End
		k.mu.Unlock()
		if state == "closed" {
			continue
		}
		if _, ok := alive[k.ID]; !ok {
			if state != "starting" {
				sm.closed(k, "the shell ended: the agent restarted (or is older than 1.7.0)")
			}
			continue
		}
		if err := sm.s.gw.SendSession(agentID, shared.MsgSessionAttach, shared.SessionPayload{SessionID: k.ID, Offset: from}); err == nil {
			k.mu.Lock()
			k.State = "running"
			k.signal()
			k.mu.Unlock()
			log.Printf("kept shell %s resumed on %s from byte %d", k.ID, agentID, from)
		}
	}
	sm.save()
}

// onStatus marks an agent's shells detached while it is offline.
func (sm *shellManager) onStatus(agentID string, online bool) {
	if online {
		return
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	for _, k := range sm.m {
		if k.AgentID == agentID {
			k.mu.Lock()
			if k.State == "running" {
				k.State = "detached"
				k.signal()
			}
			k.mu.Unlock()
		}
	}
}

// closed records that a shell ended.
func (sm *shellManager) closed(k *keptShell, reason string) {
	k.mu.Lock()
	if k.State == "closed" {
		k.mu.Unlock()
		return
	}
	k.State, k.Reason, k.Ended = "closed", reason, time.Now().UTC()
	if k.log != nil {
		_ = k.log.Close()
		k.log = nil
	}
	k.signal()
	k.mu.Unlock()
	finishRecord(k.ID, reason)
	log.Printf("kept shell %s closed: %s", k.ID, reason)
	sm.save()
}

// closeShell ends a shell from the operator side.
func (sm *shellManager) closeShell(k *keptShell, reason string) {
	_ = sm.s.gw.SendSession(k.AgentID, shared.MsgSessionClose, shared.SessionPayload{SessionID: k.ID})
	sm.closed(k, reason)
}

// finishRecord closes the session-history record of a shell.
func finishRecord(id, reason string) {
	var rec sessionRecord
	if b, err := os.ReadFile(filepath.Join(sessionDir, id+".json")); err == nil && json.Unmarshal(b, &rec) == nil {
		rec.finish(reason)
	}
}

type shellOutput struct {
	Data   []byte `json:"data"` // base64 in JSON
	From   int64  `json:"from"`
	Next   int64  `json:"next"`
	Gap    bool   `json:"gap,omitempty"` // output before From is no longer kept here
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// read returns output from offset since (negative: the newest -since bytes).
// It waits up to wait for output, and returns once output has been quiet for
// idle (0: as soon as there is any), or the shell is closed.
func (k *keptShell) read(r *http.Request, since int64, wait, idle time.Duration, max int) shellOutput {
	deadline := time.Now().Add(wait)
	for {
		k.mu.Lock()
		if since < 0 {
			since = k.End + since
		}
		var o shellOutput
		if since < k.base {
			since, o.Gap = k.base, true
		}
		if since > k.End {
			since = k.End
		}
		avail := k.End - since
		quiet := time.Since(k.LastOutput)
		o.State, o.Reason, o.From = k.State, k.Reason, since
		wake := k.wake
		done := o.State == "closed" || time.Now().After(deadline) || avail > 0 && quiet >= idle
		if done {
			n := min(avail, int64(max))
			o.Data = append([]byte(nil), k.buf[since-k.base:since-k.base+n]...)
			o.Next = since + n
			k.mu.Unlock()
			return o
		}
		k.mu.Unlock()
		left := time.Until(deadline)
		if avail > 0 && idle-quiet < left {
			left = idle - quiet
		}
		select {
		case <-wake:
		case <-time.After(left):
		case <-r.Context().Done():
			return shellOutput{From: since, Next: since, State: o.State}
		}
	}
}

func (k *keptShell) view(s *apiServer) map[string]any {
	k.mu.Lock()
	defer k.mu.Unlock()
	v := map[string]any{"id": k.ID, "agent_id": k.AgentID, "hostname": k.Hostname, "name": k.Name, "user": k.User,
		"created": k.Created, "last_output": k.LastOutput, "state": k.State, "end": k.End,
		"agent_online": s.gw.IsOnline(k.AgentID)}
	if k.Reason != "" {
		v["reason"] = k.Reason
	}
	if !k.Ended.IsZero() {
		v["ended"] = k.Ended
	}
	if a, ok := s.store.GetAgent(k.AgentID); ok {
		v["survives_reconnect"] = !newerVersion("1.7.0", a.Version)
	}
	return v
}

// --- HTTP API ---

func (s *apiServer) shellFor(w http.ResponseWriter, r *http.Request) (*keptShell, bool) {
	k, ok := s.shells.get(r.PathValue("id"))
	if !ok {
		httpErr(w, http.StatusNotFound, "no such shell")
	}
	return k, ok
}

// listShells: GET /api/v1/shells[?agent=][&closed=1]
func (s *apiServer) listShells(w http.ResponseWriter, r *http.Request) {
	agent, withClosed := r.URL.Query().Get("agent"), r.URL.Query().Get("closed") == "1"
	s.shells.mu.Lock()
	list := make([]*keptShell, 0, len(s.shells.m))
	for _, k := range s.shells.m {
		list = append(list, k)
	}
	s.shells.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].Created.After(list[j].Created) })
	out := []map[string]any{}
	for _, k := range list {
		v := k.view(s)
		if (agent == "" || k.AgentID == agent) && (withClosed || v["state"] != "closed") {
			out = append(out, v)
		}
	}
	writeJSON(w, out)
}

// createShell: POST /api/v1/shells {agent_id, name}. An open shell with the same
// name on the same agent is returned instead of starting another one.
func (s *apiServer) createShell(w http.ResponseWriter, r *http.Request) {
	var in struct {
		AgentID string `json:"agent_id"`
		Name    string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.AgentID == "" {
		httpErr(w, http.StatusBadRequest, "agent_id is required")
		return
	}
	if !s.pol.AdminMode {
		httpErr(w, http.StatusForbidden, "live shells need the master in admin policy mode (--policy-mode admin)")
		return
	}
	if s.refusePaused(w, in.AgentID) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		in.Name = "shell"
	}
	if len(in.Name) > 60 {
		in.Name = in.Name[:60]
	}
	s.shells.mu.Lock()
	for _, k := range s.shells.m {
		k.mu.Lock()
		same := k.AgentID == in.AgentID && strings.EqualFold(k.Name, in.Name) && k.State != "closed"
		k.mu.Unlock()
		if same {
			s.shells.mu.Unlock()
			v := k.view(s)
			v["reused"] = true
			writeJSON(w, v)
			return
		}
	}
	s.shells.mu.Unlock()
	k, err := s.shells.create(in.AgentID, in.Name, auth.Username(r), auth.ClientKey(r), auth.ClientName(r))
	if err != nil {
		httpErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, k.view(s))
}

func (s *apiServer) getShell(w http.ResponseWriter, r *http.Request) {
	if k, ok := s.shellFor(w, r); ok {
		writeJSON(w, k.view(s))
	}
}

// shellInput: POST /api/v1/shells/{id}/input {data}: bytes typed into the shell.
func (s *apiServer) shellInput(w http.ResponseWriter, r *http.Request) {
	k, ok := s.shellFor(w, r)
	if !ok {
		return
	}
	var in struct {
		Data string `json:"data"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.sendShellInput(k, []byte(in.Data)); err != nil {
		httpErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *apiServer) sendShellInput(k *keptShell, data []byte) error {
	if s.store.Paused(k.AgentID) {
		return fmt.Errorf("agent %s is paused in the console (Agents → Start to resume)", k.AgentID)
	}
	// Whole lines sent through the API (Claude's shell_run, superpower) are checked
	// like commands: none may stop, change or remove the agent itself.
	if policy.SelfTamper(string(data)) {
		log.Printf("audit: shell input refused agent=%s id=%s reason=%q", k.AgentID, k.ID, "would stop, change or remove the SuperPower agent")
		return fmt.Errorf("refused: commands that stop, change or remove the SuperPower agent are not allowed remotely; use the console (Allow local stop / Uninstall code) with an approval password")
	}
	k.mu.Lock()
	state := k.State
	k.mu.Unlock()
	switch state {
	case "closed":
		return errors.New("the shell is closed")
	case "detached":
		return errors.New("the agent is offline; the shell is kept and resumes when it reconnects")
	}
	return s.gw.SendSession(k.AgentID, shared.MsgSessionData, shared.SessionPayload{SessionID: k.ID, Data: data})
}

// shellResize: POST /api/v1/shells/{id}/resize {cols, rows}
func (s *apiServer) shellResize(w http.ResponseWriter, r *http.Request) {
	k, ok := s.shellFor(w, r)
	if !ok {
		return
	}
	var in struct{ Cols, Rows int }
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Cols <= 0 || in.Rows <= 0 {
		httpErr(w, http.StatusBadRequest, "cols and rows are required")
		return
	}
	_ = s.gw.SendSession(k.AgentID, shared.MsgSessionResize, shared.SessionPayload{SessionID: k.ID, Cols: in.Cols, Rows: in.Rows})
	writeJSON(w, map[string]any{"ok": true})
}

func queryInt(r *http.Request, name string, def int64) int64 {
	if v, err := strconv.ParseInt(r.URL.Query().Get(name), 10, 64); err == nil {
		return v
	}
	return def
}

// shellOutputH: GET /api/v1/shells/{id}/output?since=&wait_ms=&idle_ms=&max=
func (s *apiServer) shellOutputH(w http.ResponseWriter, r *http.Request) {
	k, ok := s.shellFor(w, r)
	if !ok {
		return
	}
	wait := time.Duration(min(max(queryInt(r, "wait_ms", 0), 0), 120000)) * time.Millisecond
	idle := time.Duration(min(max(queryInt(r, "idle_ms", 0), 0), 60000)) * time.Millisecond
	limit := int(min(max(queryInt(r, "max", 256<<10), 1), 1<<20))
	writeJSON(w, k.read(r, queryInt(r, "since", -4096), wait, idle, limit))
}

var ansiRE = regexp.MustCompile(`\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[()][0-9A-Za-z]|\x1b[=>78DEHMNOZc]`)

// shellHistory: GET /api/v1/shells/{id}/history?grep=&tail=  — the full saved
// output (beyond what is kept in memory), as plain text: the newest tail bytes,
// or the lines that contain grep (case-insensitive).
func (s *apiServer) shellHistory(w http.ResponseWriter, r *http.Request) {
	k, ok := s.shellFor(w, r)
	if !ok {
		return
	}
	b, err := os.ReadFile(filepath.Join(sessionDir, k.ID+".log"))
	if err != nil {
		httpErr(w, http.StatusNotFound, "no saved output yet")
		return
	}
	text := ansiRE.ReplaceAll(b, nil)
	text = bytes.ReplaceAll(text, []byte("\r\n"), []byte("\n"))
	grep := strings.ToLower(r.URL.Query().Get("grep"))
	if grep == "" {
		tail := int(min(max(queryInt(r, "tail", 20000), 1), 1<<20))
		if len(text) > tail {
			text = text[len(text)-tail:]
		}
		writeJSON(w, map[string]any{"text": string(text), "total_bytes": len(b)})
		return
	}
	var hits []string
	sc := bufio.NewScanner(bytes.NewReader(text))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.LastIndexByte(line, '\r'); i >= 0 {
			line = line[i+1:]
		}
		if strings.Contains(strings.ToLower(line), grep) {
			hits = append(hits, fmt.Sprintf("%d: %s", n, line))
		}
	}
	if len(hits) > 300 {
		hits = hits[len(hits)-300:]
	}
	writeJSON(w, map[string]any{"matches": hits, "total_bytes": len(b)})
}

// deleteShell: DELETE /api/v1/shells/{id} — ends the shell on the agent.
func (s *apiServer) deleteShell(w http.ResponseWriter, r *http.Request) {
	k, ok := s.shellFor(w, r)
	if !ok {
		return
	}
	s.shells.closeShell(k, "closed by "+auth.Username(r))
	writeJSON(w, map[string]any{"ok": true})
}

// shellTicket: POST /api/v1/shells/{id}/ticket → one-time ticket for /ws.
func (s *apiServer) shellTicket(w http.ResponseWriter, r *http.Request) {
	k, ok := s.shellFor(w, r)
	if !ok {
		return
	}
	tok := s.tickets.issue(sessionTicket{user: auth.Username(r), agentID: k.ID, kind: "kept"})
	writeJSON(w, map[string]any{"ticket": tok, "expires_in": int(ticketTTL.Seconds())})
}

// shellSocket: GET /api/v1/shells/{id}/ws?ticket= — watch and type into a kept
// shell (same messages as a live shell session). Leaving does not end the shell.
func (s *apiServer) shellSocket(w http.ResponseWriter, r *http.Request) {
	k, ok := s.shells.get(r.PathValue("id"))
	st, valid := s.tickets.redeem(r.URL.Query().Get("ticket"), r.PathValue("id"))
	if !ok || !valid || st.kind != "kept" {
		httpErr(w, http.StatusUnauthorized, "ticket is invalid or expired")
		return
	}
	ws, err := browserUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer ws.Close()
	ws.SetReadLimit(64 << 10)
	var wmu sync.Mutex
	send := func(kind int, data []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		_ = ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return ws.WriteMessage(kind, data)
	}
	status := func(v map[string]any) { b, _ := json.Marshal(v); _ = send(websocket.TextMessage, b) }
	log.Printf("audit: kept shell joined user=%q from=%s client=%q id=%s agent=%s", st.user, auth.ClientKey(r), auth.ClientName(r), k.ID, k.AgentID)
	status(map[string]any{"type": "opened", "session_id": k.ID, "kept": true})

	go func() { // shell → viewer: the last 64 KB, then everything new
		since, last := int64(-64<<10), ""
		for {
			o := k.read(r, since, 25*time.Second, 0, 256<<10)
			if len(o.Data) > 0 && send(websocket.BinaryMessage, o.Data) != nil {
				return
			}
			since = o.Next
			if o.State != last && o.State == "detached" {
				status(map[string]any{"type": "detached"})
			}
			last = o.State
			if o.State == "closed" {
				status(map[string]any{"type": "closed", "reason": o.Reason})
				_ = ws.Close()
				return
			}
			if r.Context().Err() != nil {
				return
			}
		}
	}()
	for { // viewer → shell
		kind, data, err := ws.ReadMessage()
		if err != nil {
			return
		}
		if kind == websocket.BinaryMessage {
			_ = s.sendShellInput(k, data)
			continue
		}
		var msg struct {
			Type       string `json:"type"`
			Cols, Rows int
		}
		if json.Unmarshal(data, &msg) == nil && msg.Type == "resize" && msg.Cols > 0 && msg.Rows > 0 {
			_ = s.gw.SendSession(k.AgentID, shared.MsgSessionResize, shared.SessionPayload{SessionID: k.ID, Cols: msg.Cols, Rows: msg.Rows})
		}
	}
}
