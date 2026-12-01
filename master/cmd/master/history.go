package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Session history: every live session (shell, remote desktop) leaves a
// record in data/sessions/<id>.json; shell sessions also keep their output in
// <id>.log, which the GUI replays like a saved chat.

const sessionDir = "data/sessions"

var sessionIDRE = regexp.MustCompile(`^SES-[0-9a-f]{24}$`)

type sessionRecord struct {
	ID         string    `json:"id"`
	AgentID    string    `json:"agent_id"`
	Hostname   string    `json:"hostname,omitempty"`
	Kind       string    `json:"kind"`
	User       string    `json:"user"`
	From       string    `json:"from,omitempty"`
	Client     string    `json:"client,omitempty"` // browser, superpower CLI or Claude, with the device
	Started    time.Time `json:"started"`
	Ended      time.Time `json:"ended,omitempty"`
	Seconds    int       `json:"seconds,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Transcript bool      `json:"transcript"`
	// Remote desktop: screenshots kept (Audit → play) and input counts.
	Recording bool `json:"recording,omitempty"`
	Frames    int  `json:"frames,omitempty"`
	Clicks    int  `json:"clicks,omitempty"`
	Keys      int  `json:"keys,omitempty"`
	Clipboard int  `json:"clipboard,omitempty"`
}

func (s *apiServer) newSessionRecord(id, agentID, kind, user, from string) *sessionRecord {
	rec := &sessionRecord{ID: id, AgentID: agentID, Kind: kind, User: user, From: from,
		Started: time.Now().UTC(), Transcript: kind == "shell"}
	if a, ok := s.store.GetAgent(agentID); ok {
		rec.Hostname = a.Hostname
	}
	rec.save()
	return rec
}

func (r *sessionRecord) finish(reason string) {
	r.Ended = time.Now().UTC()
	r.Seconds = int(r.Ended.Sub(r.Started).Seconds())
	r.Reason = reason
	r.save()
}

func (r *sessionRecord) save() {
	_ = os.MkdirAll(sessionDir, 0o700)
	if b, err := json.MarshalIndent(r, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(sessionDir, r.ID+".json"), b, 0o600)
	}
}

// listSessions: GUI → previous sessions, newest first (?agent= filters).
func (s *apiServer) listSessions(w http.ResponseWriter, r *http.Request) {
	agent := r.URL.Query().Get("agent")
	entries, _ := os.ReadDir(sessionDir)
	byID := map[string]*sessionRecord{}
	for _, e := range entries {
		name := e.Name()
		id := strings.TrimSuffix(strings.TrimSuffix(name, ".json"), ".log")
		if !sessionIDRE.MatchString(id) {
			continue
		}
		if strings.HasSuffix(name, ".json") {
			var rec sessionRecord
			if b, err := os.ReadFile(filepath.Join(sessionDir, name)); err == nil && json.Unmarshal(b, &rec) == nil {
				byID[id] = &rec
			}
		} else if _, ok := byID[id]; !ok && strings.HasSuffix(name, ".log") {
			// transcript from before records existed: only its time is known
			if info, err := e.Info(); err == nil {
				byID[id] = &sessionRecord{ID: id, Kind: "shell", Started: info.ModTime().UTC(), Transcript: true}
			}
		}
	}
	out := make([]*sessionRecord, 0, len(byID))
	for _, rec := range byID {
		if agent == "" || rec.AgentID == agent {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started.After(out[j].Started) })
	if len(out) > 200 {
		out = out[:200]
	}
	writeJSON(w, out)
}

// sessionTranscript: GUI → the saved output of one shell session.
func (s *apiServer) sessionTranscript(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !sessionIDRE.MatchString(id) { // also keeps the path inside data/sessions
		httpErr(w, http.StatusBadRequest, "bad session id")
		return
	}
	b, err := os.ReadFile(filepath.Join(sessionDir, id+".log"))
	if err != nil {
		httpErr(w, http.StatusNotFound, "no transcript for this session")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(b)
}
