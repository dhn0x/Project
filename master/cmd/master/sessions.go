package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"superpower/master/gateway"
	"superpower/master/internal/auth"
	"superpower/master/shared"
)

// Live sessions: the browser opens a WebSocket to the master, the master opens
// a session on the agent over its mTLS channel, and bytes flow both ways.
//
// Browsers cannot send an Authorization header on a WebSocket, so the GUI first
// asks (with its bearer session) for a one-time ticket valid for 30 s, bound to
// one operator, agent and session kind, and passes it on the WebSocket URL.

const ticketTTL = 30 * time.Second

type sessionTicket struct {
	user, agentID, kind string
	expires             time.Time
}

type ticketStore struct {
	mu sync.Mutex
	m  map[string]sessionTicket
}

func (t *ticketStore) issue(st sessionTicket) string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	tok := base64.RawURLEncoding.EncodeToString(b)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]sessionTicket{}
	}
	now := time.Now()
	for k, v := range t.m { // drop expired tickets
		if now.After(v.expires) {
			delete(t.m, k)
		}
	}
	st.expires = now.Add(ticketTTL)
	t.m[tok] = st
	return tok
}

// redeem returns the ticket once; it is deleted whether or not it is valid.
func (t *ticketStore) redeem(tok, agentID string) (sessionTicket, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.m[tok]
	delete(t.m, tok)
	if !ok || time.Now().After(st.expires) || st.agentID != agentID {
		return sessionTicket{}, false
	}
	return st, true
}

func hasFeature(features []string, f string) bool {
	for _, x := range features {
		if x == f {
			return true
		}
	}
	return false
}

// sessionTicket: GUI → one-time ticket for a Shell or Remote Desktop WebSocket.
func (s *apiServer) sessionTicket(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Kind string `json:"kind"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if in.Kind != shared.SessionShell && in.Kind != shared.SessionDesktop {
		httpErr(w, http.StatusBadRequest, "kind must be shell or desktop")
		return
	}
	if s.refusePaused(w, id) {
		return
	}
	// Keystrokes in a live session cannot be classified one command at a time, so
	// live sessions are only offered when the master runs in admin policy mode.
	if !s.pol.AdminMode {
		httpErr(w, http.StatusForbidden, "live sessions need the master in admin policy mode (--policy-mode admin); use the Terminal instead")
		return
	}
	a, ok := s.store.GetAgent(id)
	if !ok {
		httpErr(w, http.StatusNotFound, "no such agent")
		return
	}
	if !s.gw.IsOnline(id) {
		httpErr(w, http.StatusConflict, "agent is not connected")
		return
	}
	if !hasFeature(a.Features, in.Kind) {
		msg := "this agent was installed without remote desktop (CLI edition); reinstall it with the CLI + Remote Desktop edition"
		if in.Kind == shared.SessionShell {
			msg = "this agent is older than 1.1.0 and has no live shell; update the agent"
		}
		httpErr(w, http.StatusConflict, msg)
		return
	}
	tok := s.tickets.issue(sessionTicket{user: auth.Username(r), agentID: id, kind: in.Kind})
	writeJSON(w, map[string]any{"ticket": tok, "expires_in": int(ticketTTL.Seconds())})
}

var browserUpgrader = websocket.Upgrader{
	HandshakeTimeout: 10 * time.Second,
	// Default CheckOrigin: the Origin must match the Host (the GUI is same-origin).
}

// sessionSocket bridges one browser WebSocket to one agent session.
//
//	shell:   binary messages both ways are terminal bytes; text {"type":"resize","cols","rows"}
//	desktop: binary messages to the browser are JPEG frames; text messages from it are input events
//	both:    text {"type":"opened"} / {"type":"closed","reason"} to the browser
func (s *apiServer) sessionSocket(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, ok := s.tickets.redeem(r.URL.Query().Get("ticket"), id)
	if !ok {
		httpErr(w, http.StatusUnauthorized, "session ticket is invalid or expired")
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

	cols, _ := strconv.Atoi(r.URL.Query().Get("cols"))
	rows, _ := strconv.Atoi(r.URL.Query().Get("rows"))
	sess, err := s.gw.OpenSession(id, st.kind, st.user, cols, rows)
	if err != nil {
		status(map[string]any{"type": "closed", "reason": err.Error()})
		return
	}
	defer sess.Close()

	// Wait for the agent to accept (it may refuse, e.g. remote desktop not enabled).
	select {
	case ev := <-sess.Events:
		if ev.Type != shared.MsgSessionOpened {
			status(map[string]any{"type": "closed", "reason": "unexpected reply from agent"})
			return
		}
	case <-sess.Done:
		status(map[string]any{"type": "closed", "reason": sess.Reason})
		return
	case <-time.After(20 * time.Second):
		status(map[string]any{"type": "closed", "reason": "agent did not open the session in time"})
		return
	}
	started := time.Now()
	log.Printf("audit: session open user=%q from=%s client=%q agent=%s kind=%s id=%s", st.user, auth.ClientKey(r), auth.ClientName(r), id, st.kind, sess.ID)
	rec := s.newSessionRecord(sess.ID, id, st.kind, st.user, auth.ClientKey(r))
	rec.Client = auth.ClientName(r)
	rec.save()
	defer func() {
		reason := "closed by operator"
		select {
		case <-sess.Done:
			reason = sess.Reason
		default:
		}
		rec.finish(reason)
	}()
	status(map[string]any{"type": "opened", "session_id": sess.ID})
	var rc *recorder // desktop sessions are recorded for the audit trail
	if st.kind == shared.SessionDesktop {
		rc = newRecorder(sess.ID)
		rec.Recording = rc != nil
	}

	// Shell output is kept as a transcript for audit (it includes echoed input).
	var transcript *os.File
	if st.kind == shared.SessionShell {
		_ = os.MkdirAll(sessionDir, 0o700)
		transcript, _ = os.OpenFile(filepath.Join(sessionDir, sess.ID+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if transcript != nil {
			defer transcript.Close()
		}
	}

	// agent → browser
	go func() {
		forward := func(ev gateway.SessionEvent) bool {
			if ev.Type != shared.MsgSessionData {
				return true
			}
			if ev.Payload.Kind == shared.SessionClipboard { // remote desktop: text copied on the machine
				b, _ := json.Marshal(map[string]any{"type": "clipboard", "text": string(ev.Payload.Data)})
				return send(websocket.TextMessage, b) == nil
			}
			if transcript != nil {
				_, _ = transcript.Write(ev.Payload.Data)
			}
			rc.frame(ev.Payload.Data)
			return send(websocket.BinaryMessage, ev.Payload.Data) == nil
		}
		for {
			select {
			case ev := <-sess.Events:
				if !forward(ev) {
					_ = ws.Close()
					return
				}
			case <-sess.Done:
				for { // flush what is still queued
					select {
					case ev := <-sess.Events:
						forward(ev)
						continue
					default:
					}
					break
				}
				status(map[string]any{"type": "closed", "reason": sess.Reason})
				_ = ws.Close()
				return
			}
		}
	}()

	// browser → agent
	var in, frames, clicks, keys, clips int
	for {
		kind, data, err := ws.ReadMessage()
		if err != nil {
			break
		}
		switch {
		case kind == websocket.BinaryMessage && st.kind == shared.SessionShell:
			in += len(data)
			_ = sess.Send(shared.MsgSessionData, shared.SessionPayload{Data: data})
		case kind == websocket.TextMessage:
			var msg struct {
				Type string `json:"type"`
				Cols int    `json:"cols"`
				Rows int    `json:"rows"`
				shared.InputEvent
			}
			if json.Unmarshal(data, &msg) != nil {
				continue
			}
			switch {
			case msg.Type == "resize" && st.kind == shared.SessionShell:
				_ = sess.Send(shared.MsgSessionResize, shared.SessionPayload{Cols: msg.Cols, Rows: msg.Rows})
			case st.kind == shared.SessionDesktop:
				ev := msg.InputEvent
				ev.Type = msg.Type
				switch ev.Type {
				case "ack":
					frames++
				case "down":
					clicks++
				case "keydown":
					keys++
				case "clipboard", "type":
					clips++
				}
				if ev.Type == "clipboard" || ev.Type == "type" {
					if len(ev.Text) > 1<<20 {
						continue
					}
					log.Printf("audit: desktop %s user=%q from=%s agent=%s id=%s chars=%d", ev.Type, st.user, auth.ClientKey(r), id, sess.ID, len([]rune(ev.Text)))
				}
				_ = sess.Send(shared.MsgSessionInput, shared.SessionPayload{Input: &ev})
			}
		}
	}
	if rc != nil {
		rec.Frames = rc.frames
	}
	rec.Clicks, rec.Keys, rec.Clipboard = clicks, keys, clips
	log.Printf("audit: session close user=%q from=%s agent=%s kind=%s id=%s duration=%s input_bytes=%d clicks=%d keys=%d clipboard=%d recorded_frames=%d",
		st.user, auth.ClientKey(r), id, st.kind, sess.ID, time.Since(started).Round(time.Second), in, clicks, keys, clips, rec.Frames)
}
