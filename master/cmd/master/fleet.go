package main

import (
	"bufio"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"superpower/master/internal/auth"
	"superpower/master/shared"
)

// Fleet actions: tamper-protection approvals and agent self-updates.

// agentControl: GUI → approve a service action on one agent.
//
//	{"action":"release","minutes":30}  allow local stop/uninstall for a while
//	{"action":"lock"}                  end that window early
//	{"action":"stop"}                  stop the agent's service now
func (s *apiServer) agentControl(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in shared.ControlPayload
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	switch in.Action {
	case "pause", "resume": // handled on the master: the agent stays connected
		paused := in.Action == "pause"
		if err := s.store.SetPaused(id, paused, auth.Username(r)); err != nil {
			httpErr(w, http.StatusNotFound, err.Error())
			return
		}
		if paused {
			s.gw.EndSessions(id, "agent paused in the console")
		}
		log.Printf("audit: agent %s user=%q from=%s agent=%s", in.Action, auth.Username(r), auth.ClientKey(r), id)
		writeJSON(w, map[string]any{"ok": true, "paused": paused})
		return
	case "release", "lock", "stop":
	default:
		httpErr(w, http.StatusBadRequest, "action must be pause, resume, release, lock or stop")
		return
	}
	if in.Minutes < 0 || in.Minutes > 24*60 {
		httpErr(w, http.StatusBadRequest, "minutes must be 0–1440")
		return
	}
	if !s.gw.SendFrame(id, shared.MsgControl, in) {
		httpErr(w, http.StatusConflict, "agent is not connected")
		return
	}
	log.Printf("audit: agent control user=%q from=%s agent=%s action=%s minutes=%d", auth.Username(r), auth.ClientKey(r), id, in.Action, in.Minutes)
	writeJSON(w, map[string]any{"ok": true})
}

// minUpdatableVersion is the first agent that can update itself.
const minUpdatableVersion = "1.5.0"

// agentBuilds lists dist/ builds by OS and architecture, with checksums.
var buildFiles = map[string]map[string]string{
	"windows": {"amd64": "superpower-agent-windows-amd64.exe"},
	"linux":   {"amd64": "superpower-agent-linux-amd64", "arm64": "superpower-agent-linux-arm64"},
	"darwin":  {"amd64": "superpower-agent-darwin-amd64", "arm64": "superpower-agent-darwin-arm64"},
}

// latestBuilds reads dist/VERSION and dist/SHA256SUMS.txt (written by
// scripts/build-agent.sh) and returns the update offer per OS.
func latestBuilds() (string, map[string]shared.UpdatePayload) {
	v, err := os.ReadFile(filepath.Join("dist", "VERSION"))
	if err != nil {
		return "", nil
	}
	version := strings.TrimSpace(string(v))
	sums := map[string]string{}
	if f, err := os.Open(filepath.Join("dist", "SHA256SUMS.txt")); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if parts := strings.Fields(sc.Text()); len(parts) == 2 {
				sums[strings.TrimPrefix(parts[1], "*")] = strings.ToLower(parts[0])
			}
		}
		f.Close()
	}
	offers := map[string]shared.UpdatePayload{}
	for goos, arches := range buildFiles {
		p := shared.UpdatePayload{Version: version, Builds: map[string]shared.UpdateBuild{}}
		for arch, name := range arches {
			st, err := os.Stat(filepath.Join("dist", name))
			if err != nil || sums[name] == "" {
				continue
			}
			p.Builds[arch] = shared.UpdateBuild{Path: "/download/" + name, SHA256: sums[name], Size: st.Size()}
		}
		if len(p.Builds) > 0 {
			offers[goos] = p
		}
	}
	return version, offers
}

// newerVersion reports whether dotted version a is newer than b.
func newerVersion(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}

// latestAgentInfo: GUI → the newest agent version this master can hand out.
func (s *apiServer) latestAgentInfo(w http.ResponseWriter, r *http.Request) {
	v, _ := latestBuilds()
	writeJSON(w, map[string]any{"version": v, "min_updatable": minUpdatableVersion})
}

// updateAgents: GUI → push the newest build to the given agents.
func (s *apiServer) updateAgents(w http.ResponseWriter, r *http.Request) {
	var in struct {
		AgentIDs []string `json:"agent_ids"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil || len(in.AgentIDs) == 0 {
		httpErr(w, http.StatusBadRequest, "agent_ids is required")
		return
	}
	version, offers := latestBuilds()
	if version == "" {
		httpErr(w, http.StatusServiceUnavailable, "no agent builds on the master (run scripts/build-agent.sh)")
		return
	}
	results := map[string]string{}
	for _, id := range in.AgentIDs {
		a, ok := s.store.GetAgent(id)
		switch {
		case !ok:
			results[id] = "unknown agent"
		case !newerVersion(version, a.Version):
			results[id] = "already up to date"
		case newerVersion(minUpdatableVersion, a.Version):
			results[id] = "version " + a.Version + " cannot update itself: reinstall once from Deploy Agent"
		case offers[a.OS].Version == "":
			results[id] = "no build for " + a.OS
		case !s.gw.SendFrame(id, shared.MsgUpdate, offers[a.OS]):
			results[id] = "offline"
		default:
			results[id] = "update to " + version + " sent"
			log.Printf("audit: agent update user=%q from=%s agent=%s version_from=%s version_to=%s", auth.Username(r), auth.ClientKey(r), id, a.Version, version)
		}
	}
	writeJSON(w, map[string]any{"version": version, "results": results})
}

// refusePaused answers 409 when the agent is paused in the console.
func (s *apiServer) refusePaused(w http.ResponseWriter, agentID string) bool {
	if !s.store.Paused(agentID) {
		return false
	}
	httpErr(w, http.StatusConflict, "agent is paused in the console (Agents → Start to resume)")
	return true
}

// listRemoved: GUI → removed agents, the ones still trying to connect first.
func (s *apiServer) listRemoved(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.store.ListRemoved())
}

// restoreAgent: GUI → undo Remove, so the agent may connect again.
func (s *apiServer) restoreAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.RestoreAgent(id); err != nil {
		httpErr(w, http.StatusNotFound, err.Error())
		return
	}
	log.Printf("audit: agent restore user=%q from=%s agent=%s", auth.Username(r), auth.ClientKey(r), id)
	writeJSON(w, map[string]any{"ok": true})
}
