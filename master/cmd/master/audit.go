package main

import (
	"bufio"
	"log"

	"superpower/master/internal/auth"

	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Audit trail: every "audit: <action> key=value …" log line is also stored as a
// structured record in data/audit/audit-YYYY-MM.jsonl (one JSON object per line),
// which the console's Audit page searches and exports. Records are append-only.

const auditDir = "data/audit"

type auditRecord struct {
	Time    time.Time         `json:"time"`
	Action  string            `json:"action"`
	User    string            `json:"user,omitempty"`
	From    string            `json:"from,omitempty"`
	Agent   string            `json:"agent,omitempty"`
	Session string            `json:"session,omitempty"`
	Details map[string]string `json:"details,omitempty"`
	Note    string            `json:"note,omitempty"`
}

var auditKV = regexp.MustCompile(`(\w+)=("(?:[^"\\]|\\.)*"|\S+)`)

// parseAudit turns `login failed user="x" from=1.2.3.4: bad password` into a record.
func parseAudit(text string) auditRecord {
	rec := auditRecord{Time: time.Now().UTC(), Details: map[string]string{}}
	first := auditKV.FindStringIndex(text)
	if first == nil {
		rec.Action = strings.TrimSpace(text)
		return rec
	}
	rec.Action = strings.TrimSpace(text[:first[0]])
	rest := text[first[0]:]
	for _, m := range auditKV.FindAllStringSubmatch(rest, -1) {
		k, v := m[1], m[2]
		if strings.HasPrefix(v, `"`) {
			if u, err := strconv.Unquote(v); err == nil {
				v = u
			}
		} else {
			v = strings.TrimRight(v, ":,")
		}
		switch k {
		case "user":
			rec.User = v
		case "from":
			rec.From = v
		case "agent":
			rec.Agent = v
		case "id", "session", "conversation":
			rec.Session = v
		default:
			rec.Details[k] = v
		}
	}
	if note := strings.TrimSpace(strings.TrimLeft(auditKV.ReplaceAllString(rest, ""), " :,")); note != "" {
		rec.Note = note
	}
	if len(rec.Details) == 0 {
		rec.Details = nil
	}
	return rec
}

// auditTap receives everything the standard logger writes and stores the audit lines.
type auditTap struct{ mu sync.Mutex }

func (t *auditTap) Write(p []byte) (int, error) {
	for _, line := range bytes.Split(p, []byte("\n")) {
		i := bytes.Index(line, []byte("audit: "))
		if i < 0 {
			continue
		}
		rec := parseAudit(string(line[i+len("audit: "):]))
		b, err := json.Marshal(rec)
		if err != nil {
			continue
		}
		t.mu.Lock()
		if err := os.MkdirAll(auditDir, 0o700); err == nil {
			path := filepath.Join(auditDir, "audit-"+rec.Time.Format("2006-01")+".jsonl")
			if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
				_, _ = f.Write(append(b, '\n'))
				f.Close()
			}
		}
		t.mu.Unlock()
	}
	return len(p), nil
}

// auditLog: GUI Audit page → records, newest first.
// ?user= &agent= &action= (substring) &q= (anywhere) &since=YYYY-MM-DD &until=YYYY-MM-DD
// &limit=N (default 500, max 10000) &format=csv
func (s *apiServer) auditLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 500
	}
	if limit > 10000 {
		limit = 10000
	}
	var since, until time.Time
	if t, err := time.ParseInLocation("2006-01-02", q.Get("since"), time.Local); err == nil {
		since = t
	}
	if t, err := time.ParseInLocation("2006-01-02", q.Get("until"), time.Local); err == nil {
		until = t.Add(24 * time.Hour)
	}
	lower := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
	user, agent, action, text := lower(q.Get("user")), lower(q.Get("agent")), lower(q.Get("action")), lower(q.Get("q"))

	files, _ := filepath.Glob(filepath.Join(auditDir, "audit-*.jsonl"))
	sort.Sort(sort.Reverse(sort.StringSlice(files))) // newest month first
	var out []auditRecord
	for _, f := range files {
		if !since.IsZero() { // skip months entirely before `since`
			m := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "audit-"), ".jsonl")
			if mt, err := time.ParseInLocation("2006-01", m, time.UTC); err == nil && mt.AddDate(0, 1, 0).Before(since) {
				continue
			}
		}
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		var month []auditRecord
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			var rec auditRecord
			if json.Unmarshal(sc.Bytes(), &rec) != nil {
				continue
			}
			if (!since.IsZero() && rec.Time.Before(since)) || (!until.IsZero() && !rec.Time.Before(until)) {
				continue
			}
			if user != "" && !strings.Contains(strings.ToLower(rec.User), user) ||
				agent != "" && !strings.Contains(strings.ToLower(rec.Agent), agent) ||
				action != "" && !strings.Contains(strings.ToLower(rec.Action), action) {
				continue
			}
			if text != "" {
				b, _ := json.Marshal(rec)
				if !strings.Contains(strings.ToLower(string(b)), text) {
					continue
				}
			}
			month = append(month, rec)
		}
		fh.Close()
		for i := len(month) - 1; i >= 0 && len(out) < limit; i-- { // newest first
			out = append(out, month[i])
		}
		if len(out) >= limit {
			break
		}
	}
	if out == nil {
		out = []auditRecord{}
	}

	if q.Get("format") == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="superpower-audit-`+time.Now().Format("20060102-1504")+`.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"time", "action", "user", "from", "agent", "session", "details", "note"})
		for _, rec := range out {
			var parts []string
			for k, v := range rec.Details {
				parts = append(parts, k+"="+v)
			}
			sort.Strings(parts)
			_ = cw.Write([]string{rec.Time.Local().Format("2006-01-02 15:04:05"), rec.Action, rec.User, rec.From,
				rec.Agent, rec.Session, strings.Join(parts, " "), rec.Note})
		}
		cw.Flush()
		return
	}
	writeJSON(w, out)
}

// auditCalls records every change an operator makes through the API (any method
// but GET) with user, IP, client, path and result. Keystrokes, polling and
// session tickets are left out (they are covered by the session records).
func auditCalls(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || quietCall(r.URL.Path) {
			h(w, r)
			return
		}
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		h(sw, r)
		log.Printf("audit: api call user=%q from=%s client=%q method=%s path=%s status=%d",
			auth.Username(r), auth.ClientKey(r), auth.ClientName(r), r.Method, r.URL.Path, sw.status)
	}
}

func quietCall(path string) bool {
	for _, s := range []string{"/input", "/resize", "/ticket", "/sessions", "/auth/logout"} {
		if strings.HasSuffix(path, s) {
			return true
		}
	}
	return false
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) { s.status = code; s.ResponseWriter.WriteHeader(code) }

// listLogins: GUI Audit → who is logged in, from where, with what, last active.
func (s *apiServer) listLogins(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.auth.Sessions(auth.BearerToken(r)))
}

// revokeLogin: GUI Audit → end someone's login (they must sign in again).
func (s *apiServer) revokeLogin(w http.ResponseWriter, r *http.Request) {
	user, err := s.auth.Revoke(r.PathValue("id"))
	if err != nil {
		httpErr(w, http.StatusNotFound, err.Error())
		return
	}
	log.Printf("audit: login revoked user=%q from=%s target_user=%q login=%s", auth.Username(r), auth.ClientKey(r), user, r.PathValue("id"))
	writeJSON(w, map[string]any{"ok": true})
}
