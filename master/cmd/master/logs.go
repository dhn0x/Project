package main

import (
	"bufio"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The master keeps its own log file (besides stderr) so the console can show it.
const (
	masterLogPath = "data/logs/master.log"
	masterLogMax  = 20 << 20 // rotated to master.log.1 at start-up once it is bigger
)

// startLogFile copies the standard logger to data/logs/master.log.
func startLogFile() {
	tap := &auditTap{} // audit lines also become structured records (Audit page)
	log.SetOutput(io.MultiWriter(os.Stderr, tap))
	if err := os.MkdirAll(filepath.Dir(masterLogPath), 0o755); err != nil {
		log.Printf("log file: %v", err)
		return
	}
	if st, err := os.Stat(masterLogPath); err == nil && st.Size() > masterLogMax {
		_ = os.Rename(masterLogPath, masterLogPath+".1")
	}
	f, err := os.OpenFile(masterLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		log.Printf("log file: %v", err)
		return
	}
	log.SetOutput(io.MultiWriter(os.Stderr, f, tap))
}

// masterLogs: GUI Logs page → the newest lines of the master log.
// ?lines=N (default 500, max 5000) &q=text (case-insensitive filter)
// &level=problems|audit|agents (preset filters).
func (s *apiServer) masterLogs(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	if n <= 0 {
		n = 500
	}
	if n > 5000 {
		n = 5000
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	level := r.URL.Query().Get("level")
	match := func(line string) bool {
		l := strings.ToLower(line)
		switch level {
		case "problems":
			if !containsAny(l, "error", "fail", "refused", "denied", "expired", "warning", "invalid", "timeout") {
				return false
			}
		case "audit":
			if !strings.Contains(l, "audit:") {
				return false
			}
		case "agents":
			if !containsAny(l, "agent connected", "agent disconnected", "enrolled", "refused agt", "renewed", "update") {
				return false
			}
		}
		return q == "" || strings.Contains(l, q)
	}

	var lines []string
	size := int64(0)
	for _, p := range []string{masterLogPath + ".1", masterLogPath} { // oldest first
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		if st, err := f.Stat(); err == nil && p == masterLogPath {
			size = st.Size()
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			if line := sc.Text(); line != "" && match(line) {
				lines = append(lines, line)
				if len(lines) > 2*n { // keep memory bounded on big files
					lines = append(lines[:0], lines[len(lines)-n:]...)
				}
			}
		}
		f.Close()
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	writeJSON(w, map[string]any{"lines": lines, "file": masterLogPath, "size": size})
}

func containsAny(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}
