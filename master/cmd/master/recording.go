package main

import (
	"crypto/sha256"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Remote-desktop recordings: while a desktop session is open the master keeps a
// screenshot whenever the screen changed and at least recordEvery has passed, in
// data/recordings/<session id>/<unix ms>.jpg. The Audit page plays them back.
// Keystroke contents are never stored (they may be passwords); only counts are.

const (
	recordingDir    = "data/recordings"
	recordEvery     = 3 * time.Second
	recordMaxFrames = 7200 // ~6 h at one frame per 3 s
	recordKeepDays  = 90
)

type recorder struct {
	dir    string
	last   time.Time
	sum    [32]byte
	frames int
}

func newRecorder(sessionID string) *recorder {
	dir := filepath.Join(recordingDir, sessionID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil
	}
	return &recorder{dir: dir}
}

// frame keeps a JPEG frame when due and different from the last kept one.
func (rc *recorder) frame(jpeg []byte) {
	if rc == nil || rc.frames >= recordMaxFrames || time.Since(rc.last) < recordEvery {
		return
	}
	sum := sha256.Sum256(jpeg)
	if sum == rc.sum {
		return
	}
	name := strconv.FormatInt(time.Now().UnixMilli(), 10) + ".jpg"
	if os.WriteFile(filepath.Join(rc.dir, name), jpeg, 0o600) == nil {
		rc.last, rc.sum = time.Now(), sum
		rc.frames++
	}
}

// pruneRecordings deletes recordings older than recordKeepDays (run at start-up and daily).
func pruneRecordings() {
	cut := time.Now().AddDate(0, 0, -recordKeepDays)
	entries, _ := os.ReadDir(recordingDir)
	for _, e := range entries {
		if info, err := e.Info(); err == nil && e.IsDir() && info.ModTime().Before(cut) {
			_ = os.RemoveAll(filepath.Join(recordingDir, e.Name()))
		}
	}
}

var frameNameRE = regexp.MustCompile(`^[0-9]{10,16}\.jpg$`)

// sessionRecording: GUI → the frames of a desktop session ({"frames":[unix ms…]}).
func (s *apiServer) sessionRecording(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !sessionIDRE.MatchString(id) {
		httpErr(w, http.StatusBadRequest, "bad session id")
		return
	}
	entries, err := os.ReadDir(filepath.Join(recordingDir, id))
	if err != nil {
		httpErr(w, http.StatusNotFound, "no recording for this session")
		return
	}
	frames := []int64{}
	for _, e := range entries {
		if frameNameRE.MatchString(e.Name()) {
			if t, err := strconv.ParseInt(strings.TrimSuffix(e.Name(), ".jpg"), 10, 64); err == nil {
				frames = append(frames, t)
			}
		}
	}
	sort.Slice(frames, func(i, j int) bool { return frames[i] < frames[j] })
	writeJSON(w, map[string]any{"frames": frames})
}

// sessionRecordingFrame: GUI → one recorded frame (JPEG).
func (s *apiServer) sessionRecordingFrame(w http.ResponseWriter, r *http.Request) {
	id, name := r.PathValue("id"), r.PathValue("frame")+".jpg"
	if !sessionIDRE.MatchString(id) || !frameNameRE.MatchString(name) {
		httpErr(w, http.StatusBadRequest, "bad frame")
		return
	}
	b, err := os.ReadFile(filepath.Join(recordingDir, id, name))
	if err != nil {
		httpErr(w, http.StatusNotFound, "no such frame")
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "private, max-age=86400")
	_, _ = w.Write(b)
}
