// Package update installs a newer agent build pushed by the master. The offer
// arrives over the mTLS channel; the binary is downloaded from the agent's own
// master (mTLS again) and installed only if its SHA-256 matches the offer.
// The process then exits, and the service manager (Windows SCM recovery,
// systemd Restart=always, launchd KeepAlive) starts the new binary. The agent
// keeps its identity, group and edition: only the program file changes.
package update

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"superpower/agent/internal/config"
	"superpower/master/shared"
)

const maxSize = 200 << 20

// Newer reports whether version a is newer than b (dotted numbers, e.g. 1.5.0).
func Newer(a, b string) bool {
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

// Cleanup removes the previous binary left behind by a Windows update.
func Cleanup() {
	if exe, err := os.Executable(); err == nil {
		_ = os.Remove(exe + ".old")
		_ = os.Remove(exe + ".failed")
		_ = os.Remove(filepath.Join(filepath.Dir(exe), "superpower-agent.update.tmp"))
	}
}

// Apply installs the offered build. It returns (false, nil) when the offer is
// not newer than this agent. On success the caller must exit so the service
// manager restarts the agent from the new file.
func Apply(cfg *config.AgentConfig, p shared.UpdatePayload) (bool, error) {
	if !Newer(p.Version, config.Version) {
		return false, nil
	}
	b, ok := p.Builds[runtime.GOARCH]
	if !ok {
		return false, fmt.Errorf("no %s/%s build offered", runtime.GOOS, runtime.GOARCH)
	}
	if !strings.HasPrefix(b.Path, "/download/superpower-agent-") || strings.Contains(b.Path, "..") {
		return false, fmt.Errorf("refusing download path %q", b.Path)
	}
	want, err := hex.DecodeString(b.SHA256)
	if err != nil || len(want) != sha256.Size {
		return false, fmt.Errorf("offer has no valid SHA-256")
	}
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	tmp := filepath.Join(filepath.Dir(exe), "superpower-agent.update.tmp")

	client, err := masterClient()
	if err != nil {
		return false, err
	}
	base := cfg.MasterURL
	linkMu.Lock()
	if linkBase != "" {
		base, client = linkBase, linkClient
	}
	linkMu.Unlock()
	url := strings.TrimRight(base, "/") + b.Path
	log.Printf("update: downloading %s from %s", p.Version, url)
	resp, err := client.Get(url)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return false, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxSize+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > maxSize {
		err = fmt.Errorf("download larger than %d bytes", maxSize)
	}
	if err == nil && hex.EncodeToString(h.Sum(nil)) != hex.EncodeToString(want) {
		err = fmt.Errorf("SHA-256 mismatch: not installing")
	}
	if err != nil {
		_ = os.Remove(tmp)
		return false, err
	}

	if runtime.GOOS == "windows" {
		// A running exe cannot be overwritten but can be renamed.
		old := exe + ".old"
		_ = os.Remove(old)
		if err := os.Rename(exe, old); err != nil {
			_ = os.Remove(tmp)
			return false, err
		}
		if err := os.Rename(tmp, exe); err != nil {
			_ = os.Rename(old, exe)
			return false, err
		}
	} else {
		// Keep the previous binary so a failed update can be rolled back.
		if st, err := os.Stat(exe); err == nil {
			_ = copyFile(exe, exe+".old", st.Mode().Perm())
		}
		if err := os.Rename(tmp, exe); err != nil { // atomic; the running process keeps the old inode
			_ = os.Remove(tmp)
			return false, err
		}
	}
	if err := writePending(pending{From: config.Version, To: p.Version, At: time.Now()}); err != nil {
		log.Printf("update: cannot record the pending update (no automatic roll back): %v", err)
	}
	log.Printf("update: installed %s (was %s); restarting", p.Version, config.Version)
	return true, nil
}

// masterClient trusts only the master's CA and presents the agent certificate.
func masterClient() (*http.Client, error) {
	cert, err := tls.LoadX509KeyPair(config.CertPath(), config.KeyPath())
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(config.CAPath())
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("invalid CA chain")
	}
	return &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: pool, Certificates: []tls.Certificate{cert},
	}}}, nil
}

// Agents connected through the SSL-inspection link download updates through it
// too (the SuperPower-CA connection is what the firewall breaks); the SHA-256 in
// the offer, received over the secured link, still protects the file.
var (
	linkMu     sync.Mutex
	linkBase   string
	linkClient *http.Client
)

// UseLink sets (or, with base "", clears) the download path for updates.
func UseLink(base string, client *http.Client) {
	linkMu.Lock()
	linkBase, linkClient = base, client
	linkMu.Unlock()
}
