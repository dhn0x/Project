// Package uninstall implements authorized decommissioning. Removing a SuperPower
// Agent requires a one-time UNINSTALL CODE generated in the Master GUI for this
// specific agent. The agent proves its identity with its mTLS client certificate
// and asks the master to authorize removal; the master verifies the code
// (single-use, scoped to this agent_id, expiring), marks the agent decommissioned,
// and audits it. Fail-closed: without a valid authorization the agent refuses to
// remove itself. See docs/34-install-uninstall-codes.md.
//
// NOTE (honest scope): a local administrator/root can always forcibly delete any
// software. This control makes unauthorized removal require master authorization,
// produces an audit trail, and lets the fleet detect tamper — it is an
// authorization + detection control, not an unbreakable lock.
package uninstall

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"time"

	"superpower/agent/internal/config"
)

type authorizeRequest struct {
	Code string `json:"code"`
}
type authorizeResponse struct {
	Authorized bool   `json:"authorized"`
	Message    string `json:"message"`
}

// Authorize contacts the master (over mTLS, proving this agent's identity) and
// verifies the uninstall code. Returns nil only if removal is authorized.
func Authorize(code string) error {
	if code == "" {
		return fmt.Errorf("uninstall code is required (get one from the Master GUI → Agents → Decommission)")
	}
	cfg, err := config.Load()
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("access denied to the agent's files: run this in an elevated prompt (Windows: Command Prompt or PowerShell → Run as administrator; Linux/macOS: sudo)")
	}
	if err != nil {
		return fmt.Errorf("agent is not enrolled or config missing: %w", err)
	}

	// Build an mTLS client using the agent's own certificate as proof of identity.
	cert, err := tls.LoadX509KeyPair(config.CertPath(), config.KeyPath())
	if err != nil {
		return fmt.Errorf("load agent certificate: %w", err)
	}
	// The master knows the agent by the ID in its certificate; config.json can
	// carry an older one.
	agentID := cfg.AgentID
	if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil && leaf.Subject.CommonName != "" {
		agentID = leaf.Subject.CommonName
	}
	caPEM, err := os.ReadFile(config.CAPath())
	if err != nil {
		return fmt.Errorf("load CA chain: %w", err)
	}
	// The SuperPower CA, plus the system store: the master may present its public
	// certificate (one domain for every agent), or a firewall may inspect TLS. The
	// uninstall code is what authorizes the removal.
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("invalid CA chain")
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
			RootCAs:      pool,
		}},
	}

	url := fmt.Sprintf("%s/api/v1/agents/%s/uninstall-authorize", strings.TrimRight(cfg.MasterURL, "/"), agentID)
	body, _ := json.Marshal(authorizeRequest{Code: code})
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		// Fail-closed: if we cannot reach the master to verify, we do not remove.
		return fmt.Errorf("could not reach master to authorize uninstall: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("uninstall not authorized (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var ar authorizeResponse
	_ = json.Unmarshal(raw, &ar)
	if !ar.Authorized {
		return fmt.Errorf("uninstall not authorized: %s", ar.Message)
	}
	return nil
}

// RemoveState deletes the agent's identity + config from disk. The service itself
// is stopped/removed by the platform uninstaller (PowerShell on Windows, the
// package/systemd flow on Linux) after Authorize succeeds.
func RemoveState() error {
	return os.RemoveAll(config.StateDir())
}
