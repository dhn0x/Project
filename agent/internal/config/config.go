// Package config holds SuperPower Agent branding and on-disk paths. Centralizing
// these keeps the binary, service, metadata, and installers consistent.
package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"

	"superpower/master/shared"
)

// Branding — the product identity embedded in the binary and the installed service.
const (
	Company     = "SuperPower Project"
	Product     = "SuperPower Agent"
	ServiceName = "SuperPowerAgent"
	ServiceDesc = "SuperPower Endpoint Agent — secure outbound site operations agent."
	ExeName     = "superpower-agent"
)

// Version of this agent build. scripts/build-agent.sh stamps it with
// -ldflags "-X superpower/agent/internal/config.Version=<version>".
var Version = "1.8.2"

// StateDir is where the agent stores its identity (cert/key) and config.json.
// SUPERPOWER_AGENT_STATE_DIR overrides it (tests, side-by-side lab agents).
func StateDir() string {
	if d := os.Getenv("SUPERPOWER_AGENT_STATE_DIR"); d != "" {
		return d
	}
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "SuperPower", "Agent")
	}
	return "/etc/superpower"
}

func CertPath() string   { return filepath.Join(StateDir(), "agent.crt") }
func KeyPath() string    { return filepath.Join(StateDir(), "agent.key") }
func CAPath() string     { return filepath.Join(StateDir(), "ca-chain.crt") }
func ConfigPath() string { return filepath.Join(StateDir(), "config.json") }

// AgentConfig is the identity written at enrollment and read on every run.
type AgentConfig struct {
	AgentID    string `json:"agent_id"`
	SiteID     string `json:"site_id"`
	CustomerID string `json:"customer_id"`
	MasterURL  string `json:"master_url"`  // https base, e.g. https://master.example.com
	GatewayURL string `json:"gateway_url"` // wss gateway, e.g. wss://master.example.com/agent
	// Endpoints are all of the master's addresses (office LAN, public), preferred
	// first; the agent falls back through them when the current one is unreachable.
	Endpoints []shared.Endpoint `json:"endpoints,omitempty"`
	Hostname  string            `json:"hostname"`
	OS        string            `json:"os"`
	Version   string            `json:"agent_version"`
	// Features chosen at install time (shell, desktop). Empty means an agent
	// enrolled before editions existed: shell only.
	Features []string `json:"features,omitempty"`
	// SSL deep inspection support (1.8.0+). LinkKey is the master's link signing
	// key (PEM), pinned from the master over mutual TLS or by fingerprint at
	// install; LinkURL its inspection-compatible address. Link: "" = automatic
	// (direct, falling back to the link when the direct path is inspected),
	// "direct" or "inspection". LinkPrivacy: "visible" (default) or "encrypted".
	LinkKey     string `json:"link_key,omitempty"`
	LinkURL     string `json:"link_url,omitempty"`
	Link        string `json:"link,omitempty"`
	LinkPrivacy string `json:"link_privacy,omitempty"`
	// Proxy for outbound connections (http://host:port); empty = HTTPS_PROXY.
	Proxy string `json:"proxy,omitempty"`
	// TrustCA is an extra CA file to trust on the inspection link (the customer's
	// inspection CA) when it is not in the system store.
	TrustCA string `json:"trust_ca,omitempty"`
}

// HasFeature reports whether the install-time edition enables feature f.
func (c *AgentConfig) HasFeature(f string) bool {
	for _, x := range c.EnabledFeatures() {
		if x == f {
			return true
		}
	}
	return false
}

// EnabledFeatures returns the edition's features ("shell" is always on).
func (c *AgentConfig) EnabledFeatures() []string {
	out := []string{"shell"}
	for _, f := range c.Features {
		if f == "desktop" && runtime.GOOS == "windows" {
			out = append(out, f)
		}
	}
	return out
}

// Edition is the human name of the install-time choice.
func (c *AgentConfig) Edition() string {
	if c.HasFeature("desktop") {
		return "CLI + Remote Desktop"
	}
	return "CLI"
}

// Load reads the on-disk agent config.
func Load() (*AgentConfig, error) {
	b, err := os.ReadFile(ConfigPath())
	if err != nil {
		return nil, err
	}
	var c AgentConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// Save writes the agent config (0600).
func (c *AgentConfig) Save() error {
	if err := os.MkdirAll(StateDir(), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(ConfigPath(), b, 0o600)
}

// Capabilities advertised by this build. Features enabled at install time are
// added by AdvertisedCapabilities.
func Capabilities() []string {
	caps := []string{"api", "tcp_check", "dns", "ssh"}
	if runtime.GOOS == "windows" {
		caps = append(caps, "powershell", "cmd", "winrm", "eventlog")
	} else {
		caps = append(caps, "bash", "systemd", "journalctl")
	}
	return caps
}

// AdvertisedCapabilities is what the agent reports on register: platform tools
// plus the install-time features.
func AdvertisedCapabilities(c *AgentConfig) []string {
	return append(Capabilities(), c.EnabledFeatures()...)
}
