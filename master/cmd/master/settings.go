package main

import (
	"net/http"
	"strings"
	"time"

	"superpower/master/shared/seclink"
)

// settingsInfo: GUI Settings page → how this master is set up (read-only; the
// values come from the command line and are changed by restarting with new flags).
func (s *apiServer) settingsInfo(w http.ResponseWriter, r *http.Request) {
	agents := s.store.ListAgents()
	online := 0
	for _, a := range agents {
		if s.gw.IsOnline(a.AgentID) {
			online++
		}
	}
	keptOpen := 0
	s.shells.mu.Lock()
	for _, k := range s.shells.m {
		k.mu.Lock()
		if k.State != "closed" {
			keptOpen++
		}
		k.mu.Unlock()
	}
	s.shells.mu.Unlock()
	latest, _ := latestBuilds()
	policyMode := "strict"
	if s.pol.AdminMode {
		policyMode = "admin"
	}
	guiCert := ""
	if c := s.guiCert; c != nil {
		guiCert = strings.Join(c.Leaf.DNSNames, ", ") + " — " + c.Leaf.Issuer.CommonName + ", until " + c.Leaf.NotAfter.Format("2006-01-02")
	}
	cliWin, cliUnix := s.cliSetupCommands()
	writeJSON(w, map[string]any{
		"cli_setup_windows": cliWin,
		"cli_setup_unix":    cliUnix,
		"link_url":          s.linkURL,
		"link_ready":        s.linkReady,
		"link_key_pin":      seclink.Fingerprint(s.linkKey.Public()),
		"gui_cert":          guiCert,
		"public_url":        s.publicURL,
		"gateway_url":       s.gatewayURL,
		"lan_url":           s.lanURL,
		"lan_gateway_url":   s.lanGatewayURL,
		"gui_addr":          s.guiAddr,
		"agent_addr":        s.agentAddr,
		"api_pin":           s.apiPin,
		"policy_mode":       policyMode,
		"allow_dangerous":   s.pol.AllowDangerous,
		"agent_latest":      latest,
		"agent_min":         minUpdatableVersion,
		"agents":            len(agents),
		"agents_online":     online,
		"orgs":              len(s.store.ListOrgs()),
		"kept_shells":       keptOpen,
		"started":           s.started.Format(time.RFC3339),
	})
}
