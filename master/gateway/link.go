package gateway

import (
	"crypto"
	"crypto/x509"
	"errors"
	"log"
	"net/http"
	"time"

	"superpower/master/shared/seclink"
)

// Inspection-compatible connections. A customer firewall that decrypts TLS
// ("SSL deep inspection") ends the TLS session itself, so the agent's client
// certificate never arrives and the agent sees the firewall's certificate, not
// ours. Such agents connect to /agent/link without a client certificate and both
// sides prove who they are inside the WebSocket instead (package seclink): the
// agent with its certificate's key, the master with its link signing key, which
// the agent pinned. Messages are then signed ("visible": the customer's
// inspection can read them) or encrypted.

// LinkConfig enables /agent/link.
type LinkConfig struct {
	Key   crypto.Signer  // the master's link signing key (agents pin it)
	Pool  *x509.CertPool // CA chain that issued the agent certificates
	Modes []string       // accepted modes: seclink.ModeVisible / ModeEncrypted
}

// HandleLink is the /agent/link WSS endpoint.
func (g *Gateway) HandleLink(w http.ResponseWriter, r *http.Request) {
	if g.Link == nil {
		http.Error(w, "inspection-compatible connections are not enabled on this master", http.StatusNotFound)
		return
	}
	ws, err := g.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	ip := RemoteIP(r)
	_ = ws.SetReadDeadline(time.Now().Add(20 * time.Second))
	verify := VerifyAgentCert(g.Link.Pool)
	check := func(certs []*x509.Certificate) error {
		raw := make([][]byte, len(certs))
		for i, c := range certs {
			raw[i] = c.Raw
		}
		if err := verify(raw, nil); err != nil {
			return errors.New("certificate not valid for this master")
		}
		if g.Allow != nil && !g.Allow(certs[0].Subject.CommonName, ip, certs[0].NotBefore) {
			return errors.New("this agent was removed from the console")
		}
		return nil
	}
	link, leaf, err := seclink.Server(ws, g.Link.Key, check, g.Link.Modes...)
	if err != nil {
		log.Printf("inspection link from %s refused: %v", ip, err)
		_ = ws.Close()
		return
	}
	_ = ws.SetReadDeadline(time.Time{})
	agentID, customerID, siteID := idsFromCert(leaf)
	ac := &agentConn{agentID: agentID, customerID: customerID, siteID: siteID, ws: link,
		private: PrivateRemote(r), remoteIP: ip, lastSeen: time.Now(),
		cert: leaf, notAfter: leaf.NotAfter, via: "secure link (" + link.Mode() + ")"}
	log.Printf("agent %s connects through the secure link (%s mode) from %s", agentID, link.Mode(), ip)
	g.register(ac)
	defer g.unregister(ac)
	g.readLoop(ac)
}

// Via reports how a connected agent reaches the master: "direct" (mutual TLS)
// or "secure link (visible|encrypted)"; "" when it is offline.
func (g *Gateway) Via(agentID string) string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if ac, ok := g.conns[agentID]; ok {
		if ac.via == "" {
			return "direct"
		}
		return ac.via
	}
	return ""
}
