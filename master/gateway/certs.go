package gateway

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log"
	"time"

	"superpower/master/shared"
)

// ExpiredGrace is how long after expiry an agent certificate is still accepted.
// Agent certificates are short-lived and renewed by the gateway while the agent
// is connected (cert.rotate); an agent that was disconnected when its certificate
// ran out — or one older than 1.7.1, which cannot renew — gets back in within this
// window and is handed a new certificate. After it, the agent must be re-enrolled.
// Removed agents stay refused (Allow) whatever their certificate says.
const ExpiredGrace = 30 * 24 * time.Hour

// VerifyAgentCert verifies a client certificate chain against pool the way
// crypto/tls does, except that a leaf expired less than ExpiredGrace ago passes.
// No certificate at all is accepted here; /agent refuses connections without one.
func VerifyAgentCert(pool *x509.CertPool) func([][]byte, [][]*x509.Certificate) error {
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return nil
		}
		certs := make([]*x509.Certificate, 0, len(raw))
		for _, b := range raw {
			c, err := x509.ParseCertificate(b)
			if err != nil {
				return err
			}
			certs = append(certs, c)
		}
		leaf := certs[0]
		inter := x509.NewCertPool()
		for _, c := range certs[1:] {
			inter.AddCert(c)
		}
		at := time.Now()
		if at.After(leaf.NotAfter) && at.Sub(leaf.NotAfter) <= ExpiredGrace {
			at = leaf.NotAfter.Add(-time.Second) // check everything else as of just before expiry
		}
		_, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, CurrentTime: at,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		return err
	}
}

// AgentClientAuth makes cfg ask for an agent certificate and verify it with
// VerifyAgentCert (require: refuse the handshake when none is sent).
func AgentClientAuth(cfg *tls.Config, pool *x509.CertPool, require bool) *tls.Config {
	cfg.ClientAuth = tls.RequestClientCert
	if require {
		cfg.ClientAuth = tls.RequireAnyClientCert
	}
	cfg.ClientCAs = pool
	cfg.VerifyPeerCertificate = VerifyAgentCert(pool)
	return cfg
}

// maybeRenew sends the agent a new certificate for its key once less than
// RenewBefore of the current one is left (or it already expired).
func (g *Gateway) maybeRenew(ac *agentConn) {
	if g.Renew == nil || ac.cert == nil || time.Until(ac.notAfter) > g.RenewBefore || time.Since(ac.renewSent) < time.Minute {
		return
	}
	ac.renewSent = time.Now()
	certPEM, chainPEM, err := g.Renew(ac.cert.PublicKey, ac.agentID, ac.customerID, ac.siteID)
	if err == nil && len(certPEM) == 0 {
		err = errors.New("empty certificate")
	}
	if err != nil {
		log.Printf("certificate renewal for %s failed: %v", ac.agentID, err)
		return
	}
	p := &shared.CertRotatePayload{CertPEM: string(certPEM), ChainPEM: string(chainPEM)}
	if err := g.send(ac, shared.Frame{V: shared.ProtocolVersion, Type: shared.MsgCertRotate, TS: time.Now().UTC(), Payload: p}); err != nil {
		return
	}
	expired := ""
	if time.Now().After(ac.notAfter) {
		expired = " (its certificate had expired on " + ac.notAfter.Local().Format("02 Jan 15:04") + ")"
	}
	log.Printf("sent a renewed certificate to %s%s", ac.agentID, expired)
	if b, _ := pem.Decode(certPEM); b != nil {
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			ac.notAfter = c.NotAfter
		}
	}
}
