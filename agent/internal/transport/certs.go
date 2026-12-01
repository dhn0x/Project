package transport

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"

	"superpower/agent/internal/config"
	"superpower/master/shared"
)

// clientCert is what the agent presents to the gateway (mTLS); it changes when
// the master sends a renewed certificate.
func (c *Client) clientCert(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	c.certMu.RLock()
	defer c.certMu.RUnlock()
	return c.cert, nil
}

// renewCert installs a certificate the master renewed for this agent's key
// (cert.rotate). It must be for this agent, match the key on disk and chain to
// the CA the agent already trusts; it is saved and used from the next connection.
func (c *Client) renewCert(p shared.CertRotatePayload) error {
	keyPEM, err := os.ReadFile(config.KeyPath())
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair([]byte(p.CertPEM), keyPEM) // fails unless it is for our key
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	// The identity is the one in the certificate the agent uses now (the master
	// knows the agent by it). config.json can carry an older ID; it is corrected.
	if cn := c.currentCN(); leaf.Subject.CommonName != cn {
		return fmt.Errorf("certificate is for %q, not this agent (%q)", leaf.Subject.CommonName, cn)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: c.tlsConf.RootCAs,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("not issued by the master's CA: %w", err)
	}
	if b, _ := pem.Decode([]byte(p.CertPEM)); b == nil || b.Type != "CERTIFICATE" {
		return errors.New("invalid certificate PEM")
	}
	path := config.CertPath()
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(p.CertPEM), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	c.certMu.Lock()
	c.cert = &pair
	c.certMu.Unlock()
	log.Printf("client certificate renewed (valid until %s)", leaf.NotAfter.Local().Format("2006-01-02 15:04"))
	if id := leaf.Subject.CommonName; c.cfg.AgentID != id {
		log.Printf("agent ID in config corrected: %s -> %s (as in its certificate)", c.cfg.AgentID, id)
		c.cfg.AgentID = id
		if err := c.cfg.Save(); err != nil {
			log.Printf("saving config: %v", err)
		}
	}
	return nil
}

// currentCN is the agent ID in the certificate in use (config's ID if unreadable).
func (c *Client) currentCN() string {
	c.certMu.RLock()
	defer c.certMu.RUnlock()
	if c.cert != nil && len(c.cert.Certificate) > 0 {
		if cur, err := x509.ParseCertificate(c.cert.Certificate[0]); err == nil && cur.Subject.CommonName != "" {
			return cur.Subject.CommonName
		}
	}
	return c.cfg.AgentID
}
