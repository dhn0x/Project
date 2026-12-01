// Package ca issues short-lived mTLS client certificates to agents at enrollment.
// It signs an agent's CSR with the intermediate CA, binding identity into the
// subject: CN=agent_id, OU=customer_id, O=site_id (the gateway maps these back —
// see master/gateway/gateway.go). In production the intermediate key lives in
// Vault PKI or an HSM; this file loads it from disk for the MVP. See docs/08, docs/15.
package ca

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

type CA struct {
	cert     *x509.Certificate
	key      any
	chainPEM []byte
	certTTL  time.Duration
}

// Load reads the intermediate CA cert + key and the full chain PEM.
func Load(intCertPath, intKeyPath, chainPath string, certTTL time.Duration) (*CA, error) {
	certPEM, err := os.ReadFile(intCertPath)
	if err != nil {
		return nil, fmt.Errorf("read CA cert: %w", err)
	}
	cert, err := parseCert(certPEM)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(intKeyPath)
	if err != nil {
		return nil, fmt.Errorf("read CA key: %w", err)
	}
	key, err := parseKey(keyPEM)
	if err != nil {
		return nil, err
	}
	chain, err := os.ReadFile(chainPath)
	if err != nil {
		chain = certPEM // fall back to just the intermediate
	}
	if certTTL <= 0 {
		certTTL = 24 * time.Hour
	}
	return &CA{cert: cert, key: key, chainPEM: chain, certTTL: certTTL}, nil
}

// ValidateCSR checks that csrPEM is a well-formed CSR with a valid self-signature,
// without issuing anything. Used to fail fast before creating an agent record.
func ValidateCSR(csrPEM []byte) error {
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return fmt.Errorf("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse CSR: %w", err)
	}
	return csr.CheckSignature()
}

// SignAgentCSR issues a client certificate for the given identity using the
// public key from csrPEM. Returns the cert PEM and the CA chain PEM.
func (c *CA) SignAgentCSR(csrPEM []byte, agentID, customerID, siteID string) (certPEM, chainPEM []byte, err error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, fmt.Errorf("CSR signature invalid: %w", err)
	}
	return c.RenewAgentCert(csr.PublicKey, agentID, customerID, siteID)
}

// RenewAgentCert issues a client certificate for an agent's existing public key
// (from the certificate it connected with), so no new key or CSR is needed.
func (c *CA) RenewAgentCert(pub any, agentID, customerID, siteID string) (certPEM, chainPEM []byte, err error) {
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         agentID,              // identity the gateway maps to agent_id
			OrganizationalUnit: []string{customerID}, // customer scope
			Organization:       []string{siteID},     // site scope
		},
		NotBefore:   time.Now().Add(-1 * time.Minute),
		NotAfter:    time.Now().Add(c.certTTL),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, pub, c.key)
	if err != nil {
		return nil, nil, fmt.Errorf("sign certificate: %w", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return certPEM, c.chainPEM, nil
}

// ChainPEM returns the CA chain agents and browsers use to trust master certificates.
func (c *CA) ChainPEM() []byte { return c.chainPEM }

// IssueServerCert issues a TLS server certificate for pub, valid for the given
// DNS names / IP addresses, signed by the intermediate CA.
func (c *CA) IssueServerCert(pub any, hosts []string, ttl time.Duration) ([]byte, error) {
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: hosts[0], Organization: []string{"SuperPower Project"}},
		NotBefore:    time.Now().Add(-1 * time.Minute),
		NotAfter:     time.Now().Add(ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, pub, c.key)
	if err != nil {
		return nil, fmt.Errorf("sign server certificate: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func parseCert(p []byte) (*x509.Certificate, error) {
	b, _ := pem.Decode(p)
	if b == nil {
		return nil, fmt.Errorf("no PEM block in CA cert")
	}
	return x509.ParseCertificate(b.Bytes)
}

func parseKey(p []byte) (any, error) {
	b, _ := pem.Decode(p)
	if b == nil {
		return nil, fmt.Errorf("no PEM block in CA key")
	}
	if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("unsupported CA key format")
}
