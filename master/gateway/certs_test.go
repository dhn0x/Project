package gateway

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func testCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-365 * 24 * time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key
}

func agentCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, notAfter time.Time, eku x509.ExtKeyUsage) []byte {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "AGT-T-001"},
		NotBefore: notAfter.Add(-24 * time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestVerifyAgentCert(t *testing.T) {
	ca, caKey := testCA(t)
	other, otherKey := testCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	verify := VerifyAgentCert(pool)
	now := time.Now()

	cases := []struct {
		name string
		der  []byte
		ok   bool
	}{
		{"valid", agentCert(t, ca, caKey, now.Add(12*time.Hour), x509.ExtKeyUsageClientAuth), true},
		{"expired yesterday (grace)", agentCert(t, ca, caKey, now.Add(-24*time.Hour), x509.ExtKeyUsageClientAuth), true},
		{"expired past grace", agentCert(t, ca, caKey, now.Add(-ExpiredGrace-time.Hour), x509.ExtKeyUsageClientAuth), false},
		{"other CA", agentCert(t, other, otherKey, now.Add(12*time.Hour), x509.ExtKeyUsageClientAuth), false},
		{"other CA, expired", agentCert(t, other, otherKey, now.Add(-time.Hour), x509.ExtKeyUsageClientAuth), false},
		{"server-only certificate", agentCert(t, ca, caKey, now.Add(12*time.Hour), x509.ExtKeyUsageServerAuth), false},
	}
	for _, c := range cases {
		if err := verify([][]byte{c.der}, nil); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", c.name, err, c.ok)
		}
	}
	if err := verify(nil, nil); err != nil {
		t.Errorf("no certificate: %v (routes without mTLS must still work)", err)
	}
	if err := verify([][]byte{[]byte("junk")}, nil); err == nil {
		t.Error("junk certificate accepted")
	}
}
