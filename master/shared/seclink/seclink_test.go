package seclink

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"
)

// pipe is one end of an in-memory message connection. A test can sit in the
// middle (like an inspecting firewall) through the tap function.
type msg struct {
	t int
	b []byte
}

type pipe struct {
	in   chan msg
	out  chan msg
	once sync.Once
	done chan struct{}
}

func pair() (*pipe, *pipe) {
	a2b, b2a := make(chan msg, 64), make(chan msg, 64)
	done := make(chan struct{})
	return &pipe{in: b2a, out: a2b, done: done}, &pipe{in: a2b, out: b2a, done: done}
}

func (p *pipe) ReadMessage() (int, []byte, error) {
	select {
	case m := <-p.in:
		return m.t, m.b, nil
	case <-time.After(3 * time.Second):
		return 0, nil, errors.New("timeout")
	}
}
func (p *pipe) WriteMessage(t int, b []byte) error {
	p.out <- msg{t, append([]byte(nil), b...)}
	return nil
}
func (p *pipe) SetReadDeadline(time.Time) error  { return nil }
func (p *pipe) SetWriteDeadline(time.Time) error { return nil }
func (p *pipe) Close() error                     { return nil }

type pki struct {
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	agent  [][]byte
	aKey   *ecdsa.PrivateKey
	master *ecdsa.PrivateKey
}

func newPKI(t *testing.T) pki {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(der)
	aKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "AGT-T-001"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	ld, _ := x509.CreateCertificate(rand.Reader, leaf, ca, &aKey.PublicKey, caKey)
	mKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return pki{ca: ca, caKey: caKey, agent: [][]byte{ld}, aKey: aKey, master: mKey}
}

func (p pki) checkAgent(certs []*x509.Certificate) error {
	pool := x509.NewCertPool()
	pool.AddCert(p.ca)
	_, err := certs[0].Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err
}

// connect runs both handshakes; tap (optional) may alter frames master→agent
// (m2a) or agent→master (a2m) like a middlebox.
func connect(t *testing.T, p pki, mode string, masterPin *ecdsa.PublicKey, agentKey *ecdsa.PrivateKey) (*Link, *Link, error, error) {
	t.Helper()
	a, m := pair()
	var ml *Link
	var merr error
	done := make(chan struct{})
	go func() {
		ml, _, merr = Server(m, p.master, p.checkAgent, ModeVisible, ModeEncrypted)
		close(done)
	}()
	al, aerr := Client(a, p.agent, agentKey, masterPin, mode)
	<-done
	return al, ml, aerr, merr
}

func TestHandshakeAndMessages(t *testing.T) {
	p := newPKI(t)
	for _, mode := range []string{ModeVisible, ModeEncrypted} {
		al, ml, aerr, merr := connect(t, p, mode, &p.master.PublicKey, p.aKey)
		if aerr != nil || merr != nil {
			t.Fatalf("%s: handshake: agent %v master %v", mode, aerr, merr)
		}
		for i, m := range []struct {
			t int
			b []byte
		}{{1, []byte(`{"type":"heartbeat"}`)}, {2, []byte{0, 1, 2, 255}}, {1, []byte{0xff, 0xfe}}} {
			if err := al.WriteMessage(m.t, m.b); err != nil {
				t.Fatal(err)
			}
			typ, got, err := ml.ReadMessage()
			if err != nil || typ != m.t || !bytes.Equal(got, m.b) {
				t.Fatalf("%s #%d agent→master: %v %d %q", mode, i, err, typ, got)
			}
			if err := ml.WriteMessage(m.t, m.b); err != nil {
				t.Fatal(err)
			}
			typ, got, err = al.ReadMessage()
			if err != nil || typ != m.t || !bytes.Equal(got, m.b) {
				t.Fatalf("%s #%d master→agent: %v %d %q", mode, i, err, typ, got)
			}
		}
	}
}

func TestWrongMasterKeyRefused(t *testing.T) {
	p := newPKI(t)
	impostor, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _, aerr, _ := connect(t, p, ModeVisible, &impostor.PublicKey, p.aKey)
	if aerr == nil || !strings.Contains(aerr.Error(), "not our master") {
		t.Fatalf("agent accepted a master it did not pin: %v", aerr)
	}
}

func TestAgentWithoutItsKeyRefused(t *testing.T) {
	p := newPKI(t)
	stolenCertOnly, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // has the cert, not the key
	_, _, _, merr := connect(t, p, ModeVisible, &p.master.PublicKey, stolenCertOnly)
	if merr == nil {
		t.Fatal("master accepted an agent that does not hold its certificate's key")
	}
}

func TestUntrustedAgentCertRefused(t *testing.T) {
	p, other := newPKI(t), newPKI(t)
	p.agent, p.aKey = other.agent, other.aKey // certificate from another CA
	_, _, aerr, merr := connect(t, p, ModeVisible, &p.master.PublicKey, p.aKey)
	if merr == nil || aerr == nil || !strings.Contains(aerr.Error(), "refused") {
		t.Fatalf("foreign certificate accepted: agent %v master %v", aerr, merr)
	}
}

// middlebox: a link whose frames we alter in flight.
func TestTamperReplayDropDetected(t *testing.T) {
	p := newPKI(t)
	for _, mode := range []string{ModeVisible, ModeEncrypted} {
		al, ml, aerr, merr := connect(t, p, mode, &p.master.PublicKey, p.aKey)
		if aerr != nil || merr != nil {
			t.Fatal(aerr, merr)
		}
		inner := ml.c.(*pipe)

		// Visible mode is readable on the wire; encrypted is not.
		_ = al.WriteMessage(1, []byte(`{"cmd":"whoami"}`))
		m := <-inner.in
		if readable := bytes.Contains(m.b, []byte("whoami")); readable != (mode == ModeVisible) {
			t.Fatalf("%s: content readable on the wire = %v", mode, readable)
		}
		// 1. tamper: change one byte
		bad := append([]byte(nil), m.b...)
		if mode == ModeVisible {
			bad = bytes.Replace(bad, []byte("whoami"), []byte("rm -rf"), 1)
		} else {
			bad[len(bad)-1] ^= 1
		}
		inner.in <- msg{m.t, bad}
		if _, _, err := ml.ReadMessage(); !errors.Is(err, ErrTampered) {
			t.Fatalf("%s: tampered message accepted: %v", mode, err)
		}

		// fresh link for replay / drop
		al, ml, _, _ = connect(t, p, mode, &p.master.PublicKey, p.aKey)
		inner = ml.c.(*pipe)
		_ = al.WriteMessage(1, []byte("one"))
		first := <-inner.in
		inner.in <- first
		if _, _, err := ml.ReadMessage(); err != nil {
			t.Fatal(err)
		}
		inner.in <- first // 2. replay
		if _, _, err := ml.ReadMessage(); !errors.Is(err, ErrTampered) {
			t.Fatalf("%s: replayed message accepted: %v", mode, err)
		}

		al, ml, _, _ = connect(t, p, mode, &p.master.PublicKey, p.aKey)
		inner = ml.c.(*pipe)
		_ = al.WriteMessage(1, []byte("one"))
		_ = al.WriteMessage(1, []byte("two"))
		<-inner.in // 3. drop "one"
		if _, _, err := ml.ReadMessage(); !errors.Is(err, ErrTampered) {
			t.Fatalf("%s: dropped message not noticed: %v", mode, err)
		}

		al, ml, _, _ = connect(t, p, mode, &p.master.PublicKey, p.aKey)
		inner = ml.c.(*pipe)
		// 4. inject: a message the middlebox made up
		inject := []byte(`{"seq":0,"type":1,"text":"{\"cmd\":\"evil\"}","mac":"AAAA"}`)
		if mode == ModeEncrypted {
			inject = append(header(0, 1), make([]byte, 32)...)
		}
		inner.in <- msg{map[bool]int{true: 2, false: 1}[mode == ModeEncrypted], inject}
		if _, _, err := ml.ReadMessage(); !errors.Is(err, ErrTampered) {
			t.Fatalf("%s: injected message accepted: %v", mode, err)
		}
		_ = al
	}
}

func TestSignVerifyAndFingerprint(t *testing.T) {
	p := newPKI(t)
	sig, err := Sign(p.master, []byte("enrollment reply"))
	if err != nil || Verify(&p.master.PublicKey, []byte("enrollment reply"), sig) != nil {
		t.Fatal("sign/verify", err)
	}
	if Verify(&p.master.PublicKey, []byte("enrollment reply!"), sig) == nil {
		t.Fatal("changed data verified")
	}
	if fp := Fingerprint(&p.master.PublicKey); !strings.HasPrefix(fp, "sha256//") || !SameFingerprint(fp, " "+fp) {
		t.Fatal("fingerprint", fp)
	}
}
