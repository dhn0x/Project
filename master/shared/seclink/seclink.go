// Package seclink secures an agent ⇄ master WebSocket independently of TLS, for
// networks whose firewall decrypts and re-signs TLS ("SSL deep inspection").
// There the TLS session ends at the customer's firewall, so neither its server
// certificate nor the agent's client certificate proves anything end to end.
//
// Handshake (SIGMA-style, three messages, each a WebSocket text frame):
//
//	agent  → master  hello  {v, mode, eph: X25519 public, nonce, chain: agent certificate chain}
//	master → agent   accept {eph, nonce, mode, sig: master signing key over H1}
//	agent  → master  finish {sig: agent key over H2}
//
// H1 = SHA-256("superpower-seclink-v1" | hello | master eph | master nonce | mode),
// H2 = SHA-256(H1 | master sig). The agent pins the master's signing key (sent
// to it earlier over the mTLS channel, or fixed by fingerprint at install), so a
// firewall cannot pose as the master; the master checks the agent's certificate
// against its CA and the signature with that certificate's key, so it cannot
// pose as an agent. Both sides derive per-direction keys from the X25519 secret
// with HKDF over H2.
//
// Every message after the handshake carries a sequence number and is either
//   - "visible":   readable JSON with an HMAC-SHA256 tag (the customer's
//     inspection can read it, nobody can change, drop, reorder or inject), or
//   - "encrypted": AES-256-GCM (the inspection sees only ciphertext).
package seclink

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/hkdf"
)

const (
	ModeVisible   = "visible"
	ModeEncrypted = "encrypted"

	version     = 1
	label       = "superpower-seclink-v1"
	textMessage = 1 // = websocket.TextMessage
	binMessage  = 2 // = websocket.BinaryMessage
	maxHello    = 64 << 10
)

// Conn is the part of a *websocket.Conn the link needs.
type Conn interface {
	ReadMessage() (int, []byte, error)
	WriteMessage(int, []byte) error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
	Close() error
}

type hello struct {
	V     int      `json:"v"`
	Mode  string   `json:"mode"`
	Eph   []byte   `json:"eph"`
	Nonce []byte   `json:"nonce"`
	Chain [][]byte `json:"chain"`
}

type accept struct {
	Eph   []byte `json:"eph"`
	Nonce []byte `json:"nonce"`
	Mode  string `json:"mode"`
	Sig   []byte `json:"sig"`
	Error string `json:"error,omitempty"`
}

type finish struct {
	Sig []byte `json:"sig"`
}

// Client runs the agent side. chain is the agent's certificate chain (DER, leaf
// first), key its private key, masterKey the pinned master signing key.
func Client(c Conn, chain [][]byte, key crypto.Signer, masterKey crypto.PublicKey, mode string) (*Link, error) {
	if mode != ModeVisible && mode != ModeEncrypted {
		return nil, fmt.Errorf("seclink: unknown mode %q", mode)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	h := hello{V: version, Mode: mode, Eph: eph.PublicKey().Bytes(), Nonce: nonce(), Chain: chain}
	helloRaw, _ := json.Marshal(h)
	if err := c.WriteMessage(textMessage, helloRaw); err != nil {
		return nil, err
	}

	var a accept
	if err := readJSON(c, &a); err != nil {
		return nil, err
	}
	if a.Error != "" {
		return nil, fmt.Errorf("master refused the link: %s", a.Error)
	}
	if a.Mode != mode {
		return nil, fmt.Errorf("seclink: master answered mode %q, asked %q", a.Mode, mode)
	}
	h1 := hash1(helloRaw, a.Eph, a.Nonce, a.Mode)
	if err := verify(masterKey, h1, a.Sig); err != nil {
		return nil, errors.New("seclink: the master's signature is not valid — not our master (or the traffic was altered)")
	}
	sig, err := sign(key, hash2(h1, a.Sig))
	if err != nil {
		return nil, err
	}
	fb, _ := json.Marshal(finish{Sig: sig})
	if err := c.WriteMessage(textMessage, fb); err != nil {
		return nil, err
	}
	peer, err := ecdh.X25519().NewPublicKey(a.Eph)
	if err != nil {
		return nil, err
	}
	return newLink(c, eph, peer, hash2(h1, a.Sig), mode, false)
}

// Server runs the master side. checkAgent verifies the agent's certificate chain
// (CA, validity, not removed); the agent must then prove it holds the leaf's key.
// allowed lists the modes the master accepts.
func Server(c Conn, key crypto.Signer, checkAgent func([]*x509.Certificate) error, allowed ...string) (*Link, *x509.Certificate, error) {
	_, raw, err := c.ReadMessage()
	if err != nil {
		return nil, nil, err
	}
	if len(raw) > maxHello {
		return nil, nil, errors.New("seclink: hello too large")
	}
	var h hello
	if err := json.Unmarshal(raw, &h); err != nil || h.V != version || len(h.Chain) == 0 || len(h.Nonce) != 32 {
		return nil, nil, refuse(c, "bad hello")
	}
	ok := false
	for _, m := range allowed {
		ok = ok || m == h.Mode
	}
	if !ok {
		return nil, nil, refuse(c, "mode "+h.Mode+" is not allowed")
	}
	certs := make([]*x509.Certificate, 0, len(h.Chain))
	for _, der := range h.Chain {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, refuse(c, "bad certificate")
		}
		certs = append(certs, cert)
	}
	if err := checkAgent(certs); err != nil {
		return nil, nil, refuse(c, err.Error())
	}
	peer, err := ecdh.X25519().NewPublicKey(h.Eph)
	if err != nil {
		return nil, nil, refuse(c, "bad key")
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	a := accept{Eph: eph.PublicKey().Bytes(), Nonce: nonce(), Mode: h.Mode}
	h1 := hash1(raw, a.Eph, a.Nonce, a.Mode)
	if a.Sig, err = sign(key, h1); err != nil {
		return nil, nil, err
	}
	ab, _ := json.Marshal(a)
	if err := c.WriteMessage(textMessage, ab); err != nil {
		return nil, nil, err
	}
	var f finish
	if err := readJSON(c, &f); err != nil {
		return nil, nil, err
	}
	h2 := hash2(h1, a.Sig)
	if err := verify(certs[0].PublicKey, h2, f.Sig); err != nil {
		return nil, nil, errors.New("seclink: the agent did not prove it holds its certificate's key")
	}
	l, err := newLink(c, eph, peer, h2, h.Mode, true)
	return l, certs[0], err
}

func refuse(c Conn, why string) error {
	b, _ := json.Marshal(accept{Error: why})
	_ = c.WriteMessage(textMessage, b)
	return errors.New("seclink: " + why)
}

func readJSON(c Conn, v any) error {
	_, raw, err := c.ReadMessage()
	if err != nil {
		return err
	}
	if len(raw) > maxHello {
		return errors.New("seclink: handshake message too large")
	}
	return json.Unmarshal(raw, v)
}

func nonce() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

func hash1(hello, eph, nonce []byte, mode string) []byte {
	h := sha256.New()
	for _, p := range [][]byte{[]byte(label), hello, eph, nonce, []byte(mode)} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		h.Write(n[:])
		h.Write(p)
	}
	return h.Sum(nil)
}

func hash2(h1, masterSig []byte) []byte {
	h := sha256.New()
	h.Write(h1)
	h.Write(masterSig)
	return h.Sum(nil)
}

// sign signs a SHA-256 digest with an ECDSA, RSA or Ed25519 key.
func sign(key crypto.Signer, digest []byte) ([]byte, error) {
	if _, ok := key.Public().(ed25519.PublicKey); ok {
		return key.Sign(rand.Reader, digest, crypto.Hash(0))
	}
	return key.Sign(rand.Reader, digest, crypto.SHA256)
}

func verify(pub crypto.PublicKey, digest, sig []byte) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(k, digest, sig) {
			return nil
		}
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, digest, sig)
	case ed25519.PublicKey:
		if ed25519.Verify(k, digest, sig) {
			return nil
		}
	default:
		return errors.New("unsupported key type")
	}
	return errors.New("bad signature")
}

// Fingerprint is the curl-style pin of a public key: "sha256//" + base64(SHA-256(SPKI)).
func Fingerprint(pub crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return "sha256//" + base64.StdEncoding.EncodeToString(sum[:])
}

// SameFingerprint compares two pins, ignoring spacing.
func SameFingerprint(a, b string) bool {
	return strings.TrimSpace(a) != "" && strings.TrimSpace(a) == strings.TrimSpace(b)
}

// Sign / Verify expose the signature helpers (e.g. for signed enrollment replies).
func Sign(key crypto.Signer, data []byte) ([]byte, error) {
	d := sha256.Sum256(data)
	return sign(key, d[:])
}

func Verify(pub crypto.PublicKey, data, sig []byte) error {
	d := sha256.Sum256(data)
	return verify(pub, d[:], sig)
}

// Link is a secured connection; it is used exactly like the WebSocket it wraps.
type Link struct {
	c                Conn
	mode             string
	sendKey, recvKey []byte
	sendAEAD         cipher.AEAD
	recvAEAD         cipher.AEAD
	wmu, rmu         sync.Mutex
	sendSeq, recvSeq uint64
}

func newLink(c Conn, eph *ecdh.PrivateKey, peer *ecdh.PublicKey, h2 []byte, mode string, server bool) (*Link, error) {
	secret, err := eph.ECDH(peer)
	if err != nil {
		return nil, err
	}
	keys := make([]byte, 64)
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, h2, []byte(label+" keys")), keys); err != nil {
		return nil, err
	}
	agentToMaster, masterToAgent := keys[:32], keys[32:]
	l := &Link{c: c, mode: mode, sendKey: agentToMaster, recvKey: masterToAgent}
	if server {
		l.sendKey, l.recvKey = masterToAgent, agentToMaster
	}
	if mode == ModeEncrypted {
		if l.sendAEAD, err = gcm(l.sendKey); err != nil {
			return nil, err
		}
		if l.recvAEAD, err = gcm(l.recvKey); err != nil {
			return nil, err
		}
	}
	return l, nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Mode reports "visible" or "encrypted".
func (l *Link) Mode() string { return l.mode }

type record struct {
	Seq  uint64 `json:"seq"`
	Type int    `json:"type"`
	Text string `json:"text,omitempty"` // text messages stay readable
	Data []byte `json:"data,omitempty"` // binary messages (base64)
	MAC  []byte `json:"mac"`
}

func header(seq uint64, typ int) []byte {
	b := make([]byte, 9)
	binary.BigEndian.PutUint64(b, seq)
	b[8] = byte(typ)
	return b
}

func (l *Link) mac(key []byte, seq uint64, typ int, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(header(seq, typ))
	m.Write(data)
	return m.Sum(nil)
}

// WriteMessage sends one message (text or binary) through the link.
func (l *Link) WriteMessage(typ int, data []byte) error {
	if typ != textMessage && typ != binMessage {
		return l.c.WriteMessage(typ, data) // control frames pass through
	}
	l.wmu.Lock()
	defer l.wmu.Unlock()
	seq := l.sendSeq
	l.sendSeq++
	if l.mode == ModeEncrypted {
		nonce := make([]byte, 12)
		binary.BigEndian.PutUint64(nonce[4:], seq)
		hdr := header(seq, typ)
		return l.c.WriteMessage(binMessage, l.sendAEAD.Seal(hdr, nonce, data, hdr))
	}
	r := record{Seq: seq, Type: typ, MAC: l.mac(l.sendKey, seq, typ, data)}
	if typ == textMessage && utf8.Valid(data) {
		r.Text = string(data)
	} else {
		r.Data = data
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return l.c.WriteMessage(textMessage, b)
}

// ErrTampered means a message was changed, dropped, replayed or injected on the way.
var ErrTampered = errors.New("seclink: message failed its integrity check (altered, replayed or injected); closing")

// ReadMessage returns the next message, after checking it is authentic and in order.
func (l *Link) ReadMessage() (int, []byte, error) {
	l.rmu.Lock()
	defer l.rmu.Unlock()
	wt, raw, err := l.c.ReadMessage()
	if err != nil {
		return 0, nil, err
	}
	want := l.recvSeq
	if l.mode == ModeEncrypted {
		if wt != binMessage || len(raw) < 9+16 {
			return 0, nil, ErrTampered
		}
		hdr := raw[:9]
		if binary.BigEndian.Uint64(hdr) != want {
			return 0, nil, ErrTampered
		}
		nonce := make([]byte, 12)
		binary.BigEndian.PutUint64(nonce[4:], want)
		data, err := l.recvAEAD.Open(nil, nonce, raw[9:], hdr)
		if err != nil {
			return 0, nil, ErrTampered
		}
		l.recvSeq++
		return int(hdr[8]), data, nil
	}
	var r record
	if wt != textMessage || json.Unmarshal(raw, &r) != nil || r.Seq != want {
		return 0, nil, ErrTampered
	}
	data := r.Data
	if r.Type == textMessage && r.Data == nil {
		data = []byte(r.Text)
	} else if r.Type != textMessage && r.Type != binMessage {
		return 0, nil, ErrTampered
	}
	if !hmac.Equal(r.MAC, l.mac(l.recvKey, r.Seq, r.Type, data)) {
		return 0, nil, ErrTampered
	}
	l.recvSeq++
	return r.Type, data, nil
}

func (l *Link) SetReadDeadline(t time.Time) error  { return l.c.SetReadDeadline(t) }
func (l *Link) SetWriteDeadline(t time.Time) error { return l.c.SetWriteDeadline(t) }
func (l *Link) Close() error                       { return l.c.Close() }
