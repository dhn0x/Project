package transport

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/gorilla/websocket"

	"superpower/agent/internal/config"
	"superpower/agent/internal/update"
	"superpower/master/shared/seclink"
)

// SSL deep inspection support. Normally the agent connects with mutual TLS and
// trusts only the SuperPower CA. A customer firewall that decrypts TLS breaks that:
// the agent sees the firewall's certificate, and its own certificate never
// reaches the master. When that happens (or the agent is installed with
// --inspection) it connects to the master's link address instead, trusting the
// customer's inspection CA for the TLS hop, and proves itself — and checks the
// master — inside the WebSocket with keys the firewall does not have (seclink).

// linkReady reports whether the master has given this agent a link address and
// a pinned link key.
func (c *Client) linkReady() bool { return c.cfg.LinkURL != "" && c.cfg.LinkKey != "" }

// proxyFunc honours an install-time proxy, else HTTPS_PROXY / NO_PROXY.
func (c *Client) proxyFunc() func(*http.Request) (*url.URL, error) {
	if c.cfg.Proxy != "" {
		if u, err := url.Parse(c.cfg.Proxy); err == nil && u.Host != "" {
			return http.ProxyURL(u)
		}
	}
	return http.ProxyFromEnvironment
}

// linkTLS trusts the system store (where the customer's IT installs its
// inspection CA), an optional extra CA file, and the SuperPower CA.
func (c *Client) linkTLS() (*tls.Config, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if c.cfg.TrustCA != "" {
		b, err := os.ReadFile(c.cfg.TrustCA)
		if err != nil {
			return nil, fmt.Errorf("trust CA %s: %w", c.cfg.TrustCA, err)
		}
		pool.AppendCertsFromPEM(b)
	}
	if b, err := os.ReadFile(config.CAPath()); err == nil {
		pool.AppendCertsFromPEM(b)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, nil
}

func parseLinkKey(p string) (crypto.PublicKey, error) {
	blk, _ := pem.Decode([]byte(p))
	if blk == nil {
		return nil, errors.New("no pinned master link key")
	}
	return x509.ParsePKIXPublicKey(blk.Bytes)
}

// dialLink connects through the inspection-compatible link and runs the seclink
// handshake. The result is used exactly like the direct WebSocket.
func (c *Client) dialLink(ctx context.Context) (seclink.Conn, error) {
	pub, err := parseLinkKey(c.cfg.LinkKey)
	if err != nil {
		return nil, err
	}
	tlsConf, err := c.linkTLS()
	if err != nil {
		return nil, err
	}
	d := websocket.Dialer{TLSClientConfig: tlsConf, Proxy: c.proxyFunc(), HandshakeTimeout: 15 * time.Second}
	ws, _, err := d.DialContext(ctx, c.cfg.LinkURL, nil)
	if err != nil {
		return nil, &dialError{url: c.cfg.LinkURL, err: err}
	}
	c.certMu.RLock()
	cert := c.cert
	c.certMu.RUnlock()
	key, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		ws.Close()
		return nil, errors.New("agent key cannot sign")
	}
	mode := c.cfg.LinkPrivacy
	if mode == "" {
		mode = seclink.ModeEncrypted // default: the inspecting firewall sees nothing
	}
	_ = ws.SetReadDeadline(time.Now().Add(20 * time.Second))
	link, err := seclink.Client(ws, cert.Certificate, key, pub, mode)
	if err != nil {
		ws.Close()
		return nil, err
	}
	_ = ws.SetReadDeadline(time.Time{})
	// Self-updates download through the same path (the offer's SHA-256, which
	// came over the secured link, protects the file).
	if u, err := url.Parse(c.cfg.LinkURL); err == nil {
		update.UseLink("https://"+u.Host, &http.Client{Timeout: 10 * time.Minute,
			Transport: &http.Transport{TLSClientConfig: tlsConf, Proxy: c.proxyFunc()}})
	}
	return link, nil
}

// dial picks how to reach the master: the direct mutual-TLS gateway, or the
// inspection-compatible link when the agent is set to it, already found that
// the direct path is inspected, or the direct path fails in a way inspection
// causes.
func (c *Client) dial(ctx context.Context) (seclink.Conn, string, error) {
	if c.cfg.Link == "inspection" || (c.cfg.Link == "" && c.viaLink && c.linkReady()) {
		conn, err := c.dialLink(ctx)
		if err == nil {
			return conn, "inspection link", nil
		}
		if c.cfg.Link == "inspection" {
			return nil, "", err
		}
		log.Printf("inspection link failed (%v); trying the direct connection", err)
		c.viaLink = false
	}
	dialer := websocket.Dialer{TLSClientConfig: c.tlsConf, Proxy: c.proxyFunc(), HandshakeTimeout: 10 * time.Second}
	ws, _, err := dialer.DialContext(ctx, c.gatewayURL, nil)
	if err == nil {
		update.UseLink("", nil)
		return ws, "direct", nil
	}
	direct := &dialError{url: c.gatewayURL, err: err}
	if c.cfg.Link == "direct" || !c.linkReady() || ctx.Err() != nil {
		return nil, "", direct
	}
	conn, lerr := c.dialLink(ctx)
	if lerr != nil {
		return nil, "", direct
	}
	c.viaLink = true
	log.Printf("direct connection failed (%v): SSL inspection or a proxy is in the way; connected through the inspection-compatible link instead", err)
	return conn, "inspection link", nil
}
