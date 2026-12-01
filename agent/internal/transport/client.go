// Package transport is the agent's connection layer: a persistent, outbound
// WSS/mTLS client with heartbeat, automatic reconnect (exponential backoff +
// jitter), and the remote command loop. The Master pushes commands that run on
// this host (RTR-style); the agent re-validates each one before executing.
// See docs/07-agent-protocol.md and docs/19-resilience.md.
package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"math/rand"
	"net"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"superpower/agent/internal/config"
	"superpower/agent/internal/health"
	"superpower/agent/internal/protect"
	"superpower/agent/internal/session"
	"superpower/agent/internal/update"
	"superpower/master/shared"
	"superpower/master/shared/seclink"
)

const (
	heartbeatInterval = 15 * time.Second
	idleTimeout       = 60 * time.Second // no frame from the master for this long → reconnect
	backoffBase       = 1 * time.Second
	backoffCap        = 60 * time.Second
)

// ConnState mirrors docs/19 connection states.
type ConnState int

const (
	Disconnected ConnState = iota
	Connecting
	Connected
	Reconnecting
)

// Executor runs a validated job and returns a structured result.
type Executor func(ctx context.Context, job shared.JobRequest) shared.JobResult

// Client holds connection config and runtime state.
type Client struct {
	gatewayURL string
	cfg        *config.AgentConfig
	tlsConf    *tls.Config
	state      ConnState
	tried      int              // addresses that failed in a row (see nextEndpoint)
	sessions   *session.Manager // lives across connections: kept shells survive reconnects
	execute    Executor
	writeMu    sync.Mutex // gorilla/websocket allows one writer at a time
	viaLink    bool       // the direct path proved inspected: use the link first
	linked     bool       // the current session goes through the inspection link
	certMu     sync.RWMutex
	cert       *tls.Certificate // presented to the gateway; replaced on cert.rotate
}

// New builds a Client from the enrolled identity on disk (cert/key/CA + config).
func New(gatewayURL string, exec Executor) (*Client, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, fmt.Errorf("not enrolled: %w", err)
	}
	cert, err := tls.LoadX509KeyPair(config.CertPath(), config.KeyPath())
	if err != nil {
		return nil, fmt.Errorf("load client certificate: %w", err)
	}
	caPEM, err := os.ReadFile(config.CAPath())
	if err != nil {
		return nil, fmt.Errorf("load CA chain: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("invalid CA chain")
	}
	c := &Client{
		gatewayURL: gatewayURL,
		cfg:        cfg,
		execute:    exec,
		cert:       &cert,
		tlsConf: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
		},
	}
	c.tlsConf.GetClientCertificate = c.clientCert // mTLS: presented to the gateway
	return c, nil
}

// Run connects and maintains the session until ctx is cancelled, reconnecting
// forever with exponential backoff + jitter.
func (c *Client) Run(ctx context.Context) {
	attempt := 0
	for {
		if ctx.Err() != nil {
			return
		}
		c.state = Connecting
		if err := c.session(ctx); err != nil {
			if c.state == Connected {
				attempt = 0 // the last session was up: retry quickly, not with the old backoff
			}
			// Unreachable: try the master's other address (office LAN / public) right
			// away; back off only after every address failed once.
			var de *dialError
			if errors.As(err, &de) && c.nextEndpoint() {
				if c.tried++; c.tried < len(c.cfg.Endpoints) {
					log.Printf("cannot reach %s (%v); trying %s", de.url, de.err, c.gatewayURL)
					select {
					case <-time.After(time.Second):
					case <-ctx.Done():
						return
					}
					continue
				}
				c.tried = 0
			}
			attempt++
			d := backoff(attempt)
			c.state = Reconnecting
			log.Printf("connection lost (%v); reconnecting in %s", err, d.Round(time.Millisecond))
			select {
			case <-time.After(d):
			case <-ctx.Done():
				return
			}
			continue
		}
		return // clean end (ctx cancelled)
	}
}

func (c *Client) session(ctx context.Context) error {
	ws, via, err := c.dial(ctx)
	if err != nil {
		return err
	}
	defer ws.Close()
	c.state = Connected
	c.tried = 0
	c.linked = via != "direct"
	if c.linked {
		log.Printf("connected (%s, %s)", c.cfg.LinkURL, via)
	} else {
		log.Printf("connected (%s)", c.gatewayURL)
	}
	update.Confirm() // a just-installed update works: drop the previous binary
	c.rememberEndpoint()

	if c.sessions == nil {
		c.sessions = session.NewManager(c.cfg)
	}
	sessions := c.sessions
	sessions.SetSender(func(t shared.MessageType, p shared.SessionPayload) error {
		return c.writeFrame(ws, shared.Frame{V: shared.ProtocolVersion, Type: t, TS: time.Now().UTC(), Payload: p})
	})
	defer sessions.Disconnected()

	if err := c.register(ws); err != nil {
		return err
	}
	protect.SetTamperSink(func(what string) error { // tamper reports → master audit
		return c.writeFrame(ws, shared.Frame{V: shared.ProtocolVersion, Type: shared.MsgEvent, TS: time.Now().UTC(),
			Payload: shared.EventPayload{Kind: "tamper", Detail: what}})
	})
	defer protect.SetTamperSink(nil)

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go c.heartbeatLoop(sctx, ws)
	go func() { <-ctx.Done(); _ = ws.Close() }() // unblock the read on shutdown

	for {
		// The master answers every 15 s heartbeat: a minute of silence means the
		// connection is dead, so reconnect now instead of waiting for TCP to notice.
		_ = ws.SetReadDeadline(time.Now().Add(idleTimeout))
		_, data, err := ws.ReadMessage()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return fmt.Errorf("no data from the master for %s; reconnecting", idleTimeout)
			}
			return err
		}
		var f shared.RawFrame
		if err := json.Unmarshal(data, &f); err != nil {
			continue
		}
		switch f.Type {
		case shared.MsgJobRequest:
			go c.handleJob(sctx, ws, f.Payload)
		case shared.MsgSessionOpen:
			var p shared.SessionPayload
			if json.Unmarshal(f.Payload, &p) == nil {
				go sessions.Handle(f.Type, p) // starting a shell or helper can take a moment
			}
		case shared.MsgSessionData, shared.MsgSessionResize, shared.MsgSessionInput, shared.MsgSessionClose, shared.MsgSessionAttach:
			var p shared.SessionPayload
			if json.Unmarshal(f.Payload, &p) == nil {
				sessions.Handle(f.Type, p) // in order, on the read loop
			}
		case shared.MsgHeartbeatAck:
			// optional clock-skew handling
		case shared.MsgConfigUpdate:
			var p shared.ConfigUpdatePayload
			if json.Unmarshal(f.Payload, &p) == nil && c.applyConfig(p) {
				return fmt.Errorf("master moved the gateway to %s; reconnecting", c.gatewayURL)
			}
		case shared.MsgControl: // service action approved on the master (tamper protection)
			var p shared.ControlPayload
			if json.Unmarshal(f.Payload, &p) == nil {
				go protect.Handle(p)
			}
		case shared.MsgUpdate: // newer agent build offered by the master
			var p shared.UpdatePayload
			if json.Unmarshal(f.Payload, &p) == nil {
				go func() {
					installed, err := update.Apply(c.cfg, p)
					switch {
					case err != nil:
						log.Printf("update to %s failed: %v", p.Version, err)
					case installed:
						protect.CleanExit()
						os.Exit(3) // the service manager restarts the agent from the new binary
					}
				}()
			}
		case shared.MsgCertRotate: // the master renewed our certificate
			var p shared.CertRotatePayload
			if json.Unmarshal(f.Payload, &p) == nil {
				if err := c.renewCert(p); err != nil {
					log.Printf("renewed certificate rejected: %v", err)
				}
			}
		}
	}
}

// dialError is a failure to reach the gateway (as opposed to a dropped session).
type dialError struct {
	url string
	err error
}

func (e *dialError) Error() string { return e.err.Error() }
func (e *dialError) Unwrap() error { return e.err }

// nextEndpoint switches to the master's next address, if it has several.
func (c *Client) nextEndpoint() bool {
	eps := c.cfg.Endpoints
	if len(eps) < 2 {
		return false
	}
	next := 0
	for i, e := range eps {
		if e.Gateway == c.gatewayURL {
			next = (i + 1) % len(eps)
		}
	}
	c.gatewayURL = eps[next].Gateway
	c.cfg.MasterURL = eps[next].Master // downloads (self-update) follow the working address
	return true
}

// rememberEndpoint saves the address that just worked, so a restart starts there.
func (c *Client) rememberEndpoint() {
	if c.gatewayURL == c.cfg.GatewayURL {
		return
	}
	for _, e := range c.cfg.Endpoints {
		if e.Gateway == c.gatewayURL {
			c.cfg.GatewayURL, c.cfg.MasterURL = e.Gateway, e.Master
			if err := c.cfg.Save(); err != nil {
				log.Printf("could not save the master address: %v", err)
			}
			return
		}
	}
}

// applyConfig saves a master-pushed address change (the channel is mTLS, so the
// sender is our master). It returns true when the gateway moved and the agent
// must reconnect.
func (c *Client) applyConfig(p shared.ConfigUpdatePayload) bool {
	valid := func(raw, scheme string) bool {
		u, err := url.Parse(raw)
		return err == nil && u.Scheme == scheme && u.Hostname() != ""
	}
	changed, moved := false, false
	if eps := validEndpoints(p.Endpoints, valid); len(eps) > 0 && !sameEndpoints(eps, c.cfg.Endpoints) {
		c.cfg.Endpoints, changed = eps, true
	}
	if p.MasterURL != "" && p.MasterURL != c.cfg.MasterURL && valid(p.MasterURL, "https") {
		c.cfg.MasterURL, changed = p.MasterURL, true
	}
	if p.GatewayURL != "" && p.GatewayURL != c.cfg.GatewayURL && valid(p.GatewayURL, "wss") && !c.linked {
		c.cfg.GatewayURL, changed = p.GatewayURL, true
		if c.gatewayURL != p.GatewayURL {
			c.gatewayURL, moved = p.GatewayURL, true
		}
	}
	// Pin the master's link key. A new or changed key is taken only over the
	// direct mutual-TLS connection, where the master is already authenticated.
	if p.LinkKey != "" && p.LinkKey != c.cfg.LinkKey && !c.linked {
		if _, err := parseLinkKey(p.LinkKey); err == nil {
			c.cfg.LinkKey, changed = p.LinkKey, true
		}
	}
	if p.LinkURL != c.cfg.LinkURL && (p.LinkURL == "" || valid(p.LinkURL, "wss")) && !c.linked {
		c.cfg.LinkURL, changed = p.LinkURL, true
	}
	if (p.LinkPrivacy == "visible" || p.LinkPrivacy == "encrypted") && p.LinkPrivacy != c.cfg.LinkPrivacy {
		c.cfg.LinkPrivacy, changed = p.LinkPrivacy, true // used from the next connection
	}
	if changed {
		if err := c.cfg.Save(); err != nil {
			log.Printf("could not save the new master address: %v", err)
			return false
		}
		log.Printf("master address updated: gateway %s, master %s", c.cfg.GatewayURL, c.cfg.MasterURL)
	}
	return moved
}

// validEndpoints keeps the well-formed addresses of a config.update.
func validEndpoints(eps []shared.Endpoint, valid func(raw, scheme string) bool) []shared.Endpoint {
	var out []shared.Endpoint
	for _, e := range eps {
		if valid(e.Master, "https") && valid(e.Gateway, "wss") {
			out = append(out, e)
		}
	}
	return out
}

func sameEndpoints(a, b []shared.Endpoint) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (c *Client) register(ws seclink.Conn) error {
	return c.writeFrame(ws, shared.Frame{
		V: shared.ProtocolVersion, Type: shared.MsgRegister, TS: time.Now().UTC(),
		Payload: shared.RegisterPayload{
			AgentID: c.cfg.AgentID, SiteID: c.cfg.SiteID, CustomerID: c.cfg.CustomerID,
			Hostname: c.cfg.Hostname, OS: c.cfg.OS, AgentVersion: config.Version, // the running binary (changes with self-updates)
			Capabilities: config.AdvertisedCapabilities(c.cfg),
			IPs:          localIPs(),
			Sessions:     c.sessions.Kept(),
		},
	})
}

// localIPs lists the host's own unicast addresses (no loopback / link-local).
func localIPs() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.IsLoopback() || n.IP.IsLinkLocalUnicast() || !n.IP.IsGlobalUnicast() {
			continue
		}
		out = append(out, n.IP.String())
	}
	return out
}

func (c *Client) heartbeatLoop(ctx context.Context, ws seclink.Conn) {
	t := time.NewTicker(heartbeatInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f := shared.Frame{V: shared.ProtocolVersion, Type: shared.MsgHeartbeat, TS: time.Now().UTC(),
				Payload: health.Snapshot(0)}
			if err := c.writeFrame(ws, f); err != nil {
				return
			}
		}
	}
}

// handleJob re-validates a Master-dispatched command locally before running it —
// defense in depth, never trust the channel blindly (docs/07, docs/19).
func (c *Client) handleJob(ctx context.Context, ws seclink.Conn, raw json.RawMessage) {
	var job shared.JobRequest
	if err := json.Unmarshal(raw, &job); err != nil {
		return
	}

	if !job.Constraints.ExpiresAt.IsZero() && time.Now().After(job.Constraints.ExpiresAt) {
		c.reject(ws, job, "job expired")
		return
	}
	highRisk := job.Operation.Classification == shared.ClassHighRisk ||
		job.Operation.Classification == shared.ClassDestructive
	if highRisk && c.state != Connected {
		c.reject(ws, job, "refusing high-risk job while not fully connected")
		return
	}
	if highRisk && job.Approval.Status != "approved" {
		c.reject(ws, job, "high-risk job missing approval")
		return
	}

	_ = c.writeFrame(ws, shared.Frame{V: shared.ProtocolVersion, Type: shared.MsgJobAccepted, TS: time.Now().UTC(),
		Payload: map[string]string{"job_id": job.JobID}})

	result := c.execute(ctx, job)
	result.JobID = job.JobID
	_ = c.writeFrame(ws, shared.Frame{V: shared.ProtocolVersion, Type: shared.MsgJobResult, TS: time.Now().UTC(), Payload: result})
}

func (c *Client) reject(ws seclink.Conn, job shared.JobRequest, reason string) {
	log.Printf("rejecting job %s: %s", job.JobID, reason)
	_ = c.writeFrame(ws, shared.Frame{V: shared.ProtocolVersion, Type: shared.MsgJobRejected, TS: time.Now().UTC(),
		Payload: map[string]string{"job_id": job.JobID, "reason": reason}})
}

func (c *Client) writeFrame(ws seclink.Conn, f shared.Frame) error {
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = ws.SetWriteDeadline(time.Now().Add(30 * time.Second))
	return ws.WriteMessage(websocket.TextMessage, data)
}

// backoff returns min(cap, base*2^(attempt-1)) with +/-20% jitter.
func backoff(attempt int) time.Duration {
	d := float64(backoffBase) * math.Pow(2, float64(attempt-1))
	if d > float64(backoffCap) {
		d = float64(backoffCap)
	}
	jitter := (rand.Float64()*0.4 - 0.2) * d
	return time.Duration(d + jitter)
}
