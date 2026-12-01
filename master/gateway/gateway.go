// Package gateway is the SuperPower agent gateway: it accepts agent-initiated,
// outbound WSS/mTLS connections, authenticates each agent by its client cert,
// tracks presence, and bridges jobs/results to the job bus (NATS).
//
// It is horizontally scalable: it holds only live sockets; presence lives in
// Redis and jobs/results flow through NATS, so any gateway can serve any agent
// and a failed gateway is recovered by agent reconnect. See docs/20-scaling.md.
package gateway

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"superpower/master/shared"
	"superpower/master/shared/seclink"
)

var (
	errAgentNotConnected = errors.New("agent is not connected")
	errExecTimeout       = errors.New("timed out waiting for agent result")
)

// Gateway holds configuration and the live connection registry for this instance.
type Gateway struct {
	upgrader websocket.Upgrader
	mu       sync.RWMutex
	conns    map[string]*agentConn // agent_id -> connection (this instance only)

	pmu     sync.Mutex
	pending map[string]chan shared.JobResult // job_id -> waiter (synchronous exec)

	smu      sync.Mutex
	sessions map[string]*Session // session_id -> live shell / remote desktop

	// OnStatus is called when an agent connects (online=true) or disconnects.
	// The MVP master uses it to flip the stored agent status for the GUI.
	OnStatus func(agentID string, online bool)
	// OnRegister is called when an agent sends its register frame, so the store
	// can be repopulated on reconnect (recovery after a master restart).
	OnRegister func(agentID, customerID, siteID, hostname, os, version string, capabilities []string, remoteIP string, ips []string)
	// OnKeptSessions is called after every register with the kept (persistent)
	// shells the agent still runs (none for agents before 1.7.0), so the master
	// can resume them; OnKeptFrame receives the frames of those shells.
	OnKeptSessions func(agentID string, live []shared.LiveSession)
	OnKeptFrame    func(agentID string, t shared.MessageType, p shared.SessionPayload)
	// Allow, when set, refuses agents it returns false for (removed in the console);
	// issued is when the presented certificate was issued, ip where it connects from.
	Allow func(agentID, ip string, issued time.Time) bool
	// OnEvent receives agent events (e.g. tamper reports).
	OnEvent func(agentID, ip string, p shared.EventPayload)
	// Link, when set, accepts inspection-mode agents on /agent/link (HandleLink).
	Link *LinkConfig
	// Renew, when set, issues a new certificate for an agent's existing key; it is
	// sent (cert.rotate) once less than RenewBefore of the current one is left.
	Renew       func(pub any, agentID, customerID, siteID string) (certPEM, chainPEM []byte, err error)
	RenewBefore time.Duration
	// AdvertiseLAN, when set, replaces Advertise for agents connecting from a
	// private address: office agents keep the LAN address, so they do not depend
	// on the firewall looping the public address back inside (hairpin NAT).
	AdvertiseLAN *shared.ConfigUpdatePayload
	// Advertise, when set, is sent to every agent after it registers so agents
	// enrolled with an old address move to the current one.
	Advertise *shared.ConfigUpdatePayload
	// presence persists "agent_id -> this gateway" in Redis (omitted in scaffold).
	// bus publishes/consumes jobs+results via NATS (omitted in scaffold).
}

type agentConn struct {
	agentID    string
	customerID string
	siteID     string
	ws         seclink.Conn // the WebSocket, or a seclink.Link for inspection-mode agents
	via        string       // "" = direct (mTLS); "inspection (visible|encrypted)"
	private    bool         // connected from a private (LAN/VPN) address
	remoteIP   string // address the connection comes from
	lastSeen   time.Time
	sendMu     sync.Mutex
	cert       *x509.Certificate // the client certificate it connected with
	notAfter   time.Time         // its expiry, or the renewed one's once sent
	renewSent  time.Time
}

// IdleTimeout ends an agent connection that sent nothing for this long.
const IdleTimeout = 60 * time.Second

// New builds a Gateway. caPool verifies agent client certs (mTLS).
func New() *Gateway {
	return &Gateway{
		upgrader: websocket.Upgrader{
			HandshakeTimeout: 10 * time.Second,
			// Origin check is not relevant for agent (non-browser) clients.
		},
		conns:    make(map[string]*agentConn),
		pending:  make(map[string]chan shared.JobResult),
		sessions: make(map[string]*Session),
	}
}

// TLSConfig returns a server TLS config requiring and verifying client certs.
// The client cert's identity is later mapped to an agent_id (agentIDFromCert).
func TLSConfig(serverCert tls.Certificate, caPool *x509.CertPool) *tls.Config {
	return AgentClientAuth(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
	}, caPool, true)
}

// agentIDFromCert extracts and validates the agent identity bound to the client
// certificate at enrollment (see docs/08-enrollment.md). A mismatch is refused.
func agentIDFromCert(r *http.Request) (agentID, customerID, siteID string, ok bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", "", "", false
	}
	agentID, customerID, siteID = idsFromCert(r.TLS.PeerCertificates[0])
	return agentID, customerID, siteID, agentID != ""
}

// idsFromCert reads the identity bound to an agent certificate at enrollment.
// Convention: CN = agent_id; OU carries customer_id; O carries site_id.
func idsFromCert(cert *x509.Certificate) (agentID, customerID, siteID string) {
	agentID = cert.Subject.CommonName
	if len(cert.Subject.OrganizationalUnit) > 0 {
		customerID = cert.Subject.OrganizationalUnit[0]
	}
	if len(cert.Subject.Organization) > 0 {
		siteID = cert.Subject.Organization[0]
	}
	return agentID, customerID, siteID
}

// HandleAgent is the /agent WSS endpoint. mTLS has already happened at the TLS
// layer; here we upgrade to WebSocket and run the per-agent loop.
func (g *Gateway) HandleAgent(w http.ResponseWriter, r *http.Request) {
	agentID, customerID, siteID, ok := agentIDFromCert(r)
	if !ok {
		http.Error(w, "client certificate does not identify an agent", http.StatusUnauthorized)
		return
	}
	if g.Allow != nil && !g.Allow(agentID, RemoteIP(r), r.TLS.PeerCertificates[0].NotBefore) {
		log.Printf("refused %s from %s: removed in the console", agentID, RemoteIP(r))
		http.Error(w, "this agent was removed from the console", http.StatusForbidden)
		return
	}
	ws, err := g.upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("upgrade failed for %s: %v", agentID, err)
		return
	}
	ac := &agentConn{agentID: agentID, customerID: customerID, siteID: siteID, ws: ws,
		private: PrivateRemote(r), remoteIP: RemoteIP(r), lastSeen: time.Now()}
	if len(r.TLS.PeerCertificates) > 0 {
		ac.cert = r.TLS.PeerCertificates[0]
		ac.notAfter = ac.cert.NotAfter
	}
	g.register(ac)
	defer g.unregister(ac)
	g.readLoop(ac)
}

func (g *Gateway) register(ac *agentConn) {
	g.mu.Lock()
	g.conns[ac.agentID] = ac
	g.mu.Unlock()
	if g.OnStatus != nil {
		g.OnStatus(ac.agentID, true)
	}
	log.Printf("agent connected: %s (%s/%s)", ac.agentID, ac.customerID, ac.siteID)
}

func (g *Gateway) unregister(ac *agentConn) {
	g.mu.Lock()
	if g.conns[ac.agentID] == ac {
		delete(g.conns, ac.agentID)
	}
	g.mu.Unlock()
	_ = ac.ws.Close()
	g.endSessions(ac)
	if g.OnStatus != nil {
		g.OnStatus(ac.agentID, false)
	}
	log.Printf("agent disconnected: %s", ac.agentID)
}

// readLoop processes inbound frames (register, heartbeat, job.result, event).
func (g *Gateway) readLoop(ac *agentConn) {
	for {
		// Agents send a heartbeat every 15 s: a minute of silence means the path is
		// dead (NAT drop, lossy link), so drop it now instead of waiting for TCP.
		_ = ac.ws.SetReadDeadline(time.Now().Add(IdleTimeout))
		_, data, err := ac.ws.ReadMessage()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				log.Printf("agent %s silent for %s: connection dropped (it reconnects)", ac.agentID, IdleTimeout)
			}
			return
		}
		var f shared.RawFrame
		if err := json.Unmarshal(data, &f); err != nil {
			continue
		}
		// TODO: replay protection — validate f.Nonce (monotonic) + f.TS window.
		switch f.Type {
		case shared.MsgRegister:
			ac.lastSeen = time.Now()
			var p shared.RegisterPayload
			_ = json.Unmarshal(f.Payload, &p)
			if g.OnRegister != nil {
				cust, site := ac.customerID, ac.siteID
				if p.CustomerID != "" {
					cust = p.CustomerID
				}
				if p.SiteID != "" {
					site = p.SiteID
				}
				g.OnRegister(ac.agentID, cust, site, p.Hostname, p.OS, p.AgentVersion, p.Capabilities, ac.remoteIP, p.IPs)
			}
			_ = g.send(ac, shared.Frame{V: shared.ProtocolVersion, Type: shared.MsgRegisterAck, TS: time.Now().UTC()})
			adv := g.Advertise
			if ac.private && g.AdvertiseLAN != nil {
				adv = g.AdvertiseLAN
			}
			if adv != nil {
				_ = g.send(ac, shared.Frame{V: shared.ProtocolVersion, Type: shared.MsgConfigUpdate, TS: time.Now().UTC(), Payload: adv})
			}
			if g.OnKeptSessions != nil {
				g.OnKeptSessions(ac.agentID, p.Sessions)
			}
			g.maybeRenew(ac)
		case shared.MsgHeartbeat:
			ac.lastSeen = time.Now()
			_ = g.send(ac, shared.Frame{V: shared.ProtocolVersion, Type: shared.MsgHeartbeatAck, TS: time.Now().UTC()})
			g.maybeRenew(ac) // long-lived connections renew before the certificate runs out
		case shared.MsgJobResult:
			g.deliverResult(f.Payload)
		case shared.MsgJobRejected:
			g.deliverRejection(f.Payload)
		case shared.MsgSessionOpened, shared.MsgSessionData, shared.MsgSessionClosed:
			var p shared.SessionPayload
			if json.Unmarshal(f.Payload, &p) == nil {
				g.routeSession(ac, f.Type, p)
			}
		case shared.MsgEvent:
			var p shared.EventPayload
			if json.Unmarshal(f.Payload, &p) == nil && g.OnEvent != nil {
				g.OnEvent(ac.agentID, ac.remoteIP, p)
			}
		case shared.MsgJobAccepted, shared.MsgJobOutput:
			// TODO: stream partial output / publish to NATS for the orchestrator; audit.
		}
	}
}

// deliverResult routes a job.result frame to the waiter registered by ExecCommand.
func (g *Gateway) deliverResult(raw json.RawMessage) {
	var r shared.JobResult
	if err := json.Unmarshal(raw, &r); err != nil {
		return
	}
	g.pmu.Lock()
	ch := g.pending[r.JobID]
	g.pmu.Unlock()
	if ch != nil {
		select {
		case ch <- r:
		default:
		}
	}
}

// deliverRejection turns an agent-side rejection into a failed result for the waiter.
func (g *Gateway) deliverRejection(raw json.RawMessage) {
	var m struct {
		JobID  string `json:"job_id"`
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(raw, &m)
	jobID, reason := m.JobID, m.Reason
	g.pmu.Lock()
	ch := g.pending[jobID]
	g.pmu.Unlock()
	if ch != nil {
		select {
		case ch <- shared.JobResult{JobID: jobID, Status: "rejected", ExitCode: -1, Stderr: reason}:
		default:
		}
	}
}

// ExecCommand dispatches a command job to an agent and waits (synchronously) for
// its result. This backs the browser Terminal (RTR-style remote execution). The
// caller is responsible for policy classification/approval before calling.
func (g *Gateway) ExecCommand(agentID, command string, class shared.Classification, approved bool, timeout time.Duration) (shared.JobResult, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	jobID := "JOB-" + time.Now().UTC().Format("20060102T150405.000000000")
	approval := shared.Approval{Status: "not_required"}
	if approved {
		approval = shared.Approval{Status: "approved"}
	}
	job := shared.JobRequest{
		JobID:    jobID,
		IssuedBy: "terminal",
		Target:   shared.Target{Access: "local"},
		Operation: shared.Operation{
			Tool: "agent.execute_command", Command: command,
			Classification: class, TimeoutSec: int(timeout.Seconds()),
		},
		Constraints: shared.Constraints{
			ExpiresAt: time.Now().Add(timeout + 10*time.Second),
			RequiresConnected: true, MaxOutputBytes: 1 << 20,
		},
		Approval: approval,
	}

	ch := make(chan shared.JobResult, 1)
	g.pmu.Lock()
	g.pending[jobID] = ch
	g.pmu.Unlock()
	defer func() {
		g.pmu.Lock()
		delete(g.pending, jobID)
		g.pmu.Unlock()
	}()

	if !g.Dispatch(agentID, job) {
		return shared.JobResult{}, errAgentNotConnected
	}
	select {
	case r := <-ch:
		return r, nil
	case <-time.After(timeout + 15*time.Second):
		return shared.JobResult{}, errExecTimeout
	}
}

// Disconnect closes the agent's connection, if it has one here.
func (g *Gateway) Disconnect(agentID string) {
	g.mu.RLock()
	ac, ok := g.conns[agentID]
	g.mu.RUnlock()
	if ok {
		_ = ac.ws.Close()
	}
}

// IsOnline reports whether the agent currently has a live connection here.
func (g *Gateway) IsOnline(agentID string) bool {
	g.mu.RLock()
	_, ok := g.conns[agentID]
	g.mu.RUnlock()
	return ok
}

// SendFrame sends one control/update frame to a connected agent.
func (g *Gateway) SendFrame(agentID string, t shared.MessageType, payload interface{}) bool {
	g.mu.RLock()
	ac, ok := g.conns[agentID]
	g.mu.RUnlock()
	if !ok {
		return false
	}
	return g.send(ac, shared.Frame{V: shared.ProtocolVersion, Type: t, TS: time.Now().UTC(), Payload: payload}) == nil
}

// Dispatch delivers a job to the named agent if connected to THIS gateway.
// Cross-gateway delivery is handled by publishing to NATS keyed by agent presence.
func (g *Gateway) Dispatch(agentID string, job shared.JobRequest) bool {
	g.mu.RLock()
	ac, ok := g.conns[agentID]
	g.mu.RUnlock()
	if !ok {
		return false // not on this gateway; caller routes via NATS/presence
	}
	err := g.send(ac, shared.Frame{V: shared.ProtocolVersion, Type: shared.MsgJobRequest, TS: time.Now().UTC(), Payload: job})
	return err == nil
}

func (g *Gateway) send(ac *agentConn, f shared.Frame) error {
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	ac.sendMu.Lock()
	defer ac.sendMu.Unlock()
	_ = ac.ws.SetWriteDeadline(time.Now().Add(30 * time.Second))
	return ac.ws.WriteMessage(websocket.TextMessage, data)
}
