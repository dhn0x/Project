// Package shared defines the wire protocol between the SuperPower agent and the
// master gateway. It is the single source of truth for message framing and job
// structures — imported by both agent and master to prevent drift.
// See docs/07-agent-protocol.md.
package shared

import (
	"encoding/json"
	"time"
)

const ProtocolVersion = 1

// MessageType enumerates every frame type on the WSS channel.
type MessageType string

const (
	MsgRegister     MessageType = "register"
	MsgRegisterAck  MessageType = "register.ack"
	MsgHeartbeat    MessageType = "heartbeat"
	MsgHeartbeatAck MessageType = "heartbeat.ack"
	MsgJobRequest   MessageType = "job.request"
	MsgJobAccepted  MessageType = "job.accepted"
	MsgJobOutput    MessageType = "job.output"
	MsgJobResult    MessageType = "job.result"
	MsgJobRejected  MessageType = "job.rejected"
	MsgJobCancel    MessageType = "job.cancel"
	MsgConfigUpdate MessageType = "config.update"
	MsgCertRotate   MessageType = "cert.rotate"
	MsgControl      MessageType = "agent.control" // master → agent: approved service action (tamper protection)
	MsgUpdate       MessageType = "agent.update"  // master → agent: install a newer agent build
	MsgEvent        MessageType = "event"
	MsgError        MessageType = "error"

	// Live sessions (interactive shell / remote desktop), multiplexed by session_id.
	MsgSessionOpen   MessageType = "session.open"   // master → agent
	MsgSessionOpened MessageType = "session.opened" // agent → master
	MsgSessionData   MessageType = "session.data"   // both: terminal bytes, or a desktop JPEG frame
	MsgSessionResize MessageType = "session.resize" // master → agent (shell)
	MsgSessionInput  MessageType = "session.input"  // master → agent (desktop mouse/keyboard/ack)
	MsgSessionClose  MessageType = "session.close"  // master → agent
	MsgSessionClosed MessageType = "session.closed" // agent → master
	MsgSessionAttach MessageType = "session.attach" // master → agent: resume a kept shell after a reconnect (1.7.0+)
)

// Agent features chosen at install time. "shell" ships in every edition;
// "desktop" only in the Windows CLI + Remote Desktop edition.
const (
	FeatureShell   = "shell"
	FeatureDesktop = "desktop"
)

// Session kinds.
const (
	SessionShell   = "shell"
	SessionDesktop = "desktop"
)

// SessionPayload carries every session.* frame. Data is base64 on the wire.
type SessionPayload struct {
	SessionID string      `json:"session_id"`
	Kind      string      `json:"kind,omitempty"`
	User      string      `json:"user,omitempty"`
	Cols      int         `json:"cols,omitempty"`
	Rows      int         `json:"rows,omitempty"`
	Data      []byte      `json:"data,omitempty"`
	Input     *InputEvent `json:"input,omitempty"`
	Reason    string      `json:"reason,omitempty"`
	// Persistent (session.open): the shell outlives the connection. The agent
	// keeps it running and buffers its output while the master is away, and the
	// master resumes it with session.attach (agents 1.7.0+).
	Persistent bool `json:"persistent,omitempty"`
	// Offset of Data[0] in the shell's whole output (session.data from the agent),
	// or where to resume from (session.attach). Lets the master skip duplicates
	// and notice gaps.
	Offset int64 `json:"offset,omitempty"`
}

// LiveSession is a kept (persistent) shell an agent still runs, reported in
// its register frame so the master can resume it.
type LiveSession struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Offset int64  `json:"offset"` // bytes of output produced so far
	Exited bool   `json:"exited,omitempty"`
}

// InputEvent is one remote-desktop input from the operator's browser.
// X/Y are normalized 0..1 over the captured screen; Code is KeyboardEvent.code.
type InputEvent struct {
	Type   string  `json:"type"` // move|down|up|wheel|keydown|keyup|ack|cad|clipboard|type
	X      float64 `json:"x,omitempty"`
	Y      float64 `json:"y,omitempty"`
	Button int     `json:"button,omitempty"` // 0 left, 1 middle, 2 right
	Delta  int     `json:"delta,omitempty"`  // wheel: browser deltaY sign
	Code   string  `json:"code,omitempty"`
	// Text: "clipboard" puts it on the remote clipboard, "type" types it (1.7.4+).
	Text string `json:"text,omitempty"`
}

// SessionClipboard is the Kind of a desktop session.data frame that carries the
// remote clipboard's text instead of a screen frame (agents 1.7.4+).
const SessionClipboard = "clipboard"

// Classification is the risk tier of a command. Most-restrictive wins.
type Classification string

const (
	ClassReadOnly    Classification = "READ_ONLY"
	ClassDiagnostic  Classification = "DIAGNOSTIC"
	ClassLowRisk     Classification = "LOW_RISK"
	ClassHighRisk    Classification = "HIGH_RISK"
	ClassDestructive Classification = "DESTRUCTIVE"
)

// Frame is the envelope for every message. See docs/07.
type Frame struct {
	V       int             `json:"v"`
	Type    MessageType     `json:"type"`
	ID      string          `json:"id"`    // ULID, unique per message
	TS      time.Time       `json:"ts"`    // sender timestamp (UTC)
	Nonce   string          `json:"nonce"` // replay protection (per-connection monotonic)
	Payload interface{}     `json:"payload,omitempty"`
}

// RawFrame is a Frame whose payload is decoded later, by type.
type RawFrame struct {
	V       int             `json:"v"`
	Type    MessageType     `json:"type"`
	TS      time.Time       `json:"ts"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// ConfigUpdatePayload (config.update, master → agent) tells an agent where the
// master now lives. The agent saves it and reconnects if the gateway moved.
type ConfigUpdatePayload struct {
	GatewayURL string `json:"gateway_url,omitempty"`
	MasterURL  string `json:"master_url,omitempty"`
	// Endpoints lists every address of the master (office LAN, public), the
	// preferred one first. Agents 1.6.0+ fall back through them when one is
	// unreachable, so an agent works inside the office and over the internet.
	Endpoints []Endpoint `json:"endpoints,omitempty"`
	// LinkKey (PEM public key) is the master's link signing key: agents 1.8.0+
	// pin it, so they can later connect through SSL deep inspection (seclink)
	// without trusting the inspecting firewall. LinkURL is that inspection-
	// compatible address (wss://<host>/agent/link), when the master has one.
	LinkKey string `json:"link_key,omitempty"`
	LinkURL string `json:"link_url,omitempty"`
	// LinkPrivacy is what agents use on the link: "encrypted" or "visible" (1.8.2+).
	LinkPrivacy string `json:"link_privacy,omitempty"`
}

// Endpoint is one way to reach the master: its https base and its wss gateway.
type Endpoint struct {
	Master  string `json:"master"`
	Gateway string `json:"gateway"`
}

// ControlPayload (agent.control) carries a service action the master approved:
//
//	"release": allow local stop/uninstall for Minutes (then the agent locks again)
//	"stop":    the agent stops its own service
//	"lock":    end a release early
type ControlPayload struct {
	Action  string `json:"action"`
	Minutes int    `json:"minutes,omitempty"`
}

// UpdatePayload (agent.update) offers a newer agent build. Builds holds one
// entry per CPU architecture of the agent's OS; the agent downloads its own
// from its master and installs it only if the SHA-256 matches.
type UpdatePayload struct {
	Version string                 `json:"version"`
	Builds  map[string]UpdateBuild `json:"builds"` // GOARCH → build
}

// UpdateBuild is one downloadable agent binary.
type UpdateBuild struct {
	Path   string `json:"path"`   // e.g. /download/superpower-agent-windows-amd64.exe
	SHA256 string `json:"sha256"` // hex
	Size   int64  `json:"size"`
}

// EventPayload (event, agent → master) reports something the master should
// record, e.g. Kind "tamper": a local change tamper protection had to undo.
type EventPayload struct {
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// CertRotatePayload (cert.rotate, master → agent) is a renewed client
// certificate for the agent's existing key (agents 1.7.1+ save and use it).
type CertRotatePayload struct {
	CertPEM  string `json:"cert_pem"`
	ChainPEM string `json:"chain_pem,omitempty"`
}

// RegisterPayload is sent by the agent on (re)connect.
type RegisterPayload struct {
	AgentID      string   `json:"agent_id"`
	SiteID       string   `json:"site_id"`
	CustomerID   string   `json:"customer_id"`
	Hostname     string   `json:"hostname"`
	OS           string   `json:"os"`
	AgentVersion string   `json:"agent_version"`
	Capabilities []string `json:"capabilities"`
	// IPs are the host's own addresses (1.6.1+), shown in the console.
	IPs []string `json:"ips,omitempty"`
	// Sessions are the kept shells still running on the agent (1.7.0+).
	Sessions []LiveSession `json:"sessions,omitempty"`
}

// HeartbeatPayload carries liveness + health metrics (every ~15s).
type HeartbeatPayload struct {
	QueueDepth int     `json:"queue_depth"`
	CPUPct     float64 `json:"cpu_pct"`
	MemPct     float64 `json:"mem_pct"`
	RTTms      int     `json:"rtt_ms"`
}

// Target identifies where a job runs.
type Target struct {
	InfraID string `json:"infra_id,omitempty"`
	Access  string `json:"access"` // ssh|winrm|api|local|tcp|dns|icmp
	Host    string `json:"host,omitempty"`
	Port    int    `json:"port,omitempty"`
}

// Operation is the concrete action to perform.
type Operation struct {
	Tool           string                 `json:"tool"`
	Command        string                 `json:"command,omitempty"`
	Args           map[string]interface{} `json:"args,omitempty"`
	Classification Classification         `json:"classification"`
	TimeoutSec     int                    `json:"timeout_sec"`
}

// Constraints bound a job's validity and output.
type Constraints struct {
	ExpiresAt         time.Time `json:"expires_at"`
	RequiresConnected bool      `json:"requires_connected"`
	MaxOutputBytes    int       `json:"max_output_bytes"`
}

// Approval status carried on a job.
type Approval struct {
	Status     string `json:"status"` // not_required | approved
	ApprovalID string `json:"approval_id,omitempty"`
	ApprovedBy string `json:"approved_by,omitempty"`
}

// Credential is a TRANSIENT secret delivered with a job at dispatch time over the
// mTLS channel. It is resolved from Vault by the worker just-in-time, never stored
// in the DB, never logged, and zeroized by the agent after the job. See docs/15.
type Credential struct {
	User         string `json:"user,omitempty"`
	Password     string `json:"password,omitempty"`
	PrivateKey   string `json:"private_key,omitempty"`   // PEM (ideally a short-lived signed cert)
	KnownHostKey string `json:"known_host_key,omitempty"` // pinned target host key
	Token        string `json:"token,omitempty"`          // for API connectors
}

// JobRequest is dispatched master → agent.
type JobRequest struct {
	JobID         string      `json:"job_id"`
	IssuedBy      string      `json:"issued_by"`
	CorrelationID string      `json:"correlation_id,omitempty"`
	Target        Target      `json:"target"`
	CredentialRef string      `json:"credential_ref,omitempty"` // vault:... never a secret
	Credential    *Credential `json:"credential,omitempty"`     // transient; populated only on the wire
	Operation     Operation   `json:"operation"`
	Constraints   Constraints `json:"constraints"`
	Approval      Approval    `json:"approval"`
}

// JobResult is returned agent → master.
type JobResult struct {
	JobID     string    `json:"job_id"`
	Status    string    `json:"status"` // completed|failed|timeout|rejected|cancelled
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"`
	ExitCode  int       `json:"exit_code"`
	Stdout    string    `json:"stdout"`
	Stderr    string    `json:"stderr"`
	Truncated bool      `json:"truncated"`
	Target    Target    `json:"target"`
	Metrics   map[string]interface{} `json:"metrics,omitempty"`
}
