package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/term"
)

// cliConfig is the operator's login, saved in the user config dir (0600).
type cliConfig struct {
	URL     string    `json:"url"`   // master GUI/API base, e.g. https://192.168.1.100:9443
	Pin     string    `json:"pin"`   // sha256//… of the master's key (pinned at login)
	User    string    `json:"user"`  // operator name
	Token   string    `json:"token"` // session token from /api/v1/auth/login
	Expires time.Time `json:"expires"`
}

func configPath() string {
	if p := os.Getenv("SUPERPOWER_CLI_CONFIG"); p != "" {
		return p
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "superpower", "cli.json")
}

func loadConfig() (*cliConfig, error) {
	b, err := os.ReadFile(configPath())
	if err != nil {
		return nil, errors.New("not logged in: run  superpower login https://<master>:9443")
	}
	var c cliConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("bad config %s: %v", configPath(), err)
	}
	if c.Token == "" {
		return nil, errors.New("not logged in: run  superpower login")
	}
	return &c, nil
}

func (c *cliConfig) save() error {
	p := configPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(p, b, 0o600)
}

// keyPin is the curl-style pin of a certificate's public key.
func keyPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256//" + base64.StdEncoding.EncodeToString(sum[:])
}

// pinnedTLS trusts exactly the master key with pin (the master uses a private CA,
// so the key itself is what we check). An empty pin accepts any key and records
// it in *seen (trust on first use, at login).
func pinnedTLS(pin string, seen *string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // replaced by the pin check below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("master sent no certificate")
			}
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			got := keyPin(cert)
			if seen != nil {
				*seen = got
			}
			if pin != "" && got != pin {
				return fmt.Errorf("master key %s does not match the pinned %s (run superpower login again if the master was reinstalled)", got, pin)
			}
			return nil
		},
	}
}

// api is an authenticated client for the master's REST API.
type api struct {
	cfg      *cliConfig
	http     *http.Client
	approval string // approval password for the one request being retried
}

// askApproval asks a person for their approval password (sensitive actions such
// as agent updates). It is sent with that single request only — the CLI never
// unlocks anything for later, because Claude can use this same login through
// `superpower mcp`. In MCP mode there is no person at the keyboard: refuse.
func (a *api) askApproval() (string, error) {
	if userAgent != "superpower-cli/"+version {
		return "", errors.New("this is a sensitive action (remove / restore / update / decommission …): it needs a person's approval password, so Claude cannot do it — use the web console")
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("this action needs your approval password: run it from an interactive terminal")
	}
	fmt.Fprint(os.Stderr, "Sensitive action. Approval password for "+a.cfg.User+" (not your login password): ")
	pw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	return string(pw), nil
}

func newAPI(cfg *cliConfig) *api {
	return &api{cfg: cfg, http: &http.Client{
		Timeout:   5 * time.Minute,
		Transport: &http.Transport{TLSClientConfig: pinnedTLS(cfg.Pin, nil)},
	}}
}

// call sends JSON (when in is non-nil) and decodes the JSON reply into out.
func (a *api) call(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, strings.TrimRight(a.cfg.URL, "/")+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	setClientHeaders(req.Header)
	if a.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	}
	if a.approval != "" {
		req.Header.Set("X-SuperPower-Approval", a.approval)
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusUnauthorized && path != "/api/v1/auth/login" {
		return errors.New("login expired: run  superpower login")
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error struct {
				Message string `json:"message"`
				Code    string `json:"code"`
			} `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && (e.Error.Code == "approval_each" || e.Error.Code == "elevate") && a.approval == "" {
			// Sensitive action: ask a person, retry this one request with the password.
			pw, err := a.askApproval()
			if err != nil {
				return err
			}
			a.approval = pw
			defer func() { a.approval = "" }()
			return a.call(method, path, in, out)
		}
		if json.Unmarshal(data, &e) == nil && e.Error.Message != "" {
			return errors.New(e.Error.Message)
		}
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

type agentInfo struct {
	AgentID  string
	Hostname string
	OS       string
	Status   string
	Version  string
	OrgID    string
	GroupID  string
	IP       string
	LocalIPs []string
	Features []string
}

func (a *api) agents() ([]agentInfo, error) {
	var out []agentInfo
	err := a.call("GET", "/api/v1/agents", nil, &out)
	return out, err
}

// resolve finds an agent by ID or hostname (case-insensitive). Several agents
// can share a hostname (reinstalls): the online one wins.
func (a *api) resolve(name string) (agentInfo, error) {
	list, err := a.agents()
	if err != nil {
		return agentInfo{}, err
	}
	var hits []agentInfo
	for _, ag := range list {
		if strings.EqualFold(ag.AgentID, name) {
			return ag, nil
		}
		if strings.EqualFold(ag.Hostname, name) || strings.EqualFold(strings.SplitN(ag.Hostname, ".", 2)[0], name) {
			hits = append(hits, ag)
		}
	}
	for _, ag := range hits {
		if ag.Status == "online" {
			return ag, nil
		}
	}
	if len(hits) > 0 {
		return hits[0], nil
	}
	return agentInfo{}, fmt.Errorf("no agent called %q (superpower agents lists them)", name)
}

type execResult struct {
	Status         string `json:"status"`
	ExitCode       int    `json:"exit_code"`
	Stdout         string `json:"stdout"`
	Stderr         string `json:"stderr"`
	Classification string `json:"classification"`
}

func (a *api) exec(agentID, command string, timeoutSec int) (execResult, error) {
	var r execResult
	err := a.call("POST", "/api/v1/agents/"+url.PathEscape(agentID)+"/exec",
		map[string]any{"command": command, "timeout_sec": timeoutSec}, &r)
	return r, err
}

// dialShell opens a one-off live shell WebSocket (ends when you leave).
func (a *api) dialShell(agentID string, cols, rows int) (*websocket.Conn, error) {
	base := "/api/v1/agents/" + url.PathEscape(agentID) + "/sessions"
	return a.dialWS(base, map[string]string{"kind": "shell"}, base+"/ws", url.Values{"cols": {fmt.Sprint(cols)}, "rows": {fmt.Sprint(rows)}})
}

// dialKept joins a kept shell (leaving does not end it).
func (a *api) dialKept(id string) (*websocket.Conn, error) {
	base := "/api/v1/shells/" + url.PathEscape(id)
	return a.dialWS(base+"/ticket", nil, base+"/ws", url.Values{})
}

// dialWS gets a one-time ticket, then opens the WebSocket with it.
func (a *api) dialWS(ticketPath string, body any, wsPath string, q url.Values) (*websocket.Conn, error) {
	var t struct {
		Ticket string `json:"ticket"`
	}
	if body == nil {
		body = map[string]string{}
	}
	if err := a.call("POST", ticketPath, body, &t); err != nil {
		return nil, err
	}
	u, err := url.Parse(strings.TrimRight(a.cfg.URL, "/") + wsPath)
	if err != nil {
		return nil, err
	}
	u.Scheme = "wss"
	q.Set("ticket", t.Ticket)
	u.RawQuery = q.Encode()
	d := websocket.Dialer{TLSClientConfig: pinnedTLS(a.cfg.Pin, nil), HandshakeTimeout: 15 * time.Second}
	h := http.Header{}
	setClientHeaders(h)
	ws, _, err := d.Dial(u.String(), h)
	if err != nil {
		return nil, err
	}
	// The master answers {"type":"opened"} once the agent has started the shell.
	_ = ws.SetReadDeadline(time.Now().Add(30 * time.Second))
	for {
		kind, data, err := ws.ReadMessage()
		if err != nil {
			ws.Close()
			return nil, err
		}
		if kind != websocket.TextMessage {
			continue
		}
		var st struct{ Type, Reason string }
		_ = json.Unmarshal(data, &st)
		if st.Type == "opened" {
			_ = ws.SetReadDeadline(time.Time{})
			return ws, nil
		}
		if st.Type == "closed" {
			ws.Close()
			return nil, fmt.Errorf("agent refused the shell: %s", st.Reason)
		}
	}
}

// --- kept shells (owned by the master; survive Claude, the CLI and reconnects) ---

type keptInfo struct {
	ID          string    `json:"id"`
	AgentID     string    `json:"agent_id"`
	Hostname    string    `json:"hostname"`
	Name        string    `json:"name"`
	User        string    `json:"user"`
	Created     time.Time `json:"created"`
	LastOutput  time.Time `json:"last_output"`
	State       string    `json:"state"`
	Reason      string    `json:"reason"`
	End         int64     `json:"end"`
	AgentOnline bool      `json:"agent_online"`
	Survives    bool      `json:"survives_reconnect"`
	Reused      bool      `json:"reused"`
}

type keptOutput struct {
	Data   []byte `json:"data"`
	From   int64  `json:"from"`
	Next   int64  `json:"next"`
	Gap    bool   `json:"gap"`
	State  string `json:"state"`
	Reason string `json:"reason"`
}

func (a *api) shells(agentID string, closed bool) ([]keptInfo, error) {
	q := url.Values{}
	if agentID != "" {
		q.Set("agent", agentID)
	}
	if closed {
		q.Set("closed", "1")
	}
	var out []keptInfo
	err := a.call("GET", "/api/v1/shells?"+q.Encode(), nil, &out)
	return out, err
}

func (a *api) shell(id string) (keptInfo, error) {
	var k keptInfo
	err := a.call("GET", "/api/v1/shells/"+url.PathEscape(id), nil, &k)
	return k, err
}

func (a *api) createShell(agentID, name string) (keptInfo, error) {
	var k keptInfo
	err := a.call("POST", "/api/v1/shells", map[string]string{"agent_id": agentID, "name": name}, &k)
	return k, err
}

func (a *api) shellInput(id string, data []byte) error {
	return a.call("POST", "/api/v1/shells/"+url.PathEscape(id)+"/input", map[string]string{"data": string(data)}, nil)
}

func (a *api) shellOutput(id string, since int64, wait, idle time.Duration) (keptOutput, error) {
	var o keptOutput
	q := url.Values{"since": {fmt.Sprint(since)}, "wait_ms": {fmt.Sprint(wait.Milliseconds())}, "idle_ms": {fmt.Sprint(idle.Milliseconds())}}
	err := a.call("GET", "/api/v1/shells/"+url.PathEscape(id)+"/output?"+q.Encode(), nil, &o)
	return o, err
}

func (a *api) shellHistory(id, grep string, tail int) (map[string]any, error) {
	q := url.Values{"tail": {fmt.Sprint(tail)}}
	if grep != "" {
		q.Set("grep", grep)
	}
	var out map[string]any
	err := a.call("GET", "/api/v1/shells/"+url.PathEscape(id)+"/history?"+q.Encode(), nil, &out)
	return out, err
}

func (a *api) closeShell(id string) error {
	return a.call("DELETE", "/api/v1/shells/"+url.PathEscape(id), nil, nil)
}

// findShell resolves a kept shell by ID or by name (open shells only).
func (a *api) findShell(ref string) (keptInfo, error) {
	list, err := a.shells("", false)
	if err != nil {
		return keptInfo{}, err
	}
	for _, k := range list {
		if strings.EqualFold(k.ID, ref) {
			return k, nil
		}
	}
	// By name: several agents can have a shell with the same name; prefer one
	// whose agent is online (the list is newest first).
	var hit *keptInfo
	for i, k := range list {
		if strings.EqualFold(k.Name, ref) && (hit == nil || k.AgentOnline && !hit.AgentOnline) {
			hit = &list[i]
		}
	}
	if hit != nil {
		return *hit, nil
	}
	return keptInfo{}, fmt.Errorf("no open kept shell %q (superpower shells lists them)", ref)
}

// setClientHeaders identifies this tool and the computer it runs on, so the
// master's audit shows which device a terminal (or Claude) session came from.
func setClientHeaders(h http.Header) {
	h.Set("User-Agent", userAgent)
	if host, err := os.Hostname(); err == nil {
		h.Set("X-SuperPower-Device", host)
	}
	if u, err := user.Current(); err == nil {
		h.Set("X-SuperPower-Os-User", u.Username)
	}
}
