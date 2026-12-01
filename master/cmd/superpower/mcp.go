package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// superpower mcp: a Model Context Protocol server on stdin/stdout, so an AI
// assistant (Claude Code: `claude mcp add superpower -- superpower mcp`) can work on
// agents through the master: list them, run one-off commands, and work in
// kept shells. A kept shell belongs to the master, not to this process: it
// keeps running when the chat ends, a new chat (or another engineer, or the
// GUI) can pick it up by name, and with agents 1.7.0+ it survives network
// drops and master restarts — made for long jobs such as SIEM/SOAR upgrades.
// Everything goes through the operator's own login, so the master's policy,
// audit log and session history apply exactly as in the GUI.

const maxOutput = 24000 // characters of output returned per call (newest kept)

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpServer struct {
	out io.Writer
	omu sync.Mutex
	api func() (*api, error)

	cmu    sync.Mutex
	cursor map[string]int64  // shell ID → output offset read up to (this chat)
	names  map[string]string // shell name → ID of the shell this chat opened
}

func runMCP() error {
	s := &mcpServer{out: os.Stdout, cursor: map[string]int64{}, names: map[string]string{}, api: func() (*api, error) {
		cfg, err := loadConfig() // re-read: `superpower login` in another window takes effect at once
		if err != nil {
			return nil, err
		}
		return newAPI(cfg), nil
	}}
	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	for {
		line, err := in.ReadBytes('\n')
		if len(strings.TrimSpace(string(line))) > 0 {
			var r rpcReq
			if json.Unmarshal(line, &r) != nil {
				s.reply(nil, nil, &rpcErr{-32700, "parse error"})
			} else {
				go s.handle(r)
			}
		}
		if err != nil {
			return nil // client went away; kept shells stay open on the master
		}
	}
}

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *mcpServer) reply(id json.RawMessage, result any, e *rpcErr) {
	if id == nil && e == nil {
		return // notification
	}
	msg := map[string]any{"jsonrpc": "2.0", "id": id}
	if e != nil {
		msg["error"] = e
	} else {
		msg["result"] = result
	}
	b, _ := json.Marshal(msg)
	s.omu.Lock()
	defer s.omu.Unlock()
	_, _ = s.out.Write(append(b, '\n'))
}

const instructions = "SuperPower: remote troubleshooting of hosts that run the SuperPower agent. " +
	"Start with list_agents. For real work open a KEPT shell with shell_open (give it a meaningful name, e.g. " +
	"'siem-upgrade') and keep using shell_run on it: cd, sudo, env and running programs persist. Kept shells live " +
	"on the master, not in this chat: they survive the chat ending, context compaction and network drops. " +
	"At the start of a conversation call shell_list: if a shell for the task already exists, continue it " +
	"(shell_history shows what happened before) instead of opening a new one. For long jobs (upgrades, " +
	"installs) start them in the kept shell and poll with shell_read; for safety you may also wrap very long " +
	"jobs in nohup/tmux/screen with a log file so they survive even an agent restart. run_command is for quick " +
	"one-off checks. Close shells with shell_close only when the task is finished. Everything is audited on " +
	"the master under the operator's name."

func (s *mcpServer) handle(r rpcReq) {
	switch r.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(r.Params, &p)
		if p.ProtocolVersion == "" {
			p.ProtocolVersion = "2025-06-18"
		}
		s.reply(r.ID, map[string]any{
			"protocolVersion": p.ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "superpower", "version": version},
			"instructions":    instructions,
		}, nil)
	case "ping":
		s.reply(r.ID, map[string]any{}, nil)
	case "tools/list":
		s.reply(r.ID, map[string]any{"tools": toolDefs}, nil)
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(r.Params, &p); err != nil {
			s.reply(r.ID, nil, &rpcErr{-32602, "invalid params"})
			return
		}
		text, err := s.call(p.Name, p.Arguments)
		res := map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}
		if err != nil {
			res["content"] = []map[string]any{{"type": "text", "text": "Error: " + err.Error()}}
			res["isError"] = true
		}
		s.reply(r.ID, res, nil)
	default:
		if r.ID != nil {
			s.reply(r.ID, nil, &rpcErr{-32601, "method not found: " + r.Method})
		}
	}
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func num(desc string) map[string]any { return map[string]any{"type": "number", "description": desc} }

var toolDefs = []map[string]any{
	{"name": "list_agents", "description": "List the hosts that run the SuperPower agent: ID, hostname, OS, online/offline, IP addresses, version, organization/group.",
		"inputSchema": obj(map[string]any{"filter": str("optional text to match against ID, hostname, OS, IP or organization")})},
	{"name": "run_command", "description": "Run ONE command on an agent and return its output and exit code (no state is kept between calls; for troubleshooting prefer a kept shell). Linux/macOS: sh; Windows: PowerShell.",
		"inputSchema": obj(map[string]any{
			"agent":       str("agent ID (AGT-…) or hostname"),
			"command":     str("the command line to run"),
			"timeout_sec": num("seconds to wait (default 60, max 600)"),
		}, "agent", "command")},
	{"name": "shell_open", "description": "Open a KEPT interactive shell (real terminal, root/SYSTEM) on an agent, or continue the open one with the same name on that agent. It lives on the master until shell_close: cd, environment, sudo and running programs persist across calls, chats and network drops. Returns the session_id.",
		"inputSchema": obj(map[string]any{
			"agent": str("agent ID (AGT-…) or hostname"),
			"name":  str("short name for the task, e.g. 'siem-upgrade' (default 'claude'); the same name continues the same shell"),
		}, "agent")},
	{"name": "shell_list", "description": "List the open kept shells on the master (from any chat or operator): ID, name, agent, who opened it, state, last output time. Use it first to continue earlier work.",
		"inputSchema": obj(map[string]any{"agent": str("optional agent ID or hostname"), "closed": map[string]any{"type": "boolean", "description": "also list shells closed in the last 7 days"}})},
	{"name": "shell_run", "description": "Type input into a kept shell followed by Enter, then return the new output. Waits until output has been quiet for idle_ms (default 2000) or at most wait_sec (default 30). For long jobs follow up with shell_read. Terminal colours are removed.",
		"inputSchema": obj(map[string]any{
			"session_id": str("from shell_open / shell_list (ID or name)"),
			"input":      str("command or text to type (Enter is added)"),
			"wait_sec":   num("max seconds to wait for output (default 30, max 600)"),
			"idle_ms":    num("return after this many ms without new output (default 2000)"),
		}, "session_id", "input")},
	{"name": "shell_keys", "description": "Send keys to a kept shell without Enter: ctrl-c (stop a program), ctrl-d, ctrl-z, enter, tab, esc, up, down, left, right, backspace, or literal text (e.g. 'q' to quit less/top). Separate several with spaces; prefix literal text with text: (e.g. 'text:y enter').",
		"inputSchema": obj(map[string]any{
			"session_id": str("ID or name"),
			"keys":       str("e.g. 'ctrl-c' or 'esc text::wq enter'"),
			"wait_sec":   num("max seconds to wait for output (default 5)"),
		}, "session_id", "keys")},
	{"name": "shell_read", "description": "Return output a kept shell printed since this chat last read it (e.g. a running upgrade), waiting up to wait_sec for something new.",
		"inputSchema": obj(map[string]any{
			"session_id": str("ID or name"),
			"wait_sec":   num("max seconds to wait (default 15, max 600)"),
		}, "session_id")},
	{"name": "shell_history", "description": "Read a kept shell's saved output from its whole life (also from before this chat): the last tail_chars characters, or with grep only the matching lines (with line numbers). Use it to catch up on earlier work or find an error.",
		"inputSchema": obj(map[string]any{
			"session_id": str("ID or name"),
			"grep":       str("optional text to search for (case-insensitive)"),
			"tail_chars": num("characters from the end when not searching (default 12000)"),
		}, "session_id")},
	{"name": "shell_close", "description": "End a kept shell on the host (only when the task is finished). Its output stays in the master's session history.",
		"inputSchema": obj(map[string]any{"session_id": str("ID or name")}, "session_id")},
}

type toolArgs struct {
	Filter     string  `json:"filter"`
	Agent      string  `json:"agent"`
	Name       string  `json:"name"`
	Command    string  `json:"command"`
	TimeoutSec float64 `json:"timeout_sec"`
	SessionID  string  `json:"session_id"`
	Input      string  `json:"input"`
	Keys       string  `json:"keys"`
	WaitSec    float64 `json:"wait_sec"`
	IdleMs     float64 `json:"idle_ms"`
	Grep       string  `json:"grep"`
	TailChars  float64 `json:"tail_chars"`
	Closed     bool    `json:"closed"`
}

func clampSec(v, def, max float64) time.Duration {
	if v <= 0 {
		v = def
	}
	if v > max {
		v = max
	}
	return time.Duration(v * float64(time.Second))
}

func (s *mcpServer) call(name string, raw json.RawMessage) (string, error) {
	var a toolArgs
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %v", err)
		}
	}
	c, err := s.api()
	if err != nil {
		return "", err
	}
	switch name {
	case "list_agents":
		list, err := c.agents()
		if err != nil {
			return "", err
		}
		return agentTable(list, a.Filter), nil

	case "run_command":
		ag, err := online(c, a.Agent)
		if err != nil {
			return "", err
		}
		r, err := c.exec(ag.AgentID, a.Command, int(clampSec(a.TimeoutSec, 60, 600)/time.Second))
		if err != nil {
			return "", err
		}
		var b strings.Builder
		fmt.Fprintf(&b, "[%s %s] exit %d (%s, %s)\n", ag.AgentID, ag.Hostname, r.ExitCode, r.Status, r.Classification)
		b.WriteString(r.Stdout)
		if r.Stderr != "" {
			b.WriteString("\n--- stderr ---\n" + r.Stderr)
		}
		return tail(b.String()), nil

	case "shell_open":
		ag, err := online(c, a.Agent)
		if err != nil {
			return "", err
		}
		if a.Name == "" {
			a.Name = "claude"
		}
		k, err := c.createShell(ag.AgentID, a.Name)
		if err != nil {
			return "", err
		}
		s.cmu.Lock()
		s.names[strings.ToLower(k.Name)] = k.ID
		s.cmu.Unlock()
		head := fmt.Sprintf("session_id: %s  name: %s  (%s %s, %s)", k.ID, k.Name, ag.AgentID, ag.Hostname, ag.OS)
		if !k.Survives {
			head += fmt.Sprintf("\nNote: agent version %s ends this shell if its connection drops; update it to 1.7.0+ to keep shells across reconnects.", ag.Version)
		}
		if k.Reused {
			s.setCursor(k.ID, k.End)
			h, _ := c.shellHistory(k.ID, "", 3000)
			last, _ := h["text"].(string)
			return fmt.Sprintf("%s\nContinuing the existing shell %q (opened by %s at %s). Recent output:\n%s",
				head, k.Name, k.User, k.Created.Local().Format("02 Jan 15:04"), plainText([]byte(last))), nil
		}
		// New shell: wait for the prompt, then make it easy to read for the
		// assistant: no pagers waiting for a key, no PowerShell inline predictions.
		o, _ := c.shellOutput(k.ID, 0, 8*time.Second, 1500*time.Millisecond)
		setup := "export PAGER=cat SYSTEMD_PAGER=cat GIT_PAGER=cat MANPAGER=cat LESS=-FRX 2>/dev/null; clear"
		if ag.OS == "windows" {
			setup = "try { Set-PSReadLineOption -PredictionSource None -ErrorAction Stop } catch {}; Clear-Host"
		}
		_ = c.shellInput(k.ID, []byte(setup+"\r"))
		o2, _ := c.shellOutput(k.ID, o.Next, 6*time.Second, 1200*time.Millisecond)
		_ = c.shellInput(k.ID, []byte("\r"))
		o3, _ := c.shellOutput(k.ID, o2.Next, 6*time.Second, 1200*time.Millisecond)
		s.setCursor(k.ID, o3.Next)
		return head + "\n" + tail(plainText(o3.Data)), nil

	case "shell_list":
		agentID := ""
		if a.Agent != "" {
			ag, err := c.resolve(a.Agent)
			if err != nil {
				return "", err
			}
			agentID = ag.AgentID
		}
		list, err := c.shells(agentID, a.Closed)
		if err != nil {
			return "", err
		}
		if len(list) == 0 {
			return "no open kept shells (shell_open starts one)", nil
		}
		var b strings.Builder
		for _, k := range list {
			state := k.State
			if k.State == "detached" {
				state = "detached (agent offline; resumes on reconnect)"
			}
			if k.Reason != "" {
				state += ": " + k.Reason
			}
			last := "-"
			if !k.LastOutput.IsZero() {
				last = k.LastOutput.Local().Format("02 Jan 15:04:05")
			}
			fmt.Fprintf(&b, "%s  name=%q  %s %s  by %s  opened %s  last output %s  %s\n",
				k.ID, k.Name, k.AgentID, k.Hostname, k.User, k.Created.Local().Format("02 Jan 15:04"), last, state)
		}
		return b.String(), nil

	case "shell_run", "shell_keys", "shell_read":
		k, err := s.find(c, a.SessionID)
		if err != nil {
			return "", err
		}
		since := s.getCursor(k)
		var max, idle time.Duration
		switch name {
		case "shell_run":
			max, idle = clampSec(a.WaitSec, 30, 600), time.Duration(a.IdleMs)*time.Millisecond
			if idle <= 0 {
				idle = 2 * time.Second
			}
			if err := c.shellInput(k.ID, []byte(strings.TrimRight(a.Input, "\r\n")+"\r")); err != nil {
				return "", err
			}
		case "shell_keys":
			max, idle = clampSec(a.WaitSec, 5, 600), 800*time.Millisecond
			b, err := keyBytes(a.Keys)
			if err != nil {
				return "", err
			}
			if err := c.shellInput(k.ID, b); err != nil {
				return "", err
			}
		default:
			max, idle = clampSec(a.WaitSec, 15, 600), 2*time.Second
		}
		data, o, err := collect(c, k.ID, since, max, idle)
		if err != nil {
			return "", err
		}
		s.setCursor(k.ID, o.Next)
		out := plainText(data)
		if o.Gap {
			out = "[some earlier output is no longer in memory: shell_history has all of it]\n" + out
		}
		switch o.State {
		case "closed":
			return tail(out) + "\n[shell closed: " + o.Reason + "]", nil
		case "detached":
			out += "\n[agent offline right now: the shell is kept and resumes when it reconnects; try shell_read later]"
		}
		if strings.TrimSpace(out) == "" {
			out = "(no new output; a command may still be running: shell_read waits for more, shell_keys ctrl-c stops it)"
		}
		return tail(out), nil

	case "shell_history":
		k, err := s.find(c, a.SessionID)
		if err != nil {
			return "", err
		}
		n := int(a.TailChars)
		if n <= 0 {
			n = 12000
		}
		h, err := c.shellHistory(k.ID, a.Grep, n*2)
		if err != nil {
			return "", err
		}
		if a.Grep != "" {
			m, _ := h["matches"].([]any)
			if len(m) == 0 {
				return "no lines contain " + fmt.Sprintf("%q", a.Grep), nil
			}
			lines := make([]string, len(m))
			for i, x := range m {
				lines[i] = fmt.Sprint(x)
			}
			return tail(strings.Join(lines, "\n")), nil
		}
		text, _ := h["text"].(string)
		out := plainText([]byte(text))
		if len(out) > n {
			out = out[len(out)-n:]
		}
		return out, nil

	case "shell_close":
		k, err := s.find(c, a.SessionID)
		if err != nil {
			return "", err
		}
		if err := c.closeShell(k.ID); err != nil {
			return "", err
		}
		return "closed " + k.ID + " (" + k.Name + "); its output stays in the session history", nil
	}
	return "", fmt.Errorf("unknown tool %q", name)
}

// find resolves a shell: a name this chat opened maps to that shell.
func (s *mcpServer) find(c *api, ref string) (keptInfo, error) {
	s.cmu.Lock()
	id, ok := s.names[strings.ToLower(ref)]
	s.cmu.Unlock()
	if ok {
		ref = id
	}
	return c.findShell(ref)
}

func online(c *api, ref string) (agentInfo, error) {
	ag, err := c.resolve(ref)
	if err != nil {
		return ag, err
	}
	if ag.Status != "online" {
		return ag, fmt.Errorf("%s (%s) is %s", ag.AgentID, ag.Hostname, ag.Status)
	}
	return ag, nil
}

func (s *mcpServer) setCursor(id string, off int64) {
	s.cmu.Lock()
	s.cursor[id] = off
	s.cmu.Unlock()
}

// getCursor is where this chat read up to; a shell first used here (from
// another chat) starts at its current end.
func (s *mcpServer) getCursor(k keptInfo) int64 {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	if off, ok := s.cursor[k.ID]; ok {
		return off
	}
	s.cursor[k.ID] = k.End
	return k.End
}

// collect gathers output from since until it has been quiet for idle (after
// something arrived) or max has passed. The master long-polls in steps.
func collect(c *api, id string, since int64, max, idle time.Duration) ([]byte, keptOutput, error) {
	deadline := time.Now().Add(max)
	var data []byte
	var last keptOutput
	first := true
	for {
		left := time.Until(deadline)
		if left < 0 {
			left = 0
		}
		step := min(left, 100*time.Second)
		start := time.Now()
		o, err := c.shellOutput(id, since, step, idle)
		if err != nil {
			return data, last, err
		}
		if first {
			last.Gap = o.Gap
			first = false
		}
		data = append(data, o.Data...)
		since = o.Next
		gap := last.Gap
		last = o
		last.Gap = gap
		if o.State == "closed" || time.Until(deadline) <= 0 {
			return data, last, nil
		}
		// The master returned before the step ended: output went quiet.
		if len(o.Data) > 0 && time.Since(start) < step-500*time.Millisecond {
			return data, last, nil
		}
		if len(data) > 4<<20 {
			return data, last, nil
		}
	}
}

// tail keeps the newest maxOutput characters.
func tail(s string) string {
	if len(s) <= maxOutput {
		return s
	}
	cut := len(s) - maxOutput
	for cut < len(s) && !utf8.RuneStart(s[cut]) {
		cut++
	}
	return fmt.Sprintf("[… %d earlier characters cut: shell_history has them …]\n", cut) + s[cut:]
}

var namedKeys = map[string]string{
	"enter": "\r", "tab": "\t", "esc": "\x1b", "escape": "\x1b", "backspace": "\x7f", "space": " ",
	"up": "\x1b[A", "down": "\x1b[B", "right": "\x1b[C", "left": "\x1b[D",
	"home": "\x1b[H", "end": "\x1b[F", "pgup": "\x1b[5~", "pgdn": "\x1b[6~", "delete": "\x1b[3~",
}

// keyBytes turns "ctrl-c esc text::wq enter" into terminal bytes.
func keyBytes(spec string) ([]byte, error) {
	var out []byte
	for _, k := range strings.Fields(spec) {
		low := strings.ToLower(k)
		switch {
		case strings.HasPrefix(k, "text:"):
			out = append(out, k[len("text:"):]...)
		case strings.HasPrefix(low, "ctrl-") && len(low) == 6 && low[5] >= 'a' && low[5] <= 'z':
			out = append(out, low[5]-'a'+1)
		case namedKeys[low] != "":
			out = append(out, namedKeys[low]...)
		case len(k) == 1:
			out = append(out, k...)
		default:
			return nil, fmt.Errorf("unknown key %q (use ctrl-x, enter, tab, esc, arrows, or text:...)", k)
		}
	}
	return out, nil
}

func agentTable(list []agentInfo, filter string) string {
	sortAgents(list)
	f := strings.ToLower(filter)
	var b strings.Builder
	n := 0
	for _, a := range list {
		ips := strings.Join(a.LocalIPs, ",")
		if a.IP != "" && !strings.Contains(ips, a.IP) {
			if ips != "" {
				ips += " "
			}
			ips += "via " + a.IP
		}
		row := fmt.Sprintf("%-22s %-8s %-30s %-8s %-6s %-30s %s/%s", a.AgentID, a.Status, a.Hostname, a.OS, a.Version, ips, a.OrgID, a.GroupID)
		if f != "" && !strings.Contains(strings.ToLower(row), f) {
			continue
		}
		b.WriteString(strings.TrimRight(row, " ") + "\n")
		n++
	}
	if n == 0 {
		return "no matching agents"
	}
	return fmt.Sprintf("%-22s %-8s %-30s %-8s %-6s %-30s %s\n", "AGENT", "STATUS", "HOSTNAME", "OS", "VER", "IP", "ORG/GROUP") + b.String()
}
