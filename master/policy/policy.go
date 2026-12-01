// Package policy is the SuperPower policy engine: it classifies commands and decides
// whether a proposed tool call may run automatically, needs approval, or is denied.
// Every tool request — from an operator, a workflow, or Claude — passes through here.
// See docs/12-approval-model.md and docs/16-connectivity.md.
package policy

import (
	"regexp"
	"strings"

	"superpower/master/shared"
)

// Decision is the policy engine's verdict for a proposed operation.
type Decision struct {
	Classification shared.Classification
	Gate           Gate
	DenyReason     string // set when Gate == GateDeny
}

type Gate string

const (
	GateAuto     Gate = "auto"             // run immediately (RBAC permitting)
	GateApproval Gate = "approval"         // create an approval request
	GateDeny     Gate = "deny"             // hard-blocked
)

// Rule maps a command pattern to a classification for a given connector.
type Rule struct {
	Pattern *regexp.Regexp
	Class   shared.Classification
}

// Engine holds the ordered rules and denylist. In production these are loaded
// from versioned config / workflow manifests, not hard-coded.
type Engine struct {
	toolBaseClass map[string]shared.Classification
	rules         []Rule // evaluated in order; first match wins for a command
	denylist      []*regexp.Regexp
	// lowRiskNeedsApproval reflects a per-customer policy toggle.
	lowRiskNeedsApproval bool
	// AdminMode allows HIGH_RISK/DESTRUCTIVE commands to run WITHOUT approval
	// (admin-level RTR). The catastrophic denylist still applies unless disabled.
	AdminMode bool
	// AllowDangerous also bypasses the catastrophic denylist (rm -rf /, mkfs, …).
	AllowDangerous bool
}

// NewDefaultEngine returns an engine seeded with sane defaults.
func NewDefaultEngine() *Engine {
	mustRE := func(s string) *regexp.Regexp { return regexp.MustCompile(s) }
	return &Engine{
		toolBaseClass: map[string]shared.Classification{
			"agent.get_system_info": shared.ClassDiagnostic,
			"agent.get_processes":   shared.ClassDiagnostic,
			"agent.get_disk":        shared.ClassDiagnostic,
			"agent.get_network":     shared.ClassDiagnostic,
			"agent.check_port":      shared.ClassReadOnly,
			"agent.check_service":   shared.ClassDiagnostic,
			"agent.collect_logs":    shared.ClassDiagnostic,
		},
		rules: []Rule{
			{mustRE(`^\s*(systemctl|service)\s+status\b`), shared.ClassDiagnostic},
			{mustRE(`^\s*(df|free|ss|ps|uptime|journalctl|phstatus)\b`), shared.ClassDiagnostic},
			{mustRE(`^\s*Get-(Service|Process|NetTCPConnection|EventLog|Content)\b`), shared.ClassDiagnostic},
			{mustRE(`^\s*(systemctl|service)\s+restart\b`), shared.ClassHighRisk},
			{mustRE(`^\s*(systemctl)\s+(stop|disable|mask)\b`), shared.ClassHighRisk},
			{mustRE(`\b(kill|pkill|taskkill)\b`), shared.ClassHighRisk},
			{mustRE(`\b(reboot|shutdown|halt|poweroff)\b`), shared.ClassDestructive},
			{mustRE(`\brm\b|\bmkfs\b|\bdd\s+if=|\b(userdel|deluser)\b`), shared.ClassDestructive},
		},
		denylist: []*regexp.Regexp{
			mustRE(`rm\s+-rf\s+/(\s|$)`),       // rm -rf /
			mustRE(`:\(\)\s*\{\s*:\|:&\s*\};:`), // fork bomb
			mustRE(`\bmkfs\b.*\b/dev/sd`),       // format a disk
		},
		lowRiskNeedsApproval: false,
	}
}

// Classify determines the risk tier of an operation (tool + command).
func (e *Engine) Classify(op shared.Operation) shared.Classification {
	cmd := strings.TrimSpace(op.Command)
	// Command-level rules take precedence (can escalate a tool's base class).
	for _, r := range e.rules {
		if cmd != "" && r.Pattern.MatchString(cmd) {
			return r.Class
		}
	}
	if base, ok := e.toolBaseClass[op.Tool]; ok {
		return base
	}
	// Unknown command with no base class → treat conservatively.
	if cmd == "" {
		return shared.ClassReadOnly
	}
	return shared.ClassLowRisk
}

// selfTamper matches commands that would stop, disable, change or remove the
// SuperPower agent itself (it runs commands as SYSTEM/root, so it could switch its
// own tamper protection off). Always refused, even in admin / allow-dangerous
// mode: the approved route is the console (Allow local stop, uninstall code),
// which needs a person's approval password. Reading its log/status is allowed.
var selfTamper = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(superpower-?agent|superpoweragent|\\superpower\\agent|/etc/superpower|/var/lib/superpower|programdata\\superpower)` +
		`.*\b(stop|disable|delete|remove|uninstall|config|kill|mask|unmask|sdset|takeown|icacls|cacls|rename|move|del|rm|erase|set-service|stop-service|remove-item|move-item|rename-item|set-acl|reg|daemon-reload|chmod|chown|chattr|mv|truncate)\b`),
	regexp.MustCompile(`(?i)\b(stop|disable|delete|remove|uninstall|config|kill|mask|sdset|takeown|icacls|cacls|rename|move|del|rm|erase|set-service|stop-service|remove-item|move-item|rename-item|set-acl|reg|chmod|chown|chattr|mv|truncate|taskkill|pkill|killall)\b` +
		`.*(superpower-?agent|superpoweragent|\\superpower\\agent|/etc/superpower|/var/lib/superpower|programdata\\superpower)`),
}

// SelfTamper reports whether a command would stop, change or remove the agent
// itself (also used for lines typed into kept shells through the API).
func SelfTamper(cmd string) bool {
	for _, re := range selfTamper {
		if re.MatchString(cmd) {
			return true
		}
	}
	return false
}

// Evaluate returns the full decision for a proposed operation.
func (e *Engine) Evaluate(op shared.Operation) Decision {
	cmd := strings.TrimSpace(op.Command)
	for _, re := range selfTamper {
		if cmd != "" && re.MatchString(cmd) {
			return Decision{Gate: GateDeny, DenyReason: "commands that stop, change or remove the SuperPower agent are not allowed remotely; use the console (Allow local stop / Uninstall code) with an approval password"}
		}
	}
	if !e.AllowDangerous {
		for _, d := range e.denylist {
			if cmd != "" && d.MatchString(cmd) {
				return Decision{Gate: GateDeny, DenyReason: "command matches catastrophic denylist: " + d.String()}
			}
		}
	}
	class := e.Classify(op)
	gate := GateAuto
	switch class {
	case shared.ClassHighRisk, shared.ClassDestructive:
		gate = GateApproval
	case shared.ClassLowRisk:
		if e.lowRiskNeedsApproval {
			gate = GateApproval
		}
	}
	// Admin mode: run everything (that isn't denylisted) without approval.
	if e.AdminMode && gate == GateApproval {
		gate = GateAuto
	}
	return Decision{Classification: class, Gate: gate}
}

// RequiresDualControl reports whether the classification needs two approvers
// (configurable; destructive defaults to dual-control-eligible).
func RequiresDualControl(class shared.Classification, targetFlagged bool) bool {
	return class == shared.ClassDestructive && targetFlagged
}
