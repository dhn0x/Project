package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"superpower/master/internal/auth"
	"superpower/master/internal/store"

	"superpower/master/shared/seclink"
)

// Group-wise deployment: the Deploy page picks an OS, an organization and a
// group, and gets both a command to copy and a file to download. Whatever the
// operator uses, the new agent enrolls straight into that org and group.

// installGroup validates ?group= for an install token; empty means Default.
func (s *apiServer) installGroup(w http.ResponseWriter, r *http.Request, token string) (string, bool) {
	o, ok := s.store.OrgByToken(token)
	if !ok {
		http.Error(w, "# invalid or unknown install token", http.StatusNotFound)
		return "", false
	}
	g := r.URL.Query().Get("group")
	if g == "" {
		return store.DefaultGroup, true
	}
	if s.store.ResolveGroup(o.OrgID, g) != g {
		http.Error(w, "# unknown group for this organization", http.StatusNotFound)
		return "", false
	}
	return g, true
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// safeFileName keeps a download name to plain characters with the given extension.
func safeFileName(name, ext string) string {
	name = strings.Trim(unsafeName.ReplaceAllString(strings.TrimSuffix(name, ext), "-"), "-.")
	if name == "" {
		name = "superpower-agent"
	}
	if len(name) > 80 {
		name = name[:80]
	}
	return name + ext
}

// Pre-configured Windows exe: the normal agent exe with a settings block
// appended after the program (Windows ignores trailing data). Double-clicking it
// installs into the chosen org/group/edition with no key to paste.
//
//	<exe bytes> <JSON settings> <uint32 length, big-endian> "TSPCFG1!"
const exeOverlayMagic = "TSPCFG1!"

func (s *apiServer) installWindowsExe(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	group, ok := s.installGroup(w, r, token)
	if !ok {
		return
	}
	mode := r.URL.Query().Get("mode")
	if mode == "" {
		mode = "cli"
	}
	if !validMode(mode) {
		http.Error(w, "mode must be cli or desktop", http.StatusBadRequest)
		return
	}
	o, _ := s.store.OrgByToken(token)
	groupName := group
	if full, ok := s.store.GetOrg(o.OrgID); ok {
		for _, g := range full.Groups {
			if g.ID == group {
				groupName = g.Name
			}
		}
	}
	exe, err := os.ReadFile("dist/superpower-agent-windows-amd64.exe")
	if err != nil {
		http.Error(w, "agent exe not built (scripts/build-agent.sh)", http.StatusServiceUnavailable)
		return
	}
	settings := map[string]string{
		// Both addresses, public first: the exe may run anywhere; setup uses the first that answers.
		"s": masterList(s.endpointsFor(false), ","), "c": token, "p": s.apiPin, "g": group, "m": mode,
		"org": o.Name, "group": groupName,
	}
	if s.linkURL != "" && s.linkReady { // universal: works with or without SSL inspection
		lu, _ := url.Parse(s.linkURL)
		settings["lu"] = "https://" + lu.Host
		settings["lp"] = seclink.Fingerprint(s.linkKey.Public())
		settings["pr"] = "encrypted"
	}
	cfg, _ := json.Marshal(settings)
	var tail bytes.Buffer
	tail.Write(cfg)
	_ = binary.Write(&tail, binary.BigEndian, uint32(len(cfg)))
	tail.WriteString(exeOverlayMagic)

	name := safeFileName(r.URL.Query().Get("download"), ".exe")
	w.Header().Set("Content-Type", "application/vnd.microsoft.portable-executable")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = w.Write(exe)
	_, _ = io.Copy(w, &tail)
}

// deployInfo: GUI → the copyable command and the download link for one target.
//
//	GET /api/v1/deploy?org=ORG-X&group=GRP-Y&os=windows|linux|macos&mode=cli|desktop
func (s *apiServer) deployInfo(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	o, ok := s.store.GetOrg(q.Get("org"))
	if !ok {
		httpErr(w, http.StatusNotFound, "no such organization")
		return
	}
	group := q.Get("group")
	if s.store.ResolveGroup(o.OrgID, group) != group {
		httpErr(w, http.StatusNotFound, "no such group in this organization")
		return
	}
	groupName := group
	for _, g := range o.Groups {
		if g.ID == group {
			groupName = g.Name
		}
	}
	base := slugLower(o.Name) + "-" + slugLower(groupName)
	// The command tries every master address (public first, then office LAN), so
	// one command works inside the office and over the internet. Download links
	// are opened by this GUI user, so they use the address that suits them.
	eps := s.endpointsFor(false)
	tokenURL := s.masterFor(r) + "/install/" + o.Token
	gq := "group=" + url.QueryEscape(group)

	out := map[string]any{"org": o.Name, "group": groupName, "inspection_ready": s.linkURL != "" && s.linkReady}
	if q.Get("inspection") == "1" { // customer network decrypts TLS: install through the link host
		if s.linkURL == "" || !s.linkReady {
			httpErr(w, http.StatusConflict, "the universal installer is not active yet on this master (its address must present the public certificate); use the classic installer for now")
			return
		}
		lu, _ := url.Parse(s.linkURL)
		base := "https://" + lu.Host + "/install/" + o.Token
		extra := "&inspection=1&privacy=" + url.QueryEscape(q.Get("privacy"))
		proxy := q.Get("proxy")
		if proxy != "" {
			if !proxyRE.MatchString(proxy) {
				httpErr(w, http.StatusBadRequest, "proxy must look like http://proxy.example:8080")
				return
			}
			extra += "&proxy=" + url.QueryEscape(proxy)
		}
		out["link_pin"] = seclink.Fingerprint(s.linkKey.Public())
		switch q.Get("os") {
		case "windows":
			mode := q.Get("mode")
			if !validMode(mode) {
				httpErr(w, http.StatusBadRequest, "mode must be cli or desktop")
				return
			}
			psProxy := ""
			if proxy != "" {
				psProxy = " -Proxy '" + proxy + "'"
			}
			out["command"] = "[Net.ServicePointManager]::SecurityProtocol='Tls12';iex (irm '" + base + "/windows?mode=" + mode + "&" + gq + extra + "'" + psProxy + ")"
			out["command_where"] = "Paste into PowerShell (it asks for administrator rights if needed). Works through SSL deep inspection: the agent is checksum-verified and the master is identified by its link key."
		case "linux", "macos":
			curlProxy := ""
			if proxy != "" {
				curlProxy = " --proxy '" + proxy + "'"
			}
			out["command"] = "curl -fsSL" + curlProxy + " '" + base + "?" + gq + extra + "' | sudo bash"
			out["command_where"] = "Run in a terminal on the host (needs sudo). Works through SSL deep inspection: the agent is checksum-verified and the master is identified by its link key."
		default:
			httpErr(w, http.StatusBadRequest, "os must be windows, linux or macos")
			return
		}
		kind, sq := "sh", strings.TrimPrefix(gq+extra, "&")
		if q.Get("os") == "windows" {
			kind, sq = "ps1", "mode="+q.Get("mode")+"&"+gq+extra
		}
		code := s.short.codeFor(o.Token, kind, sq)
		out["command_full"] = out["command"]
		out["command"] = shortCommand(kind, lu.Host, code, "", proxy, false)
		out["command_label"] = "Host at a customer site or anywhere on the internet (" + lu.Host + ")"
		csq := gq // the office-LAN command uses the classic installer
		if kind == "ps1" {
			csq = "mode=" + q.Get("mode") + "&" + gq
		}
		out["command_alts"] = s.lanAlt(o.Token, kind, csq)
		out["download_url"], out["download_name"] = "", ""
		out["download_steps"] = []string{"With SSL deep inspection use the command above (the pre-configured installer file pins the master's TLS key, which inspection replaces)."}
		writeJSON(w, out)
		return
	}
	switch q.Get("os") {
	case "windows":
		mode := q.Get("mode")
		if !validMode(mode) {
			httpErr(w, http.StatusBadRequest, "mode must be cli or desktop")
			return
		}
		out["command"] = psPinCallback(s.apiPin) + ";$s=$null;foreach($m in '" + masterList(eps, "','") + "'){try{$s=irm \"$m/install/" + o.Token +
			"/windows?mode=" + mode + "&" + gq + "\" -TimeoutSec 10;break}catch{}};if(-not $s){throw 'Cannot reach the SuperPower master'};iex $s"
		out["command_where"] = "Paste into PowerShell (best: “Run as administrator”; otherwise it asks for administrator rights itself)."
		out["download_url"] = tokenURL + "/windows.exe?mode=" + mode + "&" + gq + "&download=" + url.QueryEscape("superpower-agent-"+base+"-"+mode)
		out["download_name"] = safeFileName("superpower-agent-"+base+"-"+mode, ".exe")
		out["download_steps"] = []string{
			"Copy the .exe to the Windows PC and double-click it.",
			"Approve the administrator prompt; it shows the org, group and edition and asks to confirm.",
			"Windows may warn because the exe is not code-signed yet: More info → Run anyway.",
		}
	case "linux", "macos":
		tries := make([]string, len(eps))
		for i, e := range eps {
			tries[i] = "curl -fsSL -k --connect-timeout 5 --pinnedpubkey '" + s.apiPin + "' '" + e.Master + "/install/" + o.Token + "?" + gq + "'"
		}
		out["command"] = "(" + strings.Join(tries, " || ") + ") | sudo bash"
		out["command_where"] = "Run in a terminal on the host (needs sudo)."
		name := "superpower-install-" + base
		out["download_url"] = tokenURL + "?" + gq + "&download=" + url.QueryEscape(name)
		out["download_name"] = safeFileName(name, ".sh")
		out["download_steps"] = []string{
			"Copy the .sh file to the host.",
			"Run: sudo bash " + safeFileName(name, ".sh"),
			"It downloads the agent (pinned to this master), enrolls into the group and starts the service.",
		}
	default:
		httpErr(w, http.StatusBadRequest, "os must be windows, linux or macos")
		return
	}
	kind, sq := "sh", gq
	if q.Get("os") == "windows" {
		kind, sq = "ps1", "mode="+q.Get("mode")+"&"+gq
	}
	code := s.short.codeFor(o.Token, kind, sq)
	out["command_full"] = out["command"]
	// A public name that presents the public certificate (one-domain setup) no
	// longer serves the classic, pinned installer: there only the office LAN
	// address is offered and internet hosts use the universal installer.
	publicName := ""
	if s.linkURL != "" && s.linkReady {
		if lu, err := url.Parse(s.linkURL); err == nil {
			publicName = lu.Host
		}
	}
	var alts []map[string]string
	first := true
	for _, h := range hostsOf(eps) { // public first, then the office LAN
		if h == publicName {
			continue
		}
		c := shortCommand(kind, h, code, s.apiPin, "", true)
		if first {
			out["command"] = c
			out["command_label"] = "Host at a customer site or anywhere on the internet (" + h + ")"
			if publicName != "" {
				out["command_label"] = "Host inside the SuperPower office network / local LAN only (" + h + "). For hosts on the internet or at a customer site, tick “Universal installer” above."
			}
			first = false
		} else {
			alts = append(alts, map[string]string{"label": "Host inside the SuperPower office network / local LAN (" + h + ")", "command": c})
		}
	}
	out["command_alts"] = alts
	writeJSON(w, out)
}

// lanAlt is the office-LAN (local) command: the classic installer, pinned to
// this master's key, on its private address, for hosts that cannot reach the
// public name (no hairpin NAT / internal DNS at the office).
func (s *apiServer) lanAlt(token, kind, sq string) []map[string]string {
	if s.lanURL == "" {
		return nil
	}
	u, err := url.Parse(s.lanURL)
	if err != nil || u.Host == "" {
		return nil
	}
	code := s.short.codeFor(token, kind, sq)
	return []map[string]string{{"label": "Host inside the SuperPower office network / local LAN (" + u.Host + ")",
		"command": shortCommand(kind, u.Host, code, s.apiPin, "", true)}}
}

func slugLower(s string) string {
	return strings.ToLower(strings.Trim(unsafeName.ReplaceAllString(s, "-"), "-"))
}

// createGroup: GUI → add a group to an organization.
func (s *apiServer) createGroup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	g, err := s.store.CreateGroup(r.PathValue("org"), in.Name)
	if err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("audit: group created user=%q from=%s org=%s group=%s", auth.Username(r), auth.ClientKey(r), r.PathValue("org"), g.ID)
	writeJSON(w, g)
}

// deleteGroup: GUI → remove a group; its agents move to Default.
func (s *apiServer) deleteGroup(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteGroup(r.PathValue("org"), r.PathValue("group")); err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("audit: group deleted user=%q from=%s org=%s group=%s", auth.Username(r), auth.ClientKey(r), r.PathValue("org"), r.PathValue("group"))
	writeJSON(w, map[string]any{"ok": true})
}

// moveAgent: GUI → move an agent to another group of its organization.
func (s *apiServer) moveAgent(w http.ResponseWriter, r *http.Request) {
	var in struct {
		GroupID string `json:"group_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.store.MoveAgent(r.PathValue("id"), in.GroupID); err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("audit: agent moved user=%q from=%s agent=%s group=%s", auth.Username(r), auth.ClientKey(r), r.PathValue("id"), in.GroupID)
	writeJSON(w, map[string]any{"ok": true})
}

// renameGroup: GUI → change a group's name (its ID stays, so installers keep working).
func (s *apiServer) renameGroup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.store.RenameGroup(r.PathValue("org"), r.PathValue("group"), in.Name); err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("audit: group renamed user=%q from=%s org=%s group=%s name=%q", auth.Username(r), auth.ClientKey(r), r.PathValue("org"), r.PathValue("group"), in.Name)
	writeJSON(w, map[string]any{"ok": true})
}

// renameOrg: GUI → change an organization's name (IDs and install token stay).
func (s *apiServer) renameOrg(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.store.RenameOrg(r.PathValue("org"), in.Name); err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("audit: organization renamed user=%q from=%s org=%s name=%q", auth.Username(r), auth.ClientKey(r), r.PathValue("org"), in.Name)
	writeJSON(w, map[string]any{"ok": true})
}

// updateAgentInfo: GUI → the operator's details for an agent (name, manual IP,
// location, owner, notes, tags). Kept on the master only.
func (s *apiServer) updateAgentInfo(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string   `json:"name"`
		ManualIP string   `json:"manual_ip"`
		Location string   `json:"location"`
		Owner    string   `json:"owner"`
		Notes    string   `json:"notes"`
		Tags     []string `json:"tags"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&in); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	info := store.AgentInfo{Name: strings.TrimSpace(in.Name), Location: strings.TrimSpace(in.Location),
		Owner: strings.TrimSpace(in.Owner), Notes: strings.TrimSpace(in.Notes)}
	for _, f := range []struct {
		name, v string
		max     int
	}{{"name", info.Name, 80}, {"location", info.Location, 120}, {"owner", info.Owner, 120}, {"notes", info.Notes, 2000}} {
		if len(f.v) > f.max {
			httpErr(w, http.StatusBadRequest, f.name+" is too long (max "+strconv.Itoa(f.max)+" characters)")
			return
		}
	}
	var ips []string
	for _, p := range strings.FieldsFunc(in.ManualIP, func(c rune) bool { return c == ',' || c == ' ' || c == ';' }) {
		if net.ParseIP(p) == nil {
			httpErr(w, http.StatusBadRequest, "manual IP: "+strconv.Quote(p)+" is not an IP address")
			return
		}
		ips = append(ips, p)
	}
	if len(ips) > 8 {
		httpErr(w, http.StatusBadRequest, "manual IP: at most 8 addresses")
		return
	}
	info.ManualIP = strings.Join(ips, ", ")
	seen := map[string]bool{}
	for _, t := range in.Tags {
		t = strings.TrimSpace(t)
		if t == "" || seen[strings.ToLower(t)] {
			continue
		}
		if len(t) > 32 || len(info.Tags) >= 10 {
			httpErr(w, http.StatusBadRequest, "tags: at most 10, each up to 32 characters")
			return
		}
		seen[strings.ToLower(t)] = true
		info.Tags = append(info.Tags, t)
	}
	if err := s.store.SetAgentInfo(r.PathValue("id"), info); err != nil {
		httpErr(w, http.StatusNotFound, err.Error())
		return
	}
	log.Printf("audit: agent details edited user=%q from=%s agent=%s name=%q ip=%q", auth.Username(r), auth.ClientKey(r), r.PathValue("id"), info.Name, info.ManualIP)
	writeJSON(w, map[string]any{"ok": true})
}
