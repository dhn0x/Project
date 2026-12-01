// Package store is a minimal, thread-safe in-memory store for the MVP master:
// agents, one-time enrollment codes, and one-time uninstall codes. In production
// this is backed by PostgreSQL (see docs/26-database-schema.md); the interface
// shape is the same so swapping the backend is mechanical.
//
// Codes are stored only as Argon2id-style hashes (here SHA-256 for the MVP; use
// argon2id in production) and are single-use + expiring. See docs/08, docs/34.
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Agent struct {
	AgentID    string
	CustomerID string
	SiteID     string
	Hostname   string
	OS         string
	Version    string
	Status     string // enrolled|online|offline|revoked|decommissioned
	EnrolledAt time.Time
	CertFP     string
	// Organization and group the agent was installed into (group-wise deploy).
	OrgID   string `json:",omitempty"`
	GroupID string `json:",omitempty"`
	// Features the agent reported (install-time edition): shell, desktop.
	// Empty for agents older than 1.1.0, which only run one-shot commands.
	Features []string
	// IP is the address the agent last connected from (its public address when
	// it comes over the internet); LocalIPs are the host's own (agents 1.6.1+).
	IP       string   `json:",omitempty"`
	LocalIPs []string `json:",omitempty"`
	// Paused (Pause in the console): the agent stays connected but the master
	// starts no commands, shells or desktop sessions on it until it is resumed.
	Paused   bool      `json:",omitempty"`
	PausedBy string    `json:",omitempty"`
	PausedAt time.Time `json:",omitempty"`
	// Details an operator keeps for the host (Edit on the Agents page). They live
	// only on the master: the agent never sees them. Name is shown instead of
	// the hostname the agent reports.
	AgentInfo
}

// AgentInfo is the operator-edited part of an Agent.
type AgentInfo struct {
	Name     string   `json:",omitempty"`
	ManualIP string   `json:",omitempty"` // e.g. the address the host has behind NAT, or a management IP
	Location string   `json:",omitempty"`
	Owner    string   `json:",omitempty"` // person / team responsible, contact
	Notes    string   `json:",omitempty"`
	Tags     []string `json:",omitempty"`
}

type refusal struct {
	at time.Time
	ip string
}

// RemovedAgent is a removed agent ID, with its last refused connection attempt
// (in memory only) — a sign the agent is still installed somewhere.
type RemovedAgent struct {
	AgentID   string    `json:"agent_id"`
	RemovedAt time.Time `json:"removed_at"`
	LastTry   time.Time `json:"last_try,omitempty"`
	LastIP    string    `json:"last_ip,omitempty"`
}

type codeRecord struct {
	hash       string
	customerID string
	siteID     string
	agentID    string // set for uninstall codes (scoped to one agent)
	expiresAt  time.Time
	used       bool
}

// Org is a customer/tenant. It owns a PERMANENT, reusable install token that
// per-org installers embed, so many hosts can enroll with one token and the
// token never expires (until the org is deleted). This mirrors how EDR vendors
// hand out a per-customer installation token. See docs/34.
type Org struct {
	OrgID      string    `json:"org_id"`
	Name       string    `json:"name"`
	CustomerID string    `json:"customer_id"`
	SiteID     string    `json:"site_id"`
	Token      string    `json:"token"` // permanent, reusable (retrievable in the console)
	CreatedAt  time.Time `json:"created_at"`
	Groups     []*Group  `json:"groups"`
}

// Group is a folder of agents inside an organization. Every org has the
// DefaultGroup; installers name a group so new agents land in it directly.
type Group struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

// DefaultGroup is the ID of the group every organization starts with.
const DefaultGroup = "GRP-DEFAULT"

// group returns the org's group with id, or nil.
func (o *Org) group(id string) *Group {
	for _, g := range o.Groups {
		if g.ID == id {
			return g
		}
	}
	return nil
}

// ensureDefault adds the Default group when missing (orgs created before groups).
func (o *Org) ensureDefault() {
	if o.group(DefaultGroup) == nil {
		o.Groups = append([]*Group{{ID: DefaultGroup, Name: "Default", CreatedAt: o.CreatedAt}}, o.Groups...)
	}
}

type Store struct {
	mu            sync.Mutex
	agents        map[string]*Agent
	orgs          map[string]*Org        // org_id -> org
	tokenIndex    map[string]*Org        // token -> org (rebuilt on load)
	enrollCodes   map[string]*codeRecord // key = code id (not the code)
	uninstallCode map[string]*codeRecord
	removed       map[string]time.Time // agents removed in the console: refused if they reconnect
	refused       map[string]refusal   // last refused attempt per removed agent (not saved)
	seq           int
	path          string // JSON file the registry persists to (survives restarts)
}

// persistState is what we write to disk.
type persistState struct {
	Agents  map[string]*Agent    `json:"agents"`
	Orgs    map[string]*Org      `json:"orgs"`
	Removed map[string]time.Time `json:"removed,omitempty"`
}

// New returns a store. If path is non-empty, agent records are loaded from it on
// start and saved on every change, so agents survive a master restart. (Codes
// stay in memory — they are short-lived by design.)
func New(path string) *Store {
	s := &Store{
		agents:        map[string]*Agent{},
		orgs:          map[string]*Org{},
		tokenIndex:    map[string]*Org{},
		enrollCodes:   map[string]*codeRecord{},
		uninstallCode: map[string]*codeRecord{},
		removed:       map[string]time.Time{},
		refused:       map[string]refusal{},
		path:          path,
	}
	s.load()
	return s
}

// load reads the registry (agents + orgs) from disk (best-effort).
func (s *Store) load() {
	if s.path == "" {
		return
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var st persistState
	if json.Unmarshal(b, &st) == nil {
		if st.Agents != nil {
			s.agents = st.Agents
		}
		if st.Removed != nil {
			s.removed = st.Removed
		}
		if st.Orgs != nil {
			s.orgs = st.Orgs
			for _, o := range s.orgs {
				o.ensureDefault()
				s.tokenIndex[o.Token] = o
			}
		}
		// Agents enrolled before groups existed: attach them to their org's Default group.
		for _, a := range s.agents {
			if a.OrgID == "" {
				if o := s.orgByCustomerLocked(a.CustomerID); o != nil {
					a.OrgID, a.GroupID = o.OrgID, DefaultGroup
				}
			}
		}
	}
}

// saveLocked persists the registry; caller must hold s.mu.
func (s *Store) saveLocked() {
	if s.path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(s.path), 0o700)
	if b, err := json.MarshalIndent(persistState{Agents: s.agents, Orgs: s.orgs, Removed: s.removed}, "", "  "); err == nil {
		_ = os.WriteFile(s.path, b, 0o600)
	}
}

// slug makes an UPPER-kebab identifier fragment from an org name.
func slug(name string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToUpper(strings.TrimSpace(name)) {
		switch {
		case (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevDash = false
		default:
			if !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

// genToken returns a long, opaque, reusable org install token.
func genToken() string {
	raw := make([]byte, 24)
	_, _ = rand.Read(raw)
	return "THO-" + strings.ToLower(hex.EncodeToString(raw))
}

// CreateOrg creates a tenant with a default site and a permanent install token.
func (s *Store) CreateOrg(name string) *Org {
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := slug(name)
	if sl == "" {
		sl = fmt.Sprintf("ORG%d", len(s.orgs)+1)
	}
	o := &Org{
		OrgID:      "ORG-" + sl,
		Name:       name,
		CustomerID: "CUSTOMER-" + sl,
		SiteID:     "SITE-" + sl + "-MAIN",
		Token:      genToken(),
		CreatedAt:  time.Now(),
	}
	o.ensureDefault()
	s.orgs[o.OrgID] = o
	s.tokenIndex[o.Token] = o
	s.saveLocked()
	return o
}

// DeleteOrg removes an organization and its install token (installers that
// carry it stop working). Its agents must be removed first.
func (s *Store) DeleteOrg(orgID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.orgs[orgID]
	if !ok {
		return fmt.Errorf("no such organization")
	}
	n := 0
	for _, a := range s.agents {
		if a.OrgID == orgID {
			n++
		}
	}
	if n > 0 {
		return fmt.Errorf("%s still has %d agent(s): remove them first", o.Name, n)
	}
	delete(s.orgs, orgID)
	delete(s.tokenIndex, o.Token)
	s.saveLocked()
	return nil
}

// ListOrgs returns all organizations.
func (s *Store) ListOrgs() []*Org {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Org, 0, len(s.orgs))
	for _, o := range s.orgs {
		out = append(out, o.copy())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// copy returns a snapshot that callers may read without the store lock.
func (o *Org) copy() *Org {
	c := *o
	c.Groups = make([]*Group, len(o.Groups))
	for i, g := range o.Groups {
		gc := *g
		c.Groups[i] = &gc
	}
	return &c
}

func (s *Store) orgByCustomerLocked(customerID string) *Org {
	for _, o := range s.orgs {
		if o.CustomerID == customerID {
			return o
		}
	}
	return nil
}

// GetOrg returns an organization by ID.
func (s *Store) GetOrg(orgID string) (*Org, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.orgs[orgID]
	if !ok {
		return nil, false
	}
	return o.copy(), true
}

// CreateGroup adds a group to an organization.
func (s *Store) CreateGroup(orgID, name string) (*Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.orgs[orgID]
	if !ok {
		return nil, fmt.Errorf("no such organization")
	}
	name = strings.TrimSpace(name)
	sl := slug(name)
	if sl == "" {
		return nil, fmt.Errorf("group name is required")
	}
	id := "GRP-" + sl
	for i := 2; o.group(id) != nil; i++ {
		id = fmt.Sprintf("GRP-%s-%d", sl, i)
	}
	g := &Group{ID: id, Name: name, CreatedAt: time.Now()}
	o.Groups = append(o.Groups, g)
	s.saveLocked()
	return g, nil
}

// DeleteGroup removes a group; its agents move to the Default group.
func (s *Store) DeleteGroup(orgID, groupID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.orgs[orgID]
	if !ok {
		return fmt.Errorf("no such organization")
	}
	if groupID == DefaultGroup {
		return fmt.Errorf("the Default group cannot be deleted")
	}
	kept := o.Groups[:0]
	found := false
	for _, g := range o.Groups {
		if g.ID == groupID {
			found = true
			continue
		}
		kept = append(kept, g)
	}
	if !found {
		return fmt.Errorf("no such group")
	}
	o.Groups = kept
	for _, a := range s.agents {
		if a.OrgID == orgID && a.GroupID == groupID {
			a.GroupID = DefaultGroup
		}
	}
	s.saveLocked()
	return nil
}

// RenameGroup changes a group's display name (its ID, used by installers, stays).
func (s *Store) RenameGroup(orgID, groupID, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.orgs[orgID]
	if !ok {
		return fmt.Errorf("no such organization")
	}
	g := o.group(groupID)
	if g == nil {
		return fmt.Errorf("no such group")
	}
	if name = strings.TrimSpace(name); name == "" || len(name) > 80 {
		return fmt.Errorf("group name must be 1-80 characters")
	}
	g.Name = name
	s.saveLocked()
	return nil
}

// RenameOrg changes an organization's display name (its IDs and token stay).
func (s *Store) RenameOrg(orgID, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.orgs[orgID]
	if !ok {
		return fmt.Errorf("no such organization")
	}
	if name = strings.TrimSpace(name); name == "" || len(name) > 80 {
		return fmt.Errorf("organization name must be 1-80 characters")
	}
	o.Name = name
	s.saveLocked()
	return nil
}

// SetAgentInfo replaces the operator-edited details of an agent.
func (s *Store) SetAgentInfo(agentID string, in AgentInfo) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.agents[agentID]
	if !ok {
		return fmt.Errorf("unknown agent")
	}
	a.AgentInfo = in
	s.saveLocked()
	return nil
}

// ResolveGroup returns groupID when it belongs to the org, else the Default group.
func (s *Store) ResolveGroup(orgID, groupID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o, ok := s.orgs[orgID]; ok && groupID != "" && o.group(groupID) != nil {
		return groupID
	}
	return DefaultGroup
}

// AssignAgent places an agent in an org's group (the group must belong to the org).
func (s *Store) AssignAgent(agentID, orgID, groupID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.agents[agentID]
	if !ok {
		return fmt.Errorf("unknown agent")
	}
	o, ok := s.orgs[orgID]
	if !ok || o.group(groupID) == nil {
		return fmt.Errorf("no such group in that organization")
	}
	a.OrgID, a.GroupID = orgID, groupID
	s.saveLocked()
	return nil
}

// MoveAgent moves an agent to another group of its own organization.
func (s *Store) MoveAgent(agentID, groupID string) error {
	s.mu.Lock()
	a, ok := s.agents[agentID]
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("unknown agent")
	}
	return s.AssignAgent(agentID, a.OrgID, groupID)
}

// OrgByToken returns the org for a permanent install token, if any.
func (s *Store) OrgByToken(token string) (*Org, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.tokenIndex[token]
	return o, ok
}

// UpsertAgent creates or updates an agent from a live connection (reconnect
// recovery), so the registry always reflects agents that present a valid cert.
func (s *Store) UpsertAgent(agentID, customerID, siteID, hostname, os, version string, features []string, ip string, localIPs []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, gone := s.removed[agentID]; gone {
		if a, ok := s.agents[agentID]; !ok || !a.EnrolledAt.After(t) {
			return
		}
	}
	a, ok := s.agents[agentID]
	if !ok {
		a = &Agent{AgentID: agentID, EnrolledAt: time.Now()}
		s.agents[agentID] = a
	}
	if customerID != "" {
		a.CustomerID = customerID
	}
	if siteID != "" {
		a.SiteID = siteID
	}
	if hostname != "" {
		a.Hostname = hostname
	}
	if os != "" {
		a.OS = os
	}
	if version != "" {
		a.Version = version
	}
	a.Features = features
	if ip != "" {
		a.IP = ip
	}
	if localIPs != nil {
		a.LocalIPs = localIPs
	}
	if a.Status != "decommissioned" && a.Status != "revoked" {
		a.Status = "online"
	}
	s.saveLocked()
}

func hashCode(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// genCode returns a human-friendly one-time code like "8F3K-Q2TP-77AZ".
func genCode() string {
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	raw := strings.ToUpper(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
	raw = strings.NewReplacer("O", "8", "I", "9", "L", "7").Replace(raw) // avoid ambiguous chars
	return fmt.Sprintf("%s-%s-%s", raw[0:4], raw[4:8], raw[8:12])
}

// --- Enrollment codes ---

// NewEnrollCode mints a one-time enrollment code scoped to a customer+site.
func (s *Store) NewEnrollCode(customerID, siteID string, ttl time.Duration) (code string, expiresAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	code = genCode()
	expiresAt = time.Now().Add(ttl)
	s.enrollCodes[hashCode(code)] = &codeRecord{
		hash: hashCode(code), customerID: customerID, siteID: siteID, expiresAt: expiresAt,
	}
	return code, expiresAt
}

// RedeemEnrollCode validates a code and returns its scope. One-time install
// codes are consumed; permanent org install tokens are reusable and never expire.
func (s *Store) RedeemEnrollCode(code string) (customerID, siteID, orgID string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Permanent, reusable org install token?
	if o, ok := s.tokenIndex[code]; ok {
		return o.CustomerID, o.SiteID, o.OrgID, nil
	}
	rec, ok := s.enrollCodes[hashCode(code)]
	if !ok {
		return "", "", "", fmt.Errorf("invalid enrollment code")
	}
	if rec.used {
		return "", "", "", fmt.Errorf("enrollment code already used")
	}
	if time.Now().After(rec.expiresAt) {
		return "", "", "", fmt.Errorf("enrollment code expired")
	}
	rec.used = true
	rec.hash = "" // zeroize
	if o := s.orgByCustomerLocked(rec.customerID); o != nil {
		orgID = o.OrgID
	}
	return rec.customerID, rec.siteID, orgID, nil
}

// --- Uninstall codes ---

// NewUninstallCode mints a one-time uninstall code scoped to a single agent.
func (s *Store) NewUninstallCode(agentID string, ttl time.Duration) (code string, expiresAt time.Time, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.agents[agentID]; !ok {
		return "", time.Time{}, fmt.Errorf("unknown agent %q", agentID)
	}
	code = genCode()
	expiresAt = time.Now().Add(ttl)
	s.uninstallCode[hashCode(code)] = &codeRecord{hash: hashCode(code), agentID: agentID, expiresAt: expiresAt}
	return code, expiresAt, nil
}

// RedeemUninstallCode validates + consumes a code; it must match the agent asking.
func (s *Store) RedeemUninstallCode(agentID, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.uninstallCode[hashCode(code)]
	if !ok {
		return fmt.Errorf("invalid uninstall code")
	}
	if rec.used {
		return fmt.Errorf("uninstall code already used")
	}
	if time.Now().After(rec.expiresAt) {
		return fmt.Errorf("uninstall code expired")
	}
	if rec.agentID != agentID {
		return fmt.Errorf("uninstall code is not valid for this agent")
	}
	rec.used = true
	rec.hash = ""
	if a, ok := s.agents[agentID]; ok {
		a.Status = "decommissioned"
		s.saveLocked()
	}
	return nil
}

// --- Agents ---

func (s *Store) CreateAgent(customerID, siteID, hostname, os, version, certFP string) *Agent {
	s.mu.Lock()
	defer s.mu.Unlock()
	cust := strings.TrimPrefix(customerID, "CUSTOMER-")
	var id string
	for {
		s.seq++
		id = fmt.Sprintf("AGT-%s-%03d", cust, s.seq)
		_, exists := s.agents[id]
		_, gone := s.removed[id] // never hand out a removed agent's ID again
		if !exists && !gone {
			break
		}
	}
	a := &Agent{AgentID: id, CustomerID: customerID, SiteID: siteID, Hostname: hostname,
		OS: os, Version: version, Status: "enrolled", EnrolledAt: time.Now(), CertFP: certFP}
	s.agents[id] = a
	s.saveLocked()
	return a
}

// SetStatus updates an agent's status (e.g. online/offline on connect/disconnect).
// It never downgrades a decommissioned/revoked agent back to online/offline.
func (s *Store) SetStatus(agentID, status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.agents[agentID]; ok {
		if a.Status == "decommissioned" || a.Status == "revoked" {
			return
		}
		a.Status = status
		s.saveLocked()
	}
}

func (s *Store) GetAgent(agentID string) (*Agent, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.agents[agentID]
	return a, ok
}

// DeleteAgent removes an agent from the registry. Its certificate is refused
// from now on, so a still-installed copy cannot come back; reinstalling the
// host enrolls it again under a new ID.
func (s *Store) DeleteAgent(agentID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.agents[agentID]; !ok {
		return fmt.Errorf("unknown agent")
	}
	delete(s.agents, agentID)
	s.removed[agentID] = time.Now()
	s.saveLocked()
	return nil
}

// Allowed reports whether a connection with a certificate issued at `issued` may
// use agentID. A removed ID stays refused, except for a machine enrolled under that
// ID after the removal (masters before 2026-10-26 could hand removed IDs out again):
// it is let in, and certificates issued before its enrollment — the removed
// machine's — are not.
func (s *Store) Allowed(agentID string, issued time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, gone := s.removed[agentID]
	if !gone {
		return true
	}
	a, ok := s.agents[agentID]
	return ok && a.EnrolledAt.After(t) && issued.After(a.EnrolledAt.Add(-5*time.Minute))
}

// SetPaused pauses or resumes an agent (see Agent.Paused).
func (s *Store) SetPaused(agentID string, paused bool, user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.agents[agentID]
	if !ok {
		return fmt.Errorf("unknown agent")
	}
	a.Paused, a.PausedBy, a.PausedAt = paused, "", time.Time{}
	if paused {
		a.PausedBy, a.PausedAt = user, time.Now()
	}
	s.saveLocked()
	return nil
}

// Paused reports whether the agent is paused.
func (s *Store) Paused(agentID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.agents[agentID]
	return ok && a.Paused
}

// NoteRefused records a connection attempt by a removed agent.
func (s *Store) NoteRefused(agentID, ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refused[agentID] = refusal{at: time.Now(), ip: ip}
}

// ListRemoved returns the removed agents, those still trying to connect first.
func (s *Store) ListRemoved() []RemovedAgent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RemovedAgent, 0, len(s.removed))
	for id, t := range s.removed {
		if a, ok := s.agents[id]; ok && a.EnrolledAt.After(t) {
			continue // the ID was given to a new machine (see Allowed)
		}
		r := RemovedAgent{AgentID: id, RemovedAt: t}
		if x, ok := s.refused[id]; ok {
			r.LastTry, r.LastIP = x.at, x.ip
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastTry.Equal(out[j].LastTry) {
			return out[i].LastTry.After(out[j].LastTry)
		}
		return out[i].AgentID < out[j].AgentID
	})
	return out
}

// RestoreAgent undoes a Remove: the agent may connect again and reappears in
// the console when it does.
func (s *Store) RestoreAgent(agentID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.removed[agentID]; !ok {
		return fmt.Errorf("%s is not a removed agent", agentID)
	}
	delete(s.removed, agentID)
	delete(s.refused, agentID)
	s.saveLocked()
	return nil
}

// Removed reports whether the agent was removed in the console.
func (s *Store) Removed(agentID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.removed[agentID]
	return ok
}

func (s *Store) ListAgents() []*Agent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Agent, 0, len(s.agents))
	for _, a := range s.agents {
		out = append(out, a)
	}
	return out
}
