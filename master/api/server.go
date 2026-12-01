// Package api is the REST/WS API for the GUI. Every route is RBAC-checked
// server-side and audited. Routes follow docs/25-api-spec.md. This scaffold wires
// the router and a couple of representative handlers.
package api

import (
	"encoding/json"
	"net/http"
)

// Server holds dependencies (DB, orchestrator, policy, audit, authN). Omitted here.
type Server struct{}

// Routes returns the HTTP handler for the API. In production use a real router
// (chi/gin) with auth + RBAC + audit middleware wrapping every handler.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/dashboard/summary", s.withAuth("dashboard.view", s.dashboardSummary))
	mux.HandleFunc("POST /api/v1/agents/enroll", s.withAuth("agent.enroll", s.enrollToken))
	mux.HandleFunc("POST /api/v1/jobs", s.withAuth("job.run.readonly", s.createJob))
	mux.HandleFunc("POST /api/v1/approvals/{id}/approve", s.withAuth("approval.approve", s.approve))
	// ... remaining routes per docs/25 ...

	return mux
}

// withAuth validates the session, checks the permission against the request's
// scope, and records an audit event. Scaffold returns the handler unwrapped.
func (s *Server) withAuth(perm string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// TODO: verify session JWT; resolve user; enforce allow(user, perm, scope);
		//       on deny → 403 + audit; else call h and audit the action.
		h(w, r)
	}
}

func (s *Server) dashboardSummary(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]interface{}{
		"customers": 0, "sites": 0, "agents": 0, "agentsOnline": 0, "agentsOffline": 0,
		"jobsActive": 0, "jobsFailed": 0, "approvalsPending": 0, "recentIncidents": []any{},
	})
}

func (s *Server) enrollToken(w http.ResponseWriter, r *http.Request) {
	// TODO: generate one-time token (argon2id-hashed), scope to customer/site,
	//       set expiry, persist, return once. See docs/08.
	writeJSON(w, map[string]string{"token": "<one-time-token>", "expires_at": "..."})
}

func (s *Server) createJob(w http.ResponseWriter, r *http.Request) {
	// TODO: decode intent → orchestrator.Submit → return job (maybe pending_approval).
	w.WriteHeader(http.StatusAccepted)
	writeJSON(w, map[string]string{"status": "accepted"})
}

func (s *Server) approve(w http.ResponseWriter, r *http.Request) {
	// TODO: record decision (separation of duties + dual-control), dispatch job if satisfied.
	writeJSON(w, map[string]string{"status": "approved"})
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
