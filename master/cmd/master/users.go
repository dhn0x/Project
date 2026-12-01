package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"

	"superpower/master/internal/auth"
)

// Users page (admins): operators and admins, each with a login password and a
// separate approval password for sensitive actions.

func (s *apiServer) listUsers(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.auth.Users())
}

func (s *apiServer) createUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Role     string `json:"role"`
		Password string `json:"password"`
		Approval string `json:"approval_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	in.Username = strings.ToLower(strings.TrimSpace(in.Username))
	if err := s.auth.CreateUser(in.Username, in.Role, in.Password, in.Approval); err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("audit: user created user=%q from=%s client=%q target_user=%q role=%s", auth.Username(r), auth.ClientKey(r), auth.ClientName(r), in.Username, in.Role)
	writeJSON(w, map[string]any{"ok": true})
}

func (s *apiServer) deleteUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == auth.Username(r) {
		httpErr(w, http.StatusBadRequest, "you cannot delete your own account")
		return
	}
	if err := s.auth.DeleteUser(name); err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("audit: user deleted user=%q from=%s client=%q target_user=%q", auth.Username(r), auth.ClientKey(r), auth.ClientName(r), name)
	writeJSON(w, map[string]any{"ok": true})
}

func (s *apiServer) resetUserPassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		httpErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	name := r.PathValue("name")
	if err := s.auth.AdminSetPassword(name, in.Password); err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("audit: user password reset user=%q from=%s client=%q target_user=%q (their logins ended)", auth.Username(r), auth.ClientKey(r), auth.ClientName(r), name)
	writeJSON(w, map[string]any{"ok": true})
}

func (s *apiServer) resetUserApproval(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := s.auth.ResetApproval(name); err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("audit: user approval password cleared user=%q from=%s client=%q target_user=%q", auth.Username(r), auth.ClientKey(r), auth.ClientName(r), name)
	writeJSON(w, map[string]any{"ok": true})
}
