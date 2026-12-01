package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestRemovedIDs(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "agents.json"))
	old := s.CreateAgent("CUSTOMER-T", "SITE-T", "h1", "linux", "1.0", "")
	oldIssued := time.Now().Add(-time.Minute)
	if err := s.DeleteAgent(old.AgentID); err != nil {
		t.Fatal(err)
	}
	if s.Allowed(old.AgentID, oldIssued) {
		t.Fatal("removed agent allowed")
	}

	// A fresh master (seq starts again) must not hand out the removed ID.
	s2 := New(filepath.Join(filepath.Dir(s.path), "agents.json"))
	if a := s2.CreateAgent("CUSTOMER-T", "SITE-T", "h2", "linux", "1.0", ""); a.AgentID == old.AgentID {
		t.Fatalf("removed ID %s handed out again", a.AgentID)
	}

	// An agent that was given a removed ID by an older master gets in; the removed
	// machine's older certificate does not.
	time.Sleep(10 * time.Millisecond)
	s2.mu.Lock()
	s2.agents[old.AgentID] = &Agent{AgentID: old.AgentID, EnrolledAt: time.Now().Add(10 * time.Minute)}
	s2.mu.Unlock()
	if !s2.Allowed(old.AgentID, time.Now().Add(10*time.Minute)) {
		t.Error("re-enrolled agent refused")
	}
	if s2.Allowed(old.AgentID, oldIssued) {
		t.Error("removed machine's old certificate allowed")
	}
}
