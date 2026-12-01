//go:build windows

package protect

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestSDDLsParse(t *testing.T) {
	for _, s := range []string{sddlProtected, sddlReleased, sddlRegProtected, sddlRegReleased, sddlDirProtected, sddlDirReleased} {
		if _, err := windows.SecurityDescriptorFromString(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// The watchdog's comparison must notice a changed DACL and accept a restored one.
func TestDirLockDetectsChange(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "guarded")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := setNamed(dir, windows.SE_FILE_OBJECT, sddlDirProtected); err != nil {
		t.Fatal(err)
	}
	if !sameDACL(dir, windows.SE_FILE_OBJECT, sddlDirProtected) {
		t.Fatal("protected DACL not recognised")
	}
	if err := setNamed(dir, windows.SE_FILE_OBJECT, sddlDirReleased); err != nil { // "someone changed it"
		t.Fatal(err)
	}
	if sameDACL(dir, windows.SE_FILE_OBJECT, sddlDirProtected) {
		t.Fatal("changed DACL not noticed")
	}
}

func TestTamperQueueWhileOffline(t *testing.T) {
	SetTamperSink(nil)
	Tampered("test change")
	var got []string
	SetTamperSink(func(w string) error { got = append(got, w); return nil })
	defer SetTamperSink(nil)
	if len(got) != 1 {
		t.Fatalf("queued reports not delivered: %v", got)
	}
}

// The watchdog compares against what Windows reported right after locking.
func TestBaselineDetectsChange(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "g2")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := setNamed(dir, windows.SE_FILE_OBJECT, sddlDirProtected); err != nil {
		t.Fatal(err)
	}
	remember("test", namedDACL(dir, windows.SE_FILE_OBJECT))
	if changed("test", namedDACL(dir, windows.SE_FILE_OBJECT)) {
		t.Fatal("false alarm right after locking")
	}
	if err := setNamed(dir, windows.SE_FILE_OBJECT, sddlDirReleased); err != nil {
		t.Fatal(err)
	}
	if !changed("test", namedDACL(dir, windows.SE_FILE_OBJECT)) {
		t.Fatal("change not noticed")
	}
}
