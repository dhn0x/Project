//go:build windows

package main

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestParseSetupKey(t *testing.T) {
	good := "TSP1." + base64.RawURLEncoding.EncodeToString([]byte(`{"s":"https://m:9443","c":"THO-1","p":"sha256//abc="}`))
	k, err := parseSetupKey("  " + good + "\n")
	if err != nil || k.Server != "https://m:9443" || k.Code != "THO-1" || k.Pin != "sha256//abc=" {
		t.Fatalf("got %+v, %v", k, err)
	}
	for _, bad := range []string{
		"", "hello", "TSP1.!!!",
		"TSP1." + base64.RawURLEncoding.EncodeToString([]byte(`{"s":"https://m","c":"x"}`)), // no pin
	} {
		if _, err := parseSetupKey(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestModeFeatures(t *testing.T) {
	if f, err := modeFeatures("desktop"); err != nil || len(f) != 1 || f[0] != "desktop" {
		t.Fatalf("desktop: %v %v", f, err)
	}
	if f, err := modeFeatures("cli"); err != nil || len(f) != 0 {
		t.Fatalf("cli: %v %v", f, err)
	}
	if _, err := modeFeatures("everything"); err == nil {
		t.Fatal("bad mode accepted")
	}
}

func TestSetupOverlay(t *testing.T) {
	dir := t.TempDir()
	cfg := []byte(`{"s":"https://m","c":"THO-1","p":"sha256//x=","g":"GRP-WEB","m":"desktop","org":"Acme","group":"Web"}`)
	body := append([]byte("MZ...program..."), cfg...)
	body = binary.BigEndian.AppendUint32(body, uint32(len(cfg)))
	body = append(body, "TSPCFG1!"...)
	p := filepath.Join(dir, "a.exe")
	if err := os.WriteFile(p, body, 0o600); err != nil {
		t.Fatal(err)
	}
	k, ok := readSetupOverlay(p)
	if !ok || k.Group != "GRP-WEB" || k.Mode != "desktop" || k.OrgName != "Acme" || k.Code != "THO-1" {
		t.Fatalf("got %+v %v", k, ok)
	}
	plain := filepath.Join(dir, "b.exe")
	_ = os.WriteFile(plain, []byte("MZ...program without settings..."), 0o600)
	if _, ok := readSetupOverlay(plain); ok {
		t.Fatal("plain exe read as pre-configured")
	}
}
