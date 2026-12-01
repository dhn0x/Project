package gateway

import (
	"net/http"
	"testing"
)

func TestPrivateRemote(t *testing.T) {
	cases := map[string]bool{
		"192.168.1.1:48400": true,
		"10.0.0.5:1":         true,
		"172.16.4.2:1":       true,
		"127.0.0.1:1":        true,
		"[::1]:1":            true,
		"[fe80::1]:1":        true,
		"198.51.100.20:47802": false,
		"203.0.113.10:443":  false,
		"[2001:db8::1]:1":    false,
		"garbage":            false,
	}
	for addr, want := range cases {
		if got := PrivateRemote(&http.Request{RemoteAddr: addr}); got != want {
			t.Errorf("PrivateRemote(%q) = %v, want %v", addr, got, want)
		}
	}
}
