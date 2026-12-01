package gateway

import (
	"net"
	"net/http"
)

// RemoteIP is the address a request comes from (the agent's public address
// when it connects over the internet).
func RemoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// PrivateRemote reports whether the request comes from a private, loopback or
// link-local address, i.e. from inside the office network (or over a VPN).
func PrivateRemote(r *http.Request) bool {
	ip := net.ParseIP(RemoteIP(r))
	return ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast())
}
