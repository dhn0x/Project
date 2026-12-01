package main

import (
	"net/http"
	"strings"

	"superpower/master/gateway"
	"superpower/master/shared"
)

// When --public-url differs from the LAN address the master has two addresses:
// office (private) clients prefer the LAN one, internet clients the public one,
// and both are handed out so agents and installers can fall back to the other.
// Without a public URL there is only one.

// endpointsFor lists the master's addresses, the preferred one first.
func (s *apiServer) endpointsFor(private bool) []shared.Endpoint {
	pub := shared.Endpoint{Master: s.publicURL, Gateway: s.gatewayURL}
	if s.lanURL == "" {
		return []shared.Endpoint{pub}
	}
	lan := shared.Endpoint{Master: s.lanURL, Gateway: s.lanGatewayURL}
	if private {
		return []shared.Endpoint{lan, pub}
	}
	return []shared.Endpoint{pub, lan}
}

// endpointsForReq orders the addresses by where the request comes from.
func (s *apiServer) endpointsForReq(r *http.Request) []shared.Endpoint {
	return s.endpointsFor(gateway.PrivateRemote(r))
}

// masterFor is the https base a client should prefer.
func (s *apiServer) masterFor(r *http.Request) string { return s.endpointsForReq(r)[0].Master }

// gatewayFor is the wss gateway a client should prefer.
func (s *apiServer) gatewayFor(r *http.Request) string { return s.endpointsForReq(r)[0].Gateway }

// masterList joins the https bases of eps with sep, in order.
func masterList(eps []shared.Endpoint, sep string) string {
	out := make([]string, len(eps))
	for i, e := range eps {
		out[i] = e.Master
	}
	return strings.Join(out, sep)
}
