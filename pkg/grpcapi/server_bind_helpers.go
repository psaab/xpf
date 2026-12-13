package grpcapi

import "net"

// grpcHostIsLoopback reports whether a gRPC bind host is a loopback address.
// It mirrors the web-management / cluster bind doctrine (#4903/#4928): an EMPTY
// host is the Go wildcard spelling (`net.SplitHostPort(":50051")` yields host ""
// and listens on ALL interfaces) and is NOT loopback; the literal "localhost"
// is a legitimate loopback bind spelling; an unparseable, non-loopback host
// fails safe as NON-loopback so the bind is clamped rather than left exposed.
func grpcHostIsLoopback(host string) bool {
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}
