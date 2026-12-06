package api

import (
	"crypto/x509"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/psaab/xpf/pkg/denyaudit"
)

// hostguard.go enforces strict HTTP Host header validation on every REST API
// listener leg (#19276) to stop DNS-rebinding attacks.
//
// Without Host validation, a malicious web page at http://evil.example:8080
// whose DNS A/AAAA record rebinds to 127.0.0.1 (or a management interface IP)
// becomes same-origin to the victim's browser:
//
//   - Safe methods (GET /api/v1/config/export, /api/v1/security/sessions,
//     /api/v1/events/stream, /metrics, /health) bypass mutationCrossSiteGuard
//     completely, enabling full same-origin response reads.
//   - State-changing methods (POST /api/v1/config/enter, /set, /commit,
//     /system/action) carry Sec-Fetch-Site: same-origin, Origin matching the
//     unvalidated r.Host (evil.example:8080), and Content-Type: application/json,
//     passing crossSiteRejectReason (#5055) cleanly.
//   - On the default credential-less loopback HTTP leg (dynamicAuthMiddleware
//     nil-snapshot pass-through), mutationAuthzGuard/readAuthz then resolves the
//     local browser/sshd socket's kernel peer UID (e.g. super-user), granting
//     credential-less config read, commit, and reboot.
//
// hostValidationGuard sits at the outermost layer of listenerHandler — ahead of
// dynamicAuthMiddleware, mutationCrossSiteGuard, and mutationAuthzGuard — and
// runs on ALL HTTP methods (both safe reads and mutations) on every HTTP and
// HTTPS leg.
//
// Allowlist policy:
//   - Syntactically invalid, empty, duplicate/conflicting, userinfo-bearing,
//     non-ASCII, or malformed Host headers are always rejected (403 Forbidden).
//   - Unspecified (0.0.0.0, [::]) and multicast IP literals are always rejected.
//   - Loopback listeners (127.0.0.0/8, ::1, zoned ::1%lo, case-insensitive
//     localhost): only exact "localhost" (case-insensitive), literal 127.0.0.1 /
//     [::1], the listener's own exact bound loopback IP (e.g. 127.0.0.2),
//     explicit Config.AllowedHosts entries, and — ONLY on credentialed HTTPS
//     legs (api-auth configured) — exact non-wildcard DNS SANs from the leg's
//     active, valid TLS leaf certificate. Credential-less loopback HTTPS legs
//     never expand Host trust via TLS SANs, stopping self-signed or custom SANs
//     from inheriting peer-UID authority via DNS rebinding.
//   - Non-loopback listeners (interface IP, wildcard 0.0.0.0/[::]/:port, or
//     hostname bind): concrete non-unspecified/non-multicast IP literals
//     (immune to DNS rebinding; covers bind IPs, dual-stack siblings, wildcard
//     interfaces, VRRP/RETH VIPs, DNAT management IPs, and ssh -L loopback),
//     exact "localhost", explicit Config.AllowedHosts entries, the listener's
//     configured hostname bind, the active config's system host-name and
//     qualified host-name.<domain-name>, and (on HTTPS legs) exact or >=3-label
//     single-label wildcard DNS SANs from the leg's active, valid TLS leaf
//     certificate.

var (
	loopbackIPv4 = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	loopbackIPv6 = netip.IPv6Loopback()
)

type listenerHostPolicy struct {
	loopbackOnly bool
	bindIP       netip.Addr
	hasBindIP    bool
	bindHostName string // lowercase non-IP configured bind host (if any)
	authSlot     *authSlot
	legTLS       *managementTLSCertificateSlot
}

func newListenerHostPolicy(bindAddr string, authSlot *authSlot, legTLS *managementTLSCertificateSlot) listenerHostPolicy {
	bindHost := extractBindHost(bindAddr)
	p := listenerHostPolicy{
		loopbackOnly: bindIsLoopbackOnly(bindHost),
		authSlot:     authSlot,
		legTLS:       legTLS,
	}
	if bindHost != "" {
		if ip, err := netip.ParseAddr(bindHost); err == nil {
			ip = ip.Unmap()
			if ip.Zone() != "" {
				ip = ip.WithZone("")
			}
			p.bindIP = ip
			p.hasBindIP = true
		} else if isValidHostnameSyntax(bindHost) {
			p.bindHostName = strings.ToLower(bindHost)
		}
	}
	return p
}

// extractBindHost returns the host portion of a listen address (e.g.
// "127.0.0.1:8080" -> "127.0.0.1", "[::1]:8443" -> "::1", ":8080" -> "").
func extractBindHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	return strings.TrimSuffix(strings.TrimSpace(host), ".")
}

// normalizeAllowedHosts cleans explicit Config.AllowedHosts entries at server
// construction, separating hostnames from concrete IP literals (stripping
// optional IPv6 brackets) and dropping empty, unspecified, multicast, or
// malformed entries.
func normalizeAllowedHosts(hosts []string) (names []string, ips []netip.Addr) {
	if len(hosts) == 0 {
		return nil, nil
	}
	for _, h := range hosts {
		h = strings.TrimSuffix(strings.TrimSpace(h), ".")
		if h == "" {
			continue
		}
		if len(h) >= 2 && h[0] == '[' && h[len(h)-1] == ']' {
			h = h[1 : len(h)-1]
		}
		if ip, err := netip.ParseAddr(h); err == nil {
			ip = ip.Unmap()
			if ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" {
				continue
			}
			ips = append(ips, ip)
			continue
		}
		if isValidHostnameSyntax(h) {
			names = append(names, strings.ToLower(h))
		}
	}
	return names, ips
}

// hostValidationGuard wraps next at the outermost listenerHandler layer and
// rejects any request (safe or mutating) whose Host header is missing,
// malformed, duplicated, or outside this listener's allowlist (#19276).
func (s *Server) hostValidationGuard(bindAddr string, authSlot *authSlot, legTLS *managementTLSCertificateSlot, next http.Handler) http.Handler {
	policy := newListenerHostPolicy(bindAddr, authSlot, legTLS)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, ip, hasIP, reason := parseRequestHost(r)
		if reason == "" && !s.isAllowedHost(policy, host, ip, hasIP) {
			reason = "host-disallowed"
		}
		if reason != "" {
			// Bounded reason key (4 fixed values) — never key denyaudit on
			// attacker-supplied r.Host (#9042).
			if emit, suppressed := denyaudit.Note(denyaudit.SurfaceRESTCrossSite, reason); emit {
				slog.Warn("api: rejected request with disallowed Host header",
					"method", r.Method, "path", r.URL.Path,
					"reason", reason, "remote", r.RemoteAddr,
					"suppressed_since_last", suppressed,
					"denials_total", denyaudit.Total(denyaudit.SurfaceRESTCrossSite))
			} else {
				slog.Debug("api: rejected request with disallowed Host header",
					"method", r.Method, "path", r.URL.Path,
					"reason", reason, "remote", r.RemoteAddr)
			}
			writeError(w, http.StatusForbidden, "host header forbidden")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// parseRequestHost strictly validates and parses the request's Host header per
// RFC 9110 §7.2 (host[:port]). It rejects empty, duplicate/conflicting,
// whitespace/control/userinfo-bearing, invalid-port, malformed-IPv6, and
// non-canonical numeric hosts, returning a bounded rejection reason on failure.
// When hasIP is true, ip carries the parsed address without allocating a string.
func parseRequestHost(r *http.Request) (host string, ip netip.Addr, hasIP bool, rejectReason string) {
	var hdrHost string
	hdrCount := 0
	for k, vals := range r.Header {
		if !strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range vals {
			hdrCount++
			if hdrCount == 1 {
				hdrHost = v
			}
		}
	}
	if hdrCount > 1 || (hdrCount == 1 && !strings.EqualFold(hdrHost, r.Host)) {
		return "", netip.Addr{}, false, "host-duplicate"
	}

	raw := r.Host
	if raw == "" {
		return "", netip.Addr{}, false, "host-empty"
	}

	// Whitelist ASCII host[:port] characters: letters, digits, '.', '-', ':',
	// '[', ']'. Rejects whitespace, control chars, userinfo ('@'), paths ('/'),
	// queries ('?'), fragments ('#'), percent-encoding ('%'), and non-ASCII.
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-' ||
			c == ':' || c == '[' || c == ']') {
			return "", netip.Addr{}, false, "host-malformed"
		}
	}

	// Bracketed IPv6 literal: [ipv6] or [ipv6]:port.
	if raw[0] == '[' {
		closeIdx := strings.IndexByte(raw, ']')
		if closeIdx < 2 {
			return "", netip.Addr{}, false, "host-malformed"
		}
		inner := raw[1:closeIdx]
		rest := raw[closeIdx+1:]
		if rest != "" {
			if rest[0] != ':' || !isValidHostPort(rest[1:]) {
				return "", netip.Addr{}, false, "host-malformed"
			}
		}
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
			return "", netip.Addr{}, false, "host-malformed"
		}
		return "", addr, true, ""
	}

	// Unbracketed form: brackets are invalid here.
	if strings.ContainsAny(raw, "[]") {
		return "", netip.Addr{}, false, "host-malformed"
	}

	hostPart := raw
	if colonIdx := strings.IndexByte(raw, ':'); colonIdx >= 0 {
		hostPart = raw[:colonIdx]
		portPart := raw[colonIdx+1:]
		if hostPart == "" || !isValidHostPort(portPart) {
			return "", netip.Addr{}, false, "host-malformed"
		}
	}

	// Strict IPv4 literal check (netip.ParseAddr rejects octal, hex, decimal
	// integer, and shorthand forms such as 0177.0.0.1 or 127.1).
	if addr, err := netip.ParseAddr(hostPart); err == nil {
		if !addr.Is4() {
			return "", netip.Addr{}, false, "host-malformed"
		}
		return "", addr, true, ""
	}

	if !isValidHostnameSyntax(hostPart) {
		return "", netip.Addr{}, false, "host-malformed"
	}
	return hostPart, netip.Addr{}, false, ""
}

// isValidHostPort reports whether p is a canonical decimal TCP port 1..65535
// (ASCII digits only, no leading zero).
func isValidHostPort(p string) bool {
	if len(p) == 0 || len(p) > 5 || p[0] == '0' {
		return false
	}
	n := 0
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n >= 1 && n <= 65535
}

// isValidHostnameSyntax checks RFC 952 / 1123 DNS hostname syntax without a
// trailing dot in a single zero-allocation pass, and rejects all-numeric final
// labels (catching octal/shorthand/decimal IPv4 encodings like 0177.0.0.1,
// 127.1, and 2130706433).
func isValidHostnameSyntax(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	if h[0] == '.' || h[len(h)-1] == '.' {
		return false
	}
	labelStart := 0
	lastStart := 0
	for i := 0; i <= len(h); i++ {
		if i < len(h) && h[i] != '.' {
			c := h[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '-') {
				return false
			}
			continue
		}
		labelLen := i - labelStart
		if labelLen == 0 || labelLen > 63 {
			return false
		}
		if h[labelStart] == '-' || h[i-1] == '-' {
			return false
		}
		lastStart = labelStart
		labelStart = i + 1
	}
	for i := lastStart; i < len(h); i++ {
		if h[i] < '0' || h[i] > '9' {
			return true
		}
	}
	return false
}

func (s *Server) isAllowedHost(policy listenerHostPolicy, host string, ip netip.Addr, hasIP bool) bool {
	if hasIP {
		if ip.IsUnspecified() || ip.IsMulticast() {
			return false
		}
		if policy.loopbackOnly {
			if ip == loopbackIPv4 || ip == loopbackIPv6 {
				return true
			}
			if policy.hasBindIP && ip == policy.bindIP {
				return true
			}
			return s.ipInExplicitAllowlist(ip)
		}
		// Non-loopback listener: concrete non-unspecified, non-multicast IP
		// literals never trigger DNS resolution and cover bind IPs, dual-stack
		// siblings, wildcard interfaces, VRRP/RETH VIPs, DNAT management IPs,
		// and ssh -L loopback forwards.
		return true
	}

	// DNS hostname checks.
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if s.hostInExplicitAllowlist(host) {
		return true
	}
	if policy.loopbackOnly {
		// On loopback HTTPS, NEVER admit wildcard SANs, and NEVER expand Host
		// trust via TLS SANs when the leg is credential-less (slot.load() == nil):
		// a durable self-signed cert carries os.Hostname() and a custom cert
		// could carry a domain SAN, neither of which may authorize ambient
		// loopback peer-UID authority via DNS rebinding.
		if policy.legTLS != nil && policy.authSlot != nil && policy.authSlot.load() != nil {
			if leaf := s.legTLSLeaf(policy.legTLS); leaf != nil && tlsLeafCoversAllowedHost(leaf, host, false) {
				return true
			}
		}
		return false
	}
	if leaf := s.legTLSLeaf(policy.legTLS); leaf != nil && tlsLeafCoversAllowedHost(leaf, host, true) {
		return true
	}
	if policy.bindHostName != "" && strings.EqualFold(host, policy.bindHostName) {
		return true
	}
	return s.hostMatchesConfiguredName(host)
}

func (s *Server) hostInExplicitAllowlist(host string) bool {
	for _, allowed := range s.allowedHosts {
		if strings.EqualFold(host, allowed) {
			return true
		}
	}
	return false
}

func (s *Server) ipInExplicitAllowlist(ip netip.Addr) bool {
	for _, allowed := range s.allowedHostIPs {
		if ip == allowed {
			return true
		}
	}
	return false
}

// hostMatchesConfiguredName reads the active compiled config lock-free via
// Store.ActiveSnapshot() (atomic.Pointer.Load) so pre-auth Host floods cannot
// contend with config commits or HA sync. Only system host-name and qualified
// <host-name>.<system domain-name> are admitted; outbound domain-search
// suffixes are deliberately excluded.
func (s *Server) hostMatchesConfiguredName(host string) bool {
	if s.store == nil {
		return false
	}
	_, cfg := s.store.ActiveSnapshot()
	if cfg == nil {
		return false
	}
	hn := strings.TrimSuffix(strings.TrimSpace(cfg.System.HostName), ".")
	if hn == "" {
		return false
	}
	if strings.EqualFold(host, hn) {
		return true
	}
	if strings.Contains(hn, ".") {
		return false
	}
	if dn := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(cfg.System.DomainName), "."), "."); dn != "" {
		if strings.EqualFold(host, hn+"."+dn) {
			return true
		}
	}
	return false
}

// legTLSLeaf returns the HTTPS leg's currently valid leaf certificate, or nil
// whenever certificate state is invalid, marked failed, or outside its
// NotBefore/NotAfter validity window — preventing expired or failed-reload
// certificates from continuing to authorize Host SANs on live keep-alive/HTTP2
// connections.
func (s *Server) legTLSLeaf(slot *managementTLSCertificateSlot) *x509.Certificate {
	if slot == nil || s.tlsCertificateInvalid.Load() {
		return nil
	}
	st := slot.state.Load()
	if st == nil || st.invalid || st.leaf == nil {
		return nil
	}
	if managementTLSCertificateValidityError(st.leaf, s.managementTLSNow()) != nil {
		return nil
	}
	return st.leaf
}

// tlsLeafCoversAllowedHost matches host against leaf's DNS SANs without
// delegating blindly to x509.Certificate.VerifyHostname:
//   - Exact DNS SANs match case-insensitively (any embedded '*' is rejected).
//   - Single-label wildcard DNS SANs ("*.suffix") are permitted ONLY when
//     allowWildcard is true AND the SAN has at least 3 dot-separated labels
//     (suffix contains at least one '.', rejecting "*.local", "*.com",
//     "*.localhost", and bare "*").
func tlsLeafCoversAllowedHost(leaf *x509.Certificate, host string, allowWildcard bool) bool {
	for _, rawSAN := range leaf.DNSNames {
		san := strings.TrimSuffix(strings.TrimSpace(rawSAN), ".")
		if san == "" {
			continue
		}
		if strings.HasPrefix(san, "*.") {
			if !allowWildcard {
				continue
			}
			suffix := san[2:]
			if !strings.Contains(suffix, ".") || !isValidHostnameSyntax(suffix) {
				continue
			}
			dot := strings.IndexByte(host, '.')
			if dot > 0 && strings.EqualFold(host[dot+1:], suffix) {
				return true
			}
			continue
		}
		if strings.Contains(san, "*") {
			continue
		}
		if strings.EqualFold(san, host) {
			return true
		}
	}
	return false
}
