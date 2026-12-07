package daemon

import (
	"net"
	"strings"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/sysservices"
)

// recordHTTPSDesiredLocked captures the operator's configured HTTPS intent
// BEFORE any bind or certificate preparation attempt (#19434), mirroring
// lastHTTPAttempt (#6401). Caller holds m.mu.
//
// Distinct from m.cur (which records only live/converged legs so #5561/#6721
// retry debt and auth sanctioning remain exact): when HTTPS is configured but
// its initial certificate preparation or bind fails — fully or on one family
// of a dual-stack set, at boot or on a day-2 enable — this intent keeps
// effectiveHTTPSListener / effectiveHTTPSListeners reporting StateFailed
// (never StateDisabled) and keeps the #6803 re-assert owner re-driving
// recovery. Duplicate addresses are deduplicated in first-seen order so direct
// callers can never produce duplicate Prometheus (surface, address) label sets.
func (m *managementReconciler) recordHTTPSDesiredLocked(next api.Config, nextE mgmtEndpoint) {
	if !next.TLS {
		m.httpsDesired = false
		m.httpsDesiredAddrs = nil
		m.httpsDesiredDegraded = false
		return
	}
	addrs := nextE.httpsBindAddrs()
	dedup := make([]string, 0, len(addrs))
	seen := make(map[string]struct{}, len(addrs))
	for _, a := range addrs {
		if a == "" {
			continue
		}
		if _, ok := seen[a]; ok {
			continue
		}
		seen[a] = struct{}{}
		dedup = append(dedup, a)
	}
	if len(dedup) == 0 {
		m.httpsDesired = false
		m.httpsDesiredAddrs = nil
		m.httpsDesiredDegraded = false
		return
	}
	m.httpsDesired = true
	m.httpsDesiredAddrs = dedup
	m.httpsDesiredDegraded = next.HTTPSBindDegraded
}

// effectiveHTTPSListener returns the effective STATE of the HTTPS REST listener
// (#8597 K86, #19434), asking the server what is actually serving against the
// reconciler's configured HTTPS intent rather than gating solely on the
// converged m.cur.tls fingerprint.
//
// Disabled when TLS is neither configured nor serving; Failed when TLS is
// configured and any desired leg is not serving (boot cert-prep or bind
// failure, partial dual-stack failure, day-2 enable failure, or an unexpected
// serve exit); Stale when serving only on a loopback fallback, a retained
// superseded address, or a dead/replaced SO_BINDTODEVICE VRF ifindex; else
// Listening on the actual bound address.
func (m *managementReconciler) effectiveHTTPSListener() sysservices.Listener {
	single, _ := m.effectiveHTTPSRows()
	return single
}

// effectiveHTTPSListeners returns one row per configured HTTPS bind address
// (#14583, #19434), for the sysservices plural snapshot and Prometheus surface
// emission. A configured address with no serving leg is Failed with that
// address; a serving leg is Listening with its actual bound address (or Stale
// when degraded, retained at a superseded address, or bound to a dead/replaced
// SO_BINDTODEVICE VRF ifindex, #19561).
func (m *managementReconciler) effectiveHTTPSListeners() []sysservices.Listener {
	_, plural := m.effectiveHTTPSRows()
	return plural
}

// effectiveHTTPSRows builds both the singular HTTPS summary and the per-address
// plural rows from one atomic snapshot (#19434) so show system services,
// Prometheus xpf_management_listener_state, and mgmtListenerDown cannot
// disagree or observe a torn read across a concurrent disable.
//
// Lock order: m.mu -> srv.lifeMu (matching startLocked/reconcileTo); netlink
// VRF ifindex probing (srv.StaleVRFLegs) runs after m.mu is released.
//
// Reverse-skew safety: if api.Server.recoverHTTPSLegsIfNeeded brings HTTPS legs
// up out-of-band after an initial certificate failure while m.cur.tls is still
// false, live ServingHTTPSBindings are surfaced directly as Listening (or Stale
// if degraded / VRF-stale) rather than stuck as Disabled.
func (m *managementReconciler) effectiveHTTPSRows() (sysservices.Listener, []sysservices.Listener) {
	if m == nil {
		return sysservices.Listener{State: sysservices.StateDisabled}, nil
	}
	m.mu.Lock()
	srv := m.srv
	curSet := m.curSet
	curTLS := m.cur.tls
	curAddrs := append([]string(nil), m.cur.httpsBindAddrs()...)
	curDegraded := m.cur.httpsDegraded
	desired := m.httpsDesired
	desiredAddrs := append([]string(nil), m.httpsDesiredAddrs...)
	desiredDegraded := m.httpsDesiredDegraded
	var bindings []api.LegBinding
	if srv != nil {
		bindings = srv.ServingHTTPSBindings()
	}
	m.mu.Unlock()

	var staleHTTPS []string
	if srv != nil && len(bindings) > 0 {
		_, staleHTTPS = srv.StaleVRFLegs()
	}

	var want []string
	var degraded bool
	switch {
	case desired && len(desiredAddrs) > 0:
		want = desiredAddrs
		degraded = desiredDegraded
	case curSet && curTLS && len(curAddrs) > 0:
		want = curAddrs
		degraded = curDegraded
	case len(bindings) > 0:
		want = make([]string, 0, len(bindings))
		for _, b := range bindings {
			if b.Requested != "" {
				want = append(want, b.Requested)
			} else {
				want = append(want, b.Bound)
			}
		}
	default:
		return sysservices.Listener{State: sysservices.StateDisabled}, nil
	}

	used := make([]bool, len(bindings))
	matched := make([]int, len(want))
	for i := range matched {
		matched[i] = -1
	}
	// Pass 1: match each desired address to a live serving leg by requested
	// address (leg.srv.Addr) so nil holes in earlier dual-stack slots never
	// shift later families into the wrong row.
	for i, w := range want {
		for j, b := range bindings {
			if !used[j] && b.Requested != "" && b.Requested == w {
				matched[i] = j
				used[j] = true
				break
			}
		}
	}
	// Pass 2: fallback match by bound address (or positional when a hand-built
	// test server left srv.Addr empty).
	for i, w := range want {
		if matched[i] >= 0 {
			continue
		}
		for j, b := range bindings {
			if !used[j] && (b.Bound == w || (b.Requested == "" && b.Slot == i)) {
				matched[i] = j
				used[j] = true
				break
			}
		}
	}

	// Unmatched live legs are retained old sockets kept alive after a failed
	// day-2 address move (fail-closed retention): they ARE serving, just not
	// at the desired address, so they render Stale rather than Failed. Pair
	// retained legs to unmatched desired slots by matching slot+IP family first,
	// then same IP family — never let a retained leg of one IP family consume an
	// unbound desired slot of the opposite family.
	var retained []api.LegBinding
	for j, b := range bindings {
		if !used[j] {
			retained = append(retained, b)
		}
	}
	wantFam := make([]int, len(want))
	for i, w := range want {
		wantFam[i] = mgmtAddrFamily(w)
	}
	retFam := make([]int, len(retained))
	for k, b := range retained {
		if b.Requested != "" {
			retFam[k] = mgmtAddrFamily(b.Requested)
		}
		if retFam[k] == 0 {
			retFam[k] = mgmtAddrFamily(b.Bound)
		}
	}
	slotRetained := make([]int, len(want))
	for i := range slotRetained {
		slotRetained[i] = -1
	}
	retainedUsed := make([]bool, len(retained))
	for i := range want {
		if matched[i] >= 0 {
			continue
		}
		for k, b := range retained {
			if !retainedUsed[k] && b.Slot == i && mgmtAddrFamiliesCompatible(wantFam[i], retFam[k]) {
				slotRetained[i] = k
				retainedUsed[k] = true
				break
			}
		}
	}
	for i := range want {
		if matched[i] >= 0 || slotRetained[i] >= 0 {
			continue
		}
		for k := range retained {
			if !retainedUsed[k] && mgmtAddrFamiliesCompatible(wantFam[i], retFam[k]) {
				slotRetained[i] = k
				retainedUsed[k] = true
				break
			}
		}
	}

	rows := make([]sysservices.Listener, 0, len(want)+len(retained))
	for i, w := range want {
		if j := matched[i]; j >= 0 {
			b := bindings[j]
			st := sysservices.StateListening
			if degraded || addrInSet(w, staleHTTPS) || addrInSet(b.Bound, staleHTTPS) {
				st = sysservices.StateStale
			}
			rows = append(rows, sysservices.Listener{Addr: b.Bound, State: st})
			continue
		}
		if k := slotRetained[i]; k >= 0 {
			rows = append(rows, sysservices.Listener{Addr: retained[k].Bound, State: sysservices.StateStale})
			continue
		}
		rows = append(rows, sysservices.Listener{Addr: w, State: sysservices.StateFailed})
	}
	for k, b := range retained {
		if !retainedUsed[k] {
			rows = append(rows, sysservices.Listener{Addr: b.Bound, State: sysservices.StateStale})
		}
	}

	// Singular summary prioritizes Failed (any desired leg completely unbound)
	// over Stale (all slots serving, at least one degraded/retained/VRF-stale)
	// over Listening.
	single := rows[0]
	for _, r := range rows {
		if r.State == sysservices.StateFailed {
			single = r
			break
		}
	}
	if single.State != sysservices.StateFailed {
		for _, r := range rows {
			if r.State == sysservices.StateStale {
				single = r
				break
			}
		}
	}
	return single, rows
}

// mgmtAddrFamily classifies a "host:port" bind address as 4 (IPv4), 6 (IPv6,
// stripping any %zone suffix), or 0 (unparseable/hostname) (#19434).
func mgmtAddrFamily(addr string) int {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return 0
	}
	if ip.To4() != nil {
		return 4
	}
	return 6
}

// mgmtAddrFamiliesCompatible reports whether two address families may occupy
// the same dual-stack slot (same family, or either address is non-IP/unknown).
func mgmtAddrFamiliesCompatible(a, b int) bool {
	return a == 0 || b == 0 || a == b
}
