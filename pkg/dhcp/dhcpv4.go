// dhcpv4.go holds the DHCPv4 client: the DORA/renew/rebind run
// loop, the single-exchange primitive, and ACK/classless-route
// parsing. Split verbatim from dhcp.go (#6430).
package dhcp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/nclient4"

	"github.com/psaab/xpf/pkg/config"
)

// runDHCPv4 runs the DHCPv4 acquisition and renewal cycle. The initial
// acquisition is a full DORA (Discover→Offer→Request→Ack). At T1 the
// loop sends a true RFC 2131 §4.3.6 RENEWING DHCPREQUEST — unicast to
// the granting server (the stored server-identifier), ciaddr set to the
// current address, NO DISCOVER — and at T2 a REBINDING broadcast
// DHCPREQUEST (#2994). A successful renew/rebind commits via commitLease
// and returns to the T1 wait (#1777). After a generic T2 failure it starts
// another DORA immediately, retaining the held lease until it is renewed,
// replaced by a new acquisition, or reaches Obtained+LeaseTime.
//
// With `force-discover` (#15692) the T1/T2 steps instead run a full DORA
// (exchangeAcquire): the operator explicitly opted out of RENEWING/
// REBINDING REQUESTs. Timing and failure handling are unchanged — a
// failed DISCOVER at T1 still waits for T2, a failed DISCOVER at T2
// still falls through to re-acquisition — and the held lease stays
// installed until a DISCOVER replaces it or Obtained+LeaseTime is
// reached (the leaseCtx / leaseExpiryAt machinery below).
func (m *Manager) runDHCPv4(ctx context.Context, ifaceName string) {
	key := clientKey{iface: ifaceName, family: AFInet}

	m.mu.Lock()
	opts := m.v4opts[ifaceName]
	m.mu.Unlock()

	// #8642: the schema leaf here is `ValidateIntegerMin(1)` — no ceiling at
	// all — so this is the one site in the sweep reachable from an ORDINARY
	// STRICT commit, without the tolerant-ingress argument. The harm is bounded
	// (`backoff = min(backoff*2, 60s)` climbs out in ~27 doublings, so it is a
	// microsecond-scale burst rather than a storm), which is why it is fixed
	// here rather than by adding a schema ceiling that would reject configs the
	// runtime handles.
	baseBackoff := time.Second
	if opts != nil {
		baseBackoff = config.SecondsToDuration(opts.RetransmissionInterval, time.Second)
	}
	maxAttempts := 0 // unlimited
	if opts != nil && opts.RetransmissionAttempt > 0 {
		maxAttempts = opts.RetransmissionAttempt
	}
	// #15692: `force-discover` opts renewal out of RENEWING/REBINDING
	// REQUESTs in favour of a full DORA. Captured once at goroutine
	// start (like baseBackoff/maxAttempts above): the reconcile
	// fingerprint already includes ForceDiscover, so toggling it
	// restarts this goroutine with the new value.
	forceDiscover := opts != nil && opts.ForceDiscover

	backoff := baseBackoff
	attempt := 0

	// committed is the lease currently applied to the interface (nil
	// until the first successful acquisition). During T2-failure
	// reacquisition, leaseExpiryAt remains its absolute expiry deadline.
	var (
		committed          *Lease
		leaseExpiryAt      time.Time
		leaseExpiryPending bool
	)

	// #16566: a lease re-adopted by Start after a restart seeds
	// committed; the outer loop's first iteration enters the renewal
	// cycle directly (no DISCOVER). force-discover opts out: the
	// operator explicitly wants a full DORA, so the adopted lease is
	// only a rendering bridge until DORA replaces it.
	if adopted, _ := m.adoptedLease(key); adopted != nil {
		committed = adopted
		if !forceDiscover {
			slog.Info("DHCPv4: resuming re-adopted lease in renewal cycle",
				"interface", ifaceName, "address", adopted.Address,
				"expires", adopted.ExpiresAt())
			if !m.runV4RenewalCycle(ctx, ifaceName, key, &committed, &leaseExpiryAt, &leaseExpiryPending, forceDiscover) {
				return
			}
		} else if exp := adopted.ExpiresAt(); !exp.IsZero() {
			// #19757: force-discover skips runV4RenewalCycle to run full DORA
			// immediately, so arm the adopted finite lease's absolute expiry
			// deadline here (monotonic-anchored via anchoredRenewalDeadlines).
			// Repeated DORA failures past ExpiresAt then abandon the adopted
			// lease, clear persisted/manager state, and notify consumers.
			_, _, leaseExpiryAt = anchoredRenewalDeadlines(adopted.Obtained, m.now(), 0, 0, adopted.LeaseTime)
			leaseExpiryPending = true
		}
	}

	for {
		if ctx.Err() != nil {
			return
		}
		if leaseExpiryPending && !time.Now().Before(leaseExpiryAt) {
			m.abandonLeaseAfterExpiry(key, committed)
			committed = nil
			leaseExpiryPending = false
		}

		slog.Info("DHCPv4: starting discovery", "interface", ifaceName)

		// Bound both each DORA attempt and its retry backoff by the original
		// lease deadline; before that deadline the old lease remains active.
		acquireCtx := ctx
		var cancelAcquire context.CancelFunc
		var expiryDone <-chan struct{}
		if leaseExpiryPending {
			acquireCtx, cancelAcquire = context.WithDeadline(ctx, leaseExpiryAt)
			expiryDone = acquireCtx.Done()
		}
		lease, err := m.v4Exchange(acquireCtx, ifaceName, exchangeAcquire, nil)
		commitFailed := false
		if err == nil {
			if ctx.Err() != nil {
				if cancelAcquire != nil {
					cancelAcquire()
				}
				return
			}
			if cerr := m.commitLease(key, lease, committed, nil, nil, false); cerr != nil {
				commitFailed = true
				err = cerr
				committed = m.currentLease(key)
				if committed == nil {
					leaseExpiryPending = false
					if cancelAcquire != nil {
						cancelAcquire()
						cancelAcquire = nil
						expiryDone = nil
					}
				}
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				if cancelAcquire != nil {
					cancelAcquire()
				}
				return
			}
			if leaseExpiryPending && !time.Now().Before(leaseExpiryAt) {
				if cancelAcquire != nil {
					cancelAcquire()
				}
				m.abandonLeaseAfterExpiry(key, committed)
				committed = nil
				leaseExpiryPending = false
				continue
			}
			attempt++
			if maxAttempts > 0 && attempt >= maxAttempts {
				// #15070: exhausting retransmission-attempt previously
				// returned and killed the client until an unrelated
				// config apply. The attempt budget still bounds one
				// INIT cycle's DISCOVER burst, but the client now
				// paces a long ctx-bound backoff and re-enters INIT
				// (attempt/backoff reset) instead of dying. The wait
				// stays bounded by the held lease's expiry when one is
				// pending, mirroring the ordinary retry wait below.
				slog.Warn("DHCPv4: max retransmission attempts reached, backing off before re-entering INIT",
					"interface", ifaceName, "attempts", attempt, "backoff", terminalRetryBackoff)
				select {
				case <-m.after(terminalRetryBackoff):
				case <-ctx.Done():
					if cancelAcquire != nil {
						cancelAcquire()
					}
					return
				case <-expiryDone:
					if ctx.Err() != nil {
						if cancelAcquire != nil {
							cancelAcquire()
						}
						return
					}
					m.abandonLeaseAfterExpiry(key, committed)
					committed = nil
					leaseExpiryPending = false
					if cancelAcquire != nil {
						cancelAcquire()
					}
				}
				if cancelAcquire != nil {
					cancelAcquire()
				}
				attempt = 0
				backoff = baseBackoff
				continue
			}
			retryMsg := "DHCPv4: discovery failed, retrying"
			if commitFailed {
				retryMsg = "DHCPv4: failed to apply address, retrying"
			}
			slog.Warn(retryMsg,
				"interface", ifaceName, "err", err, "backoff", backoff,
				"attempt", attempt)
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				if cancelAcquire != nil {
					cancelAcquire()
				}
				return
			case <-expiryDone:
				if ctx.Err() != nil {
					if cancelAcquire != nil {
						cancelAcquire()
					}
					return
				}
				m.abandonLeaseAfterExpiry(key, committed)
				committed = nil
				leaseExpiryPending = false
				if cancelAcquire != nil {
					cancelAcquire()
				}
				continue
			}
			if cancelAcquire != nil {
				cancelAcquire()
			}
			backoff = min(backoff*2, 60*time.Second)
			continue
		}

		if cancelAcquire != nil {
			cancelAcquire()
		}
		// #19759: reset acquisition backoff and attempt budget only after
		// commitLease succeeds so persistent local install failures honor the
		// configured retry/terminal backoff schedule.
		backoff = baseBackoff
		attempt = 0
		committed = lease
		leaseExpiryPending = false

		slog.Info("DHCPv4: lease obtained",
			"interface", ifaceName,
			"address", lease.Address,
			"gateway", lease.Gateway,
			"lease_time", lease.LeaseTime)

		// Renewal cycle: stay in this loop while T1 renews / T2 rebinds
		// keep succeeding; break out only to re-acquire from scratch.
		if !m.runV4RenewalCycle(ctx, ifaceName, key, &committed, &leaseExpiryAt, &leaseExpiryPending, forceDiscover) {
			return
		}
	}
}

// cleanupV4OnCancel tears down inline ctx.Done() state for a DHCPv4 client,
// mirroring cleanupV6OnCancel (#19282, #19283).
func (m *Manager) cleanupV4OnCancel(key clientKey, ifaceName string, committed *Lease) {
	if committed != nil && committed.Address.IsValid() {
		m.removeAddress(ifaceName, committed)
	}
	m.mu.Lock()
	delete(m.leases, key)
	m.mu.Unlock()
	m.deletePersistedLease(key)
}

// runV4RenewalCycle runs the T1/T2 renewal cycle for a committed v4
// lease until it breaks to re-acquire or the client is cancelled.
// Returns false when the client goroutine must return (cancellation
// teardown already performed); true when the caller should loop back
// to INIT (DISCOVER). Extracted from runDHCPv4 so a lease re-adopted
// after restart (#16566) can enter the cycle directly without a
// preceding DISCOVER. committed/leaseExpiry state is threaded by
// pointer because the cycle both replaces and clears it.
func (m *Manager) runV4RenewalCycle(ctx context.Context, ifaceName string, key clientKey, committed **Lease, leaseExpiryAt *time.Time, leaseExpiryPending *bool, forceDiscover bool) bool {
	for {
		if (*committed) == nil {
			return true
		}
		t1, t2Remaining, ok := renewalSchedule((*committed).LeaseTime, nil, (*committed).RenewAt, (*committed).RebindAt)
		if !ok {
			// A non-positive lease time is invalid (RFC 2131 lease 0 is
			// not the infinite sentinel). The lease is unusable: do not
			// schedule a renewal that would fire after it has already
			// lapsed — abandon it and re-acquire, paced by
			// reacquireBackstop so a server that keeps granting a
			// 0-second lease does not become a tight loop (#5795).
			slog.Warn("DHCPv4: non-positive lease time, re-acquiring",
				"interface", ifaceName, "lease_time", (*committed).LeaseTime)
			select {
			case <-m.after(reacquireBackstop):
			case <-ctx.Done():
				m.cleanupV4OnCancel(key, ifaceName, (*committed))
				return false
			}
			break
		}

		// #19283: check parent cancellation before expiry so a cancelled
		// client always tears down via cleanupV4OnCancel and returns false
		// rather than abandoning as expired and re-entering DISCOVER.
		if ctx.Err() != nil {
			m.cleanupV4OnCancel(key, ifaceName, (*committed))
			return false
		}

		// #19283: anchor T1, T2, and lease expiry to the lease's original
		// Obtained timestamp via now-relative remaining durations (preserving
		// Go's monotonic clock on persisted time.Unix leases and clamping
		// backward clock jumps to elapsed=0) so a re-adopted lease resumes at
		// its remaining T1/T2 wait rather than sleeping a full relative T1
		// from process start past lease expiry.
		now := m.now()
		t1At, t2At, deadline := anchoredRenewalDeadlines((*committed).Obtained, now, t1, t2Remaining, (*committed).LeaseTime)
		if !now.Before(deadline) {
			m.abandonLeaseAfterExpiry(key, (*committed))
			(*committed) = nil
			(*leaseExpiryPending) = false
			break
		}
		leaseCtx, cancelLease := context.WithTimeout(ctx, deadline.Sub(now))
		if ctx.Err() != nil {
			cancelLease()
			m.cleanupV4OnCancel(key, ifaceName, (*committed))
			return false
		}
		if leaseCtx.Err() != nil {
			m.abandonLeaseAfterExpiry(key, (*committed))
			(*committed) = nil
			(*leaseExpiryPending) = false
			cancelLease()
			return true
		}

		if now.Before(t2At) {
			// Wait for T1 (anchored to Obtained) for renewal. When T1 has
			// already elapsed (t1At <= now < t2At), t1Wait is 0 and RENEW
			// starts immediately (#19283).
			t1Wait := remainingTimerCapped(t1At, now, t1)
			select {
			case <-m.after(t1Wait):
				slog.Info("DHCPv4: T1 expired, renewing", "interface", ifaceName)
			case <-leaseCtx.Done():
				if ctx.Err() != nil {
					cancelLease()
					m.cleanupV4OnCancel(key, ifaceName, (*committed))
					return false
				}
				m.abandonLeaseAfterExpiry(key, (*committed))
				(*committed) = nil
				(*leaseExpiryPending) = false
				cancelLease()
				return true
			}
			if ctx.Err() != nil {
				cancelLease()
				m.cleanupV4OnCancel(key, ifaceName, (*committed))
				return false
			}
			if leaseCtx.Err() != nil {
				m.abandonLeaseAfterExpiry(key, (*committed))
				(*committed) = nil
				(*leaseExpiryPending) = false
				cancelLease()
				return true
			}

			renewNow := m.now()
			if renewNow.Before(t2At) {
				// T1 renewal attempt — unicast RENEW to the granting server,
				// NOT a fresh DISCOVER (#2994) — unless `force-discover` is
				// set (#15692), in which case a full DORA replaces it. Bound
				// by remainingTimerCapped(t2At, renewNow, t2Remaining) so an
				// unreachable granting server yields to T2 REBIND instead of
				// consuming the lease up to expiry, and a backward wall-clock
				// step cannot inflate the RENEW budget (#19283).
				t1Mode := exchangeRenew
				if forceDiscover {
					t1Mode = exchangeAcquire
				}
				renewBudget := remainingTimerCapped(t2At, renewNow, t2Remaining)
				renewCtx, cancelRenew := context.WithTimeout(leaseCtx, renewBudget)
				renewed, rerr := m.v4Exchange(renewCtx, ifaceName, t1Mode, (*committed))
				cancelRenew()
				if rerr == nil {
					if ctx.Err() != nil {
						cancelLease()
						m.cleanupV4OnCancel(key, ifaceName, (*committed))
						return false
					}
					if leaseCtx.Err() != nil {
						m.abandonLeaseAfterExpiry(key, (*committed))
						(*committed) = nil
						(*leaseExpiryPending) = false
						cancelLease()
						break
					}
					if cerr := m.commitLease(key, renewed, (*committed), nil, nil, false); cerr != nil {
						slog.Warn("DHCPv4: failed to apply renewed lease, re-acquiring",
							"interface", ifaceName, "err", cerr)
						(*committed) = m.currentLease(key)
						if (*committed) == nil {
							(*leaseExpiryPending) = false
						} else {
							(*leaseExpiryAt) = deadline
							(*leaseExpiryPending) = true
						}
						cancelLease()
						break
					}
					(*committed) = renewed
					(*leaseExpiryPending) = false
					cancelLease()
					slog.Info("DHCPv4: lease renewed",
						"interface", ifaceName, "address", renewed.Address,
						"lease_time", renewed.LeaseTime)
					continue
				}
				if ctx.Err() != nil {
					cancelLease()
					m.cleanupV4OnCancel(key, ifaceName, (*committed))
					return false
				}
				if leaseCtx.Err() != nil {
					m.abandonLeaseAfterExpiry(key, (*committed))
					(*committed) = nil
					(*leaseExpiryPending) = false
					cancelLease()
					break
				}
				// A DHCPNAK accepted by v4RenewMatcher is an explicit lease
				// revocation: the address is no longer valid (reassigned /
				// moved subnet). Per RFC 2131 §4.4.5 abandon it immediately and
				// return to INIT (fresh DISCOVER) — do NOT keep using it until
				// T2 (#3956). In RENEWING only the granting server's NAK
				// matches; in REBINDING any server's NAK matches (#14600). A
				// genuine renew TIMEOUT still falls through to the T2 rebind.
				// Under force-discover the T1 exchange is a DORA, whose NAK
				// handling lives inside the acquire exchange (nclient4's
				// Request rejects it / re-discovers) and never surfaces as
				// errDHCPNAK; the `!forceDiscover` guard keeps that contract
				// explicit rather than relying on it implicitly.
				if !forceDiscover && errors.Is(rerr, errDHCPNAK) {
					slog.Warn("DHCPv4: RENEWING NAK — lease revoked, deconfiguring and restarting DISCOVER",
						"interface", ifaceName)
					m.abandonLeaseAfterNAK(key, (*committed))
					(*committed) = nil
					(*leaseExpiryPending) = false
					cancelLease()
					break
				}
				slog.Warn("DHCPv4: T1 renewal failed, waiting for T2",
					"interface", ifaceName, "err", rerr)
			} else {
				slog.Info("DHCPv4: T2 reached during T1 wait, proceeding to rebind",
					"interface", ifaceName)
			}
		} else {
			slog.Info("DHCPv4: T2 already elapsed, skipping T1 renew for immediate rebind",
				"interface", ifaceName)
		}

		if ctx.Err() != nil {
			cancelLease()
			m.cleanupV4OnCancel(key, ifaceName, (*committed))
			return false
		}
		if leaseCtx.Err() != nil {
			m.abandonLeaseAfterExpiry(key, (*committed))
			(*committed) = nil
			(*leaseExpiryPending) = false
			cancelLease()
			return true
		}

		// Wait for T2 (anchored to Obtained) before entering REBINDING. When
		// T2 has already elapsed (re-adopted past T2 or T1 ran until T2),
		// t2Wait is 0 and REBIND runs immediately (#19283).
		t2Wait := remainingTimerCapped(t2At, m.now(), t2Remaining)
		select {
		case <-m.after(t2Wait):
		case <-leaseCtx.Done():
			if ctx.Err() != nil {
				cancelLease()
				m.cleanupV4OnCancel(key, ifaceName, (*committed))
				return false
			}
			m.abandonLeaseAfterExpiry(key, (*committed))
			(*committed) = nil
			(*leaseExpiryPending) = false
			cancelLease()
			return true
		}
		if ctx.Err() != nil {
			cancelLease()
			m.cleanupV4OnCancel(key, ifaceName, (*committed))
			return false
		}
		if leaseCtx.Err() != nil {
			m.abandonLeaseAfterExpiry(key, (*committed))
			(*committed) = nil
			(*leaseExpiryPending) = false
			cancelLease()
			return true
		}

		// T2 rebind attempt — broadcast REBIND (#2994), bounded by the
		// same absolute lease deadline as the wait and T1 exchange —
		// or a full DORA under `force-discover` (#15692).
		t2Mode := exchangeRebind
		if forceDiscover {
			t2Mode = exchangeAcquire
		}
		renewed, rerr := m.v4Exchange(leaseCtx, ifaceName, t2Mode, (*committed))
		if rerr == nil {
			if ctx.Err() != nil {
				cancelLease()
				m.cleanupV4OnCancel(key, ifaceName, (*committed))
				return false
			}
			if leaseCtx.Err() != nil {
				m.abandonLeaseAfterExpiry(key, (*committed))
				(*committed) = nil
				(*leaseExpiryPending) = false
				cancelLease()
				break
			}
			if cerr := m.commitLease(key, renewed, (*committed), nil, nil, false); cerr != nil {
				slog.Warn("DHCPv4: failed to apply rebound lease, re-acquiring",
					"interface", ifaceName, "err", cerr)
				(*committed) = m.currentLease(key)
				if (*committed) == nil {
					(*leaseExpiryPending) = false
				} else {
					(*leaseExpiryAt) = deadline
					(*leaseExpiryPending) = true
				}
				cancelLease()
				break
			}
			(*committed) = renewed
			(*leaseExpiryPending) = false
			cancelLease()
			slog.Info("DHCPv4: lease rebound",
				"interface", ifaceName, "address", renewed.Address,
				"lease_time", renewed.LeaseTime)
			continue
		}
		if ctx.Err() != nil {
			cancelLease()
			m.cleanupV4OnCancel(key, ifaceName, (*committed))
			return false
		}
		if leaseCtx.Err() != nil {
			m.abandonLeaseAfterExpiry(key, (*committed))
			(*committed) = nil
			(*leaseExpiryPending) = false
			cancelLease()
			break
		}
		// A DHCPNAK accepted in REBINDING is also a revocation
		// (RFC 2131 §4.4.5): deconfigure now and re-DISCOVER from
		// INIT with no prior lease. A rebind TIMEOUT is left to the
		// lease-expiry fallback, retaining the address and routes until
		// a new acquisition replaces it or Obtained+LeaseTime is reached.
		// In REBINDING any server's NAK matches (#14600). Under
		// force-discover the T2 exchange is a DORA (no errDHCPNAK,
		// see the T1 note above), so this branch is unreachable and
		// the `!forceDiscover` guard states that explicitly.
		if !forceDiscover && errors.Is(rerr, errDHCPNAK) {
			slog.Warn("DHCPv4: REBINDING NAK — lease revoked, deconfiguring and restarting DISCOVER",
				"interface", ifaceName)
			m.abandonLeaseAfterNAK(key, (*committed))
			(*committed) = nil
			(*leaseExpiryPending) = false
			cancelLease()
			break
		}
		slog.Warn("DHCPv4: T2 rebind failed, lease will expire, re-acquiring",
			"interface", ifaceName, "err", rerr)
		(*leaseExpiryAt) = deadline
		(*leaseExpiryPending) = true
		cancelLease()
		break
	}
	return true
}

// errDHCPNAK is returned (wrapped) by doDHCPv4 when an accepted server
// answers a RENEWING/REBINDING DHCPREQUEST with a DHCPNAK. It is a sentinel so
// the run loop can distinguish an explicit lease REVOCATION (RFC 2131 §4.4.5:
// stop using the address immediately and return to INIT) from a renew TIMEOUT
// (which still falls through to the T2 rebind). The discriminator is
// errors.Is(err, errDHCPNAK); see runDHCPv4 (#3956). In RENEWING a NAK
// from a non-granting server is rejected by v4RenewMatcher and never
// reaches this branch; in REBINDING any server's NAK is accepted (#14600).
var errDHCPNAK = errors.New("DHCPv4 server sent NAK")

// abandonLeaseAfterNAK deconfigures the interface and drops the lease record
// after a DHCPNAK revoked the lease (RFC 2131 §4.4.5). The client must stop
// using the address immediately and return to INIT — it must NOT wait for T2.
// This mirrors finishClient's removal ordering (the established
// lease-record-removal owner): remove the kernel address, delete the lease
// record under m.mu, then fire the gateway-change hook OUTSIDE m.mu so the
// ip-monitoring overlay withdraws its resolved next-hop in lock-step with the
// address (#1844 coupling rule).
// Callers hold no lock. committed may be nil (nothing to remove).
func (m *Manager) abandonLeaseAfterNAK(key clientKey, committed *Lease) {
	if committed != nil && committed.Address.IsValid() {
		m.removeAddress(key.iface, committed)
	}
	m.mu.Lock()
	delete(m.leases, key)
	m.mu.Unlock()
	m.deletePersistedLease(key)
	m.fireGatewayChange()
	// #4874 A2: withdraw the FRR default/classless routes in lock-step with
	// the address. onGatewayChange only nudges the ip-monitoring overlay; the
	// base DHCP default route is re-rendered by applyConfig (recompile) from
	// Leases(), so scheduling the recompile covers the route, not just the
	// kernel address.
	m.scheduleRecompile()
}

// optionMSClasslessStaticRoute is the legacy Microsoft DHCPv4 option 249,
// which carries the identical RFC 3442 classless-static-route wire encoding
// as option 121 and is accepted as a fallback when option 121 is absent.
const optionMSClasslessStaticRoute = dhcpv4.GenericOptionCode(249)

// v4ParameterRequestList is the canonical DHCPv4 Parameter Request List
// (Option 55, RFC 2132 §9.8) sent on every outbound client message
// (DISCOVER, SELECTING REQUEST, RENEWING REQUEST, REBINDING REQUEST, #19286).
//
// RFC 3442 requires clients supporting Classless Static Routes (121) to
// request both option 121 and option 3 (Router) in Option 55. Listing
// option 121 and legacy option 249 ahead of option 3 expresses preference
// order per RFC 2132 §9.8. Options 58 and 59 request server-supplied T1/T2
// renewal timers (#16553).
var v4ParameterRequestList = []dhcpv4.OptionCode{
	dhcpv4.OptionSubnetMask,           // 1
	dhcpv4.OptionClasslessStaticRoute, // 121 (RFC 3442; precedes Router)
	optionMSClasslessStaticRoute,      // 249 (legacy MS classless routes fallback)
	dhcpv4.OptionRouter,               // 3 (RFC 3442 MUST alongside 121)
	dhcpv4.OptionDomainNameServer,     // 6
	dhcpv4.OptionDomainName,           // 15
	dhcpv4.OptionRenewTimeValue,       // 58 (server T1, #16553)
	dhcpv4.OptionRebindingTimeValue,   // 59 (server T2, #16553)
}

// withV4ParameterRequestList returns a modifier that sets Option 55
// (Parameter Request List) to the canonical v4ParameterRequestList.
//
// It replaces Option 55 via OptParameterRequestList rather than calling
// dhcpv4.WithRequestedOptions because:
//  1. dhcpv4.NewDiscovery and dhcpv4.NewRequestFromOffer pre-populate
//     Option 55 with {1, 3, 15, 6}, and WithRequestedOptions appends to the
//     existing list (leaving 121 after 3).
//  2. dhcpv4.OptionCodeList.Has compares OptionCode interfaces directly while
//     ParameterRequestList() decodes wire bytes using the unexported
//     optionCode type, so repeated WithRequestedOptions(GenericOptionCode(249))
//     calls fail to deduplicate option 249.
func withV4ParameterRequestList() dhcpv4.Modifier {
	return dhcpv4.WithOption(dhcpv4.OptParameterRequestList(v4ParameterRequestList...))
}

// buildDHCPv4Modifiers builds the DHCPv4 packet modifiers applied to every
// outbound acquisition and renewal request for an interface.
func buildDHCPv4Modifiers(opts *DHCPv4Options) []dhcpv4.Modifier {
	mods := []dhcpv4.Modifier{
		withV4ParameterRequestList(),
	}
	if opts != nil && opts.LeaseTime > 0 {
		mods = append(mods, dhcpv4.WithLeaseTime(uint32(opts.LeaseTime)))
	}
	return mods
}

// doDHCPv4 performs a single DHCPv4 exchange for the given mode:
// exchangeAcquire runs a full DORA; exchangeRenew sends a unicast
// RENEWING DHCPREQUEST to the server that granted prev; exchangeRebind
// sends a broadcast REBINDING DHCPREQUEST (#2994). prev is the currently
// committed lease (nil only for acquire).
func (m *Manager) doDHCPv4(ctx context.Context, ifaceName string, mode dhcpExchangeMode, prev *Lease) (*Lease, error) {
	if mode != exchangeAcquire {
		if prev == nil {
			return nil, fmt.Errorf("DHCPv4 %s without a prior lease", mode)
		}
		if !leaseInterfaceMatches(ifaceName, prev) {
			return nil, fmt.Errorf("DHCPv4 %s lease belongs to interface %q, not %q",
				mode, prev.Interface, ifaceName)
		}
	}
	client, err := nclient4.New(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("create DHCPv4 client: %w", err)
	}
	defer client.Close()

	return m.doDHCPv4WithClient(ctx, client, ifaceName, mode, prev)
}

// doDHCPv4WithClient executes a single DHCPv4 acquire, renew, or rebind
// exchange over client. Split from doDHCPv4 so tests can drive the real
// wire exchange and modifier pipeline through nclient4.NewWithConn.
func (m *Manager) doDHCPv4WithClient(ctx context.Context, client *nclient4.Client, ifaceName string, mode dhcpExchangeMode, prev *Lease) (*Lease, error) {
	// Use a timeout context for the exchange
	exCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	// Build modifiers from per-interface DHCPv4 options
	m.mu.Lock()
	opts := m.v4opts[ifaceName]
	m.mu.Unlock()
	mods := buildDHCPv4Modifiers(opts)

	var ack *dhcpv4.DHCPv4
	switch mode {
	case exchangeRenew, exchangeRebind:
		if prev == nil || !prev.Address.IsValid() {
			return nil, fmt.Errorf("DHCPv4 renew without a prior lease")
		}
		if !leaseInterfaceMatches(ifaceName, prev) {
			return nil, fmt.Errorf("DHCPv4 %s lease belongs to interface %q, not %q",
				mode, prev.Interface, ifaceName)
		}
		rebind := mode == exchangeRebind
		req, err := buildV4RenewRequest(client.InterfaceAddr(), prev, mods)
		if err != nil {
			return nil, fmt.Errorf("DHCPv4 build renew request: %w", err)
		}
		dest := v4RenewDest(prev, rebind)
		resp, err := client.SendAndRead(exCtx, dest, req,
			v4RenewMatcher(m, req, prev, rebind))
		if err != nil {
			return nil, fmt.Errorf("DHCPv4 %s: %w", mode, err)
		}
		if resp.MessageType() == dhcpv4.MessageTypeNak {
			// An accepted NAK is kept distinct from an ACK so the run
			// loop can revoke the lease and return to INIT. Which
			// servers can NAK is decided by v4RenewMatcher: granting
			// server only in RENEWING, any server in REBINDING (#14600).
			return nil, fmt.Errorf("DHCPv4 %s: %w", mode, errDHCPNAK)
		}
		ack = resp
	default:
		dhcpLease, err := client.Request(exCtx, mods...)
		if err != nil {
			return nil, fmt.Errorf("DHCPv4 request: %w", err)
		}
		ack = dhcpLease.ACK
	}

	return leaseFromACKv4WithProtected(ifaceName, ack, m.protectedIPv4Prefixes())
}

// leaseFromACKv4WithProtected parses a DHCPv4 ACK into a Lease and rejects
// a lease prefix that overlaps the manager's protected IPv4 set (#14728).
// Tests without configured protected prefixes pass nil explicitly.
func leaseFromACKv4WithProtected(ifaceName string, ack *dhcpv4.DHCPv4, protected []netip.Prefix) (*Lease, error) {
	yourIP := ack.YourIPAddr
	if yourIP == nil || yourIP.IsUnspecified() {
		return nil, fmt.Errorf("no IP in DHCP ACK")
	}

	// Subnet mask
	mask := ack.SubnetMask()
	if mask == nil {
		mask = net.CIDRMask(24, 32) // fallback
	}
	ones, bits := net.IPMask(mask).Size()

	// Reject a degenerate or over-broad subnet mask (untrusted input).
	// net.IPMask.Size() returns ones=0 for a zero mask (0.0.0.0 → /0) and
	// (0,0) for a non-contiguous mask (e.g. 255.255.0.255). Either would make
	// the lease YourIP/0 and cause the kernel to install an on-link
	// 0.0.0.0/0 connected route on this interface — blackholing/hijacking
	// ALL IPv4 forwarding until the lease is replaced. A /1-/7 mask is only
	// narrower in degree: AddrReplace still installs a connected prefix
	// covering at least 1/128 of IPv4 (a /1 covers half), letting a rogue
	// server divert that space on-link. No legitimate connected subnet is
	// broader than /8, so refuse ones < 8 as well (#14183). The rejection
	// propagates through v4Exchange → runDHCPv4, which retries a fresh
	// DISCOVER (acquire) or falls through to T2/expiry keeping the existing
	// valid lease (renew/rebind) — no over-broad prefix is ever installed.
	// RFC 2131 requires option 1 to carry a valid subnet mask. Unlike
	// classless routes, the leased address has no trust-override escape
	// hatch: it is the interface's own address, not an optional route.
	if bits != 32 || ones < 8 {
		return nil, fmt.Errorf(
			"DHCP ACK has invalid or over-broad subnet mask %v on %s — refusing lease (would widen connected prefix)",
			net.IP(mask), ifaceName)
	}

	addr, ok := netip.AddrFromSlice(yourIP.To4())
	if !ok {
		return nil, fmt.Errorf("invalid IP in DHCP ACK: %v", yourIP)
	}

	// Reject a martian yiaddr or martian-covering connected prefix
	// (untrusted input, #14183 / #14728). The leased address is bound on
	// the interface via AddrReplace and anchors the connected route,
	// gateway/neighbor resolution, and downstream consumers. A
	// loopback, "this-network", link-local, multicast, or reserved
	// address is never a legitimate DHCP assignment — the same
	// non-forwardable ranges refused for classless destinations and
	// DHCP gateways (ClasslessRouteIsMartian). 255.255.255.255 is
	// inside 240.0.0.0/4. Private and documentation ranges remain
	// valid assignments.
	//
	// #14728: the check MUST run on the masked installed prefix
	// PrefixFrom(addr, ones), not the /32 yiaddr. ClasslessRouteIsMartian
	// is overlap-aware (prefix.Contains(martian.Addr()) ||
	// martian.Contains(prefix.Addr())), so a /8-/15 prefix covering a
	// martian range (e.g. 169.255.0.1/15 covering 169.254.0.0/16) is
	// refused even though the bare /32 yiaddr is routable.
	installed := netip.PrefixFrom(addr, ones)
	if ClasslessRouteIsMartian(installed) {
		return nil, fmt.Errorf(
			"DHCP ACK has martian yiaddr or martian-covering prefix %v on %s — refusing lease",
			installed, ifaceName)
	}

	// #14728 leg A: refuse a connected prefix overlapping statically
	// configured IPv4 space (v6 analogue: selectIANAAddress /
	// extractDelegatedPrefixesPinned vs protectedIPv6Prefixes, #10856/#14185).
	// A rogue server offering e.g. 10.0.1.2/25 would otherwise install a
	// more-specific connected route over a configured LAN /24. The
	// comparison is masked-prefix overlap (either contains the other's
	// base), so equal, contained, containing, and straddling leases all
	// refuse. nil protected (standalone Manager) refuses nothing here.
	if hit := overlappingProtectedPrefixV4(installed, protected); hit.IsValid() {
		return nil, fmt.Errorf(
			"DHCP ACK prefix %v on %s overlaps configured prefix %v — refusing lease",
			installed.Masked(), ifaceName, hit)
	}

	lease := &Lease{
		Interface: ifaceName,
		Family:    AFInet,
		Address:   netip.PrefixFrom(addr, ones),
		Obtained:  time.Now(),
	}

	// Server identifier — the unicast destination for the next RENEW.
	if sid := ack.ServerIdentifier(); sid != nil {
		if s, ok := netip.AddrFromSlice(sid.To4()); ok {
			lease.serverID = s
		}
	}

	// RFC 3442 classless static routes (option 121, or the legacy
	// Microsoft option 249). When either is present it SUPERSEDES the
	// option-3 Router option: RFC 3442 requires the client to ignore
	// option 3 entirely and install the option-121 routes instead. The
	// 0.0.0.0/0 entry (if any) is the option-121 way to express the
	// default gateway and populates lease.Gateway (so every existing
	// gateway consumer — FRR default route, neighbor resolution,
	// ip-monitoring next-hop — keeps working); more-specific routes are
	// held on the lease and programmed/withdrawn alongside it. Only when
	// option 121/249 is absent do we fall back to option 3.
	if classless, defGW, present := classlessStaticRoutes(ack); present {
		lease.ClasslessRoutes = classless
		if defGW.IsValid() {
			lease.Gateway = defGW
		}
	} else {
		// Gateway (option 3) — honored only when option 121/249 is absent,
		// and only when the value passes the same martian gate destinations
		// get (#10728 A10b-F02): a rogue server must not install a bogus
		// default next-hop.
		routers := ack.Router()
		// #11084: first ACCEPTABLE router wins (a martian head must not
		// block a later valid router) — same first-valid rule as the
		// option-121 default entry below.
		for _, r := range routers {
			gw, ok := netip.AddrFromSlice(r.To4())
			if !ok {
				continue
			}
			if dhcpDefaultGatewayAcceptable(gw, "option-3") {
				lease.Gateway = gw
				break
			}
		}
	}

	// DNS
	dnsServers := ack.DNS()
	for _, dns := range dnsServers {
		if a, ok := netip.AddrFromSlice(dns.To4()); ok {
			lease.DNS = append(lease.DNS, a)
		}
	}

	// Lease time, plus server T1/T2 (options 58/59, #16553). The library
	// returns the default (0 here) when the option is absent or
	// malformed, so RenewAt/RebindAt stay 0 = "use RFC defaults".
	lt := ack.IPAddressLeaseTime(3600 * time.Second) // default 1 hour
	lease.LeaseTime = lt
	lease.RenewAt = ack.IPAddressRenewalTime(0)
	lease.RebindAt = ack.IPAddressRebindingTime(0)

	return lease, nil
}

// overlappingProtectedPrefixV4 returns the first IPv4 protected prefix
// sharing any address with installed, or the zero Prefix. Host bits are
// ignored on both sides by config.IPv4PrefixesOverlap; return the masked
// protected prefix to preserve the DHCPv4 refusal message format.
func overlappingProtectedPrefixV4(installed netip.Prefix, protected []netip.Prefix) netip.Prefix {
	for _, p := range protected {
		if config.IPv4PrefixesOverlap(installed, p) {
			return p.Masked()
		}
	}
	return netip.Prefix{}
}

// classlessStaticRoutes parses RFC 3442 classless static routes from a
// DHCPv4 ACK. It prefers option 121 (the standard code) and falls back to
// the legacy Microsoft option 249 — both share the identical
// {mask-length, significant-prefix-octets, gateway} wire encoding, so the
// same dhcpv4.Routes decoder handles either.
//
// It returns the non-default routes separately from the default-route
// gateway (the 0.0.0.0/0 entry, if the server included one). present is
// true whenever either option was found — per RFC 3442 the caller MUST
// then IGNORE the option-3 Router option, even if the option carried no
// 0.0.0.0/0 entry (in which case defaultGW is the zero Addr and no default
// route is installed — the server's explicit choice). A malformed entry
// (bad mask, short buffer) is skipped rather than failing the whole lease.

func classlessStaticRoutes(ack *dhcpv4.DHCPv4) (routes []LeaseRoute, defaultGW netip.Addr, present bool) {
	// #6756: PRESENCE is whether the server RETURNED the option, not whether it
	// parsed. RFC 3442 is explicit — "If the DHCP server returns both a Classless
	// Static Routes option and a Router option, the DHCP client MUST ignore the
	// Router option" — and it conditions that on the option being RETURNED. A
	// zero-length or malformed option 121/249 is still returned.
	//
	// Deriving presence from len(parsedRoutes) != 0 collapsed three distinct
	// cases — absent, present-but-empty, present-but-unparseable — into one
	// false, so the caller fell through to option 3 in exactly the situations
	// the RFC forbids it. A server that means "no default route via option 3"
	// and emits a malformed 121 got the router honoured anyway.
	//
	// Read the raw option slots directly. gopacket-style accessors cannot
	// express "present but unusable": ClasslessStaticRoute() maps any per-entry
	// error to nil, and the option-249 branch below discards its parse error.
	_, has121 := ack.Options[uint8(dhcpv4.OptionClasslessStaticRoute)]
	_, has249 := ack.Options[uint8(optionMSClasslessStaticRoute)]
	present = has121 || has249

	libRoutes := ack.ClasslessStaticRoute() // option 121
	if len(libRoutes) == 0 {
		// Legacy option 249 (Microsoft), identical RFC 3442 encoding.
		if raw := ack.Options.Get(optionMSClasslessStaticRoute); len(raw) > 0 {
			var r dhcpv4.Routes
			if err := r.FromBytes(raw); err != nil {
				// #6756: previously discarded silently. The option is still
				// PRESENT, so option 3 stays suppressed either way — but an
				// operator whose default route vanished deserves to know the
				// server sent something unparseable rather than nothing.
				slog.Warn("dhcp: classless-static-route option 249 is malformed; ignoring its contents (option 3 stays suppressed per RFC 3442)",
					"err", err, "len", len(raw))
			} else {
				libRoutes = r
			}
		}
	}
	if !present {
		return nil, netip.Addr{}, false
	}
	if len(libRoutes) == 0 {
		// Present but yielding nothing usable. Return present=true so the caller
		// does NOT fall back to option 3.
		slog.Warn("dhcp: classless-static-route option present but yielded no usable routes; option 3 (router) is suppressed per RFC 3442",
			"option_121", has121, "option_249", has249)
		return nil, netip.Addr{}, true
	}
	for _, lr := range libRoutes {
		if lr == nil || lr.Dest == nil {
			continue
		}
		ones, bits := lr.Dest.Mask.Size()
		if bits != 32 {
			continue // not an IPv4 mask; RFC 3442 is IPv4-only
		}
		gw, ok := netip.AddrFromSlice(lr.Router.To4())
		if !ok {
			continue
		}
		dst, ok := netip.AddrFromSlice(lr.Dest.IP.To4())
		if !ok {
			continue
		}
		if ones == 0 {
			// Default-route entry — supplies lease.Gateway (RFC 3442's way
			// to express the default gateway). First VALID one wins: a
			// martian gateway is refused like an option-3 martian (#10728
			// A10b-F02) rather than poisoning the default next-hop.
			if !defaultGW.IsValid() && dhcpDefaultGatewayAcceptable(gw, "option-121/0") {
				defaultGW = gw
			}
			continue
		}
		if !dhcpDefaultGatewayAcceptable(gw, "option-121-route") {
			continue
		}
		routes = append(routes, LeaseRoute{
			Destination: netip.PrefixFrom(dst, ones).Masked(),
			Gateway:     gw,
		})
	}
	return routes, defaultGW, present
}

// ClasslessRouteIsTooBroad reports whether a classless destination is broad
// enough to replace a normal route policy. /0 and /1 cover at least half the
// address family and are refused unless the operator enables the explicit
// XPF_DHCP_TRUST_CLASSLESS_OVERRIDE escape hatch.
func ClasslessRouteIsTooBroad(prefix netip.Prefix) bool {
	return prefix.IsValid() && prefix.Bits() <= 1
}

var classlessV4MartianPrefixes = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),   // "this network"
	netip.MustParsePrefix("127.0.0.0/8"), // loopback
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"), // multicast
	netip.MustParsePrefix("240.0.0.0/4"), // reserved
}

var classlessV6MartianPrefixes = [...]netip.Prefix{
	netip.MustParsePrefix("::/128"),        // unspecified
	netip.MustParsePrefix("::1/128"),       // loopback
	netip.MustParsePrefix("::ffff:0:0/96"), // IPv4-mapped
	netip.MustParsePrefix("fe80::/10"),     // link-local
	netip.MustParsePrefix("ff00::/8"),      // multicast
}

// ClasslessRouteIsMartian reports whether a classless destination intersects
// a non-forwardable special-use range. Private-use IPv4 and IPv6 space is
// intentionally allowed for enterprise and WAN routes.
func ClasslessRouteIsMartian(prefix netip.Prefix) bool {
	if !prefix.IsValid() {
		return false
	}
	switch prefix.Addr().BitLen() {
	case 32:
		for _, martian := range classlessV4MartianPrefixes {
			if prefix.Contains(martian.Addr()) || martian.Contains(prefix.Addr()) {
				return true
			}
		}
	case 128:
		for _, martian := range classlessV6MartianPrefixes {
			if prefix.Contains(martian.Addr()) || martian.Contains(prefix.Addr()) {
				return true
			}
		}
	}
	return false
}

// dhcpDefaultGatewayAcceptable reports whether a DHCP-supplied gateway value
// may become a next-hop (#10728 A10b-F02). The value gets the same martian
// gate classless destinations get: a gateway inside a non-forwardable range
// is refused with a loud warning instead of becoming the default (or classless)
// next-hop and a neighbor entry. The XPF_DHCP_TRUST_CLASSLESS_OVERRIDE=1
// escape hatch honors it anyway, matching the destination consumers.
func dhcpDefaultGatewayAcceptable(gw netip.Addr, source string) bool {
	verdict := EvaluateClasslessAdmit(ClasslessAdmitFacts{
		Learned: netip.PrefixFrom(gw, 32),
	}, TrustClasslessOverride())
	if len(verdict.Hits) == 0 {
		return true
	}
	if verdict.Admit {
		slog.Warn("dhcp: honoring martian DHCP gateway under explicit override",
			"source", source, "gateway", gw.String(), "override", ClasslessTrustOverrideEnv)
		return true
	}
	slog.Warn("dhcp: refusing martian DHCP gateway; no next-hop installed from this option",
		"source", source, "gateway", gw.String())
	return false
}
