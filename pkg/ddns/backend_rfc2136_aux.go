package ddns

import (
	"context"
	"fmt"

	"github.com/miekg/dns"
)

// leaseAuxiliaryDeleter is an optional extension implemented by backends that
// publish lease-only auxiliary records (reverse PTR and RFC 4701 DHCID)
// alongside the forward A/AAAA record (#20385). When a Surface B lease
// suppresses its forward delete because Surface A co-owns the identical
// forward A/AAAA RR, Surface A has no PTR or DHCID metadata; calling
// DeleteLeaseAuxiliary removes only the lease's PTR and DHCID while leaving
// the co-owned forward A/AAAA RR untouched for Surface A.
type leaseAuxiliaryDeleter interface {
	DeleteLeaseAuxiliary(ctx context.Context, rec LeaseDNSRecord) error
}

// DeleteLeaseAuxiliary removes the DHCP-lease-only auxiliary records (DHCID /
// device marker and reverse PTR) without removing the co-owned forward A/AAAA
// RR (#20385).
func (u *rfc2136Updater) DeleteLeaseAuxiliary(ctx context.Context, rec LeaseDNSRecord) error {
	u.dhcidClientID = rec.ClientID
	forwardRR, err := u.forwardRR(rec)
	if err != nil {
		return err
	}
	zone := u.discoverZone(ctx, rec.FQDN, false)
	if err := u.sendRemoveAuxiliaryDHCID(ctx, zone, forwardRR, rec.KeepForwardDHCID, rec.KeepSiblingMarker); err != nil {
		return fmt.Errorf("ddns: auxiliary DHCID delete %s: %w", rec.FQDN, err)
	}
	if rec.PTRName != "" {
		ptrRR := u.ptrRR(rec)
		rzone := u.discoverZone(ctx, rec.PTRName, true)
		if err := u.sendRemove(ctx, rzone, ptrRR); err != nil {
			if isPTRSkippable(err) {
				if u.onPTRNotAuth != nil {
					u.onPTRNotAuth()
				}
				return nil
			}
			return fmt.Errorf("ddns: reverse delete PTR %s: %w", rec.PTRName, err)
		}
	}
	return nil
}

func (u *rfc2136Updater) sendRemoveAuxiliaryDHCID(ctx context.Context, zone string, forwardRR dns.RR, keepDHCID, keepSiblingMarker bool) error {
	switch u.conflictPolicy {
	case "replace-owned":
		if keepDHCID {
			return nil
		}
		dhcid, hasDHCID := u.dhcidForRR(forwardRR)
		if !hasDHCID {
			return nil
		}
		toRemove := []dns.RR{dhcid}
		if legacy, ok := u.legacyDHCIDForRR(forwardRR); ok {
			// #16591 / #20385: remove both the device DHCID and any distinct
			// co-resident legacy DHCID of the same identity (exact-RR removal
			// of an absent RR is an RFC 2136 no-op, matching sendRemoveForward).
			toRemove = append(toRemove, legacy)
		}
		return u.sendRemoveRRs(ctx, zone, toRemove)
	case "skip-existing", "strict-fail":
		if keepSiblingMarker {
			return nil
		}
		marker, ok := u.ownDHCIDRR(forwardRR)
		if !ok {
			return nil
		}
		if err := u.sendRemove(ctx, zone, marker); err != nil {
			return err
		}
		if u.namedMarker(forwardRR.Header().Name) != nil &&
			dns.CanonicalName(u.siblingMarkerRR.Hdr.Name) == dns.CanonicalName(forwardRR.Header().Name) {
			u.siblingMarkerRR = nil
		}
		return nil
	default:
		return fmt.Errorf("ddns: invalid conflict-policy %q (valid: replace-owned, skip-existing, strict-fail); refusing auxiliary DELETE of %s", u.conflictPolicy, forwardRR.Header().Name)
	}
}

func (u *rfc2136Updater) sendRemoveRRs(ctx context.Context, zone string, rrs []dns.RR) error {
	m := new(dns.Msg)
	m.SetUpdate(dns.Fqdn(zone))
	m.Remove(rrs)
	resp, err := u.exchange(ctx, m)
	if err != nil {
		return err
	}
	switch resp.Rcode {
	case dns.RcodeSuccess, dns.RcodeNXRrset, dns.RcodeNameError:
		return nil
	default:
		return rcodeError(resp.Rcode)
	}
}
