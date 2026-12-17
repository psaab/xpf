package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
)

const (
	maxPeerPDPIODeprecateLifetime = 7200 * time.Second
	// peerPDPIORefreshInterval bounds deduplication so an unchanged active
	// delegation whose ValidRemaining stays at or above the 7200s cap (or is
	// renewed above it) is republished well before the standby's 7200s retention
	// window expires (#20612).
	peerPDPIORefreshInterval = maxPeerPDPIODeprecateLifetime / 2
)

// wirePeerPDPIOSyncCallbacks registers the SessionSync receiver callback for
// peer RG-scoped DHCPv6-PD PIO handoffs (#20144). When the peer sends its
// active PD PIOs, wake the cluster RA reconciler if this node already owns the
// RG so deprecation PIOs are emitted without waiting for the next 2s tick.
func (d *Daemon) wirePeerPDPIOSyncCallbacks(ss *cluster.SessionSync) {
	if d == nil || ss == nil {
		return
	}
	ss.OnPeerPDPIOReceived = func(_ []cluster.PeerPDPIOEntry) {
		if d.reconcileNowCh != nil {
			select {
			case d.reconcileNowCh <- struct{}{}:
			default:
			}
		}
	}
}

// buildActiveRGPDPIOEntries collects active PD-derived sub-prefixes that this
// node currently owns via an active RG-scoped RETH RA interface (#20144).
func (d *Daemon) buildActiveRGPDPIOEntries(cfg *config.Config, now time.Time) []cluster.PeerPDPIOEntry {
	if d == nil || cfg == nil || cfg.Chassis.Cluster == nil || d.dhcp == nil {
		return nil
	}
	livePDs, _ := d.dhcp.DelegatedAndDeprecatedPrefixesForRA()
	if len(livePDs) == 0 {
		return nil
	}
	masters := d.snapshotRethMasterState()
	rgOwners := cfg.RethRGOwners()
	seen := make(map[string]int)
	var out []cluster.PeerPDPIOEntry
	for _, mapping := range livePDs {
		rgID, owned := cfg.RefRGFromOwners(mapping.RAIface, rgOwners)
		if !owned || rgID <= 0 || !masters[rgID] {
			continue
		}
		subPrefix := dhcp.DeriveSubPrefix(mapping.Prefix, mapping.SubPrefLen)
		if !subPrefix.IsValid() || !subPrefix.Addr().Is6() {
			continue
		}
		remValid := maxPeerPDPIODeprecateLifetime
		if mapping.ValidLifetime > 0 {
			_, rem := mapping.RemainingLifetimes(now)
			if rem <= 0 && !mapping.Obtained.IsZero() {
				continue
			}
			if mapping.Obtained.IsZero() {
				rem = mapping.ValidLifetime
			}
			if rem < remValid {
				remValid = rem
			}
		}
		if remValid <= 0 {
			continue
		}
		masked := subPrefix.Masked()
		key := mapping.RAIface + "|" + masked.String()
		if idx, dup := seen[key]; dup {
			if remValid > out[idx].ValidRemaining {
				out[idx].ValidRemaining = remValid
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, cluster.PeerPDPIOEntry{
			RAIface:        mapping.RAIface,
			Prefix:         masked,
			ValidRemaining: remValid,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RAIface != out[j].RAIface {
			return out[i].RAIface < out[j].RAIface
		}
		return out[i].Prefix.String() < out[j].Prefix.String()
	})
	return out
}

func peerPDPIOEntriesDigest(entries []cluster.PeerPDPIOEntry) string {
	h := sha256.New()
	for _, e := range entries {
		// Bucket to 60s so periodic 2s ticks do not resend unchanged active
		// delegations, while renewals or prefix changes immediately push.
		bucket := int64(e.ValidRemaining / time.Minute)
		fmt.Fprintf(h, "%s|%s|%d\n", e.RAIface, e.Prefix.Masked().String(), bucket)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// invalidatePDPIOSyncCache clears the deduplication cache for outbound PD PIO
// handoffs and wakes the cluster RA reconciler so a newly connected or
// capability-learned peer receives active RG prefixes immediately (#20144).
func (d *Daemon) invalidatePDPIOSyncCache() {
	if d == nil {
		return
	}
	d.pdPIOSyncMu.Lock()
	d.lastSentPDPIOSync = nil
	d.lastSentPDPIOHash = ""
	d.lastSentPDPIOAt = time.Time{}
	d.pdPIOSyncMu.Unlock()
	if d.reconcileNowCh != nil {
		select {
		case d.reconcileNowCh <- struct{}{}:
		default:
		}
	}
}

// publishActiveRGPDPIOs pushes this node's active RG-owned PD PIOs to the HA
// peer when changed or on a new SessionSync generation (#20144). Never pushes
// an empty list on demotion so the peer retains the last advertised prefix for
// bounded RFC 9096 §3.5 deprecation on takeover.
func (d *Daemon) publishActiveRGPDPIOs(cfg *config.Config) {
	if d == nil || cfg == nil || cfg.Chassis.Cluster == nil || d.inBootstrap() || d.directVIPShuttingDown.Load() {
		return
	}
	ss := d.getSessionSync()
	if ss == nil {
		return
	}
	now := timeNowForRA()
	entries := d.buildActiveRGPDPIOEntries(cfg, now)
	if len(entries) == 0 {
		return
	}
	digest := peerPDPIOEntriesDigest(entries)
	d.pdPIOSyncMu.Lock()
	if d.lastSentPDPIOSync == ss &&
		d.lastSentPDPIOHash == digest &&
		!d.lastSentPDPIOAt.IsZero() &&
		now.Sub(d.lastSentPDPIOAt) < peerPDPIORefreshInterval {
		d.pdPIOSyncMu.Unlock()
		return
	}
	d.pdPIOSyncMu.Unlock()
	if ss.QueuePDPIOSnapshot(entries) {
		d.pdPIOSyncMu.Lock()
		d.lastSentPDPIOSync = ss
		d.lastSentPDPIOHash = digest
		d.lastSentPDPIOAt = now
		d.pdPIOSyncMu.Unlock()
	}
}

// mergePeerDeprecatedPDPIOs merges peer-advertised RG-scoped PD prefixes that
// this node does NOT actively serve into buildRAConfigs as PreferredLifetime=0,
// bounded-ValidLifetime deprecation PIOs (#20144). Active prefixes on this node
// are never deprecated, and existing RA configs retain their normal
// RouterLifetime so no RouterLifetime=0 goodbye kills the shared default route.
func (d *Daemon) mergePeerDeprecatedPDPIOs(
	cfg *config.Config,
	now time.Time,
	activePrefixesByRA map[string]map[netip.Prefix]bool,
	raByIface map[string]*config.RAInterfaceConfig,
	result *[]*config.RAInterfaceConfig,
) {
	if d == nil || cfg == nil || cfg.Chassis.Cluster == nil {
		return
	}
	ss := d.getSessionSync()
	if ss == nil {
		return
	}
	peerEntries := ss.PeerPDPIOs(now)
	if len(peerEntries) == 0 {
		return
	}
	rgOwners := cfg.RethRGOwners()
	for _, entry := range peerEntries {
		if !entry.Prefix.IsValid() || !entry.Prefix.Addr().Is6() || entry.ValidRemaining <= 0 {
			continue
		}
		rgID, isRG := cfg.RefRGFromOwners(entry.RAIface, rgOwners)
		if !isRG || rgID <= 0 {
			continue
		}
		key := cfg.ResolveKernelIfName(entry.RAIface)
		masked := entry.Prefix.Masked()
		if activePrefixesByRA[key][masked] {
			continue
		}
		validSec := int(entry.InitialValid.Seconds())
		if validSec <= 0 {
			validSec = int(entry.ValidRemaining.Seconds())
		}
		if validSec <= 0 {
			validSec = 1
		}
		if maxSec := int(maxPeerPDPIODeprecateLifetime.Seconds()); validSec > maxSec {
			validSec = maxSec
		}
		pfx := &config.RAPrefix{
			Prefix:           masked.String(),
			OnLink:           true,
			Autonomous:       true,
			Delegated:        true,
			ValidLifetime:    validSec,
			PreferredLife:    0,
			PreferredLifeSet: true,
		}
		if !entry.ExpiresAt.IsZero() {
			pfx.ValidExpiresAt = entry.ExpiresAt.UnixNano()
			if mono, ok := config.MonotonicExpiryNanos(entry.ExpiresAt); ok {
				pfx.ValidExpiresAtMono = mono
				pfx.ValidExpiresAtMonoSet = true
			}
		}
		if existing, ok := raByIface[key]; ok {
			// Skip if an equivalent deprecated PIO is already present.
			dup := false
			for _, ep := range existing.Prefixes {
				if ep != nil && ep.Prefix == pfx.Prefix {
					dup = true
					break
				}
			}
			if dup {
				continue
			}
			existing.Prefixes = append(existing.Prefixes, pfx)
		} else {
			// Emit PIO deprecation on the RG-owned RETH without forcing
			// DefaultLifetime=0 so the shared router identity is preserved.
			raCfg := &config.RAInterfaceConfig{
				Interface: entry.RAIface,
				Prefixes:  []*config.RAPrefix{pfx},
			}
			raByIface[key] = raCfg
			*result = append(*result, raCfg)
		}
		slog.Debug("DHCPv6 PD: deprecating peer predecessor prefix on HA failover",
			"prefix", masked, "interface", entry.RAIface, "rg", rgID)
	}
}
