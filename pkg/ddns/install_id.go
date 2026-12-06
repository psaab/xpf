package ddns

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// ClusterInstallIdentity carries the shared HA cluster material used to
// derive a deterministic, cluster-scoped Cloudflare install-id when a
// provider's `install-id` leaf is unpinned (#19287). Both HA peers
// receive identical cluster configuration via config-sync, so deriving
// the unpinned install-id from the cluster's shared secret ensures HA
// failover keeps one logical writer without manual pinning, while
// independent clusters (distinct secrets) still derive distinct tags.
// AltSecret supports rolling control-link-auth-key rotation: records
// stamped under the alternate key remain recognized as owned by this
// cluster so renumber and withdraw stay seamless during key rollover.
type ClusterInstallIdentity struct {
	ClusterID int
	Secret    string
	AltSecret string
}

// DeriveClusterInstallID derives a deterministic 32-lowercase-hex
// Cloudflare install-id from a shared HA cluster secret, cluster ID, and
// provider name (#19287). Returns "" when secret is empty — an unguessable
// shared secret is required so two independent unkeyed clusters with the
// same cluster-id never collide and an unauthenticated third party cannot
// predict the ownership tag.
func DeriveClusterInstallID(clusterID int, secret, providerName string) string {
	if secret == "" {
		return ""
	}
	var sb strings.Builder
	writeField := func(s string) { fmt.Fprintf(&sb, "%d:%s|", len(s), s) }
	writeField("xpf-ddns-cf-install-id-v1")
	writeField(strconv.Itoa(clusterID))
	writeField(providerName)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(sb.String()))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:cfInstallIDLen/2])
}

// SetClusterInstallIdentity updates the shared HA cluster material used to
// derive unpinned Cloudflare install-ids (#19287). Safe to call before
// Reconcile or WithdrawForReset; zero value selects standalone (persisted
// random mint) mode.
func (m *SurfaceAManager) SetClusterInstallIdentity(id ClusterInstallIdentity) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clusterIdentity = id
}

// resolveProviderInstallID returns a copy of p carrying this install's
// effective Cloudflare install-id together with any prior install-ids
// that THIS install itself previously stamped for p (#19287, #19288).
//
// Precedence for the active install-id (Cloudflare providers only):
//  1. Explicit committed p.InstallID (always wins verbatim).
//  2. Cluster-derived ID from m.clusterIdentity.Secret (HA peers agree).
//  3. In-memory cached / durably persisted minted ID for p.Name.
//  4. owned.InstallID (the ID that stamped the existing record).
//  5. Fresh random mint via EnsureInstallID (only when allowMint is true),
//     cached in m.mintedInstallIDs and recorded in m.state for durable
//     persistence on the next save.
//
// Caller holds m.mu. The catalog entry p is never mutated.
func (m *SurfaceAManager) resolveProviderInstallID(p *config.DDNSProvider, owned *ownedRecord, allowMint bool) (*config.DDNSProvider, []string, error) {
	if p == nil || p.Backend != "cloudflare" {
		return p, nil, nil
	}
	var candidates []string
	addPrior := func(id string) {
		if !validInstallID(id) {
			return
		}
		for _, c := range candidates {
			if c == id {
				return
			}
		}
		candidates = append(candidates, id)
	}
	if owned != nil {
		addPrior(owned.InstallID)
		addPrior(owned.PriorInstallID)
	}
	if m.mintedInstallIDs != nil {
		addPrior(m.mintedInstallIDs[p.Name])
	}
	if m.state != nil {
		if persisted, ok := m.state.installID(p.Name); ok {
			addPrior(persisted)
		}
	}
	if alt := DeriveClusterInstallID(m.clusterIdentity.ClusterID, m.clusterIdentity.AltSecret, p.Name); alt != "" {
		addPrior(alt)
	}
	if curCluster := DeriveClusterInstallID(m.clusterIdentity.ClusterID, m.clusterIdentity.Secret, p.Name); curCluster != "" {
		addPrior(curCluster)
	}

	var active string
	switch {
	case validInstallID(p.InstallID):
		active = p.InstallID
	case m.clusterIdentity.Secret != "":
		active = DeriveClusterInstallID(m.clusterIdentity.ClusterID, m.clusterIdentity.Secret, p.Name)
	default:
		if m.mintedInstallIDs == nil {
			m.mintedInstallIDs = map[string]string{}
		}
		if id, ok := m.mintedInstallIDs[p.Name]; ok && validInstallID(id) {
			active = id
		} else if m.state != nil {
			if id, ok := m.state.installID(p.Name); ok && validInstallID(id) {
				m.mintedInstallIDs[p.Name] = id
				active = id
			}
		}
		if active == "" && owned != nil && validInstallID(owned.InstallID) {
			active = owned.InstallID
		}
		if active == "" && allowMint {
			cp := *p
			if _, err := EnsureInstallID(&cp); err != nil {
				return nil, nil, err
			}
			active = cp.InstallID
			m.mintedInstallIDs[p.Name] = active
			if m.state != nil {
				m.state.setInstallID(p.Name, active)
			}
		}
	}

	var priors []string
	for _, c := range candidates {
		if c != active {
			priors = append(priors, c)
		}
	}
	if active == p.InstallID {
		return p, priors, nil
	}
	cp := *p
	cp.InstallID = active
	return &cp, priors, nil
}

// providerWithInstallID returns a copy of p carrying this install's
// durable Cloudflare install-id (#16585, #19287), minting and staging
// persistence on first use when unpinned. Caller holds m.mu. The catalog
// entry p is never mutated.
func (m *SurfaceAManager) providerWithInstallID(p *config.DDNSProvider) *config.DDNSProvider {
	resolved, _, err := m.resolveProviderInstallID(p, nil, true)
	if err != nil {
		return p
	}
	return resolved
}

// attachCloudflarePriorInstallIDs registers prior install-ids that THIS
// install itself previously stamped onto a resolved Cloudflare backend so
// renumber and withdraw cleanly handle pin transitions and rolling HA key
// rotation (#19287).
func attachCloudflarePriorInstallIDs(u DNSUpdater, p *config.DDNSProvider, priorIDs ...string) {
	cf, ok := u.(*cloudflareBackend)
	if !ok || p == nil {
		return
	}
	for _, id := range priorIDs {
		cf.addPriorInstallID(p, id)
	}
}

type resetWithdrawCtxKey struct{}

// withResetWithdraw marks ctx as a factory-reset withdrawal (#19288).
// Backends that enforce tag-scoped ownership (Cloudflare) use this to
// fail closed rather than silently returning nil when an unmatched
// xpf-managed record exists at the exact owned (FQDN, type, content).
func withResetWithdraw(ctx context.Context) context.Context {
	return context.WithValue(ctx, resetWithdrawCtxKey{}, true)
}

func isResetWithdraw(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(resetWithdrawCtxKey{}).(bool)
	return v
}
