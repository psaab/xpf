package ddns

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// surface_a_authority.go holds Surface A's authority-aware adoption index
// (#19911) and per-pass, mutation-aware sibling-family withdrawal authority
// index (#19912, #19914). Extracted from surface_a.go to keep the core engine
// focused and bounded.

type surfaceAPolicyLiveFPs struct {
	hasUnknown bool
	known      map[string]struct{}
}

// surfaceAAdoptionIndex indexes live still-configured Surface A ownership rows
// so Pass 2 execution and Pass 2 work counting share one authority-aware
// adoption predicate (#19911). A known conflicting non-empty endpoint
// fingerprint overrides a matching PolicyID, preventing a simultaneous scope
// move + endpoint change from silently discarding old-endpoint ownership.
type surfaceAAdoptionIndex struct {
	byFP     map[string]struct{}
	byPolicy map[string]surfaceAPolicyLiveFPs
}

func buildSurfaceAAdoptionIndex(records map[string]ownedRecord, desired map[string]SurfaceAScope) *surfaceAAdoptionIndex {
	idx := &surfaceAAdoptionIndex{
		byFP:     make(map[string]struct{}, len(desired)),
		byPolicy: make(map[string]surfaceAPolicyLiveFPs, len(desired)),
	}
	for _, owned := range records {
		osc := owned.scopeOf()
		if _, stillConfigured := desired[osc.scopePrefix()]; !stillConfigured {
			continue
		}
		liveName := owned.FQDN + "\x00" + owned.AddrText
		polKey := osc.PolicyID + "\x00" + liveName
		entry := idx.byPolicy[polKey]
		if owned.BackendFingerprint == "" {
			entry.hasUnknown = true
		} else {
			if entry.known == nil {
				entry.known = make(map[string]struct{}, 1)
			}
			entry.known[owned.BackendFingerprint] = struct{}{}
			idx.byFP[owned.BackendFingerprint+"\x00"+liveName] = struct{}{}
		}
		idx.byPolicy[polKey] = entry
	}
	return idx
}

func (idx *surfaceAAdoptionIndex) canAdopt(owned ownedRecord) bool {
	if idx == nil {
		return false
	}
	liveName := owned.FQDN + "\x00" + owned.AddrText
	if owned.BackendFingerprint != "" {
		if _, ok := idx.byFP[owned.BackendFingerprint+"\x00"+liveName]; ok {
			return true
		}
	}
	entry, ok := idx.byPolicy[owned.scopeOf().PolicyID+"\x00"+liveName]
	if !ok {
		return false
	}
	if owned.BackendFingerprint == "" || entry.hasUnknown {
		return true
	}
	_, sameFP := entry.known[owned.BackendFingerprint]
	return sameFP
}

type siblingIndexKey struct {
	authority string
	fqdn      string
	family    int
}

type surfaceASiblingIndex struct {
	catalog map[string]*config.DDNSProvider
	counts  map[siblingIndexKey]int
}

func mergeSurfaceAProviderCatalog(scopes []SurfaceAScope, catalog map[string]*config.DDNSProvider) map[string]*config.DDNSProvider {
	if len(scopes) == 0 {
		return catalog
	}
	merged := make(map[string]*config.DDNSProvider, len(catalog)+len(scopes))
	for k, v := range catalog {
		if v != nil {
			merged[k] = v
		}
	}
	for _, sc := range scopes {
		if sc.Provider == nil {
			continue
		}
		pid := sc.Key.PolicyID
		if pid == "" {
			pid = sc.Provider.Name
		}
		if pid != "" {
			if _, exists := merged[pid]; !exists {
				merged[pid] = sc.Provider
			}
		}
	}
	return merged
}

// providerWithdrawAuthorityKey computes an ephemeral in-memory authority key
// combining backend, resolved endpoint, and account credentials so distinct
// provider labels aliasing the exact same hostname-wide provider endpoint and
// account share one sibling-family withdrawal guard (#19912) while different
// accounts on the same endpoint remain independent. Never persisted or logged.
func providerWithdrawAuthorityKey(p *config.DDNSProvider) (string, bool) {
	if p == nil {
		return "", false
	}
	backend := strings.ToLower(strings.TrimSpace(p.Backend))
	if backend == "" {
		backend = "rfc2136"
	}
	hashFields := func(fields ...string) string {
		h := sha256.New()
		for _, f := range fields {
			fmt.Fprintf(h, "%d:%s|", len(f), f)
		}
		return "auth:" + hex.EncodeToString(h.Sum(nil))
	}
	switch backend {
	case "dyndns2":
		ep, err := resolveDyndns2Endpoint(p)
		if err != nil || ep == "" {
			return "", false
		}
		return hashFields("dyndns2", ep, p.Username, p.Password.Reveal()), true
	case "duckdns":
		ep := resolveDuckDNSEndpoint(p)
		tok := p.APIToken.Reveal()
		if tok == "" {
			return "", false
		}
		return hashFields("duckdns", ep, tok), true
	case "rfc2136":
		if p.UpdateServer == "" {
			return "", false
		}
		return hashFields("rfc2136", p.UpdateServer), true
	case "cloudflare":
		if p.Zone == "" || p.APIToken.Reveal() == "" {
			return "", false
		}
		return hashFields("cloudflare", p.Zone, p.APIToken.Reveal()), true
	case "route53":
		if p.HostedZoneID == "" {
			return "", false
		}
		return hashFields("route53", p.HostedZoneID, p.AWSRegion, p.AWSAccessKeyID, p.AWSSecretAccessKey.Reveal()), true
	case "generic":
		if p.URLTemplate == "" {
			return "", false
		}
		return hashFields("generic", p.URLTemplate, p.Username, p.Password.Reveal()), true
	default:
		return "", false
	}
}

func surfaceASiblingAuthorityKey(owned ownedRecord, catalog map[string]*config.DDNSProvider) string {
	pid := owned.scopeOf().PolicyID
	if p := catalog[pid]; p != nil {
		catFP := backendFingerprint(p)
		if owned.BackendFingerprint == "" || catFP == "" || owned.BackendFingerprint == catFP {
			if key, ok := providerWithdrawAuthorityKey(p); ok {
				return key
			}
		}
	}
	return "policy:" + pid + "\x00" + owned.BackendFingerprint
}

func newSurfaceASiblingIndex(records map[string]ownedRecord, catalog map[string]*config.DDNSProvider) *surfaceASiblingIndex {
	idx := &surfaceASiblingIndex{
		catalog: catalog,
		counts:  make(map[siblingIndexKey]int, len(records)),
	}
	for _, r := range records {
		idx.add(r)
	}
	return idx
}

func (idx *surfaceASiblingIndex) keyFor(r ownedRecord) siblingIndexKey {
	return siblingIndexKey{
		authority: surfaceASiblingAuthorityKey(r, idx.catalog),
		fqdn:      canonicalDDNSName(r.FQDN),
		family:    r.Family,
	}
}

func (idx *surfaceASiblingIndex) add(r ownedRecord) {
	if idx == nil {
		return
	}
	idx.counts[idx.keyFor(r)]++
}

func (idx *surfaceASiblingIndex) remove(r ownedRecord) {
	if idx == nil {
		return
	}
	k := idx.keyFor(r)
	if n := idx.counts[k]; n <= 1 {
		delete(idx.counts, k)
	} else {
		idx.counts[k] = n - 1
	}
}

func (idx *surfaceASiblingIndex) clear() {
	if idx == nil {
		return
	}
	clear(idx.counts)
}

func (idx *surfaceASiblingIndex) hasOppositeFamily(owned ownedRecord) bool {
	if idx == nil {
		return false
	}
	oppFamily := 6
	if owned.Family == 6 {
		oppFamily = 4
	}
	k := siblingIndexKey{
		authority: surfaceASiblingAuthorityKey(owned, idx.catalog),
		fqdn:      canonicalDDNSName(owned.FQDN),
		family:    oppFamily,
	}
	return idx.counts[k] > 0
}

// registerSiblingIndexLocked registers a per-pass sibling index on m so
// concurrent Reconcile / WithdrawForReset passes that interleave while m.mu is
// dropped across providerIO/observeIO each retain and unregister only their
// own index, while every ownership mutation updates all active indices
// (#19912, #19914). Caller holds m.mu.
func (m *SurfaceAManager) registerSiblingIndexLocked(catalog map[string]*config.DDNSProvider) (*surfaceASiblingIndex, func()) {
	idx := newSurfaceASiblingIndex(m.state.records, catalog)
	if m.activeSiblingIndexes == nil {
		m.activeSiblingIndexes = make(map[*surfaceASiblingIndex]struct{}, 1)
	}
	m.activeSiblingIndexes[idx] = struct{}{}
	return idx, func() {
		delete(m.activeSiblingIndexes, idx)
	}
}

func (m *SurfaceAManager) clearActiveSiblingIndexesLocked() {
	for idx := range m.activeSiblingIndexes {
		idx.clear()
	}
}

func (m *SurfaceAManager) statePutLocked(r ownedRecord) {
	if len(m.activeSiblingIndexes) > 0 {
		prev, exists := m.state.get(r.scopeOf(), r.Identity, r.Address)
		for idx := range m.activeSiblingIndexes {
			if exists {
				idx.remove(prev)
			}
			idx.add(r)
		}
	}
	m.state.put(r)
}

func (m *SurfaceAManager) stateDeleteLocked(scope ScopeKey, identity, address string) {
	if len(m.activeSiblingIndexes) > 0 {
		if prev, exists := m.state.get(scope, identity, address); exists {
			for idx := range m.activeSiblingIndexes {
				idx.remove(prev)
			}
		}
	}
	m.state.delete(scope, identity, address)
}

// siblingFamilyOwnedLocked reports whether ANOTHER owned record shares this
// record's published FQDN and hostname-wide withdrawal authority under the
// OPPOSITE address family — including provider aliases targeting the same
// endpoint and account (#3738, #19912). Uses the calling pass's own live
// sibling index when provided (O(1), zero sorting, safe across concurrent
// passes, #19914) and falls back to an unsorted scan over m.state.records
// outside a pass. Caller holds m.mu.
func (m *SurfaceAManager) siblingFamilyOwnedLocked(owned ownedRecord, siblingIdx *surfaceASiblingIndex) bool {
	if siblingIdx != nil {
		return siblingIdx.hasOppositeFamily(owned)
	}
	auth := surfaceASiblingAuthorityKey(owned, nil)
	fqdn := canonicalDDNSName(owned.FQDN)
	for _, r := range m.state.records {
		if r.Family == owned.Family {
			continue
		}
		if surfaceASiblingAuthorityKey(r, nil) != auth {
			continue
		}
		if canonicalDDNSName(r.FQDN) == fqdn {
			return true
		}
	}
	return false
}
