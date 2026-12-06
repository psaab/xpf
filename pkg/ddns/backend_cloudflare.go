package ddns

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/psaab/xpf/pkg/config"
)

// backend_cloudflare.go: the Cloudflare API DDNS backend (#2691 P3, plan
// §5.2). Authenticates with an API TOKEN (Authorization: Bearer) and publishes a
// single A/AAAA record through the Cloudflare DNS API. The flow mirrors inadyn's
// `setup`+`request` model:
//
//  1. setup  — resolve the zone id from the configured zone name (GET /zones).
//  2. find   — GET /zones/{zid}/dns_records?type=&name= for the existing record.
//  3. update — PATCH the existing record's content, OR POST a new record.
//
// Rate-limit discipline (plan §8.3): the Surface A engine only calls Upsert on a
// CHANGE or a forced-refresh, so a steady WAN address generates at most one
// Cloudflare update per forced-refresh interval — far under the ~1200 req/5min
// limit. A 429 is classified errHTTPRateLimited and the engine backs off.
//
// Implements the SAME DNSUpdater interface as rfc2136; the Surface A engine
// drives it identically.

// cloudflareAPIBase is the production API root. Overridable per-instance (the
// apiBase field) so httptest can point the backend at a mock server.
const cloudflareAPIBase = "https://api.cloudflare.com/client/v4"

type cloudflareBackend struct {
	name    string
	apiBase string
	token   string // revealed at construction; never logged
	zone    string // zone NAME (e.g. example.net); id resolved at update time
	client  *http.Client
	// ownerID is this backend's stable instance identity ("inst/<hex>",
	// see cfOwnerID); instanceTag is the full comment this instance
	// stamps and owns. legacyTag is the pre-#16585 zone-hash tag
	// ("xpf-managed:prov/<endpoint-fingerprint>") this install stamped
	// before the per-install component existed; rows carrying it are
	// read as legacy (value-scoped fallback only, never owned).
	ownerID     string
	instanceTag string
	legacyTag   string
	// priorTags holds additional instance tags that THIS install itself
	// previously stamped (e.g. a record's persisted ownedRecord.InstallID
	// after the operator later pinned a new install-id, or the alternate
	// HA cluster key during rolling control-link-auth-key rotation — #19287).
	// Another independent install's tag is never added here.
	priorTags map[string]struct{}
	// created tracks the (zoneID, recordID) of rows THIS backend instance
	// POSTed, keyed "zoneID/id" (#16086 A10-16). It is the "self-created"
	// half of the withdraw ownership test for rows that predate the
	// comment tag or whose provider drops the comment: those rows are
	// untagged, so only this in-process memory proves xpf created them.
	// Losing it (restart, or a rebuilt backend — backends are resolved
	// per reconcile) demotes those rows to the legacy value-scoped
	// fallback in DeleteLease, WITH a warning; it can never promote a
	// foreign row.
	mu      sync.Mutex
	created map[string]struct{}
}

func (b *cloudflareBackend) trackCreated(zoneID, id string) {
	if id == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.created == nil {
		b.created = map[string]struct{}{}
	}
	b.created[zoneID+"/"+id] = struct{}{}
}

func (b *cloudflareBackend) selfCreated(zoneID, id string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.created[zoneID+"/"+id]
	return ok
}

// newCloudflareBackend resolves a provider-catalog entry into a live Cloudflare
// backend. A missing api-token or zone is a hard error so the manager falls back
// to no-op (logged) rather than issuing unauthenticated requests. A non-nil
// client is reused (the cached reconcile-path client, #2904); nil builds a
// fresh bound client.
func newCloudflareBackend(p *config.DDNSProvider, client *http.Client) (*cloudflareBackend, error) {
	if p == nil {
		return nil, fmt.Errorf("ddns cloudflare: nil provider")
	}
	token := p.APIToken.Reveal()
	if token == "" {
		return nil, fmt.Errorf("ddns cloudflare: provider %q has no api-token", p.Name)
	}
	if strings.TrimSpace(p.Zone) == "" {
		return nil, fmt.Errorf("ddns cloudflare: provider %q has no zone", p.Name)
	}
	base := cloudflareAPIBase
	if s := strings.TrimSpace(p.Server); s != "" {
		base = strings.TrimRight(s, "/")
	}
	// Bind the dial to the configured source-address/interface/VRF (#2846). A
	// malformed source-address is a hard error so we degrade to no-op rather than
	// publish from the wrong source. A cached client (#2904) is reused when the
	// reconcile path supplies one; nil builds a fresh bound client.
	client, err := ensureProviderHTTPClient(p, client)
	if err != nil {
		return nil, fmt.Errorf("ddns cloudflare: provider %q: %w", p.Name, err)
	}
	ownerID := cfOwnerID(p)
	return &cloudflareBackend{
		name:        p.Name,
		apiBase:     base,
		token:       token,
		zone:        strings.TrimSuffix(strings.TrimSpace(p.Zone), "."),
		client:      client,
		ownerID:     ownerID,
		instanceTag: cfInstanceTag(ownerID),
		legacyTag:   cfLegacyZoneTag(p),
	}, nil
}

// cfEnvelope is the common Cloudflare response envelope.
type cfEnvelope struct {
	Success    bool            `json:"success"`
	Errors     []cfMessage     `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo cfResultInfo    `json:"result_info"`
}

// cfResultInfo carries Cloudflare's list pagination metadata. Absent on
// non-list endpoints (all fields zero), which listRecords treats as "single
// page" via its result-count fallback.
type cfResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
	TotalPages int `json:"total_pages"`
}

type cfMessage struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cfZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type cfRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Comment string `json:"comment"`
}

// Cloudflare record-comment ownership (#16086 A10-16, folded per the
// PR #16114 hostile reviews; per-install component #16585).
//
// A record comment is the only durable per-row ownership proof Cloudflare
// offers: unlike a Route 53 RRset member, a Cloudflare row is individually
// addressable and its comment rides with the row. A bare product marker
// ("xpf-managed") is NOT ownership: every xpf instance stamps the same
// literal, so one xpf would adopt and withdraw another independent xpf's
// record. The comment therefore carries a STABLE PER-INSTALL identity:
//
//	xpf-managed:inst/<install-hash>   instance-owned (cfInstanceTagPrefix)
//	xpf-managed:prov/<endpoint-hash>  legacy zone-hash tag (pre-#16585)
//	xpf-managed                       legacy bare tag (pre-fold records)
//
// <install-hash> is an FNV-1a hash of "inst1|<install-id>|<endpoint-
// fingerprint>". The install-id is a durable random id minted once per
// install (see EnsureInstallID / the `install-id` provider leaf): it
// lives in committed config, so an HA pair that shares the committed
// config shares the id — one logical writer — while two INDEPENDENT
// installs on the SAME zone (same endpoint fingerprint, the shape the
// pre-#16585 zone-hash tag could not distinguish) mint different ids
// and therefore different tags. It is deliberately NOT random per
// construction (backends are rebuilt every reconcile, so a per-construction
// random would orphan every record xpf creates) and NOT per-process state.
//
// LEGACY READ (#16585): rows stamped with the pre-#16585 zone-hash tag
// (this provider's exact legacy tag, cfLegacyZoneTag) are classified
// cfTagLegacy, NOT cfTagOtherXPF: they were published by THIS endpoint
// identity before the per-install component existed, so withdrawing
// them only through the logged value-scoped fallback (DeleteLease /
// deleteStalePrev) keeps them reachable without granting ownership.
// They are never adopted, never PATCHed, and never silently deleted.
// Any OTHER "xpf-managed:..." tag (a different install's inst/ tag, or
// another endpoint's prov/ tag) stays cfTagOtherXPF — foreign, never a
// fallback candidate. Routers that deliberately share one install-id
// ARE one owner by construction; that residual is documented, not
// silently assumed.
//
// Ownership test (b.ownsRow): a row is xpf-owned ONLY when its comment
// is exactly THIS install's tag, or this backend instance created it
// in-process (b.created). A row tagged by a DIFFERENT install, a legacy
// row, and an untagged row are all FOREIGN for ownership purposes:
// never adopted, never PATCHed, never silently deleted. Legacy rows
// are withdrawn only through the logged value-scoped fallback (see
// DeleteLease / deleteStalePrev).
const (
	cfLegacyComment       = "xpf-managed"
	cfInstanceTagPrefix   = "xpf-managed:"
	cfInstanceTagInstall  = "inst/"
	cfInstanceTagProvider = "prov/"
)

// cfOwnerID derives the stable per-install identity for a provider
// catalog entry: "inst/" + a hash of the durable install-id and the
// credential-free endpoint fingerprint. Two installs with different
// InstallIDs on one zone derive different ids; an HA pair sharing the
// committed InstallID derives the same id. A provider with no
// InstallID (direct construction without EnsureInstallID, e.g. unit
// tests) hashes the empty install component deterministically, so
// rebuilt backends still agree.
func cfOwnerID(p *config.DDNSProvider) string {
	if p == nil {
		return cfInstanceTagInstall + "unknown"
	}
	return cfInstanceTagInstall + installFingerprint(p.InstallID, backendFingerprint(p))
}

// installFingerprint hashes the install-id together with the endpoint
// fingerprint under a versioned domain separator, length-prefixed so
// no pair of adjacent fields can alias across the boundary.
func installFingerprint(installID, endpointFP string) string {
	var sb strings.Builder
	writeField := func(s string) { fmt.Fprintf(&sb, "%d:%s|", len(s), s) }
	writeField("inst1")
	writeField(installID)
	writeField(endpointFP)
	h := fnv.New64a()
	_, _ = h.Write([]byte(sb.String()))
	return fmt.Sprintf("fp1-%016x", h.Sum64())
}

// cfLegacyZoneTag is the exact pre-#16585 tag this provider stamped:
// "xpf-managed:prov/<endpoint-fingerprint>". It is computed purely
// from the endpoint fingerprint (no install component) so a backend
// built after the upgrade recognises rows its predecessor published.
func cfLegacyZoneTag(p *config.DDNSProvider) string {
	if p == nil {
		return cfInstanceTagPrefix + cfInstanceTagProvider + "unknown"
	}
	return cfInstanceTagPrefix + cfInstanceTagProvider + backendFingerprint(p)
}

// cfInstanceTag is the exact comment an install stamps on CREATE.
func cfInstanceTag(ownerID string) string { return cfInstanceTagPrefix + ownerID }

func (b *cloudflareBackend) addPriorInstallID(p *config.DDNSProvider, id string) {
	if b == nil || p == nil || !validInstallID(id) {
		return
	}
	tag := cfInstanceTag(cfInstanceTagInstall + installFingerprint(id, backendFingerprint(p)))
	if tag == b.instanceTag {
		return
	}
	if b.priorTags == nil {
		b.priorTags = map[string]struct{}{}
	}
	b.priorTags[tag] = struct{}{}
}

func (b *cloudflareBackend) isPriorOwnTag(comment string) bool {
	if len(b.priorTags) == 0 {
		return false
	}
	_, ok := b.priorTags[comment]
	return ok
}

// cfTagKind classifies a row's comment for ownership decisions.
type cfTagKind int

const (
	cfTagForeign   cfTagKind = iota // untagged, other-instance, or unrelated comment
	cfTagMine                       // exactly this install's active tag
	cfTagPriorMine                  // a prior install-id tag that this install itself stamped (#19287)
	cfTagLegacy                     // bare pre-fold tag, or this endpoint's pre-#16585 zone-hash tag
	cfTagOtherXPF                   // another install's or another endpoint's "xpf-managed:..." tag
)

func (b *cloudflareBackend) tagKind(r cfRecord) cfTagKind {
	switch {
	case r.Comment == b.instanceTag:
		return cfTagMine
	case b.isPriorOwnTag(r.Comment):
		return cfTagPriorMine
	case r.Comment == cfLegacyComment:
		return cfTagLegacy
	case b.legacyTag != "" && r.Comment == b.legacyTag:
		return cfTagLegacy
	case strings.HasPrefix(r.Comment, cfInstanceTagPrefix):
		return cfTagOtherXPF
	default:
		return cfTagForeign
	}
}

// ownsRow reports whether this instance may treat the row as its own:
// its exact active or prior instance tag, or a row this backend instance
// created in-process. Legacy/other-instance/foreign rows are NOT owned.
func (b *cloudflareBackend) ownsRow(zoneID string, r cfRecord) bool {
	kind := b.tagKind(r)
	return kind == cfTagMine || kind == cfTagPriorMine || b.selfCreated(zoneID, r.ID)
}

// cfInstallIDLen is the hex length of a durable install-id: 16 random
// bytes, hex-encoded (see config.ValidateDDNSInstallID).
const cfInstallIDLen = 32

// validInstallID reports whether s is a well-formed install-id. It
// mirrors config.ValidateDDNSInstallID (this package cannot call the
// schema validator without a cycle in intent: the validator gates
// commit, this gates runtime minting).
func validInstallID(s string) bool {
	if len(s) != cfInstallIDLen {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// EnsureInstallID returns p.InstallID when it is already well-formed,
// otherwise mints a fresh durable install-id (16 crypto/rand bytes,
// hex), stamps it onto p, and returns it (#16585). It NEVER replaces a
// valid existing id, so an HA pair that shares the committed config
// keeps one id and rebuilt backends keep owning their records. When the
// `install-id` leaf is unset, SurfaceAManager derives a deterministic
// cluster-shared id in keyed HA clusters (SetClusterInstallIdentity) or
// persists the minted id in the durable Surface A ownership store so it
// survives restarts and is erased on factory reset (#19287). A
// crypto/rand failure returns an error rather than a predictable id: a
// guessable ownership tag would let a stranger pre-stamp rows this
// install would then treat as its own.
func EnsureInstallID(p *config.DDNSProvider) (string, error) {
	if p == nil {
		return "", fmt.Errorf("ddns cloudflare: nil provider")
	}
	if validInstallID(p.InstallID) {
		return p.InstallID, nil
	}
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("ddns cloudflare: mint install-id: %w", err)
	}
	id := hex.EncodeToString(buf[:])
	p.InstallID = id
	return id, nil
}

// maxCFErrors bounds how many envelope errors are rendered. The array length is
// PROVIDER-CHOSEN, so without this the per-message cap is defeated by repetition
// (#6634): a body carrying ten thousand short errors is still an unbounded log
// line. Four is more than any real Cloudflare failure returns.
const maxCFErrors = 4

// cfErrors formats the envelope errors.
//
// The Cloudflare API token is only ever in the request header and is never
// echoed by Cloudflare, so it is not the exposure here. The MESSAGE is: it is
// chosen by the provider, and it was rendered verbatim with %s into an error the
// daemon logs and retains as the provider's lastErr. An API that answers "your
// request was invalid: <the request>" echoes our own update URL back, so the
// text is scrubbed and bounded on the way out (#6634), and the COUNT is bounded
// too — a per-item cap is not a bound when the provider picks the item count.
//
// The numeric Code is rendered as-is: an int cannot carry text.
func cfErrors(env cfEnvelope) string {
	if len(env.Errors) == 0 {
		return "unknown error"
	}
	shown := env.Errors
	extra := 0
	if len(shown) > maxCFErrors {
		extra = len(shown) - maxCFErrors
		shown = shown[:maxCFErrors]
	}
	parts := make([]string, 0, len(shown)+1)
	for _, e := range shown {
		parts = append(parts, fmt.Sprintf("%d:%s", e.Code, scrubProviderText(e.Message)))
	}
	if extra > 0 {
		parts = append(parts, fmt.Sprintf("[+%d more]", extra))
	}
	return strings.Join(parts, "; ")
}

// do issues an authenticated Cloudflare API request and decodes the envelope.
func (b *cloudflareBackend) do(ctx context.Context, method, path string, body any) (cfEnvelope, error) {
	var rdr *bytes.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return cfEnvelope{}, fmt.Errorf("ddns cloudflare: marshal body: %w", err)
		}
		rdr = bytes.NewReader(buf)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, b.apiBase+path, rdr)
	if err != nil {
		// SECURITY: apiBase comes from the `server` leaf UNPARSED, so %w would
		// print whatever credential it carries (#6545).
		return cfEnvelope{}, fmt.Errorf("ddns cloudflare: build request: %s", scrubURLError(err))
	}
	req.Header.Set("Authorization", "Bearer "+b.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "xpf-ddns/1.0")

	code, raw, err := doRequest(ctx, b.client, req)
	if err != nil {
		return cfEnvelope{}, err
	}
	if cerr := classifyHTTPStatus(code); cerr != nil {
		return cfEnvelope{}, fmt.Errorf("ddns cloudflare: %s: %w", b.name, cerr)
	}
	var env cfEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		// SECURITY (#6634): `raw` is a provider-chosen response body, and Go's
		// JSON decoder QUOTES the offending input back — an overflowing numeric
		// field yields "json: cannot unmarshal number 9876543210…" with the
		// complete provider-selected token in it. Withhold the decoder's text
		// the same way the Route 53 XML decode does; the prefix already says
		// which call failed.
		return cfEnvelope{}, fmt.Errorf("ddns cloudflare: %s: decode response: %s",
			b.name, scrubInnerError(err))
	}
	if !env.Success {
		return env, fmt.Errorf("ddns cloudflare: %s: API error: %s", b.name, cfErrors(env))
	}
	return env, nil
}

// resolveZoneID fetches the zone id for the configured zone name (the setup step).
func (b *cloudflareBackend) resolveZoneID(ctx context.Context) (string, error) {
	q := url.Values{}
	q.Set("name", b.zone)
	env, err := b.do(ctx, http.MethodGet, "/zones?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	var zones []cfZone
	if err := json.Unmarshal(env.Result, &zones); err != nil {
		// SECURITY (#6634): as in do() — the decoder quotes provider-chosen
		// input back, and env.Result came off the wire.
		return "", fmt.Errorf("ddns cloudflare: %s: decode zones: %s",
			b.name, scrubInnerError(err))
	}
	for _, z := range zones {
		if strings.EqualFold(z.Name, b.zone) {
			return z.ID, nil
		}
	}
	return "", fmt.Errorf("ddns cloudflare: %s: zone %q not found for this token", b.name, b.zone)
}

// listRecords returns ALL A/AAAA records Cloudflare holds for the FQDN+type.
// Returning the full set (rather than recs[0]) is the basis for both the
// upsert content-match and — critically — the ownership-scoped delete: a name
// can carry several records of one type, and recs[0] is an API-ordering
// artifact, not a statement of which row xpf owns (#2770).
func (b *cloudflareBackend) listRecords(ctx context.Context, zoneID, rtype, fqdn string) ([]cfRecord, error) {
	// Paginate (#4909). The dns_records list is paginated (default 100/page);
	// the pre-fix single GET returned only page 1, so a name+type carrying more
	// rows than one page hid xpf-owned rows past that page — driving a duplicate
	// create (owned row unseen) or a false "already absent" delete. Walk every
	// page until the API's result_info says we have them all, with a hard page
	// cap as a runaway guard.
	const (
		perPage  = 100
		maxPages = 1000 // 100k rows for one name+type — far beyond any real zone
	)
	var all []cfRecord
	name := strings.TrimSuffix(fqdn, ".")
	for page := 1; page <= maxPages; page++ {
		q := url.Values{}
		q.Set("type", rtype)
		q.Set("name", name)
		q.Set("per_page", strconv.Itoa(perPage))
		q.Set("page", strconv.Itoa(page))
		env, err := b.do(ctx, http.MethodGet, "/zones/"+zoneID+"/dns_records?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		var recs []cfRecord
		if err := json.Unmarshal(env.Result, &recs); err != nil {
			// SECURITY (#6634): as in do() — the decoder quotes provider-chosen
			// input back, and env.Result came off the wire.
			return nil, fmt.Errorf("ddns cloudflare: %s: decode records: %s",
				b.name, scrubInnerError(err))
		}
		all = append(all, recs...)
		// Stop when the API reports the last page. Fall back to a short-page
		// heuristic when result_info is absent (a mock/older API omits it): a
		// page returning fewer than perPage rows is the last one.
		if ri := env.ResultInfo; ri.TotalPages > 0 {
			if page >= ri.TotalPages {
				return all, nil
			}
		} else if len(recs) < perPage {
			return all, nil
		}
	}
	// #6218 item 5: the pre-fix Warn-and-return-nil-error here silently
	// truncated the result set past the cap — the ownership-scoped
	// upsert/delete callers (below) trust listRecords to return EVERY row for
	// the name+type, so a truncated set could hide the row xpf actually owns
	// and drive a duplicate create or a false "already absent" delete (the
	// exact #4909 hazard this function exists to close). Fail loud instead:
	// both callers already propagate a non-nil error and skip the write this
	// cycle rather than acting on a partial list.
	return nil, fmt.Errorf("ddns cloudflare: %s: record list for %s type %s exceeded "+
		"%d pages (%d rows); refusing to act on a possibly-truncated list",
		b.name, name, rtype, maxPages, len(all))
}

// UpsertLease publishes the A/AAAA touching ONLY rows this instance owns
// (#3739, #16086 fold). Ownership is per-INSTANCE (see the tag comment
// above): a row is owned only when it carries this instance's tag or this
// backend instance created it. Every other row — untagged, legacy
// bare-tagged, another instance's, foreign — is never PATCHed and never
// silently deleted. Precedence:
//
//  1. An owned row already carrying the NEW content with the desired TTL
//     → no write to the live row (idempotent re-publish), but owned stale
//     PREVIOUS rows are still cleaned (#10715). Unowned rows never
//     satisfy this arm.
//  2. An owned row carrying the NEW content with the WRONG TTL → PATCH
//     that owned row in place (#9067). The PATCH payload carries no
//     comment, so it never claims a row by stamping it.
//  3. Else an owned row carrying xpf's PREVIOUS value → PATCH it in
//     place (renumber of xpf's own row).
//  4. Else → POST a NEW row stamped with this instance's tag and tracked
//     as self-created. Unowned rows at the name survive untouched,
//     including an unowned same-content row at any TTL (fold finding 2:
//     the wrong-TTL PATCH adoption is closed — xpf creates alongside).
//
// Stale previous-value cleanup (#10715) follows the SAME discipline:
// owned stale rows are DELETEd; unowned stale candidates are deleted
// only through deleteStalePrev's logged fallback, and only when no owned
// stale row exists (fold finding 3). A different-instance row is never a
// fallback candidate.
//
// Degenerate cases stay correct: a first publish (no prev, empty name)
// POSTs; a first publish onto a name carrying only foreign rows also
// POSTs (coexist, do not clobber). If xpf's prior value is genuinely
// unknown (PrevAddr lost) on a renumber, a new row is POSTed and the old
// xpf row leaks — acceptable, and strictly better than clobbering a
// foreign record.
func (b *cloudflareBackend) UpsertLease(ctx context.Context, rec LeaseDNSRecord) error {
	zoneID, err := b.resolveZoneID(ctx)
	if err != nil {
		return err
	}
	name := strings.TrimSuffix(rec.FQDN, ".")
	content := rec.Addr.Unmap().String()
	ttl := rec.TTL
	if ttl <= 0 {
		ttl = 1 // Cloudflare TTL=1 means "automatic".
	}
	recs, err := b.listRecords(ctx, zoneID, rec.ForwardType, name)
	if err != nil {
		return err
	}
	prevSet := map[string]bool{}
	if rec.PrevAddr.IsValid() {
		prevSet[rec.PrevAddr.Unmap().String()] = true
	}
	for _, p := range rec.PrevAddrs {
		if p.IsValid() {
			prevSet[p.Unmap().String()] = true
		}
	}
	var (
		ownedSameCorrect bool // active-tag/selfCreated row, new content, desired TTL
		patchTarget      string
		priorSameIDs     []string // proven cfTagPriorMine rows already at content (#19287)
		staleOwned       []string
		staleUnowned     []cfRecord
	)
	var prevOwnedID string
	for _, r := range recs {
		kind := b.tagKind(r)
		activeOwned := kind == cfTagMine || b.selfCreated(zoneID, r.ID)
		owned := activeOwned || kind == cfTagPriorMine
		if r.Content == content {
			if !owned {
				continue // never adopt/PATCH an unowned same-content row
			}
			if kind == cfTagPriorMine && !activeOwned {
				priorSameIDs = append(priorSameIDs, r.ID)
				continue
			}
			if r.TTL == ttl {
				ownedSameCorrect = true
			} else if patchTarget == "" {
				patchTarget = r.ID
			}
			continue
		}
		if prevSet[r.Content] {
			if owned {
				staleOwned = append(staleOwned, r.ID)
				// On renumber of a prior-install tag (cfTagPriorMine),
				// leave prevOwnedID empty so UpsertLease POSTs the new
				// value with the active b.instanceTag and DELETEs the
				// old prior-tagged row (migrating the tag cleanly).
				if prevOwnedID == "" && kind != cfTagPriorMine {
					prevOwnedID = r.ID
				}
			} else {
				staleUnowned = append(staleUnowned, r)
			}
		}
	}
	payload := map[string]any{
		"type":    rec.ForwardType,
		"name":    name,
		"content": content,
		"ttl":     ttl,
	}
	// postPayload stamps this instance's tag on CREATE and on in-place
	// migration of a proven cfTagPriorMine row (strictly a prior tag this
	// install itself stamped — #19287). Ordinary PATCHes of active/other
	// rows reuse payload (no comment key), preserving #16086's invariant
	// that PATCH never claims an unowned or foreign row.
	postPayload := map[string]any{
		"type":    rec.ForwardType,
		"name":    name,
		"content": content,
		"ttl":     ttl,
		"comment": b.instanceTag,
	}
	deleteOwned := func(ids []string, except string) error {
		for _, id := range ids {
			if id == except {
				continue
			}
			if _, err := b.do(ctx, http.MethodDelete, "/zones/"+zoneID+"/dns_records/"+id, nil); err != nil {
				return err
			}
		}
		return nil
	}
	if ownedSameCorrect {
		if err := deleteOwned(priorSameIDs, ""); err != nil {
			return err
		}
		if err := deleteOwned(staleOwned, ""); err != nil {
			return err
		}
		return b.deleteStalePrev(ctx, zoneID, name, rec, staleOwned, staleUnowned)
	}
	if patchTarget != "" {
		if _, err := b.do(ctx, http.MethodPatch, "/zones/"+zoneID+"/dns_records/"+patchTarget, payload); err != nil {
			return err
		}
		if err := deleteOwned(priorSameIDs, ""); err != nil {
			return err
		}
		if err := deleteOwned(staleOwned, patchTarget); err != nil {
			return err
		}
		return b.deleteStalePrev(ctx, zoneID, name, rec, staleOwned, staleUnowned)
	}
	if len(priorSameIDs) > 0 {
		// In-place tag migration for a proven cfTagPriorMine row at the
		// desired content (#19287): PATCH with postPayload so its comment
		// upgrades to b.instanceTag before AltSecret or prior state drops.
		migrateID := priorSameIDs[0]
		if _, err := b.do(ctx, http.MethodPatch, "/zones/"+zoneID+"/dns_records/"+migrateID, postPayload); err != nil {
			return err
		}
		if err := deleteOwned(priorSameIDs, migrateID); err != nil {
			return err
		}
		if err := deleteOwned(staleOwned, ""); err != nil {
			return err
		}
		return b.deleteStalePrev(ctx, zoneID, name, rec, staleOwned, staleUnowned)
	}
	if prevOwnedID != "" {
		if _, err := b.do(ctx, http.MethodPatch, "/zones/"+zoneID+"/dns_records/"+prevOwnedID, payload); err != nil {
			return err
		}
		if err := deleteOwned(staleOwned, prevOwnedID); err != nil {
			return err
		}
		return b.deleteStalePrev(ctx, zoneID, name, rec, staleOwned, staleUnowned)
	}
	env, err := b.do(ctx, http.MethodPost, "/zones/"+zoneID+"/dns_records", postPayload)
	if err != nil {
		return err
	}
	var created cfRecord
	if len(env.Result) > 0 {
		_ = json.Unmarshal(env.Result, &created)
	}
	b.trackCreated(zoneID, created.ID)
	if err := deleteOwned(staleOwned, ""); err != nil {
		return err
	}
	return b.deleteStalePrev(ctx, zoneID, name, rec, staleOwned, staleUnowned)
}

// deleteStalePrev applies the logged-fallback half of stale previous-value
// cleanup (#16086 fold finding 3). Owned stale rows are deleted by the
// caller; this handles only UNOWNED stale candidates, and only when no
// owned stale row existed: legacy (bare-tagged or untagged) candidates
// are then deleted by value WITH a warning — the same accepted fallback
// as DeleteLease, because skipping them would orphan xpf's legacy row.
// Rows tagged by a DIFFERENT instance are never fallback candidates:
// they survive even when no owned stale row exists.
func (b *cloudflareBackend) deleteStalePrev(ctx context.Context, zoneID, name string, rec LeaseDNSRecord, staleOwned []string, staleUnowned []cfRecord) error {
	if len(staleOwned) > 0 || len(staleUnowned) == 0 {
		return nil
	}
	var legacy []cfRecord
	for _, r := range staleUnowned {
		if b.tagKind(r) == cfTagOtherXPF {
			continue
		}
		legacy = append(legacy, r)
	}
	if len(legacy) == 0 {
		return nil
	}
	slog.Warn("ddns cloudflare: deleting stale previous-value record(s) by "+
		"value-scoped fallback; no xpf-instance-tagged stale row found "+
		"(legacy record published before instance tagging, or a foreign "+
		"same-value record cannot be distinguished)",
		"provider", b.name, "fqdn", name, "type", rec.ForwardType,
		"owner", b.ownerID, "rows", len(legacy))
	for _, r := range legacy {
		if _, err := b.do(ctx, http.MethodDelete, "/zones/"+zoneID+"/dns_records/"+r.ID, nil); err != nil {
			return err
		}
	}
	return nil
}

// DeleteLease removes this instance's OWN A/AAAA from Cloudflare: resolve
// zone id, list every record for the FQDN+type, and DELETE only the rows
// this instance owns whose content equals the owned address
// (rec.Addr.Unmap().String()).
//
// OWNERSHIP (#16086 A10-16 + fold): content equality alone is NOT
// ownership, and neither is a bare product tag — another xpf instance's
// tagged row is FOREIGN here. A same-content row is deleted only when
// this instance owns it (exact instance tag, or created by this backend
// instance). Every other same-content row survives whenever an owned row
// exists, including a different instance's row.
//
// LEGACY VALUE-SCOPED FALLBACK, logged: when NO same-content row is
// owned by this instance and the candidates are only legacy (bare-tagged
// or untagged) rows — records published before instance tagging —
// withdraw falls back to the pre-#16086 value-scoped delete and warns.
// Skipping would orphan xpf's own legacy record forever once local
// ownership is dropped. The fallback never touches a different
// instance's tagged row, and never a DIFFERENT value (#2770 ownership
// conflict = success no-op), honouring the Surface A sole-delete-
// authority boundary. Already-gone is likewise a success no-op.
func (b *cloudflareBackend) DeleteLease(ctx context.Context, rec LeaseDNSRecord) error {
	zoneID, err := b.resolveZoneID(ctx)
	if err != nil {
		return err
	}
	name := strings.TrimSuffix(rec.FQDN, ".")
	owned := rec.Addr.Unmap().String()
	recs, err := b.listRecords(ctx, zoneID, rec.ForwardType, name)
	if err != nil {
		return err
	}
	var proven, legacy, otherXPF []cfRecord
	for _, r := range recs {
		if r.Content != owned {
			continue
		}
		if b.ownsRow(zoneID, r) {
			proven = append(proven, r)
		} else if b.tagKind(r) == cfTagOtherXPF {
			otherXPF = append(otherXPF, r)
		} else {
			legacy = append(legacy, r)
		}
	}
	targets := proven
	if len(targets) == 0 && len(legacy) > 0 {
		slog.Warn("ddns cloudflare: withdrawing by value-scoped fallback; "+
			"no record owned by this instance found, deleting every legacy "+
			"same-content row (record published before instance tagging, or "+
			"a foreign same-content record cannot be distinguished)",
			"provider", b.name, "fqdn", name, "type", rec.ForwardType,
			"addr", owned, "owner", b.ownerID, "rows", len(legacy))
		targets = legacy
	}
	if len(targets) == 0 && len(otherXPF) > 0 && isResetWithdraw(ctx) {
		return fmt.Errorf("ddns cloudflare: %s: factory-reset withdrawal found %d "+
			"unmatched xpf-managed %s record(s) for %s=%s (owner %s); refusing "+
			"to drop ownership while prior record may remain published",
			b.name, len(otherXPF), rec.ForwardType, name, owned, b.ownerID)
	}
	for _, r := range targets {
		if _, err := b.do(ctx, http.MethodDelete, "/zones/"+zoneID+"/dns_records/"+r.ID, nil); err != nil {
			return err
		}
	}
	return nil
}
