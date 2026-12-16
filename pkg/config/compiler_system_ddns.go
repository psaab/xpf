package config

// compiler_system_ddns.go holds the `system services dynamic-dns`
// compiler evicted from compiler_system.go (#16146): pure in-package
// code motion, unchanged call graph.

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ddnsProviderStringProps are the per-provider leaves that carry a string
// value, used by compileDDNSProvider's walker to recognize a "<leaf> <value>"
// pair at any AST depth (#2691 P2).
var ddnsProviderStringProps = map[string]bool{
	"backend":               true,
	"update-server":         true,
	"forward-zone":          true,
	"reverse-zone":          true,
	"tsig-key":              true,
	"tsig-algorithm":        true,
	"tsig-secret":           true,
	"source-address":        true,
	"destination-interface": true,
	"routing-instance":      true,
	// HTTP-provider leaves (#2691 P3).
	"server":            true,
	"username":          true,
	"password":          true,
	"url-template":      true,
	"ok-response":       true,
	"api-token":         true,
	"zone":              true,
	"aws-access-key":    true,
	"aws-secret-key":    true,
	"aws-region":        true,
	"hosted-zone-id":    true,
	"checkip-url":       true,
	"checkip-allowlist": true,
	"install-id":        true,
}

// compileDDNSServices compiles the `system services dynamic-dns` block into a
// typed *DDNSServicesConfig: the named provider catalog + the engine tunables
// (forced-refresh / error-backoff-max). Returns a nil *DDNSServicesConfig for
// a truly empty block so a garbage/empty stanza does not materialize a
// catalog (#2691 P2, plan §5.9) — that can still happen alongside a non-nil
// warnings slice (an all-malformed block warns but has nothing to publish).
//
// #4837: forced-refresh / error-backoff-max accept a Go duration string
// ("24h") or a bare-seconds integer ("86400"), but a value that parses as
// NEITHER form (a typo like "24hh", or a non-positive value like "-5" — the
// downstream engine has no defined meaning for a non-positive interval) was
// previously silently discarded: the field was left unset, falling back to
// its downstream default, with no commit-time error or warning telling the
// operator their value was rejected. Strict (commit / commit-check):
// hard-reject on the first malformed leaf, naming it and its value. Lenient
// (load / peer-sync): downgrade to a warning, accumulated across both
// leaves, so an already-persisted config an older binary accepted still
// boots (#1960 fail-closed-on-load class) — the field stays unset either
// way, matching pre-#4837 runtime behavior exactly; only the warning is new.
func compileDDNSServices(existing *DDNSServicesConfig, nodes []*Node, lenient bool) (*DDNSServicesConfig, []string, error) {
	cat := existing
	if cat == nil {
		cat = &DDNSServicesConfig{Providers: map[string]*DDNSProvider{}}
	} else if cat.Providers == nil {
		cat.Providers = map[string]*DDNSProvider{}
	}
	var warnings []string
	// #8436: two `provider P { ... }` blocks are ONE provider. Before this each
	// block compiled to a fresh object stored under one key, so the second
	// discarded the first's backend, credentials and endpoint silently — while
	// the flat-set spelling merged.
	//
	// The merge is done by walking BOTH blocks' nodes into one property map and
	// materialising once, rather than by folding two finished structs
	// field-by-field. That matters for a struct this wide: a field-wise merge
	// is a second enumeration of ~21 leaves that a later field would have to be
	// added to, and forgetting one is a silent loss of exactly the kind this
	// census exists to find. Walking the nodes has no such list.
	//
	// THE DIFFERENT-NAMES CASE IS PRESERVED BY CONSTRUCTION: the grouping is
	// keyed on the authored provider NAME, so two blocks naming different
	// providers stay two entries with their own settings.
	byName := map[string][]ddnsProviderNode{}
	var order []string
	for _, node := range nodes {
		for _, child := range node.FindChildren("provider") {
			if child == nil {
				continue
			}
			isPeeled := len(child.Keys) < 2
			for _, inst := range namedInstances([]*Node{child}) {
				if _, seen := byName[inst.name]; !seen {
					order = append(order, inst.name)
				}
				byName[inst.name] = append(byName[inst.name], ddnsProviderNode{
					node:     inst.node,
					isPeeled: isPeeled,
				})
			}
		}
	}
	for _, name := range order {
		p := compileDDNSProvider(name, byName[name]...)
		if p == nil {
			continue
		}
		if prev := cat.Providers[p.Name]; prev != nil {
			p = mergeDDNSProvider(prev, p)
		}
		cat.Providers[p.Name] = p
		// TLS enforcement (#4861 + #14372 + #14386): a credentialed HTTP
		// backend (dyndns2/duckdns/cloudflare/route53/generic) must not carry
		// its update credential over a plaintext http:// server/url-template,
		// and NO backend may use a plaintext checkip-url — its response is an
		// unauthenticated oracle Surface A publishes as this firewall's DNS
		// record. Strict (commit / commit-check) hard-rejects; lenient (load
		// / peer-sync) DROPS the provider (#14386, no engine, no updates) and
		// warns that it was dropped, rather than warn-and-keep transmitting
		// the credential (or trusting a spoofed checkip response) in
		// cleartext on every update. The config still boots (#1960); only
		// the offending provider is inert. The redirect-downgrade half (an
		// https endpoint 30x'd to http) is blocked at runtime by the shared
		// client's CheckRedirect (pkg/ddns); the runtime CheckIP gate refuses
		// http outright.
		if field, _, bad := ddnsPlaintextCredentialEndpoint(p); bad {
			// #20384: omit the endpoint value rather than embedding RedactURL(val):
			// RedactURL strips authority/query/fragment but preserves the URL path
			// verbatim, so a credential-named path token (`.../token=SECRET`) that
			// triggered this gate would otherwise be echoed into strict commit errors
			// and lenient journal warnings (mirrors checkip-url / #6545).
			msg := fmt.Sprintf("system services dynamic-dns provider %q (backend %s) "+
				"%s must be an https:// endpoint — a credentialed backend over a "+
				"plaintext http:// endpoint transmits the update credential in cleartext",
				p.Name, p.Backend, field)
			if field == "checkip-url" {
				// The value is OMITTED, not redacted: a checkip-url commonly
				// carries an API key and RedactURL preserves a bracketed
				// IP-literal host, so rendering any part of it can leak the
				// key (mirrors the warning pass + pkg/ddns, #6545).
				msg = fmt.Sprintf("system services dynamic-dns provider %q (backend %s) "+
					"%s must be an https:// endpoint — a plaintext checkip "+
					"response is trusted as this firewall's public address",
					p.Name, p.Backend, field)
			}
			if !lenient {
				return nil, nil, fmt.Errorf("%s", msg)
			}
			if field == "checkip-url" {
				// #14372: lenient keeps the provider (its update endpoint may
				// be https); the runtime CheckIP gate refuses http outright,
				// so no spoofed response is trusted. Warn only.
				warnings = append(warnings, msg)
			} else {
				// #14386: warn-and-keep would transmit the credential in
				// cleartext on every update — drop the provider instead.
				delete(cat.Providers, p.Name)
				warnings = append(warnings, msg+" — provider dropped, no DDNS updates will be sent for it")
			}
		}
	}
	// Engine tunables: a duration ("24h") or a bare-seconds integer. They may
	// appear as child nodes (including repeated packed statements within one
	// block), packed into the block's Keys (flat-set), or across sibling /
	// repeated-root `dynamic-dns` blocks. Validate every occurrence and apply
	// last-wins consistently across intra-block and cross-block repetitions.
	for _, leaf := range []string{"forced-refresh", "error-backoff-max"} {
		for _, node := range nodes {
			for _, v := range ddnsServicesScalars(node, leaf) {
				s := parseDurationSeconds(v)
				if s <= 0 {
					msg := fmt.Sprintf(
						"system services dynamic-dns %s %q: not a valid duration "+
							"(e.g. \"24h\") or a positive bare-seconds integer; "+
							"ignored — falls back to the built-in default", leaf, v)
					if !lenient {
						return nil, nil, fmt.Errorf("%s", msg)
					}
					warnings = append(warnings, msg)
					continue
				}
				switch leaf {
				case "forced-refresh":
					cat.ForcedRefreshSeconds = s
				case "error-backoff-max":
					cat.ErrorBackoffMaxSeconds = s
				}
			}
		}
	}
	if len(cat.Providers) == 0 && cat.ForcedRefreshSeconds == 0 && cat.ErrorBackoffMaxSeconds == 0 {
		return nil, warnings, nil
	}
	return cat, warnings, nil
}

// mergeDDNSProvider composes a later-compiled provider block (src) on top of
// an existing provider (dst) compiled from an earlier `system` or `services`
// root (#18771). Later non-zero fields override earlier ones (last-wins,
// matching compileDDNSProvider's cross-block rule); fields omitted by src
// preserve dst's values, and RequireTSIG latches on.
func mergeDDNSProvider(dst, src *DDNSProvider) *DDNSProvider {
	if dst == nil {
		return src
	}
	if src == nil {
		return dst
	}
	out := *src
	if out.Name == "" {
		out.Name = dst.Name
	}
	if out.Backend == "" {
		out.Backend = dst.Backend
	}
	out.RFC2136Endpoint.MergeFrom(dst.RFC2136Endpoint)
	if out.Server == "" {
		out.Server = dst.Server
	}
	if out.Username == "" {
		out.Username = dst.Username
	}
	if out.Password.Reveal() == "" {
		out.Password = dst.Password
	}
	if out.URLTemplate == "" {
		out.URLTemplate = dst.URLTemplate
	}
	if out.OKResponse == "" {
		out.OKResponse = dst.OKResponse
	}
	if out.APIToken.Reveal() == "" {
		out.APIToken = dst.APIToken
	}
	if out.Zone == "" {
		out.Zone = dst.Zone
	}
	if out.AWSAccessKeyID == "" {
		out.AWSAccessKeyID = dst.AWSAccessKeyID
	}
	if out.AWSSecretAccessKey.Reveal() == "" {
		out.AWSSecretAccessKey = dst.AWSSecretAccessKey
	}
	if out.AWSRegion == "" {
		out.AWSRegion = dst.AWSRegion
	}
	if out.HostedZoneID == "" {
		out.HostedZoneID = dst.HostedZoneID
	}
	if out.CheckIPURL == "" {
		out.CheckIPURL = dst.CheckIPURL
	}
	if out.CheckIPAllowlist == "" {
		out.CheckIPAllowlist = dst.CheckIPAllowlist
	}
	if out.InstallID == "" {
		out.InstallID = dst.InstallID
	}
	return &out
}

// ddnsServicesScalars returns every authored value for a top-level scalar leaf
// under a dynamic-dns block in source order, covering header-packed Keys[1:]
// first and then braced child nodes (including repeated packed statements
// within one block) so mixed `dynamic-dns forced-refresh 12h { forced-refresh 6h; }`
// applies last-wins in source order.
func ddnsServicesScalars(node *Node, key string) []string {
	var vals []string
	for i := 1; i+1 < len(node.Keys); i++ {
		if node.Keys[i] == key && node.Keys[i+1] != "" {
			vals = append(vals, node.Keys[i+1])
			i++
		}
	}
	for _, c := range node.FindChildren(key) {
		if v := nodeVal(c); v != "" {
			vals = append(vals, v)
		}
	}
	return vals
}

// parseDurationSeconds parses a duration leaf as either a Go duration string
// ("24h", "30m", "1h30m") or a bare integer count of seconds ("86400"),
// returning whole seconds. Returns 0 for an unparseable value (the engine then
// uses its default).
func parseDurationSeconds(v string) int {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil {
		return n
	}
	if d, err := time.ParseDuration(v); err == nil {
		return int(d.Seconds())
	}
	return 0
}

// compileDDNSProvider compiles one `provider <name> { ... }` entry. It walks
// the provider subtree (both AST shapes) for its string leaves. Returns nil for
// an empty provider block (just a name with no settings).
// compileDDNSProvider materialises one provider from EVERY block that names it.
//
// Variadic since #8436: a duplicate `provider P` block used to overwrite the
// first, so the walk now accumulates across all of them and the struct is
// built once at the end. A leaf no block mentions stays absent — the same "a
// block that never mentions a leaf cannot reset it" property the other #8436
// sites rely on, here obtained from the accumulated map rather than from switch
// arms. The two orderings involved are explained at `cur` below; the short form
// is FIRST-wins within a block, LATER-wins across blocks, which is what the
// flat-set spelling produces.
type ddnsProviderNode struct {
	node     *Node
	isPeeled bool
}

func compileDDNSProvider(name string, nodes ...ddnsProviderNode) *DDNSProvider {
	props := map[string]string{}
	// cur is the CURRENT block's properties. The walk writes here, not straight
	// into props, so the two orderings this function needs can differ (#8436):
	//
	//   WITHIN one block, FIRST occurrence wins — the guard below. The walker
	//   descends children, so one leaf can be seen at several depths, and the
	//   outermost statement is the authoritative one.
	//
	//   ACROSS blocks, the LATER block wins, applied when cur is folded into
	//   props after each walk. That is what the flat-set spelling does, and it
	//   is the oracle: `set ... update-server first` then `... second` compiles
	//   to "second" — measured, not assumed. Before #8436 made this function
	//   variadic the two blocks never shared a map, so the question could not
	//   arise; sharing one without this split would have made the FIRST block
	//   win and quietly inverted a leaf the operator restated.
	providerSchema := ddnsServicesSchema().children["provider"]
	peeledSchema := *providerSchema
	peeledSchema.args = 0

	for _, entry := range nodes {
		node := entry.node
		if node == nil {
			continue
		}
		schema := providerSchema
		if entry.isPeeled {
			schema = &peeledSchema
		}
		// Expand any packed tail through packedBodyChildren (the same
		// schema-driven splitter SchemaValidate uses for packedTail containers,
		// #6821) so a bailed/unmodeled tail is never compiled. Within one
		// block, first occurrence wins; across blocks, later block wins (#8436).
		cur := map[string]string{}
		for _, c := range expandRunChildren9235(packedBodyChildren(node, schema), schema) {
			if c == nil || len(c.Keys) == 0 {
				continue
			}
			k := c.Name()
			if k == "require-tsig" {
				if _, ok := cur[k]; !ok {
					cur[k] = "true"
				}
				continue
			}
			if ddnsProviderStringProps[k] {
				if v := nodeVal(c); v != "" {
					if _, ok := cur[k]; !ok {
						cur[k] = v
					}
				}
			}
		}
		for k, v := range cur {
			props[k] = v
		}
	}

	p := &DDNSProvider{
		Name:               name,
		Backend:            props["backend"],
		RFC2136Endpoint:    compileRFC2136Endpoint(props),
		Server:             props["server"],
		Username:           props["username"],
		Password:           NewSecret(props["password"]),
		URLTemplate:        props["url-template"],
		OKResponse:         props["ok-response"],
		APIToken:           NewSecret(props["api-token"]),
		Zone:               props["zone"],
		AWSAccessKeyID:     props["aws-access-key"],
		AWSSecretAccessKey: NewSecret(props["aws-secret-key"]),
		AWSRegion:          props["aws-region"],
		HostedZoneID:       props["hosted-zone-id"],
		CheckIPURL:         props["checkip-url"],
		CheckIPAllowlist:   props["checkip-allowlist"],
		InstallID:          props["install-id"],
	}
	if p.Backend == "" && p.RFC2136Endpoint.IsZero() &&
		p.Server == "" && p.Username == "" && p.Password.Reveal() == "" &&
		p.URLTemplate == "" && p.OKResponse == "" && p.APIToken.Reveal() == "" &&
		p.Zone == "" && p.AWSAccessKeyID == "" && p.AWSSecretAccessKey.Reveal() == "" &&
		p.AWSRegion == "" && p.HostedZoneID == "" && p.CheckIPURL == "" &&
		p.CheckIPAllowlist == "" && p.InstallID == "" {
		return nil
	}
	return p
}
