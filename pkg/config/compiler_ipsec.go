package config

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// validHexPSK reports whether s is a usable Junos hexadecimal
// pre-shared-key value (#15027, A16-04): non-empty, even length, and
// decodable hex. The renderer emits a valid value verbatim after a
// `0x` prefix, so validity here is exactly "strongSwan will parse it
// as the intended raw bytes".
func validHexPSK(s string) bool {
	if s == "" || len(s)%2 != 0 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// SplitIPsecEndpointList splits a gateway address field into its
// individual peer endpoints (#15766). The compiled form is a
// comma-joined list (the exact `remote_addrs` value strongSwan
// renders), but every consumer that validates, classifies by family,
// or scopes an identity must see the elements, not the joined string:
// "198.51.100.1,198.51.100.2" is neither a valid IP nor a hostname, so
// testing the whole string rejects a legitimate multi-address gateway
// (and, inverted, must never launder a malformed element). Empty
// elements (leading/trailing/doubled commas, "a, b" spacing) are
// dropped; order is preserved.
func SplitIPsecEndpointList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// gatewayAddressValues extracts every peer endpoint carried by one
// `address` leaf across the parser's shapes (#15766, #2419):
//
//   - repeated leaves      `address a` + `address b`  -> one leaf per
//     value under the multi schema (the caller invokes this per leaf)
//   - bracket list         `address [ a b ]`          -> Keys=[address a b]
//   - comma list           `address a,b` / bracket    -> each Keys tail
//     token may itself be comma-joined, so every token is comma-split
//
// It mirrors firewallMatchValues (Keys[1:] plus child tokens), which
// is why bracket lists nested in a block form are covered too. The
// caller accumulates with accumulateGatewayAddresses; duplicates are
// dropped there so the compiled list names each peer once.
func gatewayAddressValues(p *Node) []string {
	var out []string
	add := func(tok string) {
		out = append(out, SplitIPsecEndpointList(tok)...)
	}
	for _, k := range p.Keys[1:] {
		add(k)
	}
	for _, c := range p.Children {
		for _, k := range c.Keys {
			add(k)
		}
	}
	return out
}

// dedupeIPsecEndpoints returns trimmed non-empty endpoints in authored order
// with duplicates dropped (#17252).
func dedupeIPsecEndpoints(values []string) []string {
	var out []string
	seen := make(map[string]bool, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// ipsecLocalAddressEndpoints splits a local-address string (which remains a
// raw scalar on IPsecGateway/IPsecVPN and may carry a comma-separated list on
// tolerant loads or hand-constructed structs) into individual endpoints
// (#17772, #17252).
func ipsecLocalAddressEndpoints(localAddress string) []string {
	return SplitIPsecEndpointList(localAddress)
}

// accumulateGatewayAddresses appends distinct endpoints to the gateway's
// typed Addresses slice in authored order and projects the deprecated
// comma-joined Address string for backward compatibility (#15766, #17252).
// A repeated `address` leaf, a bracket list, and re-compilation over an
// already-populated gateway (compileIKE then compileIPsec both read the same
// gateway) must not duplicate or drop peers; the pre-fix `gw.Address = v`
// kept only the last leaf.
func accumulateGatewayAddresses(gw *IPsecGateway, values []string) {
	if len(gw.Addresses) == 0 && gw.Address != "" {
		gw.Addresses = dedupeIPsecEndpoints(SplitIPsecEndpointList(gw.Address))
	}
	seen := make(map[string]bool, len(gw.Addresses)+len(values))
	for _, a := range gw.Addresses {
		seen[a] = true
	}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		gw.Addresses = append(gw.Addresses, v)
	}
	gw.Address = strings.Join(gw.Addresses, ",")
}

// EffectiveAddresses returns a fresh slice of the gateway's peer endpoints in
// authored order (#17252). Compiled gateways clone Addresses directly so
// callers cannot alias or mutate internal config state; the fallback to
// SplitIPsecEndpointList(gw.Address) exists solely for hand-constructed
// structs (unit tests, legacy peer-sync/JSON payloads) that set only the
// deprecated Address field.
func (gw *IPsecGateway) EffectiveAddresses() []string {
	if gw == nil {
		return nil
	}
	if len(gw.Addresses) > 0 {
		return slices.Clone(gw.Addresses)
	}
	if gw.Address == "" {
		return nil
	}
	return dedupeIPsecEndpoints(SplitIPsecEndpointList(gw.Address))
}

// AddressDisplay returns the comma-joined remote gateway address string for
// operator-facing display and diagnostics (#17252).
func (gw *IPsecGateway) AddressDisplay() string {
	if gw == nil {
		return ""
	}
	return strings.Join(gw.EffectiveAddresses(), ",")
}

// RawGatewaySpec returns the raw configured gateway specifier for diagnostics
// and omitted-vs-dangling checks (#17252): GatewayRef when set, else the
// comma-joined InlineEndpoints when set, else the deprecated raw Gateway leaf.
func (vpn *IPsecVPN) RawGatewaySpec() string {
	if vpn == nil {
		return ""
	}
	if vpn.GatewayRef != "" {
		return vpn.GatewayRef
	}
	if len(vpn.InlineEndpoints) > 0 {
		return strings.Join(vpn.InlineEndpoints, ",")
	}
	return vpn.Gateway
}

// EffectiveGatewayDisplay returns the human-readable gateway value for CLI
// show output (#17252).
func (vpn *IPsecVPN) EffectiveGatewayDisplay() string {
	return vpn.RawGatewaySpec()
}

// ResolveVPNGateway resolves vpn's gateway target against ipsec.Gateways
// (#17252):
//
//   - Named gateway: returns (gwName, gw, nil) with gw != nil. Compiled VPNs
//     carry vpn.GatewayRef directly; legacy hand-constructed structs that only
//     populate deprecated vpn.Gateway fall back to ipsec.Gateways[vpn.Gateway].
//   - Legacy inline endpoint(s): returns ("", nil, endpoints) with
//     len(endpoints) > 0. Compiled VPNs carry vpn.InlineEndpoints directly;
//     legacy hand-constructed structs that only populate deprecated vpn.Gateway
//     fall back to splitting vpn.Gateway when it is a usable endpoint list.
//   - No gateway configured OR dangling/unusable gateway name: returns
//     ("", nil, nil). Callers distinguish omitted from dangling via
//     vpn.RawGatewaySpec().
func (ipsec *IPsecConfig) ResolveVPNGateway(vpn *IPsecVPN) (gwName string, gw *IPsecGateway, inlineEndpoints []string) {
	if vpn == nil {
		return "", nil, nil
	}
	if vpn.GatewayRef != "" {
		if ipsec != nil {
			if g, ok := ipsec.Gateways[vpn.GatewayRef]; ok && g != nil {
				return vpn.GatewayRef, g, nil
			}
		}
		return "", nil, nil
	}
	if len(vpn.InlineEndpoints) > 0 {
		return "", nil, slices.Clone(vpn.InlineEndpoints)
	}
	if vpn.Gateway == "" {
		return "", nil, nil
	}
	if ipsec != nil {
		if g, ok := ipsec.Gateways[vpn.Gateway]; ok && g != nil {
			return vpn.Gateway, g, nil
		}
	}
	if IsUsableIPsecEndpointList(vpn.Gateway) {
		return "", nil, dedupeIPsecEndpoints(SplitIPsecEndpointList(vpn.Gateway))
	}
	return "", nil, nil
}

// resolveIPsecVPNGateways resolves every compiled IPsecVPN's authored Gateway
// leaf ONCE into either GatewayRef (when it names a gateway defined in
// cfg.Security.IPsec.Gateways) or InlineEndpoints (authored order, deduped,
// when it is a usable legacy inline endpoint list) (#17252). Runs after
// compileSections so both `security ike gateway` and `security ipsec gateway`
// across all `security` roots are already present regardless of authoring
// order.
//
// When the authored Gateway leaf is neither a defined gateway nor a usable
// endpoint list (a dangling/typo'd gateway name), both GatewayRef and
// InlineEndpoints stay empty while deprecated Gateway retains the raw token
// so validateIPsecGatewayReferencesStrict and the render belt can diagnose
// and reject/skip it.
func resolveIPsecVPNGateways(cfg *Config) {
	if cfg == nil {
		return
	}
	ipsec := &cfg.Security.IPsec
	for _, vpn := range ipsec.VPNs {
		if vpn == nil {
			continue
		}
		vpn.GatewayRef = ""
		vpn.InlineEndpoints = nil
		if vpn.Gateway == "" {
			continue
		}
		if g, ok := ipsec.Gateways[vpn.Gateway]; ok && g != nil {
			vpn.GatewayRef = vpn.Gateway
			continue
		}
		if IsUsableIPsecEndpointList(vpn.Gateway) {
			vpn.InlineEndpoints = dedupeIPsecEndpoints(SplitIPsecEndpointList(vpn.Gateway))
		}
	}
}

// IPsecPSKPeerSelectors returns the ordered peer-only id selectors emitted
// for one secret from a legacy comma-separated endpoint list string (#17772).
// Production callers use IPsecPSKPeerSelectorsForEndpoints directly (#17252).
func IPsecPSKPeerSelectors(endpointList string, gw *IPsecGateway) []string {
	return IPsecPSKPeerSelectorsForEndpoints(SplitIPsecEndpointList(endpointList), gw)
}

// IPsecEndpointFamilyHint returns the address family (4, 6, or 0 for either)
// of the first literal IP endpoint in addrs (#15766, #17252). Hostname
// elements carry no family without DNS and are skipped in favour of the first
// literal when one exists.
func IPsecEndpointFamilyHint(addrs []string) int {
	for _, part := range addrs {
		ip := net.ParseIP(part)
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			return 4
		}
		return 6
	}
	return 0
}

// IPsecEndpointListFamilyHint is the legacy comma-separated string adapter
// for IPsecEndpointFamilyHint (#15766, #17252).
func IPsecEndpointListFamilyHint(addr string) int {
	return IPsecEndpointFamilyHint(SplitIPsecEndpointList(addr))
}

// classifyPSKQualifier maps one authored `pre-shared-key` qualifier +
// value onto the compiled PSK triple (#15027, A16-04):
//
//   - "ascii-text"    -> (value, false, "") — today's quoted-ASCII render
//   - "hexadecimal"   -> (value, true, "") when value is even-length hex;
//     otherwise (value, true, value) so the strict gate rejects it
//   - anything else   -> (value, false, qualifier) so the strict gate
//     rejects the unknown qualifier instead of silently treating its
//     value as an ASCII secret (the pre-fix behaviour for EVERY
//     qualifier, hexadecimal included)
//
// The third return is the PSKQualifierInvalidSpec to record ("" when
// the spelling is well-formed); it never carries a valid secret on
// the ascii-text path.
func classifyPSKQualifier(qualifier, value string) (Secret, bool, string) {
	switch qualifier {
	case "ascii-text":
		return NewSecret(value), false, ""
	case "hexadecimal":
		if !validHexPSK(value) {
			return NewSecret(value), true, value
		}
		return NewSecret(value), true, ""
	default:
		return NewSecret(value), false, qualifier
	}
}

// pskQualifierValue resolves the qualifier + value of a
// `pre-shared-key` node across every parser shape (#15027):
//
//   - packed / flat with args:2 (IKE policy): Keys =
//     [pre-shared-key, <qualifier>, <value>] — qualified.
//   - flat with args:1 (IPsec VPN): SetPath saturates after the
//     qualifier, so Keys = [pre-shared-key, <qualifier>] and the
//     value rides as a child named by the value token — qualified
//     when Keys[1] is present and a child exists.
//   - block: `pre-shared-key { <qualifier> <value>; }` — the child
//     name is the qualifier; its value is nodeVal(child) or, for
//     `hexadecimal { <value>; }`, the grandchild name.
//   - any other child name in block form is an unknown qualifier —
//     returned as qualified so classifyPSKQualifier records it.
//   - bare: Keys = [pre-shared-key, <value>] with no children (VPN
//     args:1), or a lone value child — not qualified; value is the
//     bare key.
func pskQualifierValue(p *Node) (qualifier, value string, qualified bool) {
	if len(p.Keys) >= 3 {
		return p.Keys[1], p.Keys[2], true
	}
	if len(p.Children) > 0 {
		c := p.Children[0]
		switch c.Name() {
		case "ascii-text", "hexadecimal":
			v := nodeVal(c)
			if v == "" && len(c.Children) > 0 {
				v = c.Children[0].Name()
			}
			return c.Name(), v, true
		default:
			// A block child that is not a known qualifier: if the
			// parent already carries a qualifier token (the VPN
			// args:1 split, where the child IS the value), the
			// qualifier is Keys[1]; otherwise the child name
			// itself is the (unknown) qualifier.
			if len(p.Keys) >= 2 {
				v := nodeVal(c)
				if v == "" {
					v = c.Name()
				}
				return p.Keys[1], v, true
			}
			v := nodeVal(c)
			if v == "" && len(c.Children) > 0 {
				v = c.Children[0].Name()
			}
			return c.Name(), v, true
		}
	}
	if len(p.Keys) >= 2 {
		// Bare VPN form (args:1 saturates on the value) — or, for
		// the IKE policy (args:2), a qualifier with no value and
		// no children: treat Keys[1] as the qualifier with an
		// empty value so a missing value cannot silently pass.
		return "", p.Keys[1], false
	}
	return "", nodeVal(p), false
}

// parseDHGroup converts a Junos/vSRX dh-group value to its numeric
// Diffie-Hellman group. It accepts both the prefixed Junos spelling
// ("group14", "group19") and a bare number ("14"). TrimPrefix leaves a
// bare number unchanged, so a single Atoi handles both forms. The ok
// return is false when the value does not parse, leaving the caller's
// DHGroup at its zero value.
//
// This is the single source of truth for dh-group parsing across the
// Phase 1 IKE proposal, the Phase 2 ESP proposal, and the PFS keys
// stanza so the three sites cannot drift (#2639: the Phase 2 site used a
// bare strconv.Atoi and silently dropped "group14", leaving the ESP
// proposal with no PFS group).
func parseDHGroup(v string) (int, bool) {
	g := strings.TrimPrefix(v, "group")
	if n, err := strconv.Atoi(g); err == nil {
		return n, true
	}
	return 0, false
}

// classifyDHGroup maps a raw `dh-group` / `keys` token to its compiled form
// (#9919 F-161). It returns the numeric group to STORE plus the InvalidSpec
// to record; exactly one of them is non-zero/non-empty:
//   - spellable group ("14", "group19") -> (n, "")
//   - unparseable ("nonsense"), unspellable numeric ("99", "17", "0", "-5"),
//     or present-but-empty ("") -> (0, raw) with "(empty)" for "".
//
// Storing only spellable numerics (and recording everything else) mirrors the
// #9008 lifetime floor (store only n>=1): a stored DHGroup is always valid
// or absent, so downstream cannot silently drop a term it cannot see. The
// "(empty)" marker exists because the case arm firing with an empty value
// means the leaf was AUTHORED empty (a typo like bare `keys;`, reachable per
// #8845) — distinct from the leaf being absent, where this is never called.
func classifyDHGroup(v string) (int, string) {
	if n, ok := parseDHGroup(v); ok {
		if _, spellable := DHGroupKeyword(n); spellable {
			return n, ""
		}
	}
	if v == "" {
		return 0, "(empty)"
	}
	return 0, v
}

// parseGatewayIdentity15752 compiles one gateway local-identity /
// remote-identity statement across flat, packed and hierarchical shapes
// (#15752, G18-03). Returns (type, value, dnModifier):
//
//   - bare DN: Keys=[leaf, distinguished-name] -> ("distinguished-name","","")
//     — Junos derives the local DN from the certificate; never steal the
//     next packed token (the schema now declares this leaf args:3, so the
//     packed splitter knows the bare form ends at distinguished-name).
//   - direct DN: [leaf, distinguished-name, <DN>] -> value=<DN>
//   - qualified DN: [leaf, distinguished-name, container|wildcard, <DN>]
//   - hierarchical: leaf { <type> <value>; } or
//     leaf { distinguished-name { container|wildcard <DN>; } }
//   - other types: [leaf, <type>, <value>]
func parseGatewayIdentity15752(p *Node) (idType, idValue, dnModifier string) {
	if p == nil {
		return "", "", ""
	}
	if len(p.Keys) >= 2 {
		idType = p.Keys[1]
		if len(p.Keys) >= 3 {
			// Second value token (DN, qualifier or identity value). Read by
			// constant index so the #8807 arity census sees this leaf's
			// arity demand (variable slice reads are its stated blindness).
			_ = p.Keys[2]
		}
		rest := p.Keys[2:]
		if idType == "distinguished-name" {
			if len(rest) >= 1 && (rest[0] == "container" || rest[0] == "wildcard") {
				dnModifier = rest[0]
				if len(rest) >= 2 {
					idValue = rest[1]
				}
			} else if len(rest) >= 1 {
				idValue = rest[0]
			}
			return idType, idValue, dnModifier
		}
		if len(rest) >= 1 {
			idValue = rest[0]
		}
		return idType, idValue, ""
	}
	for _, c := range p.Children {
		idType = c.Name()
		if idType == "distinguished-name" {
			if v := nodeVal(c); v != "" {
				idValue = v
			}
			for _, gc := range c.Children {
				if gc.Name() == "container" || gc.Name() == "wildcard" {
					dnModifier = gc.Name()
					idValue = nodeVal(gc)
					if idValue == "" && len(gc.Children) > 0 {
						idValue = gc.Children[0].Name()
					}
				} else if idValue == "" {
					idValue = gc.Name()
				}
			}
			return idType, idValue, dnModifier
		}
		idValue = nodeVal(c)
	}
	return idType, idValue, dnModifier
}

// ikeIdentityTypes15752 is the Junos gateway identity-type set. Enforcement
// lives in validateIPsecCertAuthStrict (strict reject / lenient warn);
// rendering is formatIdentity in pkg/ipsec.
var ikeIdentityTypes15752 = map[string]bool{
	"hostname": true, "fqdn": true, "inet": true, "inet6": true,
	"key-id": true, "distinguished-name": true,
	"user-at-hostname": true, "email": true, "rfc822": true,
}

// EffectiveLocalCertificate resolves the cert a VPN renders (#15752):
// gateway LocalCertificate wins, else the ike-policy's via the gateway.
func EffectiveLocalCertificate(ipsec *IPsecConfig, vpn *IPsecVPN, gw *IPsecGateway) string {
	if gw != nil && gw.LocalCertificate != "" {
		return gw.LocalCertificate
	}
	if ipsec != nil && gw != nil {
		if pol, ok := ipsec.IKEPolicies[gw.IKEPolicy]; ok && pol != nil {
			return pol.LocalCertificate
		}
	}
	return ""
}

func compileIKE(node *Node, sec *SecurityConfig) error {
	if sec.IPsec.IKEProposals == nil {
		sec.IPsec.IKEProposals = make(map[string]*IKEProposal)
	}
	if sec.IPsec.IKEPolicies == nil {
		sec.IPsec.IKEPolicies = make(map[string]*IKEPolicy)
	}
	if sec.IPsec.Gateways == nil {
		sec.IPsec.Gateways = make(map[string]*IPsecGateway)
	}

	// IKE proposals (Phase 1 crypto)
	for _, inst := range namedInstances(node.FindChildren("proposal")) {
		prop := &IKEProposal{Name: inst.name}
		// #8939: a flat run drops every leaf after the first, so
		// `authentication-algorithm sha1 authentication-method pre-shared-keys
		// dh-group group14` compiles to the algorithm alone -- no DH group and
		// no authentication method, i.e. phase-1 crypto selected by default
		// rather than by the operator.
		for _, p := range expandFlatRun(inst.node.Children, securityNamedLeafSchema8939(node, "proposal")) {
			v := nodeVal(p)
			switch p.Name() {
			case "authentication-method":
				prop.AuthMethod = v
			case "encryption-algorithm":
				prop.EncryptionAlg = v
			case "authentication-algorithm":
				prop.AuthAlg = v
			case "dh-group":
				// #9919 F-161: store only a spellable group; record anything
				// else (unparseable, unlisted numeric, empty) for the
				// validator to reject/warn and the renderer to skip. A bare
				// Atoi-store silently dropped the modp term (#2639 shape).
				n, bad := classifyDHGroup(v)
				prop.DHGroup, prop.DHGroupInvalidSpec = n, bad
			case "lifetime-seconds":
				// #9008 and #10882: record values outside the supported range
				// so the strict gate rejects and tolerant loads warn. Over-limit
				// values are capped so legacy configs still rekey within Junos's
				// maximum instead of carrying an effectively immortal SA.
				if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= MaxIPsecLifetimeSeconds {
					prop.LifetimeSeconds = n
				} else if v != "" {
					prop.LifetimeSecondsInvalidSpec = v
					if err == nil && n > MaxIPsecLifetimeSeconds {
						prop.LifetimeSeconds = MaxIPsecLifetimeSeconds
					}
				}
			}
		}
		sec.IPsec.IKEProposals[prop.Name] = prop
	}

	// IKE policies (Phase 1 mode + PSK + proposal ref)
	for _, inst := range namedInstances(node.FindChildren("policy")) {
		// #8436: FIND-OR-CREATE, not construct-and-overwrite.
		//
		// A fresh struct per block plus `IKEPolicies[name] = pol` below is
		// last-wins-with-a-whole-wipe: two `policy P { ... }` blocks in a
		// hierarchical config file silently discard everything the first one
		// carried — mode, PSK, proposals. The #8436 census classifies this site
		// as SILENT, meaning configuration the operator authored is lost with
		// no commit error.
		//
		// Find-or-create is the disposition the census names as the correct one
		// (it is what dhcp-relay already does), and it makes the hierarchical
		// spelling agree with the flat-set spelling, which merges. That
		// agreement is the conservation property #8436 asks to be bound rather
		// than another per-container registry row.
		//
		// Reachable only through a hierarchical config file, `load merge` or
		// `load override` — flat `set` merges correctly today.
		pol := sec.IPsec.IKEPolicies[inst.name]
		if pol == nil {
			pol = &IKEPolicy{Name: inst.name}
		}
		for _, p := range expandFlatRun(inst.node.Children, securityNamedLeafSchema8939(node, "policy")) {
			v := nodeVal(p)
			switch p.Name() {
			case "mode":
				pol.Mode = v
			case "proposal-set":
				// #4297 (V-1): predefined proposal-set shorthand. Captured
				// here and expanded into concrete synthetic proposals after
				// both the proposal and policy maps are built
				// (expandIKEProposalSets), so the common vSRX idiom commits a
				// working tunnel instead of being silently dropped.
				pol.ProposalSet = v
			case "proposals":
				// Multi-value leaf (#3904): `proposals [ p1 p2 ]` collapses
				// onto Keys[1:] (hierarchical / clean flat-set) and/or child
				// nodes (declared-leaf flat-set split). Read EVERY reference
				// via firewallMatchValues; reading only Keys[1] (nodeVal)
				// dropped all but the first, narrowing phase-1 negotiation.
				pol.Proposals = append(pol.Proposals, firewallMatchValues(p)...)
			case "local-certificate":
				// #15752 (G18-02): Junos cert counterpart to pre-shared-key.
				if v != "" {
					pol.LocalCertificate = v
				}
			case "pre-shared-key":
				// #15027 (A16-04): switch on the qualifier. Before
				// this, Keys[1] was never read: a `hexadecimal` key
				// stored its hex digits as an ASCII secret (rendered
				// quoted, so the peer's raw bytes never matched),
				// the block spelling dropped the key entirely, and
				// ANY qualifier word was accepted. pskQualifierValue
				// resolves the flat/packed/block shapes.
				if qualifier, value, qualified := pskQualifierValue(p); qualified {
					pol.PSK, pol.PSKHex, pol.PSKQualifierInvalidSpec = classifyPSKQualifier(qualifier, value)
				} else if value != "" {
					// Defensive: an unqualified single-value leaf
					// keeps the legacy ASCII behaviour.
					pol.PSK = NewSecret(value)
					pol.PSKHex = false
					pol.PSKQualifierInvalidSpec = ""
				}
			case "pre-shared-key-file":
				if v != "" {
					pol.pskFile = v
				}
			}
		}
		sec.IPsec.IKEPolicies[pol.Name] = pol
	}

	// #4297 (V-1): expand any predefined IKE proposal-set into concrete
	// synthetic proposals now that both the proposal and policy maps exist.
	expandIKEProposalSets(sec)

	compileGatewayInstances(node, sec)

	return nil
}

// compileGatewayInstances compiles every `gateway` instance under an
// `ike` or `ipsec` parent into sec.IPsec.Gateways (#17172). Both parents
// share the IPsecGateway struct and the gatewaySchemaNode grammar, so the
// reader is shared too: before this extraction the loop was hand-copied
// in compileIKE and compileIPsec and the copies diverged (#13540).
func compileGatewayInstances(node *Node, sec *SecurityConfig) {
	if sec.IPsec.Gateways == nil {
		sec.IPsec.Gateways = make(map[string]*IPsecGateway)
	}
	for _, inst := range namedInstances(node.FindChildren("gateway")) {
		gw := sec.IPsec.Gateways[inst.name]
		if gw == nil {
			gw = &IPsecGateway{Name: inst.name}
		}
		for _, p := range expandFlatRun(inst.node.Children, gatewayLeafSchema8939(node)) {
			v := nodeVal(p)
			switch p.Name() {
			case "address":
				accumulateGatewayAddresses(gw, gatewayAddressValues(p))
			case "local-address":
				if v != "" {
					gw.LocalAddress = v
				}
			case "ike-policy":
				if v != "" {
					gw.IKEPolicy = v
				}
			case "external-interface":
				if v != "" {
					// Preserve the authored reference for PrepareConfig and
					// the render warning; a lookup miss must never collapse
					// into an empty bind-all local_addrs value.
					gw.ExternalIface = v
				}
			case "local-certificate":
				if v != "" {
					gw.LocalCertificate = v
				}
			case "version":
				if v != "" {
					gw.Version = v
				}
			case "no-nat-traversal":
				gw.NoNATTraversal = true
				gw.NATTraversal = "disable"
			case "nat-traversal":
				if v != "" {
					gw.NATTraversal = v
				}
				if v == "disable" {
					gw.NoNATTraversal = true
				}
			case "dead-peer-detection":
				parseDeadPeerDetectionNode(p, gw, resolveSchemaChild(gatewayLeafSchema8939(node), "dead-peer-detection"))
			case "local-identity":
				if len(p.Keys) >= 3 {
					_ = p.Keys[2] // arity demand, see parseGatewayIdentity15752 (#8807 census)
				}
				gw.LocalIDType, gw.LocalIDValue, gw.LocalDNModifier = parseGatewayIdentity15752(p)
			case "remote-identity":
				gw.RemoteIDType, gw.RemoteIDValue, gw.RemoteDNModifier = parseGatewayIdentity15752(p)
			case "dynamic":
				// "dynamic hostname FQDN" or children. Junos `dynamic`
				// identifies a peer with a dynamic IP: the FQDN is the IKE
				// identity the peer presents (matched against the peer's
				// local-identity hostname), not a DNS endpoint to dial.
				// The gateway is therefore always responder-only
				// (remote_addrs = %any, remote id = @FQDN) — with or
				// without a hostname (#14590). A DNS-named peer that
				// should be dialed is expressed with `address <fqdn>`
				// instead. See resolveRemoteAddr in pkg/ipsec.
				if len(p.Keys) >= 3 && p.Keys[1] == "hostname" {
					gw.DynamicHostname = p.Keys[2]
					// #3332: compact-hierarchical `dynamic hostname <fqdn>
					// <extra>` collapses onto the parent's Keys; the FQDN is a
					// single token at Keys[2], so Keys[3:] is operator garbage
					// the compiler silently dropped. Record it for the strict
					// trailing-token gate.
					if len(p.Keys) > 3 {
						gw.DynamicHostnameExtras = append(gw.DynamicHostnameExtras, p.Keys[3:]...)
					}
				} else {
					for _, c := range p.Children {
						if c.Name() == "hostname" {
							gw.DynamicHostname = nodeVal(c)
						}
					}
				}
				gw.ResponderOnly = true
			}
		}
		sec.IPsec.Gateways[gw.Name] = gw
	}
}

// parseDeadPeerDetectionNode compiles a `dead-peer-detection` stanza on an IKE
// gateway. The presence of the stanza — in ANY form — enables DPD (#3994):
//
//   - bare `dead-peer-detection;`            → enable with Junos defaults
//   - `dead-peer-detection interval <n>;`    → enable + tune the probe interval
//   - `dead-peer-detection threshold <n>;`   → enable + tune the retry count
//   - `dead-peer-detection always-send;`     → enable + explicit mode
//     (also optimized / probe-idle-tunnel)
//
// Enablement is tracked on gw.DPDEnable, independent of the mode. The previous
// implementation overloaded the DeadPeerDetect mode string as the enable flag,
// which mishandled two forms: the bare statement produced an empty mode and was
// read as DISABLED downstream, and an interval-only / threshold-only stanza let
// nodeVal() pick up the sub-field name ("interval"/"threshold") as a bogus mode
// (DPD enabled but with a mode that mapped to no dpd_action). Both forms now
// enable DPD with the mode left empty (Junos default behaviour), and only a
// real mode keyword sets DeadPeerDetect.
//
// Tokens may ride on the node's own Keys (compact-hierarchical
// `dead-peer-detection always-send` / `dead-peer-detection interval 10`) or on
// child nodes (flat-set and block forms), so both are scanned.
func parseDeadPeerDetectionNode(node *Node, gw *IPsecGateway, container *schemaNode) {
	if gw == nil || node == nil {
		return
	}

	gw.DPDEnable = true

	keys := node.Keys
	for i := 1; i < len(keys); i++ {
		switch keys[i] {
		case "always-send", "optimized", "probe-idle-tunnel":
			gw.DeadPeerDetect = keys[i]
		case "interval":
			if i+1 < len(keys) {
				if n, err := strconv.Atoi(keys[i+1]); err == nil {
					gw.DPDInterval = clampIPsecDPDValue(
						n, MinIPsecDPDIntervalSeconds, MaxIPsecDPDIntervalSeconds)
				}
				i++
			}
		case "threshold":
			if i+1 < len(keys) {
				if n, err := strconv.Atoi(keys[i+1]); err == nil {
					gw.DPDThreshold = clampIPsecDPDValue(
						n, MinIPsecDPDThreshold, MaxIPsecDPDThreshold)
				}
				i++
			}
		}
	}

	// #8939: `set … dead-peer-detection always-send interval 10 threshold 4`
	// nests ONE node under `always-send` carrying ["interval","10","threshold",
	// "4"], so the switch below saw a single child named `interval` and never
	// reached `threshold`. The keys loop above reads the HIERARCHICAL spelling
	// (`dead-peer-detection interval 10;` on one line) -- a different shape, and
	// its presence is why this site read as already-walking.
	for _, c := range expandFlatRun(node.Children, container) {
		switch c.Name() {
		case "always-send", "optimized", "probe-idle-tunnel":
			gw.DeadPeerDetect = c.Name()
		case "interval":
			if n, err := strconv.Atoi(nodeVal(c)); err == nil {
				gw.DPDInterval = clampIPsecDPDValue(
					n, MinIPsecDPDIntervalSeconds, MaxIPsecDPDIntervalSeconds)
			}
		case "threshold":
			if n, err := strconv.Atoi(nodeVal(c)); err == nil {
				gw.DPDThreshold = clampIPsecDPDValue(
					n, MinIPsecDPDThreshold, MaxIPsecDPDThreshold)
			}
		}
	}
}

func clampIPsecDPDValue(n, min, max int) int {
	if n < min {
		return min
	}
	if n > max {
		return max
	}
	return n
}

func compileIPsec(node *Node, sec *SecurityConfig) error {
	if sec.IPsec.Proposals == nil {
		sec.IPsec.Proposals = make(map[string]*IPsecProposal)
	}
	if sec.IPsec.Policies == nil {
		sec.IPsec.Policies = make(map[string]*IPsecPolicyDef)
	}
	if sec.IPsec.VPNs == nil {
		sec.IPsec.VPNs = make(map[string]*IPsecVPN)
	}

	// IPsec proposals (Phase 2 crypto)
	for _, inst := range namedInstances(node.FindChildren("proposal")) {
		prop := &IPsecProposal{Name: inst.name}
		// #8939, phase 2: the same drop leaves a proposal with no
		// `encryption-algorithm` -- an ESP proposal that names no cipher.
		for _, p := range expandFlatRun(inst.node.Children, securityNamedLeafSchema8939(node, "proposal")) {
			v := nodeVal(p)
			switch p.Name() {
			case "protocol":
				prop.Protocol = v
			case "encryption-algorithm":
				prop.EncryptionAlg = v
			case "authentication-algorithm":
				prop.AuthAlg = v
			case "dh-group":
				// #9919 F-161: mirror of the Phase-1 site above — store only
				// a spellable group, record the raw token otherwise.
				n, bad := classifyDHGroup(v)
				prop.DHGroup, prop.DHGroupInvalidSpec = n, bad
			case "lifetime-seconds":
				// #9008 and #10882: record values outside the supported range
				// so the strict gate rejects and tolerant loads warn. Over-limit
				// values are capped so legacy configs still rekey within Junos's
				// maximum instead of carrying an effectively immortal SA.
				if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= MaxIPsecLifetimeSeconds {
					prop.LifetimeSeconds = n
				} else if v != "" {
					prop.LifetimeSecondsInvalidSpec = v
					if err == nil && n > MaxIPsecLifetimeSeconds {
						prop.LifetimeSeconds = MaxIPsecLifetimeSeconds
					}
				}
			case "lifetime-kilobytes":
				// #4313: captured for the closed-world leaf-completeness of
				// `security ipsec proposal` and the accepted-only advisory
				// (compiler_validate_warn.go). Volume-based rekey is not yet
				// programmed into the ESP child SA, so the value is recorded
				// but not enforced.
				if n, err := strconv.Atoi(v); err == nil {
					prop.LifetimeKilobytes = n
				}
			}
		}
		sec.IPsec.Proposals[prop.Name] = prop
	}

	// IPsec policies (PFS + proposal reference)
	// #14430 (DR17-H1): FIND-OR-CREATE, mirroring the IKE-policy /
	// gateway / VPN loops in this file. A fresh struct per block plus the
	// unconditional assignment below wholesale-replaced the first block:
	// two same-name `policy P` blocks under two DIFFERENT `ipsec`
	// containers (or two `security` roots) silently discarded the first
	// container's proposals and perfect-forward-secrecy — a strong suite
	// + PFS compiled down to the second block's weak suite with no PFS.
	// The #9023 duplicate fold spans only one `ipsec` parent, so it never
	// sees cross-container twins. Find-or-create makes the hierarchical
	// spelling agree with the flat-set spelling, which merges; scalar
	// leaves (proposal-set, PFS keys) stay last-wins when restated, while
	// a block stating neither leaves the earlier values intact.
	for _, inst := range namedInstances(node.FindChildren("policy")) {
		pol := sec.IPsec.Policies[inst.name]
		if pol == nil {
			pol = &IPsecPolicyDef{Name: inst.name}
		}
		// NOT expandFlatRun'd, deliberately. `security ipsec policy` declares
		// three children -- `perfect-forward-secrecy` (a CONTAINER),
		// `proposals` (MULTI) and `proposal-set` -- so exactly ONE is an
		// eligible flat-run leaf and the #8939 collector drops the container
		// as "only one eligible leaf". It has no census row and cannot have
		// one. Its packed spelling DOES lose a value in both orderings:
		//
		//   proposal-set S perfect-forward-secrecy keys G  -> PFS group lost
		//   perfect-forward-secrecy keys G proposal-set S  -> proposal-set lost
		//
		// but neither is the flat-run chain: the first needs the
		// perfect-forward-secrecy reader to accept its arg packed onto Keys
		// (the #2419/#6690 dual-shape class), and the second needs a hoist out
		// of a container leaf's body, which expandFlatRun refuses BY DESIGN.
		// Filed separately rather than smuggled in here; a call added here
		// would be inert and would read as coverage.
		for _, p := range inst.node.Children {
			switch p.Name() {
			case "proposal-set":
				// #4297 (V-1): predefined ESP proposal-set shorthand;
				// expanded after the maps are built (expandIPsecProposalSets).
				pol.ProposalSet = nodeVal(p)
			case "proposals":
				// Multi-value leaf (#3904): read EVERY ESP proposal reference
				// (Keys[1:] + child nodes) — mirror of the IKE policy loop.
				// #14430: skip a reference already present — a cross-container
				// twin re-listing the same proposal must not render it twice.
				for _, ref := range firewallMatchValues(p) {
					found := false
					for _, existing := range pol.Proposals {
						if existing == ref {
							found = true
							break
						}
					}
					if !found {
						pol.Proposals = append(pol.Proposals, ref)
					}
				}
			case "perfect-forward-secrecy":
				for _, c := range p.Children {
					if c.Name() == "keys" {
						// #9919 F-161: mirror of the proposal sites — a bad
						// PFS value records InvalidSpec instead of silently
						// disabling PFS (the #8844/#8845 silent-disable).
						n, bad := classifyDHGroup(nodeVal(c))
						pol.PFSGroup, pol.PFSGroupInvalidSpec = n, bad
					}
				}
			}
		}
		sec.IPsec.Policies[pol.Name] = pol
	}

	// #4297 (V-1): expand any predefined ESP proposal-set into concrete
	// synthetic proposals now that both maps exist.
	expandIPsecProposalSets(sec)

	// Gateways (may appear under ipsec or ike) — shared reader (#17172).
	compileGatewayInstances(node, sec)

	// VPN tunnels
	for _, inst := range namedInstances(node.FindChildren("vpn")) {
		// #8436: find-or-create, same reasoning as `security ike policy` above.
		// The census classifies this site as SILENT — two `vpn V { ... }` blocks
		// in a hierarchical config file discard everything the first carried,
		// with no commit error.
		vpn := sec.IPsec.VPNs[inst.name]
		if vpn == nil {
			vpn = &IPsecVPN{Name: inst.name}
		}
		vpnSchema := ipsecVPNLeafSchema8939()
		// #9088: segment the run against the same VPN schema used by the
		// closed-world walker and the bind-interface gate. #10327 declares
		// the compiler-read direct `gateway` and `ipsec-policy` leaves in
		// setSchema, so they are now real cut points rather than synthetic
		// compiler-only additions; a packed `gateway G ipsec-policy P
		// bind-interface st0.1` run keeps all three values.
		for _, p := range expandIPsecVPNRun9088(inst.node) {
			v := nodeVal(p)
			switch p.Name() {
			case "bind-interface":
				vpn.BindInterface = v
			case "df-bit":
				vpn.DFBit = v
			case "establish-tunnels":
				vpn.EstablishTunnels = v
			case "ike":
				// Nested ike { gateway X; ipsec-policy Y; }
				for _, c := range expandFlatRun(p.Children, resolveSchemaChild(vpnSchema, "ike")) {
					cv := nodeVal(c)
					switch c.Name() {
					case "gateway":
						vpn.Gateway = cv
					case "ipsec-policy":
						vpn.IPsecPolicy = cv
					}
				}
			case "gateway":
				vpn.Gateway = v
			case "ipsec-policy":
				vpn.IPsecPolicy = v
			case "local-identity":
				// #12507: selector-shaped identities feed the swanctl
				// local_ts/remote_ts fallback; write helper-supported mask
				// padding canonically, as for traffic-selector values below.
				vpn.LocalID = normalizeHelperSupportedCIDRMaskPadding(v)
			case "remote-identity":
				vpn.RemoteID = normalizeHelperSupportedCIDRMaskPadding(v)
			case "pre-shared-key":
				// #15027 (A16-04): VPN-level spelling is Junos-legal in
				// both a bare form (`pre-shared-key <key>`, schema
				// args:1 — kept as ASCII for compat) and a qualified
				// form (`pre-shared-key ascii-text <key>` /
				// `hexadecimal <hex>`). The schema declares args:1, so
				// the flat qualified spelling can split as
				// Keys=[pre-shared-key, hexadecimal] with the value
				// child named by the value token, while the packed
				// spelling collapses all three tokens onto Keys and
				// the block spelling uses a qualifier-named child.
				// pskQualifierValue resolves every shape.
				if qualifier, value, qualified := pskQualifierValue(p); qualified {
					vpn.PSK, vpn.PSKHex, vpn.PSKQualifierInvalidSpec = classifyPSKQualifier(qualifier, value)
				} else {
					vpn.PSK = NewSecret(value)
					vpn.PSKHex = false
					vpn.PSKQualifierInvalidSpec = ""
				}
			case "pre-shared-key-file":
				if v != "" {
					vpn.pskFile = v
				}
			case "local-address":
				vpn.LocalAddr = v
			case "manual":
				// #4300 (V-4): manual-key SA block. Captured (not compiled
				// into an SA — xpf has no manual-key path) so
				// validateIPsecManualKeyStrict rejects it at commit rather
				// than leaving a silent dead tunnel.
				vpn.Manual = true
			case "vpn-monitor":
				// #4299 (V-3): accepted-but-not-enforced. Capture the stanza
				// so ValidateConfig emits an advisory; xpf has no ICMP-probe
				// liveness / st0 interface-state coupling yet.
				vpn.VPNMonitor = true
				for _, c := range expandFlatRun(p.Children, resolveSchemaChild(vpnSchema, "vpn-monitor")) {
					switch c.Name() {
					case "source-interface":
						vpn.VPNMonitorSourceInterface = nodeVal(c)
					case "destination-ip":
						vpn.VPNMonitorDestinationIP = nodeVal(c)
					case "optimized":
						vpn.VPNMonitorOptimized = true
					}
				}
			}
		}
		// #16759: selectors chained after other VPN leaves in one flat
		// set run are nested inside the run, not direct children; read
		// them through the run-aware helper the #4098/#5692 gate uses.
		for _, tsInst := range trafficSelectorInstances16759(inst.node) {
			if vpn.TrafficSelectors == nil {
				vpn.TrafficSelectors = make(map[string]*IPsecTrafficSelector)
			}
			ts := &IPsecTrafficSelector{Name: tsInst.name}
			for _, p := range expandFlatRun(tsInst.node.Children, ipsecTrafficSelectorSchema8939()) {
				switch p.Name() {
				case "local-ip":
					// #12507: "/08" and "/032" reach swanctl, the bind-less
					// fence and the #11380/#11422 selector models as one
					// canonical spelling. Helper-refused padding is kept for
					// the commit gate and the fail-closed fence row.
					ts.LocalIP = normalizeHelperSupportedCIDRMaskPadding(nodeVal(p))
				case "remote-ip":
					ts.RemoteIP = normalizeHelperSupportedCIDRMaskPadding(nodeVal(p))
				}
			}
			vpn.TrafficSelectors[ts.Name] = ts
		}
		sec.IPsec.VPNs[vpn.Name] = vpn
	}

	return nil
}

// validateIPsecGatewayReferencesStrict (#2074) rejects an IPsec VPN that
// references an IKE gateway which is neither a defined gateway object
// (carrying an address or dynamic hostname) nor a usable inline
// IP/hostname. Without this check, renderConfig would emit
// `remote_addrs = <gateway-name>` — a config-object name strongSwan
// cannot use — producing a silently-dead tunnel with no diagnostic.
//
// It runs on the fully-compiled *Config (the strict-validator chain in
// compileExpanded), so both `ike { gateway }` and `ipsec { gateway }`
// definitions are present in sec.IPsec.Gateways regardless of which
// stanza was authored first. The caller downgrades this to a warning on
// the tolerant load / peer-sync paths (lenientIPsecGatewayRefs) so a
// config persisted by an older binary, or synced from a peer, still
// boots; commit / commit-check stay strict.
//
// VPN names are sorted so a multi-VPN config reports a deterministic
// first failure.
func validateIPsecGatewayReferencesStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	ipsec := &cfg.Security.IPsec
	if len(ipsec.VPNs) == 0 {
		return nil
	}
	names := make([]string, 0, len(ipsec.VPNs))
	for name := range ipsec.VPNs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		vpn := ipsec.VPNs[name]
		if vpn == nil || vpn.RawGatewaySpec() == "" {
			// No gateway reference to resolve here. A gateway-less PSK
			// VPN is rejected by validateIPsecResponderIdentityStrict
			// (#15989): it renders with no remote_addrs and no peer
			// selector to scope its secret to.
			continue
		}
		gwName, gw, inlineEndpoints := ipsec.ResolveVPNGateway(vpn)
		if gw != nil {
			if len(gw.EffectiveAddresses()) == 0 && gw.DynamicHostname == "" && !gw.ResponderOnly {
				return fmt.Errorf("security ipsec vpn %s: ike gateway %q "+
					"has no address or dynamic hostname; the tunnel would "+
					"never establish", name, gwName)
			}
			// A responder-only gateway (dynamic block, no address/hostname)
			// legitimately omits remote_addrs and renders %any (#2404).
			continue // resolves to a defined, addressed (or responder-only) gateway
		}
		if len(inlineEndpoints) > 0 && AreUsableIPsecEndpoints(inlineEndpoints) {
			continue // legacy inline literal IP / dotted hostname (possibly a multi-address list, #15766)
		}
		return fmt.Errorf("security ipsec vpn %s: ike gateway %q is not "+
			"defined and is not a valid address or hostname", name, vpn.RawGatewaySpec())
	}
	return nil
}

// AreUsableIPsecEndpoints reports whether addrs is a non-empty slice whose
// EVERY element is a usable swanctl `remote_addrs` endpoint (#15766, #17252).
func AreUsableIPsecEndpoints(addrs []string) bool {
	if len(addrs) == 0 {
		return false
	}
	for _, part := range addrs {
		if !IsUsableIPsecEndpoint(part) {
			return false
		}
	}
	return true
}

// IsUsableIPsecEndpointList reports whether s is a usable swanctl
// `remote_addrs` value: a single endpoint (IsUsableIPsecEndpoint) or a
// comma-separated list whose EVERY element is usable (#15766). A list
// with any malformed element, or a bare config-object name, is not
// usable — the same fail-closed rule as the single-endpoint predicate,
// applied per element so a comma cannot launder a bad endpoint.
func IsUsableIPsecEndpointList(s string) bool {
	return AreUsableIPsecEndpoints(SplitIPsecEndpointList(s))
}

// IsAnyIPsecSelector reports whether s is an ID_ANY spelling: a selector
// that discriminates no peer at all (#16845). The empty string, the
// strongSwan wildcards "%any"/"%any6"/"*", and any unspecified IP
// (0.0.0.0, ::, 0::0, ::ffff:0.0.0.0, ...) all parse to ID_ANY in
// strongSwan, so a PSK scoped by one of them — or dialed to one of
// them — matches any peer. The strict PSK gates and the render belts
// share this one predicate so a wildcard spelling cannot slip one gate
// and pass another.
//
// Only the IP-literal spellings are family-agnostic: netip.ParseAddr
// normalizes every unspecified spelling, so IsUnspecified covers them
// all. Non-IP values (hostnames, @fqdn identities, distinguished names)
// are not ID_ANY and return false; callers that accept only inet/inet6
// identities apply it to the parsed IP value (see
// IsAnyIPsecRemoteIdentity).
func IsAnyIPsecSelector(s string) bool {
	s = strings.TrimSpace(s)
	switch s {
	case "", "%any", "%any6", "*":
		return true
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().IsUnspecified()
	}
	return false
}

// IsAnyIPsecRemoteIdentity reports whether a gateway remote-identity
// (type, value) is an ID_ANY spelling (#16845) and so discriminates no peer.
// It is derived from the same strongSwan classification the PSK collision
// key uses (#18428): any declared type whose RENDERED selector strongSwan
// parses as ID_ANY counts, not only inet/inet6. strongSwan maps "", "%any",
// "%any6", "0.0.0.0", "*", "::" and "0::0" to ID_ANY whenever they reach it
// unprefixed, so `distinguished-name 0.0.0.0` or `user-at-hostname ::` is a
// wildcard owner exactly like `inet 0.0.0.0`; a numeric `{0}:` prefix is
// ID_ANY too. The earlier, broader spellings stay wildcards (fail closed): a
// bare "*" / "%any" / "%any6" under any type, and any unspecified inet/inet6
// address. An empty value means "no remote-identity configured", not ID_ANY.
func IsAnyIPsecRemoteIdentity(idType, idValue string) bool {
	if idValue == "" {
		return false
	}
	v := strings.TrimSpace(idValue)
	if v == "*" || v == "%any" || v == "%any6" {
		return true
	}
	switch idType {
	case "inet", "inet6":
		if IsAnyIPsecSelector(v) {
			return true
		}
	}
	identity, _ := ipsecIKEIdentityKey(idType, idValue)
	return identity.typeID == 0
}

// HasDiscriminatingIPsecAddresses reports whether an endpoint slice carries
// at least one IP-literal entry that is not an ID_ANY spelling (#16845,
// #17252): the only entries that become PSK peer selectors (#16680/#16708).
// A list of only unspecified addresses (0.0.0.0, ::) discriminates no peer,
// exactly like a hostname-only list.
func HasDiscriminatingIPsecAddresses(addrs []string) bool {
	for _, addr := range addrs {
		if a, err := netip.ParseAddr(addr); err == nil && !a.Unmap().IsUnspecified() {
			return true
		}
	}
	return false
}

// HasDiscriminatingIPsecAddress reports whether a comma-separated
// endpoint list carries at least one IP-literal entry that is not an
// ID_ANY spelling (#16845). New callers with typed slices should use
// HasDiscriminatingIPsecAddresses (#17252).
func HasDiscriminatingIPsecAddress(list string) bool {
	return HasDiscriminatingIPsecAddresses(SplitIPsecEndpointList(list))
}

// IsUsableIPsecEndpoint reports whether s is something strongSwan can
// place in a swanctl `remote_addrs` directly: a literal IP address, or a
// plausible dotted DNS hostname / FQDN. It deliberately REJECTS a bare
// config-object name with no hostname structure (e.g. a typo'd gateway
// reference such as `gw-to-hq`), so such a name is caught at commit
// rather than DNS-probed forever at runtime (#2074).
//
// It lives in pkg/config so that both the commit-time validator
// (validateIPsecGatewayReferencesStrict, pkg/config) and the swanctl
// render belt (pkg/ipsec, which imports pkg/config) share one predicate
// with no import cycle.
func IsUsableIPsecEndpoint(s string) bool {
	if s == "" {
		return false
	}
	if net.ParseIP(s) != nil {
		return true
	}
	return isPlausibleHostname(s)
}

// isPlausibleHostname reports whether s looks like a multi-label DNS
// hostname / FQDN: it must contain at least one dot (Rule A — this is
// what distinguishes an operator-supplied peer hostname from a typo'd
// single-label gateway object name), and every dot-separated label must
// be a syntactically valid host label (1-63 chars, alphanumeric with
// internal hyphens, no leading/trailing hyphen). Total length is capped
// at 253. A single trailing dot is accepted as the absolute-root marker
// of a fully qualified domain name ("vpn.example.com." — Junos accepts
// it); "..", a leading/interior empty label, and a bare "." are still
// rejected. No regexp — a manual byte scan keeps it allocation-free.
//
// The single-label-hostname limitation (a bare `vpnpeer` resolvable via
// the system resolver is rejected) is intentional and documented: define
// a proper `security ike gateway <name> { address <ip>; }` (or
// `dynamic { hostname <fqdn>; }`) instead.
func isPlausibleHostname(s string) bool {
	if len(s) == 0 {
		return false
	}
	// A single trailing dot is the absolute-root marker of a fully
	// qualified domain name (e.g. "vpn.example.com."); Junos accepts it.
	// Strip exactly one terminal dot so the label scan below treats it as
	// a valid absolute FQDN rather than a name with an empty last label.
	// A name that is only dots ("."), ends in ".." (empty last label), or
	// has a leading/interior empty label is NOT made valid by this: after
	// stripping one trailing dot the scan still rejects "", a trailing
	// dot, or any "..".
	//
	// The strip MUST precede the 253-octet presentation cap: RFC 1035 §3.1
	// counts only the labels (max 253 chars), and the absolute-root dot
	// does not consume part of that budget. A maximal 253-char FQDN written
	// in absolute form is 254 bytes including the trailing "." and is valid
	// (#2596) — capping the raw byte length first wrongly rejected it.
	if strings.HasSuffix(s, ".") {
		s = s[:len(s)-1]
		if len(s) == 0 {
			return false // name was just "."
		}
	}
	if len(s) > 253 {
		return false
	}
	if !strings.Contains(s, ".") {
		return false
	}
	labelLen := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '.':
			if labelLen == 0 {
				return false // empty label (leading dot or "..")
			}
			if s[i-1] == '-' {
				return false // label ends with hyphen
			}
			labelLen = 0
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			labelLen++
		case c == '-':
			if labelLen == 0 {
				return false // label begins with hyphen
			}
			labelLen++
		default:
			return false // illegal character for a hostname
		}
		if labelLen > 63 {
			return false
		}
	}
	// Trailing label must be non-empty and not end with a hyphen.
	if labelLen == 0 {
		return false // trailing dot => empty last label
	}
	if s[len(s)-1] == '-' {
		return false
	}
	// RFC 3696 §2 / RFC 1123 §2.1: the rightmost (top-level) label of a
	// hostname must not be entirely numeric — that is the rule that
	// disambiguates a hostname from a dotted-decimal IPv4 literal. A botched
	// IP such as "10.0.0.999" fails net.ParseIP (999 > 255) yet is otherwise
	// a run of digit-only labels, so without this gate it masquerades as a
	// "plausible hostname", passes endpoint validation, and then fails to
	// resolve when strongSwan loads the generated remote_addrs — a config
	// that commits but never establishes the tunnel (#5630). Reject an
	// all-numeric last label. A valid IPv4/IPv6 literal is already accepted
	// by the net.ParseIP branch in IsUsableIPsecEndpoint before this scan is
	// reached, so real address literals are unaffected.
	lastDot := strings.LastIndexByte(s, '.')
	tld := s[lastDot+1:]
	allNumeric := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allNumeric = false
			break
		}
	}
	if allNumeric {
		return false
	}
	return true
}

// gatewayLeafSchema8939 resolves the `gateway` container under whichever
// security parent is being compiled, so expandFlatRun can tell one of its
// leaves from a value token. `security ike gateway` and `security ipsec
// gateway` are DISTINCT schema nodes (fresh pointers from
// gatewaySchemaNode, #17172) with IDENTICAL leaf sets, sharing the
// IPsecGateway struct and the compileGatewayInstances reader; the parent
// branch still determines which node's flags govern the packed split.
func gatewayLeafSchema8939(parent *Node) *schemaNode {
	if parent == nil || len(parent.Keys) == 0 {
		return nil
	}
	sec := resolveSchemaChild(setSchema, "security")
	branch := resolveSchemaChild(sec, parent.Keys[0])
	gw := resolveSchemaChild(branch, "gateway")
	if gw == nil {
		return nil
	}
	if gw.wildcard != nil {
		return gw.wildcard
	}
	return gw
}

// ipsecVPNLeafSchema8939 resolves `security ipsec vpn <name>` so expandFlatRun
// can tell one of the VPN's own leaves from a value token.
//
// This container is NOT in the #8939 ratchet fixture and never was. The
// generator synthesizes `bind-interface ge-0/0/0` -- the alphabetically first
// eligible leaf, handed a placeholder that the #5297 secure-tunnel gate
// rejects -- so BOTH arms fail to compile and the row leaves the population as
// `unmeasured` rather than as a loser. It was found by compiling the container
// by hand.
func ipsecVPNLeafSchema8939() *schemaNode {
	return refIPsecVPNInstance.resolve()
}

// ipsecTrafficSelectorSchema8939 resolves `security ipsec vpn <name>
// traffic-selector <name>`. Shared with the #4098/#5692 admission gate in
// compiler_ipsec_trafficselector.go, which walks the same children and needs
// the same segmentation -- fixing only the compiler would leave the packed
// spelling rejected at commit, so the fix would never be reachable.
func ipsecTrafficSelectorSchema8939() *schemaNode {
	return refIPsecTrafficSelector.resolve()
}

// securityNamedLeafSchema8939 resolves `security <branch> <kind> <name>` for
// expandFlatRun, where branch is whichever of `ike` / `ipsec` is being
// compiled and kind is `proposal` or `policy`. The four containers are
// DISTINCT schema nodes with distinct leaf sets and four duplicated readers,
// so one helper parameterised by both is the only shape that does not invite
// a copy per site.
//
// CHANNEL, measured rather than assumed: all four are CLOSED-WORLD subtrees
// (#4313 flipped `security ipsec proposal`), so the packed spelling is
// REJECTED on the operator commit path and reaches this code only via
// Store.Load and Store.SyncApply. These are lenient-only rows; the fix is
// still worth making because a persisted or peer-synced config carries the
// truncation with nothing watching, but the operator-typed story does not
// apply and is deliberately not told here.
func securityNamedLeafSchema8939(parent *Node, kind string) *schemaNode {
	if parent == nil || len(parent.Keys) == 0 {
		return nil
	}
	sec := resolveSchemaChild(setSchema, "security")
	branch := resolveSchemaChild(sec, parent.Keys[0])
	n := resolveSchemaChild(branch, kind)
	if n == nil {
		return nil
	}
	if n.wildcard != nil {
		return n.wildcard
	}
	return n
}
