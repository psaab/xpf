package config

import (
	"fmt"
	"sort"
	"strings"
)

// appendIPsecMultiAddrPSKAdvisoryLocked adds the #19368 commit-time advisory
// for active, non-responder multi-address IKE gateways (and inline multi-
// address VPN endpoints) capable of IKEv2 that use pre-shared-key
// authentication without a discriminating remote-identity.
//
// Mechanism (live-measured on strongSwan 6.0.4, docs/log/19368.md): #15766
// omits the single-valued swanctl `remote.id` on multi-address gateways so
// responder matching accepts any configured peer IP, and #16708 scopes PSK
// secrets by peer selectors only (no box-shared local owner). When charon
// initiates IKEv2 `IKE_AUTH`, `psk_authenticator_create_builder` queries
// `get_shared(local_id, %any)` because `remote.id` is unset, which matches no
// peer-scoped secret and fails with `no shared key found for '<local>' -
// '%any'`. Configuring an explicit `remote-identity` (or certificate
// authentication) pins `remote.id` so IKEv2 initiator failover selects the PSK.
//
// A WARNING, never an error, on the strict commit path: the configuration is
// legal for responder-side matching and IKEv1. Suppressed on tolerant load /
// peer-sync paths (`opts.tolerant`, #8357/#17153 doctrine) so already-committed
// configs do not repeat the advisory on every boot or HA sync.
func appendIPsecMultiAddrPSKAdvisoryLocked(cfg *Config, opts compileOpts) {
	if cfg == nil || opts.tolerant {
		return
	}
	ipsec := &cfg.Security.IPsec
	if len(ipsec.VPNs) == 0 {
		return
	}
	seen := make(map[string]bool)
	var names []string
	for vpnName, vpn := range ipsec.VPNs {
		if vpn == nil || vpn.EstablishTunnels == "responder-only" {
			continue
		}
		gwName, gw, inlineEndpoints := ipsec.ResolveVPNGateway(vpn)
		var rawAddrs []string
		label := ""
		if gw != nil {
			if gw.ResponderOnly || gw.DynamicHostname != "" {
				continue
			}
			if gw.Version == "v1-only" {
				continue
			}
			if gw.RemoteIDValue != "" && !IsAnyIPsecRemoteIdentity(gw.RemoteIDType, gw.RemoteIDValue) {
				continue
			}
			if !ipsecGatewayUsesPSK(ipsec, gw) {
				continue
			}
			rawAddrs = gw.EffectiveAddresses()
			label = gwName
		} else if len(inlineEndpoints) > 0 {
			rawAddrs = inlineEndpoints
			label = "vpn " + vpnName
		} else {
			continue
		}
		if countDialableIPsecEndpoints(rawAddrs) < 2 {
			continue
		}
		if label != "" && !seen[label] {
			seen[label] = true
			names = append(names, label)
		}
	}
	if len(names) == 0 {
		return
	}
	sort.Strings(names)
	cfg.Warnings = append(cfg.Warnings, fmt.Sprintf(
		"security ike gateway %s has multiple remote addresses with IKEv2 "+
			"pre-shared-key authentication and no remote-identity: "+
			"strongSwan omits single-valued remote.id on multi-address "+
			"gateways (#15766) and scopes PSKs by peer identity only "+
			"(#16708), so IKEv2 initiator IKE_AUTH cannot select a shared "+
			"key; configure `remote-identity` or certificate authentication "+
			"for multi-address IKEv2 initiator failover (#19368)",
		strings.Join(names, ", ")))
}

// ipsecGatewayUsesPSK reports whether gw's effective Phase-1 IKE authentication
// uses pre-shared keys (default when no IKE policy/proposal specifies pubkey).
func ipsecGatewayUsesPSK(ipsec *IPsecConfig, gw *IPsecGateway) bool {
	if ipsec == nil || gw == nil || gw.IKEPolicy == "" {
		return true
	}
	pol, ok := ipsec.IKEPolicies[gw.IKEPolicy]
	if !ok || pol == nil || len(pol.Proposals) == 0 {
		return true
	}
	resolved := false
	for _, ref := range pol.Proposals {
		prop, ok := ipsec.IKEProposals[ref]
		if !ok || prop == nil {
			continue
		}
		resolved = true
		switch strings.ToLower(strings.TrimSpace(prop.AuthMethod)) {
		case "", "pre-shared-keys", "psk":
			return true
		}
	}
	return !resolved
}

// countDialableIPsecEndpoints counts distinct non-empty, non-wildcard peer
// endpoints in addrs.
func countDialableIPsecEndpoints(addrs []string) int {
	seen := make(map[string]bool, len(addrs))
	for _, raw := range addrs {
		a := strings.TrimSpace(raw)
		if a == "" || IsAnyIPsecSelector(a) {
			continue
		}
		seen[a] = true
	}
	return len(seen)
}
