package config

import (
	"fmt"
	"log/slog"
	"sort"
)

// #19296: BGP authentication-key > 80 bytes and IS-IS authentication-key > 254
// bytes committed strict-clean and rendered verbatim into frr.conf.
//
// For BGP, Linux's TCP_MD5SIG_MAXKEYLEN and FRR bgpd's PEER_PASSWORD_MAXLEN
// are 80 bytes: `neighbor <addr> remote-as <as>` applies before `neighbor
// <addr> password <key>` is rejected by bgpd, leaving the peer configured
// without TCP-MD5 and failing every frr-reload.
//
// For IS-IS, ISO 10589 / RFC 5304 caps the Authentication TLV payload at 255
// octets minus the 1-byte authentication type = 254 bytes, and FRR isisd's
// YANG model constrains area-password / domain-password / isis password to
// 1..254 bytes; a 255+ byte key fails frr-reload.
//
// This mirrors #15013 (RIP) and #16628/#17680 (OSPF):
//
//   - Strict (commit / commit-check): typed-leaf validators
//     ValidateBGPAuthKeyLength (1..80 bytes) and ValidateISISAuthKeyLength
//     (1..254 bytes) sit on the shared schemaProtocols leaves (global +
//     routing-instance + groups), and the compiled gates below enforce the
//     same byte bounds on compiled *Config (plus unused/overridden BGP top-
//     level and group-level keys in the expanded AST).
//   - Lenient (Store.Load, Store.SyncApply, #1960): the compiled gates
//     downgrade to warnings naming only the byte length, never the key, so a
//     persisted config still boots.
//   - pkg/frr render belts (#14977 fail-closed): an over-long BGP password
//     excludes the neighbor in validNeighbors (no remote-as, no AF activation,
//     no BFD peer); an over-long global IS-IS key omits the whole router isis
//     stanza and interfaces, while an over-long per-interface IS-IS key omits
//     only that interface.
//
// Byte counting & Junos `$9$`: both limits are byte widths, not runes. At the
// schema boundary, valid `$9$` blobs are measured by their decoded plaintext
// length so a legal 80-byte secret (whose `$9$` encoding is >200 bytes) is
// accepted while an 81-byte decoded secret is rejected. At the compiled gates
// (which run after decodeJunos9AtCompile, #15051), Junos9Decoded secrets are
// measured directly without double-decoding, and Junos9Undecodable blobs
// retained on the tolerant path are skipped here (already warned by #15051 and
// withheld fail-closed by pkg/frr).

const (
	// MaxBGPAuthKeyLen is the maximum BGP TCP-MD5 password length in bytes
	// (Linux TCP_MD5SIG_MAXKEYLEN and FRR bgpd PEER_PASSWORD_MAXLEN).
	MaxBGPAuthKeyLen = 80
	// MaxISISAuthKeyLen is the maximum IS-IS authentication key length in
	// bytes (ISO 10589 / RFC 5304 Auth TLV payload 255 - 1 type byte, and
	// FRR isisd YANG string length 1..254).
	MaxISISAuthKeyLen = 254
)

// keyByteLength19296 measures an authored secret at the schema/AST boundary:
// decoded plaintext bytes for a valid Junos `$9$` token, or raw byte length
// otherwise (a malformed `$9$` remains subject to #15051 strict decode
// rejection).
func keyByteLength19296(raw string) int {
	decoded, err := DecodeJunos9Secret(raw)
	if err != nil {
		return len(raw)
	}
	return len(decoded)
}

// compiledKeyByteLength19296 measures a compiled Secret honoring #15990 single-
// decode provenance so decoded plaintext beginning `$9$` is never decoded a
// second time and a lenient-retained Junos9Undecodable blob is not misreported
// as a plaintext byte length.
func compiledKeyByteLength19296(s Secret) (int, bool) {
	raw := s.Reveal()
	if raw == "" {
		return 0, false
	}
	switch s.Provenance() {
	case Junos9Decoded:
		return len(raw), true
	case Junos9Undecodable:
		return 0, false
	default:
		return keyByteLength19296(raw), true
	}
}

// ValidateBGPAuthKeyLength is the setSchema typed-leaf validator for BGP
// `authentication-key` at bgp, group, and neighbor levels (shared by global
// and routing-instance subtrees via schemaProtocols). It rejects empty values
// and any key whose post-`$9$`-decode byte length exceeds MaxBGPAuthKeyLen.
func ValidateBGPAuthKeyLength(raw string) error {
	if raw == "" {
		return fmt.Errorf("missing BGP authentication-key (expected 1..%d bytes)", MaxBGPAuthKeyLen)
	}
	if n := keyByteLength19296(raw); n > MaxBGPAuthKeyLen {
		return fmt.Errorf("BGP authentication-key is %d bytes, exceeding the %d-byte maximum "+
			"accepted by Linux TCP-MD5 (TCP_MD5SIG_MAXKEYLEN) and FRR bgpd (neighbor password); "+
			"bgpd rejects the password line while applying remote-as, leaving the peer without "+
			"TCP-MD5 and failing every frr-reload — shorten the key to at most %d bytes (#19296)",
			n, MaxBGPAuthKeyLen, MaxBGPAuthKeyLen)
	}
	return validateFRRAuthKeyNotIPv619496("BGP authentication-key", raw)
}

// ValidateISISAuthKeyLength is the setSchema typed-leaf validator for IS-IS
// `authentication-key` at router and per-interface levels (shared by global
// and routing-instance subtrees via schemaProtocols). It rejects empty values
// and any key whose post-`$9$`-decode byte length exceeds MaxISISAuthKeyLen.
func ValidateISISAuthKeyLength(raw string) error {
	if raw == "" {
		return fmt.Errorf("missing IS-IS authentication-key (expected 1..%d bytes)", MaxISISAuthKeyLen)
	}
	if n := keyByteLength19296(raw); n > MaxISISAuthKeyLen {
		return fmt.Errorf("IS-IS authentication-key is %d bytes, exceeding the %d-byte maximum "+
			"accepted by FRR isisd (area-password/domain-password/isis password); isisd rejects "+
			"a longer key on every frr-reload — shorten the key to at most %d bytes (#19296)",
			n, MaxISISAuthKeyLen, MaxISISAuthKeyLen)
	}
	return validateFRRAuthKeyNotIPv619496("IS-IS authentication-key", raw)
}

// validateBGPAuthKeyLengthStrict rejects any BGP authentication-key longer
// than MaxBGPAuthKeyLen bytes (post-`$9$`-decode), globally and per routing
// instance. It checks all compiled neighbors and — when tree is non-nil —
// any uninherited or overridden bgp/group authentication-key leaves so empty
// groups and overridden keys are also caught on direct CompileConfig calls.
// Strict returns an error; lenient logs and appends warnings without ever
// disclosing the key value.
func validateBGPAuthKeyLengthStrict(tree *ConfigTree, cfg *Config, lenient bool) ([]string, error) {
	if cfg == nil && tree == nil {
		return nil, nil
	}
	var warnings []string
	report := func(scope, field, group, neighbor string, n int) error {
		msg := fmt.Sprintf("%s%s is %d bytes, exceeding the %d-byte maximum "+
			"accepted by Linux TCP-MD5 (TCP_MD5SIG_MAXKEYLEN) and FRR bgpd (neighbor password); "+
			"bgpd rejects the password line while applying remote-as, leaving the peer without "+
			"TCP-MD5 and failing every frr-reload. Shorten the key to at most %d bytes (#19296)",
			scope, field, n, MaxBGPAuthKeyLen, MaxBGPAuthKeyLen)
		if lenient {
			slog.Warn("config: BGP authentication-key exceeds the 80-byte FRR/Linux maximum; the neighbor will not be configured unauthenticated",
				"scope", scope, "group", group, "neighbor", neighbor,
				"key_len", n, "max", MaxBGPAuthKeyLen, "issue", "#19296")
			warnings = append(warnings, msg)
			return nil
		}
		return fmt.Errorf("%s", msg)
	}

	// Track over-long keys already reported via compiled neighbors per scope
	// so the AST fallback below only reports uninherited/overridden bgp or
	// group keys without duplicating warnings on lenient loads.
	reportedKeys := map[string]map[string]bool{}
	recordReported := func(scopeKey, decoded string) {
		if reportedKeys[scopeKey] == nil {
			reportedKeys[scopeKey] = map[string]bool{}
		}
		reportedKeys[scopeKey][decoded] = true
	}

	checkBGP := func(scope, scopeKey string, bgp *BGPConfig) error {
		if bgp == nil {
			return nil
		}
		neighbors := append([]*BGPNeighbor(nil), bgp.Neighbors...)
		sort.SliceStable(neighbors, func(i, j int) bool {
			if neighbors[i] == nil || neighbors[j] == nil {
				return neighbors[i] != nil
			}
			if neighbors[i].GroupName != neighbors[j].GroupName {
				return neighbors[i].GroupName < neighbors[j].GroupName
			}
			return neighbors[i].Address < neighbors[j].Address
		})
		for _, n := range neighbors {
			if n == nil {
				continue
			}
			keyLen, ok := compiledKeyByteLength19296(n.AuthPassword)
			if !ok || keyLen <= MaxBGPAuthKeyLen {
				continue
			}
			fld := fmt.Sprintf("protocols bgp neighbor %s authentication-key", n.Address)
			if n.GroupName != "" {
				fld = fmt.Sprintf("protocols bgp group %s neighbor %s authentication-key", n.GroupName, n.Address)
			}
			if err := report(scope, fld, n.GroupName, n.Address, keyLen); err != nil {
				return err
			}
			decoded := n.AuthPassword.Reveal()
			if n.AuthPassword.Provenance() == Junos9Unprocessed {
				if d, err := DecodeJunos9Secret(decoded); err == nil {
					decoded = d
				}
			}
			recordReported(scopeKey, decoded)
			if n.GroupName != "" {
				recordReported(scopeKey+"\x00"+n.GroupName, decoded)
			}
		}
		return nil
	}

	if cfg != nil {
		if err := checkBGP("", "", cfg.Protocols.BGP); err != nil {
			return warnings, err
		}
		for _, ri := range cfg.RoutingInstances {
			if ri == nil {
				continue
			}
			scope := fmt.Sprintf("routing-instance %q ", ri.Name)
			if err := checkBGP(scope, ri.Name, ri.BGP); err != nil {
				return warnings, err
			}
		}
	}

	if tree != nil {
		checkBGPTree := func(scope, scopeKey string, protoNode *Node) error {
			if protoNode == nil {
				return nil
			}
			for _, bgpNode := range protoNode.FindChildren("bgp") {
				if bgpNode == nil {
					continue
				}
				bgpSchema := bgpLeafSchema8939()
				bgpChildren := expandFlatRun(flattenChainedChildren(bgpNode.Children, bgpSchema), bgpSchema)
				bgpExpanded := &Node{Keys: bgpNode.Keys, Children: bgpChildren}

				checkASTKey := func(field, group, dedupeKey, raw string) error {
					if raw == "" {
						return nil
					}
					decoded, err := DecodeJunos9Secret(raw)
					if err != nil {
						if lenient {
							// Malformed $9$ on lenient path is owned by #15051.
							return nil
						}
						if len(raw) <= MaxBGPAuthKeyLen {
							return nil
						}
						return report(scope, field, group, "", len(raw))
					}
					if len(decoded) <= MaxBGPAuthKeyLen {
						return nil
					}
					if reportedKeys[dedupeKey][decoded] {
						return nil
					}
					if err := report(scope, field, group, "", len(decoded)); err != nil {
						return err
					}
					recordReported(dedupeKey, decoded)
					return nil
				}

				for _, child := range bgpChildren {
					if child != nil && child.Name() == "authentication-key" {
						if err := checkASTKey("protocols bgp authentication-key", "", scopeKey, nodeVal(child)); err != nil {
							return err
						}
					}
				}
				groupSchema := bgpGroupSchema9181()
				for _, groupInst := range namedInstances(bgpExpanded.FindChildren("group")) {
					groupChildren := expandFlatRun(packedBodyChildren(groupInst.node, groupSchema), groupSchema)
					for _, child := range groupChildren {
						if child != nil && child.Name() == "authentication-key" {
							fld := fmt.Sprintf("protocols bgp group %s authentication-key", groupInst.name)
							if err := checkASTKey(fld, groupInst.name, scopeKey+"\x00"+groupInst.name, nodeVal(child)); err != nil {
								return err
							}
						}
					}
				}
			}
			return nil
		}

		for _, protoNode := range tree.FindChildren("protocols") {
			if err := checkBGPTree("", "", protoNode); err != nil {
				return warnings, err
			}
		}
		for _, ris := range tree.FindChildren("routing-instances") {
			if ris == nil {
				continue
			}
			for _, riNode := range ris.Children {
				if riNode == nil || len(riNode.Keys) == 0 || isApplyStatementNode(riNode) {
					continue
				}
				riName := riNode.Name()
				scope := fmt.Sprintf("routing-instance %q ", riName)
				for _, prop := range expandResolvingRuns9792(riNode.Children, routingInstanceSchema9792()) {
					if prop != nil && prop.Name() == "protocols" {
						if err := checkBGPTree(scope, riName, prop); err != nil {
							return warnings, err
						}
					}
				}
			}
		}
	}

	return warnings, nil
}

// validateISISAuthKeyLengthStrict rejects any compiled IS-IS authentication-key
// longer than MaxISISAuthKeyLen bytes (post-`$9$`-decode), at both router and
// per-interface levels, globally and per routing instance. Strict returns an
// error; lenient logs and appends warnings without disclosing the key value.
func validateISISAuthKeyLengthStrict(cfg *Config, lenient bool) ([]string, error) {
	if cfg == nil {
		return nil, nil
	}
	var warnings []string
	report := func(scope, field, ifaceName string, n int) error {
		msg := fmt.Sprintf("%s%s is %d bytes, exceeding the %d-byte maximum "+
			"accepted by FRR isisd (area-password/domain-password/isis password); "+
			"isisd rejects a longer key on every frr-reload. Shorten the key to at most %d bytes (#19296)",
			scope, field, n, MaxISISAuthKeyLen, MaxISISAuthKeyLen)
		if lenient {
			slog.Warn("config: IS-IS authentication-key exceeds the 254-byte FRR maximum; IS-IS will not be activated with this key",
				"scope", scope, "interface", ifaceName,
				"key_len", n, "max", MaxISISAuthKeyLen, "issue", "#19296")
			warnings = append(warnings, msg)
			return nil
		}
		return fmt.Errorf("%s", msg)
	}
	check := func(scope string, isis *ISISConfig) error {
		if isis == nil {
			return nil
		}
		if n, ok := compiledKeyByteLength19296(isis.AuthKey); ok && n > MaxISISAuthKeyLen {
			if err := report(scope, "protocols isis authentication-key", "", n); err != nil {
				return err
			}
		}
		for _, iface := range isis.Interfaces {
			if iface == nil {
				continue
			}
			if n, ok := compiledKeyByteLength19296(iface.AuthKey); ok && n > MaxISISAuthKeyLen {
				fld := fmt.Sprintf("protocols isis interface %s authentication-key", iface.Name)
				if err := report(scope, fld, iface.Name, n); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := check("", cfg.Protocols.ISIS); err != nil {
		return warnings, err
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		scope := fmt.Sprintf("routing-instance %q ", ri.Name)
		if err := check(scope, ri.ISIS); err != nil {
			return warnings, err
		}
	}
	return warnings, nil
}
