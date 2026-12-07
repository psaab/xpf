package config

import "fmt"

// runUniformGatesIPsecEvent runs the IPsec event sub-run of the P6b uniform
// fail-open gate phase. The cross-gate order doctrine and pinned precedence
// exceptions are documented in the runUniformGates header.
func runUniformGatesIPsecEvent(tree *ConfigTree, cfg *Config, opts compileOpts) error {
	// #2073 (+ #9919 F-090 vpn→policy link) IPsec (Phase 2) reference-chain
	// gate. Strict on commit / commit-check (hard-reject a dangling chain
	// that has no crypto to render); lenient on load / peer-sync (warn so
	// an already-persisted or peer-synced config still boots — the
	// render belt in pkg/ipsec skips the unrenderable VPN on that boot
	// rather than fabricate a suite). Runs alongside the other
	// tolerant-downgradable cross-ref gates.
	if err := validateIPsecPolicyProposalReferencesStrict(cfg); err != nil {
		if opts.lenientIPsecPolicyProposalRef {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec policy proposal reference (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #2008 M7 / #2141: event-options attributes-match patterns are RE2
	// regexes (Junos `matches` semantics). The strict validator rejects at
	// commit not only an uncompilable pattern (#2008 M7) but also a malformed
	// match expression and an unknown <field> name (#2141) — both previously
	// fail-open: the runtime matcher silently DROPPED the constraint, turning
	// targeted remediation into broad config mutation while commit succeeded.
	// Strict-reject gives the operator immediate feedback. On the tolerant
	// LOAD path (#2063 review), downgrade to a warning: a config persisted
	// under the pre-#2008 literal-equality matcher could hold a non-RE2
	// pattern or a now-rejected malformed/unknown line, and an upgrading node
	// must still boot through it (mirrors every sibling validator above). The
	// runtime matcher then fails CLOSED on the legacy malformed line (#2141 /
	// #2124 doctrine) so the suspicious policy does not over-fire. Commit
	// stays strict.
	if err := ValidateEventAttributesMatchStrict(cfg); err != nil {
		if opts.lenientEventAttributesMatch {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("event-options attributes-match (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #3751: event-options within/trigger numerics. compileEventOptions
	// parsed the within time-interval and the trigger count with strconv.Atoi
	// and SILENTLY dropped the error, so a typo (`within bogus`, `trigger on
	// typo`) coerced the field to 0. The engine then treated a 0 threshold as
	// an unconditional match — a threshold-gated remediation silently became
	// ALWAYS-FIRE (fail-open). This gate rejects a non-numeric / negative /
	// zero / out-of-range value and a within clause carrying both `trigger on`
	// and `trigger until` (contradictory). It is an AST pre-walk (the raw
	// typo'd token is lost once compileEventOptions coerces it to 0) run on
	// the group-expanded, inactive-pruned tree so an apply-groups-inherited
	// clause is caught and an inactive one is ignored. Strict (commit /
	// commit-check): hard-reject naming the policy and value. Lenient (load /
	// peer-sync): warn so an already-persisted or peer-synced config an older
	// binary silently accepted still boots (#1960) — the engine's withinMatches
	// then fails CLOSED on the leftover 0 threshold rather than over-firing.
	withinWarnings, werr := validateEventOptionsWithinAST(tree.Children, opts.lenientEventWithinTrigger)
	if werr != nil {
		return werr
	}
	cfg.Warnings = append(cfg.Warnings, withinWarnings...)

	// #19459: event-options `then change-configuration commands` payload gate.
	// Shares MaxEventThenCommands and ParseEventChangeConfigCommands with
	// eventengine.classifyPlan so a remediation exceeding 8 commands, using a
	// non-set/delete verb (such as deactivate/activate), or carrying
	// unparseable set/delete syntax is hard-rejected on strict commit /
	// commit-check rather than failing deterministically at fire time. On the
	// tolerant load / peer-sync path, downgrade to a warning (#1960 no-brick)
	// while classifyPlan continues to reject the batch fail-closed at runtime.
	// Runs on the fully-compiled cfg.EventOptions so group-expanded and
	// multi-stanza merged policies are validated together and inactive nodes
	// are already pruned.
	if opts.lenientEventChangeConfigCommands {
		cfg.Warnings = append(cfg.Warnings, validateEventChangeConfigCommandsLenient(cfg)...)
	} else if err := ValidateEventChangeConfigCommandsStrict(cfg); err != nil {
		return err
	}

	// #2074 IPsec VPN -> IKE gateway cross-reference. A VPN that
	// references a gateway which is neither a defined gateway object nor a
	// usable inline IP/hostname would render `remote_addrs = <gateway-name>`
	// — a config-object name strongSwan cannot use, a silently-dead tunnel.
	// Strict on commit / commit-check (hard reject so the operator gets a
	// diagnostic); lenient on load / peer-sync (warn so a pre-fix or
	// peer-synced config still boots — #1960 fail-closed-on-load class).
	// Runs on the fully-compiled *Config so both ike{} and ipsec{} gateway
	// definitions are present regardless of stanza authoring order. Mirrors
	// validateDeviceMapStrict / the policy match-address gate above.
	if err := validateIPsecGatewayReferencesStrict(cfg); err != nil {
		if opts.lenientIPsecGatewayRefs {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec gateway reference (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #5630 IPsec endpoint value gate. An IKE gateway `address` /
	// `dynamic hostname` / `local-address`, or a VPN `local-address`, is
	// copied verbatim from a one-argument schema slot into swanctl
	// `remote_addrs` / `local_addrs`. A printable-but-invalid value (a
	// malformed IP octet like 10.0.0.999, or a malformed FQDN) is neither a
	// usable IP nor a valid hostname, so `swanctl --load-all` rejects or
	// mishandles the generated connection — a config that commits but never
	// loads (a silently broken tunnel). Strict on commit / commit-check (hard
	// reject so the operator gets a diagnostic); lenient on load / peer-sync
	// (warn so a pre-fix or peer-synced config still boots — #1960 fail-
	// closed-on-load class). Runs on the fully-compiled *Config so both ike{}
	// and ipsec{} gateway definitions are present regardless of stanza
	// authoring order. Mirrors validateIPsecGatewayReferencesStrict.
	if err := validateIPsecEndpointsStrict(cfg); err != nil {
		if opts.lenientIPsecEndpoints {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec endpoint (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #16676: reject an inline/empty-endpoint VPN whose name equals a
	// gateway object referenced by another VPN. Since #15024 both key
	// one swanctl connection namespace; folding them drops one peer
	// silently and negotiates its children with the wrong peer. Strict
	// commit rejects it; lenient paths warn while the renderer assigns
	// distinct connection keys (#17731). Runs ahead of #9624/#19562 so an
	// inline-vs-gateway naming clash gets this specific diagnostic first.
	if err := validateIPsecGatewayNameCollisionStrict(cfg); err != nil {
		if opts.lenientIPsecGatewayNameCollision {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec gateway name collision (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #9624/#19562: reject two IPsec VPNs that render the same swanctl SA name
	// (child/child, gateway-connection/child, inline-connection/child, or
	// distinct-gateway collision). The renderer keeps child names unique only
	// within one VPN (#5122), and `swanctl --initiate --child` / `--list-sas`
	// identify SAs by name alone, so HA failover or terminate could target the
	// wrong tunnel or none. Two VPNs intentionally sharing one defined gateway
	// object (#15024) are allowed when no VPN renders that name as a child.
	// The names come from pkg/ipsecname (ConnectionKeys + ChildSANames), the
	// same derivation the renderer uses. Strict on commit / commit-check;
	// lenient on load / peer-sync (warn so the config still boots).
	if err := validateIPsecSANameCollisionsStrict(cfg); err != nil {
		if opts.lenientIPsecSANameCollision {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec SA name collision (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #11380: multiple VPNs on one XFRM bind are safe only when every rendered
	// local/remote selector pair is disjoint. Strict commit rejects ambiguous
	// SAs; tolerant load warns so an existing configuration still boots.
	if err := validateIPsecBindTrafficSelectorOverlapStrict(cfg); err != nil {
		if opts.lenientIPsecBindTSOverlap {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec shared bind traffic-selector overlap (downgraded to warning "+
					"on tolerant path): %v", err))
		} else {
			return err
		}
	}
	// #11422: every configured static route through an IPsec bind-interface
	// must fit within the rendered remote-selector union, or XFRM silently
	// drops the routed traffic. Strict commits reject the mismatch; tolerant
	// loads retain boot compatibility and surface a warning.
	if err := validateIPsecRouteTrafficSelectorsStrict(cfg); err != nil {
		if opts.lenientIPsecRouteTrafficSelectors {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec route outside rendered traffic-selector union (downgraded to warning "+
					"on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #9008 IKE/IPsec proposal `lifetime-seconds` value gate. The schema's
	// ValidateIntegerMin(1) on both leaves is enforced only by SchemaValidate,
	// which compileTreeStrict runs and compileTreeLenient downgrades — so a
	// negative or non-numeric lifetime committed clean at Store.Commit but was
	// accepted with NO diagnostic at all by Store.Load and HA SyncApply, and a
	// negative was carried into the swanctl renderer as a stored value. Strict
	// on commit, warn on the tolerant path (#1960 fail-closed-on-load class).
	// Placed adjacent to its #9919 F-161 DH sibling below: both are
	// proposal-value gates over the same three objects.
	if err := validateIPsecProposalLifetimesStrict(cfg); err != nil {
		if opts.lenientIPsecProposalLifetime {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec proposal lifetime (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #9919 F-161 IKE/IPsec proposal `dh-group` + policy PFS `keys` value
	// gate. The schema's ValidateDHGroup on all three leaves is enforced
	// only by SchemaValidate, which compileTreeStrict runs and
	// compileTreeLenient downgrades — so an unparseable or unspellable group
	// was rejected at commit but accepted in SILENCE by Store.Load and HA
	// SyncApply, silently dropping the modp term (or rendering an empty
	// keyword charon refuses). Strict on commit, warn on the tolerant path
	// (#1960 fail-closed-on-load class). The renderer separately skips any
	// VPN whose effective group is bad, so a warned config never negotiates
	// weakened crypto. Sibling of the #9008 lifetime gate above.
	if err := validateIPsecDHGroupsStrict(cfg); err != nil {
		if opts.lenientIPsecDHGroup {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec dh-group (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #2270 IKE (Phase 1) gateway -> ike-policy -> ike-proposal cross-
	// reference. A gateway that names an ike-policy whose chain does not
	// resolve (the policy is undefined, or its `proposals` reference dangles)
	// made resolveIKESettings return an empty proposal, which renderConfig
	// omitted — strongSwan then negotiated phase-1 with its compiled-in default
	// set. Mixed authentication methods or lifetimes across IKE proposals are
	// another unrepresentable connection-level policy: swanctl stores these
	// once per connection, so first-proposal coercion changes operator intent.
	// Strict on commit / commit-check (hard reject); lenient on load / peer-sync
	// (warn so pre-fix or peer-synced config still boots — #1960). The render
	// belt in pkg/ipsec skips the affected VPN rather than negotiating with
	// defaults or silently applying mismatched settings. Runs on the fully-
	// compiled *Config so ike{} and ipsec{} definitions are present regardless
	// of stanza authoring order.
	if err := validateIKEPolicyChainReferencesStrict(cfg); err != nil {
		if opts.lenientIKEPolicyChainRef {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ike-policy chain reference/settings consistency (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	// #14588 (Y09-01): an IKE proposal REFERENCED by a rendered VPN with
	// NO dh-group at all carries no InvalidSpec, so the value gate above
	// cannot see it — but buildIKEProposalFromIKE omits the key-exchange
	// term and strongSwan refuses the whole file ("invalid value for:
	// proposals, config discarded, loaded 0 of 1"). Strict on commit,
	// warn on the tolerant path (#1960); the renderer skips the affected
	// VPN so the warned config keeps its healthy tunnels loadable.
	if err := validateIPsecIkeDHGroupsPresentStrict(cfg); err != nil {
		if opts.lenientIKEProposalMissingDH {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec ike proposal dh-group (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #4298 (V-2): reject an IPsec proposal with `protocol ah`. AH is
	// integrity-only and xpf has no AH render path, so a `protocol ah`
	// proposal used to render as ESP with a fabricated cipher — a crypto
	// misrepresentation. Strict on commit / commit-check (hard reject);
	// lenient on load / peer-sync (warn so an already-persisted or
	// peer-synced config still boots — the render belt skips the VPN rather
	// than emitting the fabricated ESP tunnel).
	if err := validateIPsecProposalProtocolStrict(cfg); err != nil {
		if opts.lenientIPsecProposalProtocol {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec proposal protocol (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	// #9906/#9907: proposal algorithm values are interpolated into unquoted
	// swanctl lists, and non-AEAD ESP must carry an integrity term. Strict
	// commit rejects the named value/proposal; tolerant load warns and the
	// pkg/ipsec renderer skips the affected proposal as a second belt.
	if err := validateIPsecProposalAlgorithmsStrict(cfg); err != nil {
		if opts.lenientIPsecProposalAlgorithms {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec proposal algorithms (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #4300 (V-4): reject an IPsec VPN configuring a `manual { ... }`
	// manual-key SA. xpf has no manual-key path; the block was silently
	// dropped, leaving a dead tunnel that committed OK. Strict on commit /
	// commit-check (hard reject with a clear "use an IKE-negotiated VPN"
	// message); lenient on load / peer-sync (warn — the block was already
	// inert, so the boot is fail-safe).
	if err := validateIPsecManualKeyStrict(cfg); err != nil {
		if opts.lenientIPsecManualKey {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec manual-key SA (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #9623/#19416: reject an IPsec VPN or IKE gateway name that becomes a
	// swanctl SA identifier but is not display-safe (a C1 control, a line or
	// paragraph separator, or invalid UTF-8). The name renders raw into the
	// swanctl config, but GetSAStatus display-escapes it (#6584), so HA IPsec
	// SA sync publishes a DIFFERENT string and the peer's
	// `swanctl --initiate --child` / `--terminate --ike` never matches it: that
	// tunnel is not re-initiated on failover. Strict on commit / commit-check;
	// lenient on load / peer-sync (warn on every offending name so the config
	// still boots).
	if opts.lenientIPsecSANameDisplay {
		cfg.Warnings = append(cfg.Warnings, validateIPsecSANamesDisplaySafeLenient(cfg)...)
	} else if err := validateIPsecSANamesDisplaySafeStrict(cfg); err != nil {
		return err
	}

	// #9495/#19416/#19435: IPsec VPN and IKE gateway names are written raw as
	// swanctl section headers, and a name outside letters, digits, '-' and '_'
	// (or reserved lexer keyword 'include') can make strongSwan discard every
	// tunnel in the file, inject settings, or rename the tunnel. Strict on
	// commit / commit-check; lenient on load / peer-sync (warn on every
	// offending VPN and gateway, and the pkg/ipsec render belt skips any name
	// that would actually break the file).
	if opts.lenientIPsecSectionName {
		cfg.Warnings = append(cfg.Warnings, validateIPsecSectionNamesLenient(cfg)...)
	} else if err := validateIPsecSectionNamesStrict(cfg); err != nil {
		return err
	}

	// #14139 (D5-06): a PSK-authenticated VPN with no effective secret
	// (neither the vpn key nor the ike-policy fallback) would render an
	// auth=psk connection with no secret of its own, leaving strongSwan
	// to consult another VPN's secret. Strict on commit / commit-check;
	// lenient on load / peer-sync (warn, and the pkg/ipsec render belt
	// skips the VPN so the other tunnels keep loading).
	if err := validateIPsecPSKPresenceStrict(cfg); err != nil {
		if opts.lenientIPsecPSKPresence {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec missing pre-shared key (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #14591 (Y09-04): a PSK VPN on a responder-only (dynamic, %any)
	// gateway with no remote-identity cannot scope its secret to the
	// peer, so a holder of another VPN's key can authenticate into it by
	// claiming that peer's identity. Strict on commit / commit-check;
	// lenient on load / peer-sync (warn, and the pkg/ipsec render belt
	// skips the VPN so the other tunnels keep loading).
	if err := validateIPsecResponderIdentityStrict(cfg); err != nil {
		if opts.lenientIPsecResponderIdentity {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec responder-only remote identity (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #15027 (A16-04): a pre-shared-key with an unknown qualifier or a
	// malformed hexadecimal value was previously accepted with the
	// value treated as an ASCII secret (hex digits rendered quoted, so
	// the tunnel could never authenticate against a hex-keyed peer).
	// Strict on commit / commit-check; lenient on load / peer-sync
	// (warn, and the pkg/ipsec render belt skips a hex-flagged VPN
	// whose value is not valid hex so the other tunnels keep loading).
	if err := validateIPsecPSKQualifierStrict(cfg); err != nil {
		if opts.lenientIPsecPSKQualifier {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec pre-shared-key qualifier (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #15990: a `$9$` pre-shared-key that does not decode (garbage, or
	// `$9$i`/`$9$!` decoding to zero bytes) previously committed on the
	// strength of its non-empty ENCODED form and rendered `secret = ""`
	// (decode-to-empty) or a render-time skip (garbage). Strict on
	// commit / commit-check; lenient on load / peer-sync (warn, and the
	// pkg/ipsec render belt skips the VPN so no empty or undecodable
	// secret loads). Runs after the #14139 presence gate: the
	// decoded-form presence test counts a malformed key as present, so
	// this gate's refusal names the actual defect.
	if err := validateIPsecPSKJunos9Strict(cfg); err != nil {
		if opts.lenientIPsecPSKJunos9 {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec malformed $9$ pre-shared key (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #15752 (G18-02/03): a pubkey VPN with no effective local-certificate
	// (gateway, else ike-policy) renders credential-less pubkey; an unknown
	// gateway identity type renders verbatim as an IP/FQDN identity.
	// Strict on commit; lenient warns and the render belt skips the VPN.
	if err := validateIPsecCertAuthStrict(cfg); err != nil {
		if opts.lenientIPsecCertAuth {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ipsec cert-auth (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	return nil
}
