package config

import "fmt"

// runUniformGatesClusterZone runs the cluster-zone sub-run of the P6b uniform
// fail-open gate phase. The cross-gate order doctrine and pinned precedence
// exceptions are documented in the runUniformGates header.
func runUniformGatesClusterZone(tree *ConfigTree, cfg *Config, opts compileOpts) error {
	// #3332 trailing-token gate. Strict on commit / commit-check (hard-reject
	// a token that rode past a leaf's value arity in a shape the generic
	// schema-walk scalar gate cannot reach — multi:true address-book
	// `address` entries and the compact-hierarchical `dynamic hostname`
	// form). Lenient on load / peer-sync (warn so an already-persisted or
	// peer-synced config still boots — #1960 no-brick; the dropped token
	// never reached the dataplane). Runs on the fully-compiled *Config so the
	// recorded TrailingTokens / DynamicHostnameExtras are available.
	if err := validateTrailingTokensStrict(cfg); err != nil {
		if opts.lenientTrailingTokens {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("trailing token (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #9524/#11508: an address that configures a prefix AND an unsupported or
	// unknown value form (including future keywords). Strict on commit /
	// commit-check. The tolerant load / peer-sync path warns (#1960 no-brick),
	// and Address.UsableValue makes the entry fail closed in policy and NAT
	// resolution instead of enforcing the prefix alone.
	if err := validateAddressUnimplementedFormsStrict(cfg); err != nil {
		if opts.lenientAddressUnimplementedForms {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("address value form (downgraded to warning on tolerant path; the entry resolves to no usable address): %v", err))
		} else {
			return err
		}
	}

	// #3440 H2 flow-aging gate. Strict on commit / commit-check (hard-reject
	// an unknown `security flow aging` leaf or a low-watermark >=
	// high-watermark cross-field violation that the opaque untyped subtree
	// used to accept silently). Lenient on load / peer-sync (warn so an
	// already-persisted or peer-synced config still boots — #1960 no-brick;
	// watermark aging is not enforced on the userspace dataplane anyway,
	// #3440 H1). Runs on the fully-compiled *Config (AgingUnknownLeaves and
	// the watermark ints populated by compileFlow).
	if err := validateFlowAgingStrict(cfg); err != nil {
		if opts.lenientFlowAging {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("flow aging (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #16479 strict-syn-check mutual exclusion. Junos refuses
	// `strict-syn-check` beside `no-syn-check` / `no-syn-check-in-tunnel`.
	// Strict on commit / commit-check; lenient on load / peer-sync (warn,
	// #1960 no-brick — the dataplane keeps strict-wins precedence there).
	if err := validateStrictSynCheckStrict(cfg); err != nil {
		if opts.lenientStrictSynCheck16479 {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("strict-syn-check (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #16485 time-wait-state ageout gate. Junos presents
	// `session-ageout` and `session-timeout` as alternative TIME_WAIT
	// policies. Strict on commit / commit-check; lenient on load /
	// peer-sync (warn, #1960 no-brick — the dataplane keeps its
	// ageout-wins precedence there, and RenderFlowTimeouts reports it).
	if err := validateTimeWaitStateAgeoutStrict(cfg); err != nil {
		if opts.lenientTimeWaitStateAgeout16485 {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("time-wait-state session-ageout (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #4434 chassis-cluster heartbeat wire-width gate. Strict on commit /
	// commit-check (hard-reject a redundancy-group cardinality or id that
	// exceeds the single-byte heartbeat count / GroupID fields — 256 RGs
	// advertise as a count of 0 and desync the wire, an id > 255 truncates
	// and collides with another group; #4880 the per-RG node priority, #6549
	// the interface-monitor weight, both of which the heartbeat / VRRP wire
	// carries in one byte while the local election reads the raw int).
	// Lenient on load / peer-sync (warn so an already-persisted or peer-synced
	// config still boots — #1960 no-brick; the heartbeat marshaler
	// independently caps the group section to the wire limit,
	// marshalHeartbeatBody, so a leniently-loaded over-size config is bounded,
	// not a panic, and pkg/cluster clamps a leniently-loaded interface-monitor
	// weight — ClampInterfaceMonitorWeight / rgWeightFromDebt — so it cannot
	// diverge the two nodes' views). Runs on the fully-compiled *Config
	// (RedundancyGroups populated by compileChassis).
	if err := validateChassisClusterStrict(cfg, opts.lenientChassisRG); err != nil {
		if opts.lenientChassisRG {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("chassis cluster redundancy-group (downgraded to warning on tolerant path): %v", err))
			// #9723: a negative id aliases RG0 on the heartbeat wire; drop it
			// rather than keep it, so the cluster never holds both.
			cfg.Warnings = append(cfg.Warnings, dropNegativeRedundancyGroups(cfg.Chassis.Cluster)...)
		} else {
			return err
		}
	}
	// #10754: legacy persisted or peer-synced configs use this tolerant path.
	// Keep them bootable, but never let RG0 preempt bypass the cold-boot peer wait.
	if opts.lenientChassisRG && cfg.Chassis.Cluster != nil {
		for _, rg := range cfg.Chassis.Cluster.RedundancyGroups {
			if rg != nil && rg.ID == 0 && rg.Preempt {
				rg.Preempt = false
				cfg.Warnings = append(cfg.Warnings,
					"chassis cluster redundancy-group 0 preempt ignored on tolerant path (#10754)")
			}
		}
	}

	// #4573 VRRP VRID wire-width gate. Strict on commit / commit-check
	// (hard-reject a `vrrp-group <id>` outside the RFC 5798 VRID range 1..255 —
	// the id is truncated onto a single wire byte, so 256 wraps to the reserved
	// VRID 0 and the VIP never masters, and 257 aliases VRID 1 onto another
	// group). Lenient on load / peer-sync (warn so an already-persisted or
	// peer-synced config still boots — #1960 no-brick; the pkg/vrrp runtime
	// range check independently refuses to advertise an out-of-range VRID, so a
	// leniently-loaded bad id is bounded, not a wrong-VRID advert). Runs on the
	// fully-compiled *Config (VRRPGroups populated by parseVRRPGroups).
	if err := validateVRRPGroupIDStrict(cfg); err != nil {
		if opts.lenientVRRPGroupID {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("vrrp-group id (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #5184 VRRP priority wire-width gate. Strict on commit / commit-check
	// (hard-reject a `vrrp-group <id> priority <n>` outside the RFC 5798 range
	// 1..255 — the priority is truncated onto a single wire byte, so 256 wraps
	// to the reserved priority 0 and the group advertises resignation and never
	// masters the VIP, 300 aliases to 44). The structured spellings are already
	// gated by the schema `priority` leaf's ValidateInteger(1,255), but the
	// PACKED hierarchical one-liner `vrrp-group 1 priority 256;` bypasses the
	// schema walker (its priority is consumed as an unvalidated identity token,
	// walkInstanceChildren) and is only caught here on the compiled *Config.
	// Lenient on load / peer-sync (warn so an already-persisted or peer-synced
	// config an older binary accepted still boots — #1960 no-brick). Runs on the
	// fully-compiled *Config (VRRPGroups populated by parseVRRPGroups), where the
	// wide int Priority still shows 256 as 256, before the sendAdvert uint8 cast.
	if err := validateVRRPGroupPriorityStrict(cfg); err != nil {
		if opts.lenientVRRPGroupPriority {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("vrrp-group priority (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #8483 VRRP timer gate, the same packed-one-liner bypass one leaf over.
	// The schema gates advertise-interval (1..40) and preempt hold-time
	// (1..3600) on the structured spellings, and the PACKED hierarchical
	// one-liner `vrrp-group 1 virtual-address 10.0.1.100/24
	// advertise-interval 256;` slips both past SchemaValidate for the reason
	// documented above. advertise-interval is the sharp one: it reaches a
	// 12-bit centisecond wire field under an 0x0FFF mask, so 256 s advertises
	// as 10.24 s and the two nodes disagree about the master-down window.
	// preempt hold-time reaches the runtime un-narrowed, so its check is a
	// consistency gate rather than a wire-safety one. Lenient on load /
	// peer-sync (#1960 no-brick), like every sibling gate here.
	if err := validateVRRPGroupTimersStrict(cfg); err != nil {
		if opts.lenientVRRPGroupTimers {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("vrrp-group timers (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #20933: VRRP parity semantic gate (version, fast-interval, checksum-mode,
	// multi-interface tracking bounds). Lenient on load / peer-sync (#1960).
	if err := validateVRRPParityStrict20933(cfg); err != nil {
		if opts.lenientVRRPGroupTimers {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("vrrp-group parity (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #20935: VRRP follow semantic gate (valid enabled leader, no self/chained/
	// cyclic follow, no election-only knobs on followers). Lenient on load (#1960).
	if err := validateVRRPFollowStrict20935(cfg); err != nil {
		if opts.lenientVRRPGroupTimers {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("vrrp-group follow (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #9039 reth-advertise-interval wire-width gate, the MILLISECONDS sibling
	// of the #8483 seconds gate immediately above. Same 12-bit centisecond
	// field, same silent-aliasing consequence, and it had no compiled-Config
	// gate at all -- admission is a bare strconv.Atoi and the only bound was a
	// schema bound, which duration_bound_8642.go already explains does not hold
	// on the tolerant ingress. Lenient on load / peer-sync (#1960 no-brick),
	// like every sibling gate here.
	if err := validateRethAdvertiseIntervalStrict(cfg); err != nil {
		if opts.lenientVRRPGroupTimers {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("reth-advertise-interval (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #4826 reth-derived VRRP VRID wire-width gate. Strict on commit /
	// commit-check (hard-reject a `redundant-ether-options
	// redundancy-group <id>` whose id would push the reth-derived VRRP
	// GroupID, RethVRRPGroupIDBase+id, past the RFC 5798 VRID range 1..255 —
	// the chassis redundancy-group id gate above caps id at 255, which is
	// the heartbeat wire bound, not the VRRP one; an id in 156..255 commits
	// cleanly today and then silently loses VRRP for that redundancy group
	// at runtime). Lenient on load / peer-sync (warn so an already-persisted
	// or peer-synced config still boots — #1960 no-brick; the pkg/vrrp
	// runtime range check independently refuses to advertise the
	// out-of-range VRID, so a leniently-loaded bad id is bounded, not a
	// wrong-VRID advert). Runs on the fully-compiled *Config (RedundancyGroup
	// populated by compileInterfaces). Same doctrine as lenientVRRPGroupID.
	if err := validateRethVRRPGroupIDStrict(cfg); err != nil {
		if opts.lenientRethVRRPGroupID {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("reth redundancy-group id (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #6779 VRRP virtual-address cardinality gate. Strict on commit /
	// commit-check (hard-reject a VRRP instance carrying more virtual
	// addresses of one family than the advertisement's single-byte address
	// count can express — 255, or 254 for IPv6 where RFC 5798 §6.1 reserves
	// the first slot for the mandatory link-local prepend). Marshal refuses
	// an out-of-range count instead of truncating it (#5090) and sendAdvert
	// swallows that error at Debug, so an oversized set makes every advert
	// fail AFTER becomeMaster claimed the VIPs — the node owns the addresses
	// and advertises nothing, so the peer promotes too (dual-master) or the
	// addresses are stranded. Lenient on load / peer-sync (warn so an
	// already-persisted or peer-synced config still boots — #1960 no-brick;
	// the pkg/vrrp runtime guards refuse to build the instance and refuse to
	// claim MASTER, so a leniently-loaded oversized set is held out of the
	// election, not seated as a silent non-advertiser). Runs on the
	// fully-compiled *Config (VRRPGroups from parseVRRPGroups, RedundancyGroup
	// and unit Addresses from compileInterfaces). Same doctrine as
	// lenientRethVRRPGroupID.
	if err := validateVRRPVIPCountStrict(cfg); err != nil {
		if opts.lenientVRRPVIPCount {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("vrrp virtual-address count (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #7577 VRRP empty-virtual-address gate -- the LOWER-bound sibling of the
	// #6779 cardinality gate above. Strict on commit / commit-check
	// (hard-reject an explicit `vrrp-group` whose virtual-address set is empty
	// or entirely unparseable). sendAdvert emits a per-family advert only when
	// that family's address slice is non-empty, so with no parseable address
	// Marshal is never reached and its MinAdvertAddrCount floor never fires --
	// yet becomeMaster returns true regardless, seating the instance in the
	// election as a MASTER that advertises nothing and is indistinguishable
	// from a healthy one on every operator surface. Explicit groups ONLY:
	// CollectRethInstances already skips a RETH with no VIPs, so a RETH-derived
	// instance is never synthesized and checking one would reject correct
	// config. Lenient on load / peer-sync (#1960 no-brick) -- and note that,
	// unlike #6779, no pkg/vrrp runtime guard backs that downgrade, so a
	// leniently-loaded empty group keeps today's behaviour rather than being
	// held out of the election.
	if err := validateVRRPVIPEmptyStrict(cfg); err != nil {
		if opts.lenientVRRPVIPEmpty {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("vrrp empty virtual-address (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #14407 cross-group VIP overlap gate. Strict on commit / commit-check
	// (hard-reject one canonical VIP claimed by two distinct VRRP elections —
	// distinct VRIDs, explicit-vs-explicit or explicit-vs-RETH — on the same
	// resolved kernel interface+family). Each group is an independent
	// election and each master independently installs its VIPs, so divergent
	// per-node track-interface state can elect different masters for the two
	// groups and both nodes advertise the same address (dual-master
	// duplicate-IP). Lenient on load / peer-sync (#1960 no-brick); the
	// pkg/vrrp UpdateInstances backstop refuses the second claimant, so a
	// leniently-loaded duplicate seats only one election.
	if err := validateVRRPVIPCrossGroupStrict(cfg); err != nil {
		if opts.lenientVRRPVIPCrossGroup {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("vrrp cross-group virtual-address overlap (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #16764 VIP-equals-own-unit-address (RFC 5798 address owner) gate.
	// Strict on commit / commit-check (hard-reject a `vrrp-group` whose
	// virtual-address equals an address configured on the same unit —
	// pkg/vrrp excludes VIPs from the advert source and deletes every VIP
	// on BACKUP/stop, so the owner would advertise nothing while
	// reporting MASTER and would strip its own unit address). Lenient on
	// load / peer-sync (#1960 no-brick). Explicit groups only: RETH-derived
	// instances carry the unit addresses as VIPs by construction and are
	// never priority-255 owners.
	if err := validateVRRPVIPOwnerStrict(cfg); err != nil {
		if opts.lenientVRRPVIPOwner {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("vrrp virtual-address equals unit address (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #15688 VRRP instance-identity gate. Strict on commit / commit-check
	// (hard-reject a duplicate (kernelInterface, VRID, family) identity —
	// the same VRID under two addresses of one unit+family, or units that
	// resolve to one kernel device — or an explicit group whose VRID equals
	// a RETH-derived 100+RG VRID on the same kernel device, overlapping the
	// RETH empty-family election domain). UpdateInstances previously
	// returned a whole-batch error for either shape, aborting every
	// instance on the node. Lenient on load / peer-sync (#1960 no-brick);
	// UpdateInstances now skips only the offending duplicate/overlap.
	if err := validateVRRPInstanceIdentityStrict(cfg); err != nil {
		if opts.lenientVRRPInstanceIdentity {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("vrrp instance identity (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #15048 track-interface declared-reference gate. Strict on commit /
	// commit-check (hard-reject a track-interface naming no configured
	// interface or unit — it resolves to no netdev, so the group is held
	// at reduced priority forever and real link events are never seen).
	// Lenient on load / peer-sync (#1960 no-brick).
	if err := validateVRRPTrackInterfaceRefStrict(cfg); err != nil {
		if opts.lenientVRRPTrackRef {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("vrrp track-interface reference (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #15050/#16558 VRRP bare-virtual-address + Junos inet6 leaves gate,
	// beside the #8483 timers gate. The tail gates have already
	// normalized every bare VIP that has a same-family enclosing prefix
	// (every path), so a bare VIP reaching here on the strict path is
	// one with NO enclosing prefix — rejected by name rather than
	// inventing a host prefix that would install without a connected
	// route. The same function name-refuses `virtual-link-local-address`
	// (auto-derived, #5089) and range-checks `inet6-advertise-interval`
	// (Junos milliseconds 100..40000). Lenient on load / peer-sync
	// (#1960 no-brick): warn here; the tail gates already host-prefix
	// normalized the bare VIP so the tolerant config actuates.
	if err := validateVRRPVIPPrefixStrict(cfg); err != nil {
		if opts.lenientVRRPVIPPrefix {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("vrrp bare virtual-address (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #3055 reserved zone-name definition gate. Strict on commit / commit-check
	// (hard-reject a `security zones security-zone <name>` whose name is a
	// reserved sentinel — "junos-global" is reclassified by the userspace
	// dataplane as a device-wide global fallback evaluated for every flow, so a
	// zone of that name silently turns its zone-scoped policies into global
	// permits across unrelated zone pairs; "any"/"junos-host" are reserved
	// policy context tokens); lenient on load / peer-sync (warn so an
	// already-persisted or peer-synced config an older binary accepted still
	// boots — #1960 no-brick).
	if err := validateReservedZoneNamesStrict(cfg); err != nil {
		if opts.lenientReservedZoneNames {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("reserved zone name (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// Security-zone count cap (#2391 SUPERSEDED by #3075). After #3075 zone ids
	// are a stable name-hash in a u16 space, so this is a cheap pigeonhole belt:
	// a config cannot define more than MaxUsableZoneID (65533) distinct zones.
	// The StableZoneID collision gate above is the real duplicate-id protection.
	// Strict on commit / commit-check (hard-reject); lenient on load / peer-sync
	// (warn so an already-persisted or peer-synced config still boots — #1960
	// no-brick). Runs AFTER the policy zone-reference gate so a structural error
	// and a bad zone reference still win the first-error slot.
	if err := validateZoneCountStrict(cfg); err != nil {
		if opts.lenientZoneCount {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("zone count (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #3072 zone-interface membership gate. Strict on commit / commit-check
	// (hard-reject a config that assigns the same interface to more than one
	// security zone); lenient on load / peer-sync (warn so an already-
	// persisted or peer-synced config still boots — #1960 no-brick; the
	// contested key is then QUARANTINED: ZoneInterfaceQuarantineExclusions
	// omits it from the runtime interface->zone map and no XDP shim is
	// attached, so the interface matches no zone policy and fails closed
	// rather than forwarding under a first-writer-wins zone). Runs AFTER the
	// zone-count gate so a structural / policy / zone-count error still wins
	// the first-error slot.
	if err := validateZoneInterfaceMembershipStrict(cfg); err != nil {
		if opts.lenientZoneInterfaceMembership {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("zone interface membership (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// ps-review-002 F6 (#4515) zone-interface DEFINED gate. Strict on commit /
	// commit-check (hard-reject a `security zones security-zone <z> interfaces
	// <if>` entry naming an interface neither configured under `interfaces` nor
	// materialized as a dynamic interface — lo0 / an IPsec secure-tunnel
	// bind-interface; Junos rejects such a zone member, xpf previously only
	// warned then compiled it, so a typo'd member silently carried no traffic).
	// Lenient on load / peer-sync (warn so an already-persisted or peer-synced
	// config still boots — #1960 no-brick; the runtime brings the absent
	// interface DOWN independently, so the leniently-loaded member is inert).
	// The reference set is the GENEROUS zoneReferenceableInterfaceBases union so
	// the promotion cannot false-reject a legitimate lo0 / secure-tunnel
	// reference (the #4191 over-rejection class). Runs AFTER the zone-interface
	// membership gate so a duplicate-assignment error still wins the first-error
	// slot.
	if err := validateZoneInterfaceDefinedStrict(cfg); err != nil {
		if opts.lenientZoneInterfaceDefined {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("zone interface defined (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #19202: security-zone white-list address-book definedness gate. Strict
	// commit rejects a white-list entry naming no defined address or
	// address-set in the zone or global address book; tolerant load / peer-sync
	// downgrades to a warning (#1960).
	if err := validateZoneWhiteListDefinedStrict(cfg); err != nil {
		if opts.lenientZoneWhiteListDefined19202 {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("zone white-list defined (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #11061: fabric ingress zone stamps identify a security zone, not a
	// routing instance. Reject zones whose members are split across routing
	// instances so a valid zone stamp cannot resolve to MAIN or an arbitrary RI.
	// Existing persisted/peer-synced configs remain bootable on the tolerant
	// path, but are warned and the dataplane fails closed for their ambiguous
	// fabric ingress.
	if err := validateFabricZoneRoutingInstanceAmbiguityStrict(cfg); err != nil {
		if opts.lenientFabricZoneRoutingInstance {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("fabric zone routing-domain ambiguity (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #8444 / #19423 chassis-cluster FABRIC MEMBER-INTERFACE gate. Strict on
	// commit / commit-check: hard-rejects unparseable member names (#8444),
	// unmodelled FPC slots outside {0, 7} (#19423), a clustered node that
	// derives FabricInterface == "" / empty LocalFabricMember when `fab*`
	// members exist, a member-less explicit `fabric-interface fab0` paired
	// with a one-node `fab1`, and missing-node or asymmetric dual-fabric
	// coverage across selectable `fab*` stanzas.
	// Lenient on load / peer-sync (warn so an already-persisted or peer-synced
	// config still boots — #1960 no-brick; the fabric is already down in that
	// case, so refusing to start would only add an outage to an outage).
	// Runs AFTER the zone-interface gate so the more specific zone diagnostic
	// still wins the first-error slot when the same interface is bad in both.
	if err := validateFabricMemberDefinedStrict(cfg); err != nil {
		if opts.lenientFabricMemberDefined {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("fabric member interface (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #6735 zone-interface PACKED-TAIL gate. Strict on commit / commit-check
	// (hard-reject a member statement in which `host-inbound-traffic` is
	// followed by more tokens on the same Keys — bracket-list and packed-body
	// readings disagree about membership and the brackets that would tell them
	// apart are already gone, so the compiler silently keeps only the names
	// before the keyword and drops a valid member or a whole override).
	// Lenient on load / peer-sync (warn so an already-persisted or peer-synced
	// config still boots — #1960 no-brick; the trailing tokens were dropped
	// before this gate existed and still are).
	//
	// Runs BEFORE the non-empty gate, deliberately. The two overlap on exactly
	// one shape — `interfaces host-inbound-traffic ge-0/0/1.0;`, where the
	// keyword is FIRST so nothing precedes it and the stanza also compiles to
	// zero members. Both gates would fire; this one's message is strictly more
	// accurate, because telling an operator who plainly named `ge-0/0/1.0` that
	// the stanza "names no interface" sends them looking for the wrong problem.
	// Every other non-empty case (a keyword with NOTHING after it, a body-only
	// block) leaves this gate silent and still reaches that one.
	// #7523 NESTED ZONE-PAIR gate. Strict on commit / commit-check, lenient on
	// the tolerant Load / SyncApply ingress. Runs on the tree, not the compiled
	// *Config, because the nested shape compiles to NOTHING -- a compiled
	// SecurityConfig cannot distinguish "no policies were written" from "the
	// policies that were written were dropped", which is the whole defect.
	if err := validateNestedZonePairStrict(tree); err != nil {
		if opts.lenientNestedZonePair {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("nested zone pair (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	if err := validateZoneInterfacePackedTailStrict(tree); err != nil {
		if opts.lenientZoneInterfacePackedTail {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("zone interfaces packed tail (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #6525 zone-interfaces NON-EMPTY gate. Strict on commit / commit-check
	// (hard-reject a `security zones security-zone <z> interfaces` stanza that
	// carries content yet compiles to ZERO members — the hierarchical
	// compact-leaf spelling `interfaces ge-0/0/1.0;` used to land the member
	// name on the stanza's own Keys tail, which compileZones never read, so the
	// zone bound no interface at all and the two gates above passed VACUOUSLY
	// over the empty member set). Lenient on load / peer-sync (warn so an
	// already-persisted or peer-synced config still boots — #1960 no-brick; the
	// stanza contributed no members before this gate existed and still
	// contributes none, so a leniently-loaded config forwards exactly as
	// before). Runs on the group-expanded *ConfigTree, not the compiled
	// *Config, because a compiled ZoneConfig cannot distinguish "no interfaces
	// stanza" from "a stanza that compiled to nothing". Runs AFTER the
	// zone-interface defined gate so a typo'd member still wins the first-error
	// slot; by construction the two cannot both fire on one stanza (this one
	// fires only on an EMPTY member set, which those two iterate away).
	if err := validateZoneInterfacesNonEmptyStrict(tree); err != nil {
		if opts.lenientZoneInterfacesNonEmpty {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("zone interfaces non-empty (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #5933 cross-subsystem interface `.unit`-suffix reference gate. Strict on
	// commit / commit-check (hard-reject a class-of-service / security-zone /
	// routing-instance interface reference whose `.unit` suffix is non-numeric /
	// negative / out of range — such a reference silently MIS-BINDS: the CoS
	// shaper never attaches, the zone-membership key never matches a real unit,
	// the route-leak member is dropped). Lenient on load / peer-sync (warn so an
	// already-persisted or peer-synced config still boots — #1960 no-brick; the
	// runtime already ignores an unresolvable `.unit` suffix, so a leniently-
	// loaded malformed reference is inert). Routes every reference through the
	// same canonical ValidateLogicalUnit #5829 introduced for the `interfaces
	// <if> unit <n>` instance key, closing the residual #5829 deferred to #5933.
	if err := validateInterfaceUnitReferencesStrict(cfg); err != nil {
		if opts.lenientInterfaceUnitRef {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("interface unit reference (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #12219/#14352: tolerant ingestion warns about retained unknown children
	// at both zone and interface scope; strict validation rejects them at
	// both scopes. Per-interface packed-tail rejection remains owned by #6735.
	if opts.lenientHostInboundTokens {
		cfg.Warnings = append(cfg.Warnings, toleratedUnknownHostInboundChildWarnings(cfg)...)
	} else if err := validateHostInboundUnknownChildrenStrict(cfg); err != nil {
		return err
	}

	// #3200 host-inbound-traffic token gate. Strict on commit / commit-check
	// (hard-reject an unknown/typo system-services or protocols token that can
	// make the nft kernel mirror and Rust classifier enforce inconsistently);
	// lenient on load / peer-sync, where only the unknown token is ignored and
	// this diagnostic is downgraded to a warning (#1960 no-brick). The separate
	// #12054 full-admit-except gate below handles inert known exclusions without
	// taking this gate's one-warning slot. Runs AFTER the zone gates so a
	// structural/zone-reference error still wins the first-error slot.
	if err := validateHostInboundTokensStrict(cfg, opts.lenientHostInboundTokens); err != nil {
		if opts.lenientHostInboundTokens {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("host-inbound-traffic token (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #12054/#12313 full-admit-except gate. Scan independently of the token gate
	// so a tolerant unknown-token warning does not hide this diagnostic. Every
	// affected stanza and runtime-unioned interface override pair is reported on
	// tolerant loads; strict commits reject at the first deterministic error.
	if diagnostics := validateHostInboundFullAdmitExceptStrict(cfg); len(diagnostics) > 0 {
		if opts.lenientHostInboundFullAdmitExcept {
			for _, diagnostic := range diagnostics {
				cfg.Warnings = append(cfg.Warnings,
					fmt.Sprintf("host-inbound-traffic full-admit except (downgraded to warning on tolerant path): %v", diagnostic))
			}
		} else {
			return diagnostics[0]
		}
	}

	// #3718 (Option B) duplicate host-local-address gate. Strict on commit /
	// commit-check (hard-reject a firewall-local interface address or VRRP VIP
	// that is host-inbound-reachable from more than one security zone with
	// DIFFERING host-inbound service/protocol sets — the kernel host-inbound
	// nftables chain matches destination address only over a single global input
	// chain, so the admission verdict is decided order-dependently by whichever
	// zone sorts first and can disagree with the ingress-scoped userspace-dp path
	// (split-brain)); lenient on load / peer-sync (warn so an already-persisted
	// or peer-synced config still boots — #1960 no-brick; the runtime reporter
	// AmbiguousHostInboundAddresses + the xpf_host_inbound_ambiguous_addresses
	// metric surface the ambiguity, which is NOT self-healing on that path). Runs
	// AFTER the host-inbound token gate so a token typo still wins the
	// first-error slot. Option A (kernel iifname ingress-scope) and Option C
	// (per-VRF host-inbound chains) are deferred follow-ons — see
	// docs/host-inbound-traffic.md.
	if err := validateDuplicateHostLocalAddressStrict(cfg); err != nil {
		if opts.lenientDuplicateHostLocalAddress {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("duplicate host-local address (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #6611 cluster control-channel authentication gate. Strict on commit /
	// commit-check (hard-reject a `chassis cluster` with no
	// `authentication-key` — the fabric gRPC listener, the heartbeat and the
	// session-sync channel ALL key off that one PSK and all three fail OPEN
	// without it, so the whole control channel runs unauthenticated and any
	// host on the control segment can drive failover / read / clear / inject
	// sessions). Lenient on load / peer-sync (warn so an already-persisted or
	// peer-synced unkeyed config still boots — #1960 no-brick; this is the
	// upgrade path for a cluster that was unkeyed before the gate existed, and
	// the heartbeat and fabric gRPC grace lets the key then be rolled out one
	// node at a time WITHOUT dropping the cluster -- but not without dropping
	// SESSION SYNC, whose dual-accept #5078 removed; see pkg/cluster/README.md
	// -> "Rolling it onto a live unkeyed cluster", #6881). Runs LAST in the cluster-zone segment so every
	// structural cluster error still wins the first-error slot — an operator
	// fixing a malformed redundancy-group should not be handed the auth message
	// first. Runs on the fully-compiled *Config (ControlLinkAuthKey populated by
	// compileChassis).
	// #6630: a rotation overlap that is not one is rejected on the same
	// strict path as an absent key, and BEFORE it — an operator who set the
	// additional key to the same value has a config-shaped mistake, and the
	// absence message would not describe it.
	//
	// It honours the SAME lenient downgrade (#1960 no-brick): a config already
	// on disk, or pushed from a peer, must still boot. A degenerate overlap is
	// no more dangerous at runtime than not setting the leaf at all — it
	// accepts one key either way — so refusing to load one would brick a node
	// over a cosmetic mistake.
	// #7441: ordered BEFORE the absent-key gate so an operator who set
	// `strict-session-auth` without a key is told what THEY did, rather than
	// being handed the generic control-channel message and sent to add a key
	// with no hint that their posture leaf was inert. Same lenient downgrade.
	if err := validateStrictSessionAuthNeedsKeyStrict(cfg, opts.currentClusterAccepted16858); err != nil {
		if opts.lenientClusterAuthKey {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("cluster authentication (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	if err := validateClusterAuthKeyOverlapStrict(cfg); err != nil {
		if opts.lenientClusterAuthKey {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("cluster authentication (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	if err := validateClusterAuthKeyStrictWithCurrent(
		cfg,
		opts.currentClusterPrimary16025,
		opts.currentClusterAccepted16858,
	); err != nil {
		if opts.lenientClusterAuthKey {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("cluster authentication (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	// #18744: a published placeholder introduced over an active config.
	// Ordered before the transition gate: a one-shot change TO a placeholder
	// trips both, and this message names the problem the operator must fix
	// (the value), where the transition message would send them through the
	// overlap procedure with the same unusable key. Same lenient downgrade.
	if err := validateClusterAuthKeyPlaceholderStrict(
		cfg, opts.judgePlaceholders18744, opts.currentClusterAccepted16858); err != nil {
		if opts.lenientClusterAuthKey {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("cluster authentication (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	if err := validateClusterAuthKeyTransitionStrict(cfg, opts.currentClusterAccepted16858); err != nil {
		if opts.lenientClusterAuthKey {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("cluster authentication (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #6611/#16025 key-strength policy. Absence is rejected above. A short
	// primary is also rejected on strict commit unless the same short
	// primary is the persisted/current signing key and a distinct,
	// floor-length replacement is staged as the additional key for the
	// #6630 rotation; the tolerant path downgrades that rejection to a
	// warning. Short additional keys warn on both paths rather than failing
	// the config. Published placeholders warn on both paths too; the strict
	// path also refuses one introduced over an active config (#18744, above).
	cfg.Warnings = append(cfg.Warnings, ClusterAuthKeyStrengthWarnings(cfg)...)

	return nil
}
