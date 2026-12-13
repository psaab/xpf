package config

import "fmt"

// runUniformGatesInterfaceAddr runs the interface sub-run of the P6b
// uniform fail-open gate phase (#9424, #9837). Its execution position and
// cross-gate order doctrine are covered by the runUniformGates header.
func runUniformGatesInterfaceAddr(tree *ConfigTree, cfg *Config, opts compileOpts) error {
	// #19587: strict static WCMP next-hop weight range validation (1..255),
	// static ARP/ND neighbor validation, and raw `lt-*` peer-unit numeric check.
	if !opts.lenientInterfaceAddressList {
		if err := validateStaticNextHopWeightsAST(tree); err != nil {
			return err
		}
		if err := validateStaticNeighborsStrictAST(tree); err != nil {
			return err
		}
		if err := validateLogicalTunnelPairsStrictAST(tree); err != nil {
			return err
		}
	}
	// #9424 bracketed interface-address-list gate. Strict on commit /
	// commit-check (hard-reject a token inside `address [ ... ]` that is neither
	// a valid address for its family nor a declared `address` sub-statement —
	// the typed-leaf gate validates only the FIRST key slot of an `address`
	// leaf, so before this it was accepted and silently discarded). Lenient on
	// load / peer-sync (warn so an already-persisted or peer-synced config still
	// boots — #1960 no-brick; the unit carries the addresses that did parse,
	// which is strictly more than the pre-#9424 first-address-only behaviour).
	if err := validateInterfaceAddressListStrict(cfg); err != nil {
		if opts.lenientInterfaceAddressList {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("interface address list (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #9837 tagged-unit-MTU gate. Strict on commit / commit-check
	// (hard-reject a tagged unit whose family MTU exceeds the
	// interface-level `mtu` — Linux refuses a VLAN child MTU above its
	// parent's, so the committed value would never be realised). Lenient on
	// load / peer-sync (warn so an already-persisted or peer-synced config
	// still boots — #1960 no-brick; the runtime warning already covers the
	// leniently-loaded case).
	if err := validateVlanUnitMTUStrict(cfg); err != nil {
		if opts.lenientVlanUnitMTU {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("tagged unit MTU (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #16244 userspace single-frame MTU gate. Strict on commit /
	// commit-check (hard-reject a dataplane-bound interface whose
	// effective MTU exceeds the AF_XDP UMEM single-frame budget — the
	// netdev would take the MTU, but no frame that large can reach a
	// worker, so the commit would succeed and then drop at line rate).
	// Lenient on load / peer-sync (warn so an already-persisted or
	// peer-synced jumbo config still boots — #1960 no-brick).
	if err := validateUserspaceRxMTUStrict(cfg); err != nil {
		if opts.lenientUserspaceRxMTU16244 {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("userspace MTU (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// RFC 8200 §5 minimum IPv6 link MTU (#13936). The compiled effective
	// unit MTU is the value applied to the link; tolerant loads warn so
	// persisted configurations remain bootable (#1960).
	if err := validateIPv6UnitMTUStrict(cfg); err != nil {
		if opts.lenientIPv6UnitMTU13936 {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("IPv6 unit MTU (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #19587: paired virtual loopback (`lt-*`) peer-unit reciprocity gate.
	if err := validateLogicalTunnelPairsStrict(cfg); err != nil {
		if opts.lenientInterfaceAddressList {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("logical-tunnel peer-unit (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	return nil
}
