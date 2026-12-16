package config

import "fmt"

// validateDNATDestinationAddressNameFamily20218 enforces the #13922 same-family
// DNAT pool contract for rules matching via `destination-address-name` (#20218).
//
// validateDestinationNATAddressesStrict checked only literal DestinationAddressList
// entries and skipped rules whose destination match came from an address-book
// name or address-set, allowing a v6 address-book VIP paired with a v4 pool (or
// vice versa) to commit cleanly and install a cross-family DNAT entry.
func validateDNATDestinationAddressNameFamily20218(cfg *Config, rsName string, rule *NATRule) error {
	if cfg == nil || rule == nil || rule.Then.Off || rule.Then.PoolName == "" {
		return nil
	}
	if cfg.Security.NAT.Destination == nil || cfg.Security.AddressBook == nil {
		return nil
	}
	pool := cfg.Security.NAT.Destination.Pools[rule.Then.PoolName]
	if pool == nil {
		return nil
	}
	poolFamily := natAddrFamily(natCIDRIPPart(pool.Address))
	if poolFamily == "" {
		return nil
	}
	ab := cfg.Security.AddressBook
	for _, name := range rule.Match.DestinationAddressNameList() {
		if name == "" {
			continue
		}
		// Still resolve any static address-book entry even when a dynamic feed
		// shares the same name (#20218): runtime expansion includes static book
		// members alongside feed overlays; a pure feed with no static entry
		// simply yields no static values here.
		values := resolveStaticAddressBookValues20218(ab, name)
		for _, v := range values {
			destFamily := natAddrFamily(natCIDRIPPart(v))
			if destFamily != "" && destFamily != poolFamily {
				return fmt.Errorf(
					"destination-nat rule-set %q rule %q: match destination-address-name %q (resolves to %q) and pool %q address %q have an address family mismatch",
					rsName, rule.Name, name, v, rule.Then.PoolName, pool.Address)
			}
		}
	}
	return nil
}

func resolveStaticAddressBookValues20218(ab *AddressBook, name string) []string {
	if ab == nil || name == "" {
		return nil
	}
	if addr, ok := ab.Addresses[name]; ok && addr != nil {
		return addr.UsableValues()
	}
	leaves, err := expandAddressSetLeaves(name, ab)
	if err != nil || len(leaves) == 0 {
		return nil
	}
	var values []string
	for _, leaf := range leaves {
		if v4, v6, ok := PolicyAddressWildcardFamilies(leaf); ok {
			if v4 && !v6 {
				values = append(values, "0.0.0.0/0")
			} else if v6 && !v4 {
				values = append(values, "::/0")
			}
			continue
		}
		member, ok := ab.Addresses[leaf]
		if !ok || member == nil {
			continue
		}
		values = append(values, member.UsableValues()...)
	}
	return values
}
