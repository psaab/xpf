package config

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

const (
	// DefaultPBABlockSize is the default dynamic Port Block Allocation block
	// size in ports when `port block-allocation` is configured without an
	// explicit `block-size` (#19581).
	DefaultPBABlockSize = 64
	// DefaultPBAMaxBlocksPerHost is the default per-subscriber dynamic block
	// cap when `maximum-blocks-per-host` is omitted (#19581).
	DefaultPBAMaxBlocksPerHost = 8
	// DefaultPBABlockHoldDown is the default quarantine hold-down in seconds
	// before a released block may be reassigned to another subscriber (#19581).
	DefaultPBABlockHoldDown = 120
	// MaxPBABlockTimeoutSeconds caps active-block-timeout and block-hold-down
	// at 24h (86400s), preventing uint32 wrap and duration overflow.
	MaxPBABlockTimeoutSeconds = 86400
	// MaxPBABlocksPerHost caps per-subscriber PBA blocks to match the Rust
	// `PBA_MAX_BLOCKS_CAP` ceiling.
	MaxPBABlocksPerHost = 1024
	// MaxPortOverloadingFactor matches Junos / userspace-dp overloading ceiling.
	MaxPortOverloadingFactor = 32
)

func ensureSourcePoolPBA(pool *NATPool) *PortBlockAllocationConfig {
	if pool.BlockAllocation == nil {
		pool.BlockAllocation = &PortBlockAllocationConfig{}
	}
	return pool.BlockAllocation
}

func finalizeSourcePoolPBA(pool *NATPool) {
	if pool == nil || pool.BlockAllocation == nil {
		return
	}
	pba := pool.BlockAllocation
	if pba.InvalidSpec != "" {
		return
	}
	if pba.BlockSize == 0 {
		pba.BlockSize = DefaultPBABlockSize
	}
	if pba.MaximumBlocksPerHost == 0 {
		pba.MaximumBlocksPerHost = DefaultPBAMaxBlocksPerHost
	}
	if pba.BlockHoldDown == 0 && !pba.BlockHoldDownExplicit {
		pba.BlockHoldDown = DefaultPBABlockHoldDown
	}
}

func recordPBAInvalid(pba *PortBlockAllocationConfig, key, val string) {
	if pba.InvalidSpec == "" {
		pba.InvalidSpec = fmt.Sprintf("%s %q", key, val)
	}
}

func applyPBAConfigPair(pba *PortBlockAllocationConfig, key, val string) {
	n, err := strconv.Atoi(val)
	if err != nil {
		recordPBAInvalid(pba, key, val)
		return
	}
	switch key {
	case "block-size":
		if n < 1 || n > 65535 {
			recordPBAInvalid(pba, key, val)
			return
		}
		pba.BlockSize = n
	case "maximum-blocks-per-host":
		if n < 1 || n > MaxPBABlocksPerHost {
			recordPBAInvalid(pba, key, val)
			return
		}
		pba.MaximumBlocksPerHost = n
	case "active-block-timeout":
		if n < 0 || n > MaxPBABlockTimeoutSeconds {
			recordPBAInvalid(pba, key, val)
			return
		}
		pba.ActiveBlockTimeout = n
	case "block-hold-down":
		if n < 0 || n > MaxPBABlockTimeoutSeconds {
			recordPBAInvalid(pba, key, val)
			return
		}
		pba.BlockHoldDown = n
		pba.BlockHoldDownExplicit = true
	}
}

func applyBlockAllocationKeys(pba *PortBlockAllocationConfig, keys []string) {
	for i := 0; i+1 < len(keys); i++ {
		switch keys[i] {
		case "block-size", "maximum-blocks-per-host", "active-block-timeout", "block-hold-down":
			applyPBAConfigPair(pba, keys[i], keys[i+1])
			i++
		}
	}
}

func applyBlockAllocationChildren(pba *PortBlockAllocationConfig, node *Node) {
	if node == nil {
		return
	}
	if len(node.Keys) > 1 {
		applyBlockAllocationKeys(pba, node.Keys[1:])
	}
	for _, child := range node.Children {
		if child == nil {
			continue
		}
		if v := nodeVal(child); v != "" {
			applyPBAConfigPair(pba, child.Name(), v)
		}
		if len(child.Keys) > 2 {
			applyBlockAllocationKeys(pba, child.Keys)
		}
	}
}

// appendPoolAddressesWithInlineExclude splits any inline `exclude <prefix...>`
// tail from a source pool `address` token list (e.g. `address 203.0.113.0/24
// exclude 203.0.113.1/32`) and routes the address tokens through
// appendPoolAddresses while recording exclusions in pool.ExcludeAddresses.
func appendPoolAddressesWithInlineExclude(pool *NATPool, tokens []string) error {
	excludeIdx := -1
	for i, tok := range tokens {
		if tok == "exclude" {
			excludeIdx = i
			break
		}
	}
	if excludeIdx < 0 {
		return appendPoolAddresses(pool, tokens)
	}
	if excludeIdx > 0 {
		if err := appendPoolAddresses(pool, tokens[:excludeIdx]); err != nil {
			return err
		}
	}
	appendPoolExcludes(pool, tokens[excludeIdx+1:])
	return nil
}

// appendPoolExcludes collects excluded prefixes/addresses (and `<lo> to <hi>`
// ranges) onto pool.ExcludeAddresses (#19581). Invalid `<lo> to <hi>` specs
// are retained raw so strict validation rejects them instead of dropping them.
func appendPoolExcludes(pool *NATPool, tokens []string) {
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok == "" || tok == "exclude" {
			continue
		}
		if i+2 < len(tokens) && tokens[i+1] == "to" {
			if expanded, err := expandAddressRange(tok, tokens[i+2]); err == nil {
				pool.ExcludeAddresses = append(pool.ExcludeAddresses, expanded...)
			} else {
				pool.ExcludeAddresses = append(pool.ExcludeAddresses, tok+" to "+tokens[i+2])
			}
			i += 2
			continue
		}
		pool.ExcludeAddresses = append(pool.ExcludeAddresses, tok)
	}
}

func validateExcludeSpec(spec string) error {
	s := strings.TrimSpace(spec)
	if s == "" {
		return fmt.Errorf("empty exclude address")
	}
	if PoolAddressHasZoneScope(s) {
		return fmt.Errorf("zone-scoped exclude address %q is not supported", spec)
	}
	if loStr, hiStr, ok := strings.Cut(s, " to "); ok {
		lo, err1 := netip.ParseAddr(strings.TrimSpace(loStr))
		hi, err2 := netip.ParseAddr(strings.TrimSpace(hiStr))
		if err1 != nil || err2 != nil || lo.Zone() != "" || hi.Zone() != "" || lo.Is4() != hi.Is4() || lo.Compare(hi) > 0 {
			return fmt.Errorf("invalid exclude address range %q", spec)
		}
		return nil
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return nil
	}
	if addr, err := netip.ParseAddr(s); err == nil && addr.Zone() == "" {
		return nil
	}
	return fmt.Errorf("invalid exclude address or prefix %q", spec)
}

// validateSourceNATCGNATStrict enforces strict commit-time validation for
// `#19581` CGNAT pool features: `exclude`, `port block-allocation` (and its
// mutual exclusions with deterministic/no-translation/persistent-nat),
// `port-overloading-factor`, and pool `routing-instance`.
func validateSourceNATCGNATStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	pools := cfg.Security.NAT.SourcePools
	names := make([]string, 0, len(pools))
	for name := range pools {
		names = append(names, name)
	}
	sort.Strings(names)
	declaredRIs := make(map[string]bool, len(cfg.RoutingInstances))
	for _, ri := range cfg.RoutingInstances {
		if ri != nil && ri.Name != "" {
			declaredRIs[ri.Name] = true
		}
	}
	for _, name := range names {
		pool := pools[name]
		if pool == nil {
			continue
		}
		for _, ex := range pool.ExcludeAddresses {
			if err := validateExcludeSpec(ex); err != nil {
				return fmt.Errorf("source-nat pool %q: %w", name, err)
			}
		}
		if pool.PortOverloadingFactor < 0 || pool.PortOverloadingFactor > MaxPortOverloadingFactor {
			return fmt.Errorf("source-nat pool %q: port-overloading-factor %d out of range (1..%d)",
				name, pool.PortOverloadingFactor, MaxPortOverloadingFactor)
		}
		if pool.RoutingInstance != "" &&
			pool.RoutingInstance != "default" &&
			pool.RoutingInstance != "main" &&
			!declaredRIs[pool.RoutingInstance] {
			return fmt.Errorf("source-nat pool %q: routing-instance %q is not defined",
				name, pool.RoutingInstance)
		}
		if pba := pool.BlockAllocation; pba != nil {
			if pba.InvalidSpec != "" {
				return fmt.Errorf("source-nat pool %q: invalid port block-allocation parameter %s",
					name, pba.InvalidSpec)
			}
			if pool.Deterministic != nil {
				return fmt.Errorf("source-nat pool %q: port block-allocation and port deterministic are mutually exclusive", name)
			}
			if pool.PortNoTranslation {
				return fmt.Errorf("source-nat pool %q: port block-allocation and port no-translation are mutually exclusive", name)
			}
			if pool.PersistentNAT != nil {
				return fmt.Errorf("source-nat pool %q: port block-allocation and persistent-nat are mutually exclusive", name)
			}
			low, high := pool.PortLow, pool.PortHigh
			if low == 0 {
				low = 1024
			}
			if high == 0 {
				high = 65535
			}
			portRange := high - low + 1
			if pba.BlockSize < 1 || pba.BlockSize > portRange {
				return fmt.Errorf("source-nat pool %q: block-allocation block-size %d out of range (1..%d)",
					name, pba.BlockSize, portRange)
			}
			if pba.MaximumBlocksPerHost < 1 || pba.MaximumBlocksPerHost > MaxPBABlocksPerHost {
				return fmt.Errorf("source-nat pool %q: block-allocation maximum-blocks-per-host %d out of range (1..%d)",
					name, pba.MaximumBlocksPerHost, MaxPBABlocksPerHost)
			}
			if pba.ActiveBlockTimeout < 0 || pba.ActiveBlockTimeout > MaxPBABlockTimeoutSeconds {
				return fmt.Errorf("source-nat pool %q: block-allocation active-block-timeout %d out of range (0..%d)",
					name, pba.ActiveBlockTimeout, MaxPBABlockTimeoutSeconds)
			}
			if pba.BlockHoldDown < 0 || pba.BlockHoldDown > MaxPBABlockTimeoutSeconds {
				return fmt.Errorf("source-nat pool %q: block-allocation block-hold-down %d out of range (0..%d)",
					name, pba.BlockHoldDown, MaxPBABlockTimeoutSeconds)
			}
		}
	}
	// #19741 / #20069: NAT64 uses persistent BIB port allocation without
	// dynamic PBA block quotas, source-pool routing-instance egress VRF
	// overrides, or port-overloading-factor multipliers (the NAT64 wire
	// snapshot carries none of them). Reject NAT64 references to pools with
	// these knobs at strict commit instead of silently ignoring them.
	for _, rs := range cfg.Security.NAT.NAT64 {
		if rs == nil || rs.SourcePool == "" {
			continue
		}
		pool := pools[rs.SourcePool]
		if pool == nil {
			continue
		}
		if pool.BlockAllocation != nil {
			return fmt.Errorf("security nat nat64 rule-set %q references source-pool %q with port block-allocation (#19741): dynamic PBA is not supported for NAT64; use a non-PBA source pool or deterministic NAPT64", rs.Name, rs.SourcePool)
		}
		if pool.RoutingInstance != "" {
			return fmt.Errorf("security nat nat64 rule-set %q references source-pool %q with routing-instance %q (#20069): source-pool routing-instance is enforced for ordinary source NAT only, not NAT64; remove routing-instance from this NAT64 source pool or use a dedicated pool", rs.Name, rs.SourcePool, pool.RoutingInstance)
		}
		if pool.PortOverloadingFactor > 0 {
			return fmt.Errorf("security nat nat64 rule-set %q references source-pool %q with port-overloading-factor %d (#20069): source-pool port-overloading-factor is enforced for ordinary source NAT only, not NAT64; remove port-overloading-factor from this NAT64 source pool or use a dedicated pool", rs.Name, rs.SourcePool, pool.PortOverloadingFactor)
		}
	}
	return nil
}

// sourceNATPoolExcludedV4Hosts returns how many unique IPv4 hosts in `pool`
// are excluded by `pool.ExcludeAddresses` (used by deterministic strict
// capacity checks so excluded addresses do not inflate available blocks).
func sourceNATPoolExcludedV4Hosts(pool *NATPool) uint64 {
	if pool == nil || len(pool.ExcludeAddresses) == 0 {
		return 0
	}
	type v4Range struct {
		lo, hi uint32
	}
	v4ToU32 := func(a netip.Addr) uint32 {
		b := a.As4()
		return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	}
	prefixToRange := func(p netip.Prefix) v4Range {
		bits := p.Bits()
		lo := v4ToU32(p.Masked().Addr())
		var hostMask uint32
		if bits == 0 {
			hostMask = ^uint32(0)
		} else {
			hostMask = (uint32(1) << (32 - bits)) - 1
		}
		return v4Range{lo: lo, hi: lo | hostMask}
	}
	mergeRanges := func(in []v4Range) []v4Range {
		if len(in) <= 1 {
			return in
		}
		sort.Slice(in, func(i, j int) bool {
			if in[i].lo != in[j].lo {
				return in[i].lo < in[j].lo
			}
			return in[i].hi < in[j].hi
		})
		out := in[:1]
		for _, r := range in[1:] {
			last := &out[len(out)-1]
			if r.lo <= last.hi || (last.hi < ^uint32(0) && r.lo == last.hi+1) {
				if r.hi > last.hi {
					last.hi = r.hi
				}
			} else {
				out = append(out, r)
			}
		}
		return out
	}

	var excl []v4Range
	for _, raw := range pool.ExcludeAddresses {
		s := strings.TrimSpace(raw)
		if loStr, hiStr, ok := strings.Cut(s, " to "); ok {
			lo, e1 := netip.ParseAddr(strings.TrimSpace(loStr))
			hi, e2 := netip.ParseAddr(strings.TrimSpace(hiStr))
			if e1 == nil && e2 == nil && lo.Is4() && hi.Is4() && lo.Compare(hi) <= 0 {
				excl = append(excl, v4Range{lo: v4ToU32(lo), hi: v4ToU32(hi)})
			}
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
			excl = append(excl, prefixToRange(p))
		} else if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
			v := v4ToU32(a)
			excl = append(excl, v4Range{lo: v, hi: v})
		}
	}
	if len(excl) == 0 {
		return 0
	}
	var poolRanges []v4Range
	for _, m := range SourceNATPoolMembers(pool) {
		if p, err := netip.ParsePrefix(m); err == nil && p.Addr().Is4() {
			poolRanges = append(poolRanges, prefixToRange(p))
		} else if a, err := netip.ParseAddr(m); err == nil && a.Is4() {
			v := v4ToU32(a)
			poolRanges = append(poolRanges, v4Range{lo: v, hi: v})
		}
	}
	if len(poolRanges) == 0 {
		return 0
	}
	excl = mergeRanges(excl)
	poolRanges = mergeRanges(poolRanges)

	// Two-pointer O(N+M) exact arithmetic overlap count (no IP-by-IP loops).
	var total uint64
	i, j := 0, 0
	for i < len(poolRanges) && j < len(excl) {
		lo := max(poolRanges[i].lo, excl[j].lo)
		hi := min(poolRanges[i].hi, excl[j].hi)
		if lo <= hi {
			total += uint64(hi-lo) + 1
		}
		if poolRanges[i].hi < excl[j].hi {
			i++
		} else {
			j++
		}
	}
	return total
}

// FilterSourceNATPoolExcludedV4Hosts removes bare IPv4 or /32 host entries in
// `members` covered by `excludes` (bare IP, canonical CIDR, or "lo to hi"
// range), preserving the relative order of remaining members (#19740). Non-host
// or IPv6 entries are left untouched so downstream validators still report them.
// Returns an error if any exclusion spec is malformed so callers fail closed.
func FilterSourceNATPoolExcludedV4Hosts(members, excludes []string) ([]string, error) {
	if len(excludes) == 0 || len(members) == 0 {
		return members, nil
	}
	type v4Range struct {
		lo, hi uint32
	}
	v4ToU32 := func(a netip.Addr) uint32 {
		b := a.As4()
		return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	}
	var excl []v4Range
	for _, raw := range excludes {
		s := strings.TrimSpace(raw)
		if loStr, hiStr, ok := strings.Cut(s, " to "); ok {
			lo, e1 := netip.ParseAddr(strings.TrimSpace(loStr))
			hi, e2 := netip.ParseAddr(strings.TrimSpace(hiStr))
			if e1 != nil || e2 != nil || lo.Is4() != hi.Is4() || lo.Compare(hi) > 0 {
				return nil, fmt.Errorf("invalid exclude range %q", raw)
			}
			if lo.Is4() {
				excl = append(excl, v4Range{lo: v4ToU32(lo), hi: v4ToU32(hi)})
			}
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid exclude prefix %q", raw)
			}
			if p.Addr().Is4() {
				bits := p.Bits()
				lo := v4ToU32(p.Masked().Addr())
				var hostMask uint32
				if bits == 0 {
					hostMask = ^uint32(0)
				} else {
					hostMask = (uint32(1) << (32 - bits)) - 1
				}
				excl = append(excl, v4Range{lo: lo, hi: lo | hostMask})
			}
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid exclude address %q", raw)
		}
		if a.Is4() {
			v := v4ToU32(a)
			excl = append(excl, v4Range{lo: v, hi: v})
		}
	}
	if len(excl) == 0 {
		return members, nil
	}
	isExcluded := func(v uint32) bool {
		for _, r := range excl {
			if v >= r.lo && v <= r.hi {
				return true
			}
		}
		return false
	}
	out := make([]string, 0, len(members))
	for _, m := range members {
		if p, err := netip.ParsePrefix(m); err == nil && p.Addr().Is4() && p.Bits() == 32 {
			if isExcluded(v4ToU32(p.Addr())) {
				continue
			}
		} else if a, err := netip.ParseAddr(m); err == nil && a.Is4() {
			if isExcluded(v4ToU32(a)) {
				continue
			}
		}
		out = append(out, m)
	}
	return out, nil
}
