package policymatch

import (
	"net"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// #19292/#19293: snapshot-scoped address-book DAG expansion and DNS-quarantine
// lookup helpers. Keeping these out of policymatch.go keeps that file below
// its modularity growth budget while sharing one immutable per-generation
// token cache across concurrent Match calls.

type bookClosure struct {
	values    []string
	debtNames []string
	tainted   bool
}

func (s *policyQuerySnapshot) dnsQuarantineFor(setIdx, sliceIdx int) dpuserspace.PolicyDNSQuarantine {
	if s == nil || len(s.dnsQuarantine) == 0 {
		return dpuserspace.PolicyDNSQuarantine{}
	}
	id, ok := s.policyIDs[[2]uint32{uint32(setIdx), uint32(sliceIdx)}]
	if !ok {
		return dpuserspace.PolicyDNSQuarantine{}
	}
	return s.dnsQuarantine[id]
}

func (s *policyQuerySnapshot) loadToken(tok string) (resolvedAddressToken, bool) {
	if s == nil {
		return resolvedAddressToken{}, false
	}
	v, ok := s.tokenCache.Load(tok)
	if !ok {
		return resolvedAddressToken{}, false
	}
	return v.(resolvedAddressToken), true
}

func (s *policyQuerySnapshot) storeToken(tok string, resolved resolvedAddressToken) {
	if s == nil {
		return
	}
	s.tokenCache.Store(tok, resolved)
}

func noteResolvedDebt(cfg *config.Config, debtNames []string, memo *addressExpansionMemo) {
	if memo == nil || len(memo.publicationDebt) == 0 || len(debtNames) == 0 {
		return
	}
	for _, name := range debtNames {
		noteFeedPublicationDebt(cfg, name, memo)
	}
}

// expandBookClosure resolves an address-book name (Address, AddressSet, or
// dynamic-address feed overlay) with DAG memoization, CIDR deduplication,
// path-local cycle detection, and recursive CollidingNames / UnknownMembers
// taint propagation matching pkg/dataplane/userspace/policies_addrbook.go.
func expandBookClosure(cfg *config.Config, overlay map[string][]string, name string) bookClosure {
	if cfg == nil {
		return bookClosure{}
	}
	localCache := make(map[string]bookClosure)
	closure, _ := expandBookClosureRec(cfg, overlay, name, make(map[string]bool), localCache)
	return closure
}

func expandBookClosureRec(
	cfg *config.Config,
	overlay map[string][]string,
	name string,
	visiting map[string]bool,
	localCache map[string]bookClosure,
) (bookClosure, bool) {
	if visiting[name] {
		return bookClosure{}, true
	}
	if cached, ok := localCache[name]; ok {
		return cached, false
	}
	if ab := cfg.Security.AddressBook; ab != nil {
		if _, collision := ab.CollidingNames[name]; collision {
			res := bookClosure{tainted: true}
			localCache[name] = res
			return res, false
		}
	}
	visiting[name] = true
	defer delete(visiting, name)

	var values []string
	seenValues := make(map[string]struct{})
	addValue := func(v string) {
		if v == "" {
			return
		}
		if _, dup := seenValues[v]; dup {
			return
		}
		seenValues[v] = struct{}{}
		values = append(values, v)
	}

	var debtNames []string
	seenDebt := make(map[string]struct{})
	addDebt := func(n string) {
		if _, dup := seenDebt[n]; dup {
			return
		}
		seenDebt[n] = struct{}{}
		debtNames = append(debtNames, n)
	}
	addDebt(name)

	// #14337: feed overlay and bindings are keyed by the authored name;
	// a zone-local policy token must unqualify before consulting them,
	// mirroring the snapshot builder's dynamicAddressLookupName.
	lookup := name
	if _, authored, ok := config.ZoneLocalUnqualify(name); ok {
		lookup = authored
	}
	feeds, feedBound := overlay[lookup]
	for _, f := range feeds {
		addValue(f)
	}
	// #12965: dropped-feed precedence. The hold-dropped binding publishes an
	// explicit empty set (#10014); a same-named static address/set is an alias
	// the feed shadows, not a fallback.
	if feedBound && len(feeds) == 0 &&
		cfg.Security.DynamicAddress.AddressBindings[lookup] != nil &&
		cfg.Security.DynamicAddress.AddressBindings[lookup].FailMode == "drop" {
		res := bookClosure{values: values, debtNames: debtNames}
		localCache[name] = res
		return res, false
	}

	ab := cfg.Security.AddressBook
	if ab == nil {
		res := bookClosure{values: values, debtNames: debtNames}
		localCache[name] = res
		return res, false
	}

	var cycle bool
	// #19292: consume addr.UsableValues() (the canonical #15673 SSOT shared
	// with strict commit, representability, and userspace snapshot lowering) so
	// range-address, wildcard-address, and resolved dns-name entries contribute
	// their compiled/resolved prefixes instead of falling back to empty Value.
	if addr, ok := ab.Addresses[name]; ok {
		if addr != nil {
			for _, v := range addr.UsableValues() {
				addValue(v)
			}
		}
	} else if as, ok := ab.AddressSets[name]; ok && as != nil {
		if len(as.UnknownMembers) > 0 {
			res := bookClosure{debtNames: debtNames, tainted: true}
			localCache[name] = res
			return res, false
		}
		for _, member := range as.Addresses {
			child, childCycle := expandBookClosureRec(cfg, overlay, member, visiting, localCache)
			for _, d := range child.debtNames {
				addDebt(d)
			}
			if child.tainted {
				return bookClosure{debtNames: debtNames, tainted: true}, false
			}
			for _, v := range child.values {
				addValue(v)
			}
			cycle = cycle || childCycle
		}
		for _, nested := range as.AddressSets {
			child, childCycle := expandBookClosureRec(cfg, overlay, nested, visiting, localCache)
			for _, d := range child.debtNames {
				addDebt(d)
			}
			if child.tainted {
				return bookClosure{debtNames: debtNames, tainted: true}, false
			}
			for _, v := range child.values {
				addValue(v)
			}
			cycle = cycle || childCycle
		}
	}

	res := bookClosure{values: values, debtNames: debtNames}
	if !cycle {
		localCache[name] = res
	}
	return res, cycle
}

func resolveBookTokenClosure(cfg *config.Config, overlay map[string][]string, tok string) resolvedAddressToken {
	closure := expandBookClosure(cfg, overlay, tok)
	var v4nets, v6nets []*net.IPNet
	var anyV4, anyV6 bool
	if !closure.tainted {
		for _, val := range closure.values {
			addCIDRValue(val, &v4nets, &v6nets, &anyV4, &anyV6)
		}
	}
	return resolvedAddressToken{
		v4nets:    v4nets,
		v6nets:    v6nets,
		anyV4:     anyV4,
		anyV6:     anyV6,
		debtNames: closure.debtNames,
	}
}
