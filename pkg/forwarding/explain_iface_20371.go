package forwarding

import "strings"

// InterfaceSpec describes one configured interface and its alias spellings
// (unit name, bare IFD name, Linux kernel name) that resolve to the same
// dataplane ifindex (#20371).
type InterfaceSpec struct {
	Name    string
	Aliases []string
}

// interfaceAliasSpellings derives the standard alias spellings for an authored
// interface reference matching userspace-dp's resolve_forwarding_ifindex:
//   - exact spelling
//   - Linux dash form ("/" -> "-")
//   - unit-0 <-> bare IFD equivalence (only for untagged unit 0, never VLAN units)
func interfaceAliasSpellings(name string) []string {
	if name == "" {
		return nil
	}
	seen := make(map[string]struct{}, 4)
	var out []string
	add := func(s string) {
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	add(name)
	linux := strings.ReplaceAll(name, "/", "-")
	add(linux)
	if base, unit, ok := strings.Cut(name, "."); ok {
		if unit == "0" {
			add(base)
			add(strings.ReplaceAll(base, "/", "-"))
		}
	} else {
		add(name + ".0")
		add(linux + ".0")
	}
	return out
}

type ifaceAliasIndex struct {
	aliasToCanon map[string]string
	canonAliases map[string][]string
}

func newIfaceAliasIndex(specs []InterfaceSpec) *ifaceAliasIndex {
	idx := &ifaceAliasIndex{
		aliasToCanon: make(map[string]string, len(specs)*4),
		canonAliases: make(map[string][]string, len(specs)),
	}
	for _, spec := range specs {
		if spec.Name == "" {
			continue
		}
		seen := make(map[string]struct{}, len(spec.Aliases)+2)
		add := func(s string) {
			if s == "" {
				return
			}
			if _, ok := seen[s]; ok {
				return
			}
			seen[s] = struct{}{}
			idx.aliasToCanon[s] = spec.Name
			idx.canonAliases[spec.Name] = append(idx.canonAliases[spec.Name], s)
		}
		add(spec.Name)
		for _, a := range spec.Aliases {
			add(a)
		}
	}
	return idx
}

// ensureKnown returns the canonical interface name for iface, registering its
// standard helper-compatible alias spellings when iface was not already present
// in the configured interface inventory.
func (idx *ifaceAliasIndex) ensureKnown(iface string) string {
	if iface == "" {
		return ""
	}
	if canon, ok := idx.aliasToCanon[iface]; ok {
		return canon
	}
	spellings := interfaceAliasSpellings(iface)
	for _, sp := range spellings {
		if canon, ok := idx.aliasToCanon[sp]; ok {
			idx.aliasToCanon[iface] = canon
			idx.canonAliases[canon] = append(idx.canonAliases[canon], iface)
			return canon
		}
	}
	canon := iface
	for _, sp := range spellings {
		if _, exists := idx.aliasToCanon[sp]; !exists {
			idx.aliasToCanon[sp] = canon
			idx.canonAliases[canon] = append(idx.canonAliases[canon], sp)
		}
	}
	return canon
}

func (idx *ifaceAliasIndex) aliasesOf(canon string) []string {
	if aliases := idx.canonAliases[canon]; len(aliases) > 0 {
		return aliases
	}
	if canon == "" {
		return nil
	}
	return []string{canon}
}
