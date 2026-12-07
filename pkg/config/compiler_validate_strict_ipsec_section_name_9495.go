package config

import (
	"fmt"
	"sort"

	"github.com/psaab/xpf/pkg/ipsecname"
)

// validateIPsecSectionNamesStrict rejects an IPsec VPN or IKE gateway name outside the swanctl
// section-name allowlist (#9495, #19416, #19435).
//
// Both names are written raw as swanctl section headers: the gateway name (or VPN name for inline
// endpoints) as the connection and `ike-<name>` secret, and the VPN name as the child of a VPN
// with no traffic selector or the prefix of every other child. Measured on the pinned strongSwan
// (docs/log/9495.md) and verified against strongSwan's settings_lexer.l (#19435):
//   - `{`, `}`, `#`, `=`, `,`, `"`, `.`, whitespace, or reserved lexer keyword `include` makes
//     the WHOLE file unparsable, so every tunnel is lost, not only this one;
//   - `x { children { p { mode = transport } } } y` loads two connections, and the injected
//     setting is applied;
//   - `:` loads the tunnel under a different name (section inheritance);
//   - `%` and non-ASCII are refused.
//
// The rule is ipsecname.SectionSafe, an allowlist of ASCII letters, digits, '-' and '_' excluding
// reserved strongSwan lexer keywords (exact lowercase 'include'). The render belt in pkg/ipsec
// skips a name that still reaches it (ipsecname.SectionBreaking). Traffic-selector names need no
// gate here: ipsecname.ChildBase maps every other character, '.' included since #9495, to '-'.
func validateIPsecSectionNamesStrict(cfg *Config) error {
	if errs := collectIPsecSectionNameViolations(cfg); len(errs) > 0 {
		return errs[0]
	}
	return nil
}

// validateIPsecSectionNamesLenient returns one tolerant-path warning for every IPsec VPN or IKE
// gateway name outside ipsecname.SectionSafe (#9495, #19416), so an offending VPN name never
// masks an offending gateway name (or vice versa) during tolerant load / peer-sync.
func validateIPsecSectionNamesLenient(cfg *Config) []string {
	errs := collectIPsecSectionNameViolations(cfg)
	if len(errs) == 0 {
		return nil
	}
	warnings := make([]string, 0, len(errs))
	for _, err := range errs {
		warnings = append(warnings,
			fmt.Sprintf("ipsec VPN section name (downgraded to warning on tolerant path): %v", err))
	}
	return warnings
}

func collectIPsecSectionNameViolations(cfg *Config) []error {
	if cfg == nil {
		return nil
	}
	var errs []error
	names := make([]string, 0, len(cfg.Security.IPsec.VPNs))
	for name := range cfg.Security.IPsec.VPNs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if ipsecname.SectionSafe(name) {
			continue
		}
		errs = append(errs, fmt.Errorf("security ipsec vpn %q: the name %s. It is written raw as a swanctl section "+
			"name; use only letters, digits, '-' and '_' (and avoid reserved keyword 'include')",
			name, ipsecSectionNameViolationReason(name)))
	}

	gwNames := make([]string, 0, len(cfg.Security.IPsec.Gateways))
	for name := range cfg.Security.IPsec.Gateways {
		gwNames = append(gwNames, name)
	}
	sort.Strings(gwNames)
	for _, name := range gwNames {
		if ipsecname.SectionSafe(name) {
			continue
		}
		errs = append(errs, fmt.Errorf("security ike gateway %q: the name %s. It is written raw as a swanctl section "+
			"name; use only letters, digits, '-' and '_' (and avoid reserved keyword 'include')",
			name, ipsecSectionNameViolationReason(name)))
	}
	return errs
}

// ipsecSectionNameViolationReason explains why name fails ipsecname.SectionSafe.
func ipsecSectionNameViolationReason(name string) string {
	if ipsecname.SectionReservedKeyword(name) {
		return "is a reserved strongSwan settings lexer keyword ('include'); " +
			"written before '{' strongSwan parses it as an include directive and discards EVERY tunnel in the file"
	}
	if ipsecname.SectionBreaking(name) {
		return "contains a character that breaks the swanctl section it is written into " +
			"(whitespace, '{', '}', '#', '=', ',', '\"', '.', '%', ':', a control byte or non-ASCII); " +
			"one such name can make strongSwan discard EVERY tunnel in the file, or inject settings into it"
	}
	return "contains a character outside letters, digits, '-' and '_'"
}
