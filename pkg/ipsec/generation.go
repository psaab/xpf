package ipsec

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/termsafe"
)

// GENERATION MARKER (#9641).
//
// HA IPsec re-initiation attributes each SA name the xpf config generation charon RUNS.
// The daemon's own record of that (#9511) is empty after an xpfd restart until the first
// successful load, and is cleared while an apply is in flight. On a failed reload,
// manager.go verifies the prior generation before restoring its file (#10712/#17882).
// The marker lets attribution identify what charon actually runs when its in-process
// record is empty. The daemon passes its config-store digest when available; otherwise
// the rendered IPsec config's digest supplies a distinct identity for reload probing.
// Each swanctl config xpf WRITES names that identity inside charon as an unreferenced
// address pool `xpf-gen-<generation>`, and LoadedGeneration reads it back.
//
// INERT. No connection references the pool (no `pools =` is ever rendered), so no IKE SA
// can lease from it, and a pool is not a connection: charon cannot initiate or respond
// with it. Its one address, 192.0.2.1, is TEST-NET-1 (RFC 5737). strongSwan 6.0.5 loads
// and lists such a pool (testdata/swanctl_list_pools_*_9641.*).
//
// IDENTITY, NOT PROOF. `swanctl --load-all` runs separate loaders, not one transaction,
// so an interrupted or partial load can leave the pool and the connections at different
// generations. A caller must validate the named generation against the loaded
// connections (ExpectedLoadedConns, LoadedConns.Equal) before trusting it.

const (
	generationMarkerPrefix = "xpf-gen-"
	generationMarkerAddrs  = "192.0.2.1/32"

	// UnknownGeneration is the token used when a loaded marker predates
	// content-addressed markers or cannot name a digest.
	UnknownGeneration = "unknown"
)

// generationDigest matches what the daemon names a generation by: the configstore
// config-text digest, hex SHA-256.
var generationDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// generationToken returns gen when it is a generation digest, and UnknownGeneration
// otherwise. The token becomes an unquoted swanctl section name, so nothing else is ever
// written there, and a marker read back from charon is held to the same shape.
func generationToken(gen string) string {
	if generationDigest.MatchString(gen) {
		return gen
	}
	return UnknownGeneration
}

// generationMarkerToken uses the config-store digest when available. Plain
// Apply and other callers without that digest still need a distinct marker
// so a restart probe can tell the prior rendered config from the candidate.
func generationMarkerToken(generation, rendered string) string {
	if token := generationToken(generation); token != UnknownGeneration {
		return token
	}
	sum := sha256.Sum256([]byte(rendered))
	return hex.EncodeToString(sum[:])
}

// renderGenerationMarker renders the marker pool section naming gen.
func renderGenerationMarker(gen string) string {
	return fmt.Sprintf("pools {\n  %s%s {\n    addrs = %s\n  }\n}\n",
		generationMarkerPrefix, generationToken(gen), generationMarkerAddrs)
}

var (
	// ErrNoGenerationMarker means charon lists no xpf generation marker: it loaded no xpf
	// config, or one written by an xpf that predates the marker.
	ErrNoGenerationMarker = errors.New("charon lists no xpf generation marker")
	// ErrAmbiguousGenerationMarker means charon lists more than one marker, so it cannot
	// name one generation.
	ErrAmbiguousGenerationMarker = errors.New("charon lists more than one xpf generation marker")
	// ErrGenerationUnvalidatable means a rendered connection's local address was resolved
	// at apply time from the kernel, which cannot be replayed for a stored
	// generation.
	ErrGenerationUnvalidatable = errors.New("the generation's local addresses depend on apply-time resolution")
)

// LoadedGeneration asks charon which generation marker it has loaded (#9641), through the
// stdout-only swanctl seam and under swanctlTimeout like every other swanctl call. It
// returns the marker's generation token (UnknownGeneration for a marker that does not
// name a digest). An error means charon could not be asked, or does not name exactly one
// generation. Both are routine (charon not running, a file written by an older xpf), and
// the caller keeps its fallback.
func (m *Manager) LoadedGeneration() (string, error) {
	out, errOut, err := m.scSplit("--list-pools", "--raw")
	if err != nil {
		return "", fmt.Errorf("swanctl --list-pools --raw: %w: %s", err, termsafe.SanitizeForDisplay(string(errOut)))
	}
	pools, err := parseListPoolsRaw(string(out))
	if err != nil {
		return "", err
	}
	var gens []string
	for name := range pools {
		if gen, ok := strings.CutPrefix(name, generationMarkerPrefix); ok {
			gens = append(gens, generationToken(gen))
		}
	}
	switch len(gens) {
	case 0:
		return "", ErrNoGenerationMarker
	case 1:
		return gens[0], nil
	}
	sort.Strings(gens)
	return "", fmt.Errorf("%w: %s", ErrAmbiguousGenerationMarker, strings.Join(gens, ","))
}

// ExpectedLoadedConns returns what `swanctl --list-conns --raw` reports once charon has
// loaded cfg's IPsec section COMPLETELY, as xpf renders it (#9641): every rendered
// connection with its children and its endpoint address lists. Comparing it with
// ListLoadedConns through LoadedConns.Equal is the validation a generation marker needs.
//
// It works from the configuration alone (prepareConfigFromConfig), because a stored
// generation's apply-time resolution cannot be replayed. When a rendered connection's
// local address came from the kernel, the result is
// ErrGenerationUnvalidatable. The config-only projection mirrors render skips except that
// an unresolved external-interface address remains a candidate: production may resolve it
// from the live kernel, and if configuration alone cannot determine that address the
// generation is unvalidatable. A hard render error is returned. This
// deliberately differs from BuildSANameIndex, which answers attribution
// (which VPNs could own a name) rather than equality with what charon
// holds: on a hard render error the index falls back to the #9511
// per-VPN keep-names rule instead of failing, because for attribution
// an extra candidate only makes ownership stricter; here the question
// is equality with what charon holds, so the error propagates.
func ExpectedLoadedConns(cfg *config.Config) (LoadedConns, error) {
	if cfg == nil {
		return LoadedConns{}, nil
	}
	ipsecCfg, runtime := prepareConfigFromConfig(cfg)
	return expectedLoadedConns(ipsecCfg, runtime)
}

// expectedLoadedConns is ExpectedLoadedConns over a prepared IPsec section. runtime names
// the gateways whose local address could not be resolved from the configuration.
func expectedLoadedConns(ipsecCfg *config.IPsecConfig, runtime map[string]bool) (LoadedConns, error) {
	conns := LoadedConns{}
	if ipsecCfg == nil {
		return conns, nil
	}
	_, _, members, err := (&Manager{}).renderConfigMembersForConfigOnly(ipsecCfg)
	if err != nil {
		return nil, err
	}
	connectionKeys := gatewayKeysFor(ipsecCfg)
	for _, name := range sortedVPNNames(ipsecCfg.VPNs) {
		vpn := ipsecCfg.VPNs[name]
		// Per-VPN membership (#15989 fold), never rendered[conn] alone:
		// a skipped VPN must not contribute a child or its default
		// %any endpoints to a same-named healthy gateway connection.
		if !members[name] {
			continue
		}
		conn := connectionKeys[name]
		gwName, gw, _ := ipsecCfg.ResolveVPNGateway(vpn)
		if vpn.LocalAddr == "" && gw != nil && runtime[gwName] {
			return nil, fmt.Errorf("%w: vpn %q, gateway %q", ErrGenerationUnvalidatable, name, gwName)
		}
		lc := conns[conn]
		if lc == nil {
			remoteAddrs, local, _, _ := resolveRemoteAddr(ipsecCfg, vpn)
			lc = &LoadedConn{
				LocalAddrs:  swanctlAddrList(local),
				RemoteAddrs: swanctlAddrSlice(remoteAddrs),
			}
			conns[conn] = lc
		}
		for _, child := range effectiveTrafficSelectors(name, vpn) {
			lc.Children = append(lc.Children, sanitizeSwanctlValue(child.Name))
		}
	}
	return conns, nil
}

// swanctlAddrList is how charon lists a rendered local_addrs or remote_addrs value: its
// comma-separated entries, or %any (strongSwan's default) when the line is not rendered.
func swanctlAddrList(v string) []string {
	var out []string
	for _, a := range strings.Split(sanitizeSwanctlValue(v), ",") {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return []string{"%any"}
	}
	return out
}

// swanctlAddrSlice is the slice-native counterpart to swanctlAddrList for
// typed remote endpoint lists (#17252). Delegating to swanctlAddrList over the
// joined slice keeps ExpectedLoadedConns aligned with rendered remote_addrs
// even on non-normalized directly constructed structs.
func swanctlAddrSlice(addrs []string) []string {
	return swanctlAddrList(strings.Join(addrs, ","))
}

// Equal reports whether c and o describe the same loaded connections: the same connection
// names and, for each, the same children, local addresses and remote addresses. Each list
// is compared as a multiset, because charon's listing order is not a contract.
func (c LoadedConns) Equal(o LoadedConns) bool {
	if len(c) != len(o) {
		return false
	}
	for name, a := range c {
		b, ok := o[name]
		if !ok {
			return false
		}
		if a == nil {
			a = &LoadedConn{}
		}
		if b == nil {
			b = &LoadedConn{}
		}
		if !sameStrings(a.Children, b.Children) ||
			!sameStrings(a.LocalAddrs, b.LocalAddrs) ||
			!sameStrings(a.RemoteAddrs, b.RemoteAddrs) {
			return false
		}
	}
	return true
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}
