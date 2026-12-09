package config

import (
	"strings"
	"testing"
)

// TestLo0IPv6FragmentStrictReject19334 proves #19334: an IPv6 lo0 input filter
// (`interfaces lo0 unit 0 family inet6 filter input <name>`) containing any
// `from is-fragment` term must be hard-rejected pre-promotion on strict commit
// / commit-check, naming family `inet6`, the filter, the term, `is-fragment`,
// and `#19334`.
//
// xpf unconditionally installs inet-table `ct state` expressions, enabling Linux
// `nf_defrag_ipv6` at PREROUTING priority -400, which strips extension header
// 44 from multi-fragment datagrams before `inet xpf_lo0` input priority 0; and
// presence-only `exthdr frag exists` would also spuriously match offset-0
// first/atomic fragments in violation of #14631. Both kernel lo0 renderers
// therefore refuse IPv6 `is-fragment` atomically, and this strict gate stops
// uninstallable configs before store promotion and HA peer-sync.
//
// FAIL-ON-REVERT: remove validateLo0IPv6FragmentStrict (or its call in
// runUniformGatesFirewallNAT2) and every strict-reject case below compiles
// cleanly with err == nil.
func TestLo0IPv6FragmentStrictReject19334(t *testing.T) {
	rejectCases := []struct {
		name       string
		cmds       []string
		wantFilter string
		wantTerm   string
	}{
		{
			name: "family-inet6-discard-single-term",
			cmds: []string{
				"set firewall family inet6 filter protect-re6 term drop-frags6 from is-fragment",
				"set firewall family inet6 filter protect-re6 term drop-frags6 then discard",
				"set interfaces lo0 unit 0 family inet6 filter input protect-re6",
			},
			wantFilter: "protect-re6",
			wantTerm:   "drop-frags6",
		},
		{
			name: "family-inet6-second-term-accept",
			cmds: []string{
				"set firewall family inet6 filter re6-in term allow-ssh from protocol tcp",
				"set firewall family inet6 filter re6-in term allow-ssh from destination-port 22",
				"set firewall family inet6 filter re6-in term allow-ssh then accept",
				"set firewall family inet6 filter re6-in term frag-term6 from is-fragment",
				"set firewall family inet6 filter re6-in term frag-term6 then accept",
				"set firewall family inet6 filter re6-in term default-deny then discard",
				"set interfaces lo0 unit 0 family inet6 filter input re6-in",
			},
			wantFilter: "re6-in",
			wantTerm:   "frag-term6",
		},
		{
			name: "family-inet6-next-term-count",
			cmds: []string{
				"set firewall family inet6 filter re6-count term count-frags6 from is-fragment",
				"set firewall family inet6 filter re6-count term count-frags6 then count frags6",
				"set firewall family inet6 filter re6-count term count-frags6 then next term",
				"set firewall family inet6 filter re6-count term allow-all then accept",
				"set interfaces lo0 unit 0 family inet6 filter input re6-count",
			},
			wantFilter: "re6-count",
			wantTerm:   "count-frags6",
		},
		{
			name: "family-any-dual-compiled-bound-to-lo0-inet6",
			cmds: []string{
				"set firewall family any filter shared-re6 term drop-frags from is-fragment",
				"set firewall family any filter shared-re6 term drop-frags then discard",
				"set firewall family any filter shared-re6 term allow-all then accept",
				"set interfaces lo0 unit 0 family inet6 filter input shared-re6",
			},
			wantFilter: "shared-re6",
			wantTerm:   "drop-frags",
		},
		{
			name: "shared-on-transit-and-lo0-inet6",
			cmds: []string{
				"set firewall family inet6 filter edge-and-lo0-v6 term drop-frags6 from is-fragment",
				"set firewall family inet6 filter edge-and-lo0-v6 term drop-frags6 then discard",
				"set firewall family inet6 filter edge-and-lo0-v6 term allow-all then accept",
				"set interfaces ge-0/0/0 unit 0 family inet6 filter input edge-and-lo0-v6",
				"set interfaces lo0 unit 0 family inet6 filter input edge-and-lo0-v6",
			},
			wantFilter: "edge-and-lo0-v6",
			wantTerm:   "drop-frags6",
		},
		{
			name: "bound-via-apply-groups",
			cmds: []string{
				"set groups re6-grp interfaces lo0 unit 0 family inet6 filter input grp-re6",
				"set apply-groups re6-grp",
				"set firewall family inet6 filter grp-re6 term grp-frag6 from is-fragment",
				"set firewall family inet6 filter grp-re6 term grp-frag6 then discard",
			},
			wantFilter: "grp-re6",
			wantTerm:   "grp-frag6",
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			tree := flatTreeFromSets(t, tc.cmds...)
			_, err := CompileConfig(tree)
			if err == nil {
				t.Fatalf("CompileConfig accepted IPv6 lo0 input filter %q term %q with `from is-fragment` — must reject pre-promotion (#19334)",
					tc.wantFilter, tc.wantTerm)
			}
			msg := err.Error()
			for _, want := range []string{"inet6", tc.wantFilter, tc.wantTerm, "is-fragment", "#19334"} {
				if !strings.Contains(msg, want) {
					t.Errorf("strict reject error missing %q:\n  got: %s", want, msg)
				}
			}
		})
	}
}

// TestLo0IPv6FragmentPermittedControls19334 verifies the strict gate does not
// over-reject valid IPv6 `from is-fragment` usages:
//   - non-lo0 IPv6 transit filters (input and output),
//   - unattached IPv6 filters,
//   - `family any` filters attached ONLY to transit interfaces,
//   - ordinary IPv6 lo0 input filters without `is-fragment`,
//   - non-enforced lo0 IPv6 output filter bindings (governed by #12091).
func TestLo0IPv6FragmentPermittedControls19334(t *testing.T) {
	permitCases := []struct {
		name string
		cmds []string
	}{
		{
			name: "transit-interface-inet6-input",
			cmds: []string{
				"set firewall family inet6 filter wan-in6 term drop-frags6 from is-fragment",
				"set firewall family inet6 filter wan-in6 term drop-frags6 then discard",
				"set firewall family inet6 filter wan-in6 term allow-all then accept",
				"set interfaces ge-0/0/0 unit 0 family inet6 filter input wan-in6",
			},
		},
		{
			name: "transit-interface-inet6-output",
			cmds: []string{
				"set firewall family inet6 filter wan-out6 term drop-frags6 from is-fragment",
				"set firewall family inet6 filter wan-out6 term drop-frags6 then discard",
				"set firewall family inet6 filter wan-out6 term allow-all then accept",
				"set interfaces ge-0/0/0 unit 0 family inet6 filter output wan-out6",
			},
		},
		{
			name: "unattached-inet6-filter",
			cmds: []string{
				"set firewall family inet6 filter unused-frag6 term drop-frags6 from is-fragment",
				"set firewall family inet6 filter unused-frag6 term drop-frags6 then discard",
				"set firewall family inet6 filter unused-frag6 term allow-all then accept",
			},
		},
		{
			name: "family-any-attached-only-to-transit-inet6",
			cmds: []string{
				"set firewall family any filter transit-any term drop-frags from is-fragment",
				"set firewall family any filter transit-any term drop-frags then discard",
				"set firewall family any filter transit-any term allow-all then accept",
				"set interfaces ge-0/0/0 unit 0 family inet6 filter input transit-any",
			},
		},
		{
			name: "lo0-inet6-without-is-fragment",
			cmds: []string{
				"set firewall family inet6 filter protect-re6 term allow-ssh from protocol tcp",
				"set firewall family inet6 filter protect-re6 term allow-ssh from destination-port 22",
				"set firewall family inet6 filter protect-re6 term allow-ssh then accept",
				"set firewall family inet6 filter protect-re6 term deny-rest then discard",
				"set interfaces lo0 unit 0 family inet6 filter input protect-re6",
			},
		},
		{
			name: "lo0-inet6-output-not-enforced-by-xpf-lo0",
			cmds: []string{
				"set firewall family inet6 filter lo0-out6 term drop-frags6 from is-fragment",
				"set firewall family inet6 filter lo0-out6 term drop-frags6 then discard",
				"set interfaces lo0 unit 0 family inet6 filter output lo0-out6",
			},
		},
	}

	for _, tc := range permitCases {
		t.Run(tc.name, func(t *testing.T) {
			tree := flatTreeFromSets(t, tc.cmds...)
			if _, err := CompileConfig(tree); err != nil {
				t.Fatalf("CompileConfig unexpectedly rejected valid control %q: %v", tc.name, err)
			}
		})
	}
}

// TestLo0IPv6FragmentLenientWarns19334 proves #1960 no-brick on the tolerant
// load / HA peer-sync path: CompileConfigLenient must succeed on a pre-existing
// persisted config carrying an IPv6 lo0 `from is-fragment` filter (and on one
// carrying BOTH IPv4 and IPv6 lo0 `from is-fragment`), while emitting explicit
// warnings naming family `inet6`, filter, term, `is-fragment`, and `#19334`.
//
// FAIL-ON-REVERT: removing the strict gate leaves CompileConfigLenient with
// zero warning naming #19334 / drop-frags6; forgetting to register the lenient
// downgrade flag makes CompileConfigLenient fail with an error.
func TestLo0IPv6FragmentLenientWarns19334(t *testing.T) {
	tree := flatTreeFromSets(t,
		"set firewall family inet6 filter protect-re6 term drop-frags6 from is-fragment",
		"set firewall family inet6 filter protect-re6 term drop-frags6 then discard",
		"set firewall family inet6 filter protect-re6 term allow-rest then accept",
		"set interfaces lo0 unit 0 family inet6 filter input protect-re6",
	)
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient must not brick boot on persisted IPv6 lo0 is-fragment (#1960): %v", err)
	}
	found := false
	for _, w := range cfg.Warnings {
		if strings.Contains(w, "inet6") &&
			strings.Contains(w, "protect-re6") &&
			strings.Contains(w, "drop-frags6") &&
			strings.Contains(w, "is-fragment") &&
			strings.Contains(w, "#19334") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("CompileConfigLenient missing #19334 warning; got warnings: %v", cfg.Warnings)
	}

	// Dual-stack persisted config carrying both IPv4 (#19333) and IPv6 (#19334)
	// lo0 is-fragment filters must warn on BOTH without bricking load.
	bothTree := flatTreeFromSets(t,
		"set firewall family inet filter protect-re4 term drop-frags4 from is-fragment",
		"set firewall family inet filter protect-re4 term drop-frags4 then discard",
		"set interfaces lo0 unit 0 family inet filter input protect-re4",
		"set firewall family inet6 filter protect-re6 term drop-frags6 from is-fragment",
		"set firewall family inet6 filter protect-re6 term drop-frags6 then discard",
		"set interfaces lo0 unit 0 family inet6 filter input protect-re6",
	)
	bothCfg, err := CompileConfigLenient(bothTree)
	if err != nil {
		t.Fatalf("CompileConfigLenient on dual-stack v4+v6 lo0 is-fragment: %v", err)
	}
	var gotV4, gotV6 bool
	for _, w := range bothCfg.Warnings {
		if strings.Contains(w, "protect-re4") && strings.Contains(w, "#13955") {
			gotV4 = true
		}
		if strings.Contains(w, "protect-re6") && strings.Contains(w, "#19334") {
			gotV6 = true
		}
	}
	if !gotV4 || !gotV6 {
		t.Fatalf("dual-stack lenient load missing warnings (gotV4=%v gotV6=%v); warnings: %v",
			gotV4, gotV6, bothCfg.Warnings)
	}
}
