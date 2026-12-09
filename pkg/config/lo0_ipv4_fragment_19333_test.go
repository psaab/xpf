package config

import (
	"strings"
	"testing"
)

// TestLo0IPv4FragmentStrictReject19333 proves #19333: an IPv4 lo0 input filter
// (`interfaces lo0 unit 0 family inet filter input <name>`) containing any
// `from is-fragment` term must be hard-rejected pre-promotion on strict commit
// / commit-check, naming family `inet`, the filter, the term, and `#13955`.
//
// Linux IPv4 defragmentation runs before NF_INET_LOCAL_IN, so the kernel
// `inet xpf_lo0` mirror (`pkg/nftables/netlink_lo0.go`) refuses any IPv4
// `is-fragment` term atomically (#13955). Without this strict commit gate,
// `commit check` passed with zero diagnostic, `commit` promoted and peer-synced
// the uninstallable config, day-2 retained a stale kernel xpf_lo0 table while
// userspace received the new filter, and any later xpfd restart trapped the
// node on the cold-boot fence with the #10751 early host-input barrier retained
// unbounded.
//
// FAIL-ON-REVERT: remove validateLo0IPv4FragmentStrict (or its call in
// runUniformGatesFirewallNAT2) and every strict-reject case below compiles
// cleanly with err == nil.
func TestLo0IPv4FragmentStrictReject19333(t *testing.T) {
	rejectCases := []struct {
		name       string
		cmds       []string
		wantFilter string
		wantTerm   string
	}{
		{
			name: "family-inet-discard-single-term",
			cmds: []string{
				"set firewall family inet filter protect-re term drop-frags from is-fragment",
				"set firewall family inet filter protect-re term drop-frags then discard",
				"set interfaces lo0 unit 0 family inet filter input protect-re",
			},
			wantFilter: "protect-re",
			wantTerm:   "drop-frags",
		},
		{
			name: "family-inet-second-term-accept",
			cmds: []string{
				"set firewall family inet filter re-in term allow-ssh from protocol tcp",
				"set firewall family inet filter re-in term allow-ssh from destination-port 22",
				"set firewall family inet filter re-in term allow-ssh then accept",
				"set firewall family inet filter re-in term frag-term from is-fragment",
				"set firewall family inet filter re-in term frag-term then accept",
				"set firewall family inet filter re-in term default-deny then discard",
				"set interfaces lo0 unit 0 family inet filter input re-in",
			},
			wantFilter: "re-in",
			wantTerm:   "frag-term",
		},
		{
			name: "family-inet-next-term-count",
			cmds: []string{
				"set firewall family inet filter re-count term count-frags from is-fragment",
				"set firewall family inet filter re-count term count-frags then count frags",
				"set firewall family inet filter re-count term count-frags then next term",
				"set firewall family inet filter re-count term allow-all then accept",
				"set interfaces lo0 unit 0 family inet filter input re-count",
			},
			wantFilter: "re-count",
			wantTerm:   "count-frags",
		},
		{
			name: "family-any-dual-compiled-bound-to-lo0-inet",
			cmds: []string{
				"set firewall family any filter shared-re term drop-frags from is-fragment",
				"set firewall family any filter shared-re term drop-frags then discard",
				"set firewall family any filter shared-re term allow-all then accept",
				"set interfaces lo0 unit 0 family inet filter input shared-re",
			},
			wantFilter: "shared-re",
			wantTerm:   "drop-frags",
		},
		{
			name: "shared-on-transit-and-lo0-inet",
			cmds: []string{
				"set firewall family inet filter edge-and-lo0 term drop-frags from is-fragment",
				"set firewall family inet filter edge-and-lo0 term drop-frags then discard",
				"set firewall family inet filter edge-and-lo0 term allow-all then accept",
				"set interfaces ge-0/0/0 unit 0 family inet filter input edge-and-lo0",
				"set interfaces lo0 unit 0 family inet filter input edge-and-lo0",
			},
			wantFilter: "edge-and-lo0",
			wantTerm:   "drop-frags",
		},
		{
			name: "bound-via-apply-groups",
			cmds: []string{
				"set groups re-grp interfaces lo0 unit 0 family inet filter input grp-re",
				"set apply-groups re-grp",
				"set firewall family inet filter grp-re term grp-frag from is-fragment",
				"set firewall family inet filter grp-re term grp-frag then discard",
			},
			wantFilter: "grp-re",
			wantTerm:   "grp-frag",
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			tree := flatTreeFromSets(t, tc.cmds...)
			_, err := CompileConfig(tree)
			if err == nil {
				t.Fatalf("CompileConfig accepted IPv4 lo0 input filter %q term %q with `from is-fragment` — must reject pre-promotion (#19333/#13955)",
					tc.wantFilter, tc.wantTerm)
			}
			msg := err.Error()
			for _, want := range []string{"inet", tc.wantFilter, tc.wantTerm, "is-fragment", "#13955"} {
				if !strings.Contains(msg, want) {
					t.Errorf("strict reject error missing %q:\n  got: %s", want, msg)
				}
			}
		})
	}
}

// TestLo0IPv4FragmentPermittedControls19333 verifies the strict gate does not
// over-reject valid `from is-fragment` usages:
//   - non-lo0 IPv4 transit filters (input and output),
//   - unattached IPv4 filters,
//   - IPv6 lo0 input filters (`exthdr frag exists` is enforced at input, #13955),
//   - `family any` filters attached ONLY to lo0 `inet6`,
//   - ordinary IPv4 lo0 input filters without `is-fragment`,
//   - non-enforced lo0 output filter bindings (already governed by #12091).
func TestLo0IPv4FragmentPermittedControls19333(t *testing.T) {
	permitCases := []struct {
		name string
		cmds []string
	}{
		{
			name: "transit-interface-inet-input",
			cmds: []string{
				"set firewall family inet filter wan-in term drop-frags from is-fragment",
				"set firewall family inet filter wan-in term drop-frags then discard",
				"set firewall family inet filter wan-in term allow-all then accept",
				"set interfaces ge-0/0/0 unit 0 family inet filter input wan-in",
			},
		},
		{
			name: "transit-interface-inet-output",
			cmds: []string{
				"set firewall family inet filter wan-out term drop-frags from is-fragment",
				"set firewall family inet filter wan-out term drop-frags then discard",
				"set firewall family inet filter wan-out term allow-all then accept",
				"set interfaces ge-0/0/0 unit 0 family inet filter output wan-out",
			},
		},
		{
			name: "unattached-inet-filter",
			cmds: []string{
				"set firewall family inet filter unused-frag term drop-frags from is-fragment",
				"set firewall family inet filter unused-frag term drop-frags then discard",
				"set firewall family inet filter unused-frag term allow-all then accept",
			},
		},
		{
			name: "lo0-inet6-input-is-fragment-supported",
			cmds: []string{
				"set firewall family inet6 filter protect-re6 term drop-frags6 from is-fragment",
				"set firewall family inet6 filter protect-re6 term drop-frags6 then discard",
				"set firewall family inet6 filter protect-re6 term allow-all then accept",
				"set interfaces lo0 unit 0 family inet6 filter input protect-re6",
			},
		},
		{
			name: "family-any-attached-only-to-lo0-inet6",
			cmds: []string{
				"set firewall family any filter v6-only-re term drop-frags from is-fragment",
				"set firewall family any filter v6-only-re term drop-frags then discard",
				"set firewall family any filter v6-only-re term allow-all then accept",
				"set interfaces lo0 unit 0 family inet6 filter input v6-only-re",
			},
		},
		{
			name: "lo0-inet-without-is-fragment",
			cmds: []string{
				"set firewall family inet filter protect-re term allow-ssh from protocol tcp",
				"set firewall family inet filter protect-re term allow-ssh from destination-port 22",
				"set firewall family inet filter protect-re term allow-ssh then accept",
				"set firewall family inet filter protect-re term deny-rest then discard",
				"set interfaces lo0 unit 0 family inet filter input protect-re",
			},
		},
		{
			name: "lo0-inet-output-not-enforced-by-xpf-lo0",
			cmds: []string{
				"set firewall family inet filter lo0-out term drop-frags from is-fragment",
				"set firewall family inet filter lo0-out term drop-frags then discard",
				"set interfaces lo0 unit 0 family inet filter output lo0-out",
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

// TestLo0IPv4FragmentLenientWarns19333 proves #1960 no-brick on the tolerant
// load / HA peer-sync path: CompileConfigLenient must succeed on a pre-existing
// persisted config carrying an IPv4 lo0 `from is-fragment` filter, while
// emitting an explicit warning naming family `inet`, filter, term, and `#13955`.
//
// FAIL-ON-REVERT: removing the strict gate leaves CompileConfigLenient with
// zero warning naming #13955 / drop-frags; forgetting to register the lenient
// downgrade flag makes CompileConfigLenient fail with an error.
func TestLo0IPv4FragmentLenientWarns19333(t *testing.T) {
	tree := flatTreeFromSets(t,
		"set firewall family inet filter protect-re term drop-frags from is-fragment",
		"set firewall family inet filter protect-re term drop-frags then discard",
		"set firewall family inet filter protect-re term allow-rest then accept",
		"set interfaces lo0 unit 0 family inet filter input protect-re",
	)
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient must not brick boot on persisted IPv4 lo0 is-fragment (#1960): %v", err)
	}
	found := false
	for _, w := range cfg.Warnings {
		if strings.Contains(w, "inet") &&
			strings.Contains(w, "protect-re") &&
			strings.Contains(w, "drop-frags") &&
			strings.Contains(w, "is-fragment") &&
			strings.Contains(w, "#13955") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("CompileConfigLenient missing #19333/#13955 warning; got warnings: %v", cfg.Warnings)
	}
}
