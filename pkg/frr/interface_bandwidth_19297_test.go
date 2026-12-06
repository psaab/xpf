package frr

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19297: FRR zebra's `bandwidth` YANG leaf (`frr-zebra.yang`) takes whole
// megabits/sec in range 1..1000000 (`units "megabits/sec"`), matching FRR's
// `auto-cost reference-bandwidth` unit (Mbps, #9408). Previously
// generateInterfaceSettings divided bps by 1000 (kbps) and clamped to
// 100_000_000, rendering 1000x too large for <=1g (collapsing OSPF auto-cost
// to 1) and emitting >1_000_000 lines for >1g (10g/25g/100g/400g) that vtysh
// rejects, failing every managed FRR reload.

func TestInterfaceBandwidthMbps19297(t *testing.T) {
	tests := []struct {
		name     string
		bps      uint64
		wantMbps uint64 // 0 means omitted
		wantWarn bool
	}{
		{name: "zero omitted", bps: 0, wantMbps: 0},
		{name: "1 bps floors to 1 Mbps", bps: 1, wantMbps: 1},
		{name: "500k floors to 1 Mbps", bps: 500_000, wantMbps: 1},
		{name: "999999 bps floors to 1 Mbps", bps: 999_999, wantMbps: 1},
		{name: "1m", bps: 1_000_000, wantMbps: 1},
		{name: "1.5m truncates to 1 Mbps", bps: 1_500_000, wantMbps: 1},
		{name: "100m", bps: 100_000_000, wantMbps: 100},
		{name: "1g", bps: 1_000_000_000, wantMbps: 1000},
		{name: "10g", bps: 10_000_000_000, wantMbps: 10000},
		{name: "25g", bps: 25_000_000_000, wantMbps: 25000},
		{name: "100g", bps: 100_000_000_000, wantMbps: 100000},
		{name: "400g", bps: 400_000_000_000, wantMbps: 400000},
		{name: "1000g exact FRR ceiling", bps: 1_000_000_000_000, wantMbps: 1000000},
		{name: "1000g plus sub-Mbps remainder truncates to ceiling", bps: 1_000_000_999_999, wantMbps: 1000000},
		{name: "1000001 Mbps clamps to ceiling", bps: 1_000_001_000_000, wantMbps: 1000000, wantWarn: true},
		{name: "2000g clamps to ceiling", bps: 2_000_000_000_000, wantMbps: 1000000, wantWarn: true},
		{name: "MaxUint64 clamps to ceiling without overflow", bps: math.MaxUint64, wantMbps: 1000000, wantWarn: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logs, restore := captureSlog12186()
			defer restore()

			fc := &FullConfig{
				InterfaceBandwidths: map[string]uint64{
					"ge-0-0-0": tc.bps,
				},
			}
			got := New().generateInterfaceSettings(fc)
			if tc.wantMbps == 0 {
				if got != "" {
					t.Fatalf("bps=0 rendered non-empty settings:\n%s", got)
				}
				return
			}
			want := fmt.Sprintf("interface ge-0-0-0\n bandwidth %d\nexit\n!\n", tc.wantMbps)
			if got != want {
				t.Fatalf("bps=%d rendered:\n%s\nwant:\n%s", tc.bps, got, want)
			}
			warned := strings.Contains(logs.String(), "clamping interface bandwidth to the FRR maximum")
			if warned != tc.wantWarn {
				t.Errorf("bps=%d clamp warning=%v, want %v; logs=%q", tc.bps, warned, tc.wantWarn, logs.String())
			}
		})
	}

	t.Run("zero bandwidth with point-to-point emits p2p only", func(t *testing.T) {
		fc := &FullConfig{
			InterfaceBandwidths:   map[string]uint64{"ge-0-0-0": 0},
			InterfacePointToPoint: map[string]bool{"ge-0-0-0": true},
		}
		got := New().generateInterfaceSettings(fc)
		want := "interface ge-0-0-0\n ip ospf network point-to-point\nexit\n!\n"
		if got != want {
			t.Fatalf("zero bandwidth + p2p rendered:\n%s\nwant:\n%s", got, want)
		}
	})
}

func TestInterfaceBandwidthCompileAndRender19297(t *testing.T) {
	type ifaceCase struct {
		authored string
		kernel   string
		token    string
		wantMbps int
		wantCost int // under reference-bandwidth 100g (100000 Mbps)
	}
	cases := []ifaceCase{
		{authored: "ge-0/0/0", kernel: "ge-0-0-0", token: "500k", wantMbps: 1, wantCost: 65535},
		{authored: "ge-0/0/1", kernel: "ge-0-0-1", token: "100m", wantMbps: 100, wantCost: 1000},
		{authored: "ge-0/0/2", kernel: "ge-0-0-2", token: "1g", wantMbps: 1000, wantCost: 100},
		{authored: "ge-0/0/3", kernel: "ge-0-0-3", token: "10g", wantMbps: 10000, wantCost: 10},
		{authored: "ge-0/0/4", kernel: "ge-0-0-4", token: "25g", wantMbps: 25000, wantCost: 4},
		{authored: "ge-0/0/5", kernel: "ge-0-0-5", token: "100g", wantMbps: 100000, wantCost: 1},
		{authored: "ge-0/0/6", kernel: "ge-0-0-6", token: "400g", wantMbps: 400000, wantCost: 1},
		{authored: "ge-0/0/7", kernel: "ge-0-0-7", token: "1000g", wantMbps: 1000000, wantCost: 1},
		{authored: "ge-0/0/8", kernel: "ge-0-0-8", token: "2000g", wantMbps: 1000000, wantCost: 1},
	}

	tree := &config.ConfigTree{}
	cmds := []string{
		"set protocols ospf reference-bandwidth 100g",
	}
	for i, tc := range cases {
		cmds = append(cmds,
			fmt.Sprintf("set interfaces %s bandwidth %s", tc.authored, tc.token),
			fmt.Sprintf("set interfaces %s unit 0 family inet address 10.0.%d.1/24", tc.authored, i+1),
			fmt.Sprintf("set protocols ospf area 0.0.0.0 interface %s.0", tc.authored),
		)
	}
	for _, cmd := range cmds {
		path, err := config.ParseSetCommand(cmd)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", cmd, err)
		}
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}

	ifaceBandwidths := make(map[string]uint64, len(cases))
	for name, ifc := range cfg.Interfaces.Interfaces {
		if ifc != nil && ifc.Bandwidth > 0 {
			ifaceBandwidths[cfg.ResolveKernelIfName(name)] = ifc.Bandwidth
		}
	}
	fc := &FullConfig{
		OSPF:                cfg.Protocols.OSPF,
		InterfaceBandwidths: ifaceBandwidths,
		IfNameResolver:      cfg.ResolveKernelIfName,
	}
	rendered := New().buildManagedSection(fc)

	const refBandwidthMbps = 100000
	if !strings.Contains(rendered, " auto-cost reference-bandwidth 100000\n") {
		t.Fatalf("missing OSPF reference-bandwidth 100000:\n%s", rendered)
	}
	ospfPos := strings.Index(rendered, "router ospf\n")
	if ospfPos < 0 {
		t.Fatalf("missing router ospf stanza:\n%s", rendered)
	}

	// Verify every rendered bandwidth value is inside FRR zebra's 1..1000000
	// Mbps range, precedes router ospf, and matches the expected OSPF auto-cost.
	for _, tc := range cases {
		block := fmt.Sprintf("interface %s\n bandwidth %d\n", tc.kernel, tc.wantMbps)
		pos := strings.Index(rendered, block)
		if pos < 0 {
			t.Errorf("%s (%s): missing %q in rendered config:\n%s", tc.authored, tc.token, block, rendered)
			continue
		}
		if pos > ospfPos {
			t.Errorf("%s (%s): interface bandwidth block emitted after router ospf", tc.authored, tc.token)
		}
		// OSPF auto-cost = clamp(ref_bw_mbps / if_bw_mbps, 1, 65535).
		cost := refBandwidthMbps / tc.wantMbps
		if cost < 1 {
			cost = 1
		}
		if cost > 65535 {
			cost = 65535
		}
		if cost != tc.wantCost {
			t.Errorf("%s (%s): computed auto-cost = %d, want %d", tc.authored, tc.token, cost, tc.wantCost)
		}
	}

	// Belt check: no rendered `bandwidth <N>` line anywhere may be outside
	// FRR zebra's YANG range 1..1000000.
	bwCount := 0
	for _, line := range strings.Split(rendered, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "bandwidth ") {
			continue
		}
		bwCount++
		val, err := strconv.ParseUint(strings.TrimPrefix(trimmed, "bandwidth "), 10, 64)
		if err != nil {
			t.Fatalf("unparseable bandwidth line %q: %v", line, err)
		}
		if val < 1 || val > 1_000_000 {
			t.Errorf("bandwidth line %q outside FRR zebra range 1..1000000 Mbps", line)
		}
	}
	if bwCount != len(cases) {
		t.Errorf("rendered %d bandwidth lines, want %d:\n%s", bwCount, len(cases), rendered)
	}
}
