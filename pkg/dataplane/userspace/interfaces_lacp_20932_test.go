package userspace

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestAEMemberAFXDPBindingAndIngressExpansion_20932(t *testing.T) {
	snap := &ConfigSnapshot{
		Interfaces: []InterfaceSnapshot{
			{
				Name:      "ae0",
				LinuxName: "ae0",
				Ifindex:   100,
				Zone:      "trust",
			},
			{
				Name:      "ge-0/0/1",
				LinuxName: "ge-0-0-1",
				Ifindex:   11,
				LAGParent: "ae0",
			},
			{
				Name:      "ge-0/0/2",
				LinuxName: "ge-0-0-2",
				Ifindex:   12,
				LAGParent: "ae0",
			},
			{
				Name:          "ge-0/0/3",
				LinuxName:     "ge-0-0-3",
				Ifindex:       13,
				LAGParent:     "ae0",
				AdminDisabled: true,
			},
			{
				Name:      "ge-0/0/4",
				LinuxName: "ge-0-0-4",
				Ifindex:   14,
				LAGParent: "ae1", // ae1 is NOT zoned or bridged
			},
		},
	}

	refused := buildUserspaceRefusedNetdevs(snap)
	var bound []string
	appendAEMemberBoundNetdevs20932(snap, refused, func(name string) {
		bound = append(bound, name)
	})
	if len(bound) != 2 || bound[0] != "ge-0-0-1" || bound[1] != "ge-0-0-2" {
		t.Fatalf("bound AE members = %v, want [ge-0-0-1 ge-0-0-2]", bound)
	}

	ingress := buildUserspaceIngressIfindexes(snap)
	has := func(want uint32) bool {
		for _, v := range ingress {
			if v == want {
				return true
			}
		}
		return false
	}
	if !has(11) || !has(12) {
		t.Fatalf("buildUserspaceIngressIfindexes missing AE members 11/12: %v", ingress)
	}
	if has(13) || has(14) {
		t.Fatalf("buildUserspaceIngressIfindexes admitted disabled(13) or unzoned(14) AE member: %v", ingress)
	}

	var b strings.Builder
	writeAEMemberPlanKey20932(&b, snap, refused)
	planKey := b.String()
	if !strings.Contains(planKey, "ae_member=ae0/ge-0-0-1/11/") || !strings.Contains(planKey, "ae_member=ae0/ge-0-0-2/12/") {
		t.Fatalf("planKey missing AE members: %q", planKey)
	}

	// Verify aeSnapshotLAGParent20932 filters non-ae*, disabled, and remote peer members.
	cfg := &config.Config{
		Chassis: config.ChassisConfig{Cluster: &config.ClusterConfig{NodeID: 0}},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ae0":      {Name: "ae0"},
				"ae1":      {Name: "ae1", Disable: true},
				"fxp0":     {Name: "fxp0"},
				"ge-0/0/1": {Name: "ge-0/0/1", LAGParent: "ae0"},
				"ge-7/0/1": {Name: "ge-7/0/1", LAGParent: "ae0"},
				"ge-0/0/2": {Name: "ge-0/0/2", LAGParent: "ae1"},
				"ge-0/0/3": {Name: "ge-0/0/3", LAGParent: "fxp0"},
			},
		},
	}
	if got := aeSnapshotLAGParent20932(cfg, cfg.Interfaces.Interfaces["ge-0/0/1"]); got != "ae0" {
		t.Fatalf("local enabled member LAGParent = %q, want ae0", got)
	}
	if got := aeSnapshotLAGParent20932(cfg, cfg.Interfaces.Interfaces["ge-7/0/1"]); got != "" {
		t.Fatalf("remote cluster member LAGParent = %q, want empty", got)
	}
	if got := aeSnapshotLAGParent20932(cfg, cfg.Interfaces.Interfaces["ge-0/0/2"]); got != "" {
		t.Fatalf("member of disabled ae1 LAGParent = %q, want empty", got)
	}
	if got := aeSnapshotLAGParent20932(cfg, cfg.Interfaces.Interfaces["ge-0/0/3"]); got != "" {
		t.Fatalf("member of non-ae fxp0 LAGParent = %q, want empty", got)
	}
}

func TestAEMemberBridgeDomainAndIngressDomainPropagation_20932(t *testing.T) {
	// 1. Bridge-domain membership on ae0 must propagate BRIDGE_DOMAIN flag onto
	//    enabled physical members (11, 12) and skip disabled member (13).
	bdSnap := &ConfigSnapshot{
		BridgeDomains: []BridgeDomainSnapshot{
			{
				Name: "bd-core",
				Members: []BridgeMemberSnapshot{
					{Name: "ae0.0", LinuxName: "ae0", ParentLinuxName: "ae0", Ifindex: 100, BindIfindex: 100},
				},
			},
		},
		Interfaces: []InterfaceSnapshot{
			{Name: "ae0", LinuxName: "ae0", Ifindex: 100},
			{Name: "ge-0/0/1", LinuxName: "ge-0-0-1", Ifindex: 11, LAGParent: "ae0"},
			{Name: "ge-0/0/2", LinuxName: "ge-0-0-2", Ifindex: 12, LAGParent: "ae0"},
			{Name: "ge-0/0/3", LinuxName: "ge-0-0-3", Ifindex: 13, LAGParent: "ae0", AdminDisabled: true},
		},
	}
	bdIfs := buildUserspaceBridgeDomainIngressIfindexes(bdSnap)
	for _, want := range []uint32{100, 11, 12} {
		if _, ok := bdIfs[want]; !ok {
			t.Fatalf("buildUserspaceBridgeDomainIngressIfindexes missing %d: %v", want, bdIfs)
		}
	}
	if _, ok := bdIfs[13]; ok {
		t.Fatalf("disabled AE member 13 must not get BRIDGE_DOMAIN flag: %v", bdIfs)
	}

	// 2. Untagged + per-VLAN VRF RoutingDomain entries on ae0 must propagate onto
	//    physical member ifindexes (11, 12).
	domSnap := &ConfigSnapshot{
		Interfaces: []InterfaceSnapshot{
			{Name: "ae0", LinuxName: "ae0", Ifindex: 100, Zone: "trust", RoutingDomain: 100001},
			{Name: "ae0.0", IsUnit: true, LinuxName: "ae0", ParentLinuxName: "ae0", Ifindex: 100, ParentIfindex: 100, Zone: "trust", RoutingDomain: 100001},
			{Name: "ae0.100", IsUnit: true, LinuxName: "ae0.100", ParentLinuxName: "ae0", Ifindex: 101, ParentIfindex: 100, VLANID: 100, Zone: "trust", RoutingDomain: 100002},
			{Name: "ae0.200", IsUnit: true, LinuxName: "ae0.200", ParentLinuxName: "ae0", Ifindex: 102, ParentIfindex: 100, VLANID: 200, Zone: "dmz", RoutingDomain: 100003},
			{Name: "ge-0/0/1", LinuxName: "ge-0-0-1", Ifindex: 11, LAGParent: "ae0", RoutingDomain: 0},
			{Name: "ge-0/0/2", LinuxName: "ge-0-0-2", Ifindex: 12, LAGParent: "ae0", RoutingDomain: 0},
		},
	}
	domains := buildUserspaceIngressDomainEntries(domSnap)
	for _, m := range []uint32{11, 12} {
		if got, ok := domains[userspaceIngressDomainKey{Ifindex: m, VLANID: userspaceIngressDomainUntaggedVLANID}]; !ok || got != 100001 {
			t.Fatalf("member %d untagged domain = (%d, %v), want (100001, true)", m, got, ok)
		}
		if got, ok := domains[userspaceIngressDomainKey{Ifindex: m, VLANID: 100}]; !ok || got != 100002 {
			t.Fatalf("member %d VLAN 100 domain = (%d, %v), want (100002, true)", m, got, ok)
		}
		if got, ok := domains[userspaceIngressDomainKey{Ifindex: m, VLANID: 200}]; !ok || got != 100003 {
			t.Fatalf("member %d VLAN 200 domain = (%d, %v), want (100003, true)", m, got, ok)
		}
	}

	// 3. Conflicting VRF claims on the same ae0 VLAN must fail closed via `put`.
	conflictSnap := &ConfigSnapshot{
		Interfaces: []InterfaceSnapshot{
			{Name: "ae0", LinuxName: "ae0", Ifindex: 100, Zone: "trust", RoutingDomain: 100001},
			{Name: "ae0.100", IsUnit: true, LinuxName: "ae0.100", ParentLinuxName: "ae0", Ifindex: 101, ParentIfindex: 100, VLANID: 100, Zone: "trust", RoutingDomain: 100001},
			{Name: "ae0.101", IsUnit: true, LinuxName: "ae0.100", ParentLinuxName: "ae0", Ifindex: 101, ParentIfindex: 100, VLANID: 100, Zone: "dmz", RoutingDomain: 100002},
			{Name: "ge-0/0/1", LinuxName: "ge-0-0-1", Ifindex: 11, LAGParent: "ae0"},
		},
	}
	conflictDomains := buildUserspaceIngressDomainEntries(conflictSnap)
	if got := conflictDomains[userspaceIngressDomainKey{Ifindex: 11, VLANID: 100}]; got != userspaceIngressDomainFailClosed {
		t.Fatalf("conflicting ae0 VLAN 100 domain on member 11 = %d, want fail-closed (%d)", got, userspaceIngressDomainFailClosed)
	}
}
