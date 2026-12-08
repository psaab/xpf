package rpm

import (
	"context"
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func vlanMismatchTestConfig19339(geUnit5Vlan, rethUnit5Vlan int) *config.Config {
	return &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name:        "ge-0/0/1",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						0:  {Number: 0, VlanID: 100},
						5:  {Number: 5, VlanID: geUnit5Vlan},
						80: {Number: 80, VlanID: 5},
					},
				},
				"ge-0/0/2": {
					Name:            "ge-0/0/2",
					RedundantParent: "reth0",
				},
				"ge-0/0/3": {
					Name: "ge-0/0/3",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0},
					},
				},
				"ge-0/0/9": {
					Name:        "ge-0/0/9",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						7: {Number: 7, VlanID: 77},
					},
				},
				"reth0": {
					Name:        "reth0",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						0:  {Number: 0, VlanID: 100},
						5:  {Number: 5, VlanID: rethUnit5Vlan},
						80: {Number: 80, VlanID: 5},
					},
				},
			},
		},
	}
}

// TestProbeOptsVlanIDResolution19339 pins #19339 on probeOpts
// (SO_BINDTODEVICE): tagged logical units with unit != vlan-id (including
// unit 0 with vlan-id > 0 and swapped unit/vlan pairs) must bind the kernel
// device from cfg.ResolveKernelIfName, not the logical unit number or parent.
func TestProbeOptsVlanIDResolution19339(t *testing.T) {
	cfg := vlanMismatchTestConfig19339(80, 80)
	m := New()
	m.SetConfig(cfg)
	m.SetRethMap(cfg.RethToPhysical())

	cases := []struct {
		name      string
		destIface string
		wantDev   string
	}{
		{"unit 5 vlan-id 80", "ge-0/0/1.5", "ge-0-0-1.80"},
		{"swapped unit 80 vlan-id 5", "ge-0/0/1.80", "ge-0-0-1.5"},
		{"unit 0 vlan-id 100", "ge-0/0/1.0", "ge-0-0-1.100"},
		{"untagged unit 0", "ge-0/0/3.0", "ge-0-0-3"},
		{"reth unit 5 vlan-id 80", "reth0.5", "ge-0-0-2.80"},
		{"reth swapped unit 80 vlan-id 5", "reth0.80", "ge-0-0-2.5"},
		{"reth unit 0 vlan-id 100", "reth0.0", "ge-0-0-2.100"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			canonical := cfg.ResolveKernelIfName(tc.destIface)
			if canonical != tc.wantDev {
				t.Fatalf("fixture sanity: ResolveKernelIfName(%q) = %q, want %q", tc.destIface, canonical, tc.wantDev)
			}
			opts := m.probeOpts(&config.RPMTest{
				Name:                 "t",
				Target:               "192.0.2.1",
				DestinationInterface: tc.destIface,
			}, "WAN/t")
			if opts.BindDevice != canonical {
				t.Fatalf("probeOpts(%q).BindDevice = %q, want %q (cfg.ResolveKernelIfName)",
					tc.destIface, opts.BindDevice, canonical)
			}
		})
	}
}

// TestResolveLinkLocalZoneVlanID19339 pins #19339 on resolveLinkLocalZone9026
// (shared by ICMP, TCP, and HTTP) and scopeHTTPTargetZone12908: both
// destination-interface and explicit %zone must resolve tagged logical units
// by unit.VlanID, matching cfg.ResolveKernelIfName.
func TestResolveLinkLocalZoneVlanID19339(t *testing.T) {
	cfg := vlanMismatchTestConfig19339(80, 80)
	m := New()
	m.SetConfig(cfg)
	m.SetRethMap(cfg.RethToPhysical())

	dst := net.ParseIP("fe80::1")
	if dst == nil {
		t.Fatal("fixture: fe80::1 failed to parse")
	}

	cases := []struct {
		name string
		ref  string
		want string
	}{
		{"unit 5 vlan-id 80", "ge-0/0/1.5", "ge-0-0-1.80"},
		{"swapped unit 80 vlan-id 5", "ge-0/0/1.80", "ge-0-0-1.5"},
		{"unit 0 vlan-id 100", "ge-0/0/1.0", "ge-0-0-1.100"},
		{"untagged unit 0", "ge-0/0/3.0", "ge-0-0-3"},
		{"reth unit 5 vlan-id 80", "reth0.5", "ge-0-0-2.80"},
		{"reth swapped unit 80 vlan-id 5", "reth0.80", "ge-0-0-2.5"},
		{"reth unit 0 vlan-id 100", "reth0.0", "ge-0-0-2.100"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			canonical := cfg.ResolveKernelIfName(tc.ref)
			if canonical != tc.want {
				t.Fatalf("fixture sanity: ResolveKernelIfName(%q) = %q, want %q", tc.ref, canonical, tc.want)
			}
			gotFromDest, err := m.resolveLinkLocalZone9026("icmp", dst, "", tc.ref)
			if err != nil || gotFromDest != canonical {
				t.Fatalf("resolveLinkLocalZone9026(dest=%q) = (%q, %v), want (%q, nil)",
					tc.ref, gotFromDest, err, canonical)
			}
			gotFromZone, err := m.resolveLinkLocalZone9026("tcp", dst, tc.ref, "")
			if err != nil || gotFromZone != canonical {
				t.Fatalf("resolveLinkLocalZone9026(zone=%q) = (%q, %v), want (%q, nil)",
					tc.ref, gotFromZone, err, canonical)
			}
			gotHTTP, err := m.scopeHTTPTargetZone12908("http://[fe80::1]/hb", tc.ref)
			wantHTTP := "http://[fe80::1%25" + canonical + "]/hb"
			if err != nil || gotHTTP != wantHTTP {
				t.Fatalf("scopeHTTPTargetZone12908(dest=%q) = (%q, %v), want (%q, nil)",
					tc.ref, gotHTTP, err, wantHTTP)
			}
		})
	}
}

// TestProbeMeasurementIdentityResetsOnVlanIDChange19339 pins #19339 on
// probeMeasurementIdentity and Manager.Apply verdict carry: editing a unit's
// vlan-id without changing its unit number moves the egress VLAN device and
// must invalidate the measurement identity and reset any carried verdict to
// "unknown", while an unrelated unit's vlan-id change must preserve the
// verdict.
func TestProbeMeasurementIdentityResetsOnVlanIDChange19339(t *testing.T) {
	cfgBefore := vlanMismatchTestConfig19339(80, 80)
	cfgAfter := vlanMismatchTestConfig19339(90, 80)
	cfgUnrelated := vlanMismatchTestConfig19339(80, 80)
	cfgUnrelated.Interfaces.Interfaces["ge-0/0/9"].Units[7].VlanID = 99

	test := &config.RPMTest{
		Name:                 "t",
		ProbeType:            "icmp-ping",
		Target:               "192.0.2.1",
		DestinationInterface: "ge-0/0/1.5",
		NextHop:              "10.0.0.1",
	}

	idBefore := probeMeasurementIdentity(test, cfgBefore.RethToPhysical(), cfgBefore)
	idAfter := probeMeasurementIdentity(test, cfgAfter.RethToPhysical(), cfgAfter)
	idUnrelated := probeMeasurementIdentity(test, cfgUnrelated.RethToPhysical(), cfgUnrelated)
	if idBefore == idAfter {
		t.Fatalf("changing unit 5 vlan-id 80->90 did not move probeMeasurementIdentity (%q)", idBefore)
	}
	if idBefore != idUnrelated {
		t.Fatalf("changing unrelated unit vlan-id moved probeMeasurementIdentity (%q vs %q)", idBefore, idUnrelated)
	}

	// Swapped unit/vlan pairs must produce distinct measurement identities.
	testUnit80 := *test
	testUnit80.DestinationInterface = "ge-0/0/1.80"
	idUnit80 := probeMeasurementIdentity(&testUnit80, cfgBefore.RethToPhysical(), cfgBefore)
	if idBefore == idUnit80 {
		t.Fatalf("swapped units ge-0/0/1.5 (vlan 80) and ge-0/0/1.80 (vlan 5) share identity %q", idBefore)
	}

	// End-to-end Manager.Apply verdict carry/reset check.
	const key = "WAN/t"
	ctx := context.Background()
	rpmCfg := rpmCarryCfg("192.0.2.1", "ge-0/0/1.5")

	m := newCarryManager(t)
	m.SetConfig(cfgBefore)
	m.SetRethMap(cfgBefore.RethToPhysical())
	m.Apply(ctx, rpmCfg)
	setVerdict(m, key, "fail", 3)

	// Unrelated unit vlan-id edit preserves the carried verdict.
	m.SetConfig(cfgUnrelated)
	m.SetRethMap(cfgUnrelated.RethToPhysical())
	m.Apply(ctx, rpmCfg)
	if got, sf := statusOf(m, key); got != "fail" || sf != 3 {
		t.Fatalf("unrelated unit vlan-id edit reset verdict = (%q, %d), want (\"fail\", 3)", got, sf)
	}

	// Editing THIS test's unit vlan-id (80 -> 90) resets carried verdict to "unknown".
	m.SetConfigAndRethMap(cfgAfter, cfgAfter.RethToPhysical())
	m.Apply(ctx, rpmCfg)
	if got, _ := statusOf(m, key); got != "unknown" {
		t.Fatalf("this test's unit vlan-id edit carried stale verdict %q, want \"unknown\"", got)
	}
}

// TestProbeMeasurementIdentityExplicitLinkLocalZoneVlanChange19339 pins the R2
// #19339 finding: when DestinationInterface is empty and the probe target
// carries an explicit IPv6 link-local %zone (bare fe80::1%ge-0/0/1.5 or
// %25-escaped HTTP URL http://[fe80::1%25ge-0/0/1.5]/hb), changing that
// unit's vlan-id must move probeMeasurementIdentity and reset carried verdicts
// in Manager.Apply, while changing an unrelated unit's vlan-id keeps the
// verdict.
func TestProbeMeasurementIdentityExplicitLinkLocalZoneVlanChange19339(t *testing.T) {
	cfgBefore := vlanMismatchTestConfig19339(80, 80)
	cfgAfter := vlanMismatchTestConfig19339(90, 80)
	cfgUnrelated := vlanMismatchTestConfig19339(80, 80)
	cfgUnrelated.Interfaces.Interfaces["ge-0/0/9"].Units[7].VlanID = 99

	cases := []struct {
		name      string
		probeType string
		target    string
	}{
		{"bare link-local %zone", "icmp-ping", "fe80::1%ge-0/0/1.5"},
		{"http-get URL %25 zone", "http-get", "http://[fe80::1%25ge-0/0/1.5]/hb"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			test := &config.RPMTest{
				Name:         "t",
				ProbeType:    tc.probeType,
				Target:       tc.target,
				TestInterval: 3600,
			}
			idBefore := probeMeasurementIdentity(test, cfgBefore.RethToPhysical(), cfgBefore)
			idAfter := probeMeasurementIdentity(test, cfgAfter.RethToPhysical(), cfgAfter)
			idUnrelated := probeMeasurementIdentity(test, cfgUnrelated.RethToPhysical(), cfgUnrelated)
			if idBefore == idAfter {
				t.Fatalf("changing explicit %%zone unit vlan-id 80->90 did not move probeMeasurementIdentity (%q)", idBefore)
			}
			if idBefore != idUnrelated {
				t.Fatalf("changing unrelated unit vlan-id moved probeMeasurementIdentity (%q vs %q)", idBefore, idUnrelated)
			}

			const key = "WAN/t"
			ctx := context.Background()
			rpmCfg := &config.RPMConfig{Probes: map[string]*config.RPMProbe{
				"WAN": {Name: "WAN", Tests: map[string]*config.RPMTest{"t": test}},
			}}
			m := newCarryManager(t)
			m.SetConfigAndRethMap(cfgBefore, cfgBefore.RethToPhysical())
			m.Apply(ctx, rpmCfg)
			setVerdict(m, key, "fail", 3)

			// Unrelated vlan-id edit carries verdict forward.
			m.SetConfigAndRethMap(cfgUnrelated, cfgUnrelated.RethToPhysical())
			m.Apply(ctx, rpmCfg)
			if got, sf := statusOf(m, key); got != "fail" || sf != 3 {
				t.Fatalf("unrelated unit vlan-id edit reset verdict = (%q, %d), want (\"fail\", 3)", got, sf)
			}

			// Probed %zone unit vlan-id edit (80 -> 90) resets verdict to "unknown".
			m.SetConfigAndRethMap(cfgAfter, cfgAfter.RethToPhysical())
			m.Apply(ctx, rpmCfg)
			if got, _ := statusOf(m, key); got != "unknown" {
				t.Fatalf("explicit %%zone unit vlan-id edit carried stale verdict %q, want \"unknown\"", got)
			}
		})
	}
}

// TestExecuteProbeSnapshotsBindDeviceAndLinkLocalZoneAtomically19339 pins the
// #19339 live-reload invariant: executeProbe snapshots (rethMap, cfg) once in
// probeOpts and carries that snapshot into link-local zone scoping so a
// concurrent SetConfigAndRethMap updating unit.VlanID between probeOpts and
// resolveLinkLocalZoneWithSnapshot cannot produce a mismatched
// (SO_BINDTODEVICE, IPv6 link-local Zone) pair.
func TestExecuteProbeSnapshotsBindDeviceAndLinkLocalZoneAtomically19339(t *testing.T) {
	cfgBefore := vlanMismatchTestConfig19339(80, 80)
	cfgAfter := vlanMismatchTestConfig19339(90, 80)
	dst := net.ParseIP("fe80::1")

	var sentZone string
	m, conn := newFakeManager(func(b []byte, addr net.Addr) []fakeReply {
		if ipAddr, ok := addr.(*net.IPAddr); ok {
			sentZone = ipAddr.Zone
		}
		return []fakeReply{echoReply(t, b, true, false, dst)}
	})
	m.SetConfigAndRethMap(cfgBefore, cfgBefore.RethToPhysical())
	m.resolveTarget = func(_ context.Context, _ string, _ probeSockOpts) (*net.IPAddr, error) {
		// Simulate a concurrent live reload changing unit 5 vlan-id 80 -> 90
		// AFTER probeOpts computed BindDevice but BEFORE zone resolution runs.
		m.SetConfigAndRethMap(cfgAfter, cfgAfter.RethToPhysical())
		return &net.IPAddr{IP: dst}, nil
	}

	test := &config.RPMTest{
		Name:                 "t",
		ProbeType:            "icmp-ping",
		Target:               "fe80::1",
		DestinationInterface: "ge-0/0/1.5",
	}
	if _, err := m.executeProbe(context.Background(), test, "WAN/t"); err != nil {
		t.Fatalf("executeProbe failed: %v", err)
	}
	if conn.opts.BindDevice != "ge-0-0-1.80" {
		t.Fatalf("SO_BINDTODEVICE = %q, want ge-0-0-1.80", conn.opts.BindDevice)
	}
	if sentZone != "ge-0-0-1.80" {
		t.Fatalf("sent IPv6 link-local Zone = %q, want ge-0-0-1.80 (must match SO_BINDTODEVICE snapshot, not post-reload ge-0-0-1.90)", sentZone)
	}
}
