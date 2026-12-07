package dataplane

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/networkd"
	"github.com/vishvananda/netlink"
)

func clusterRethCfg19478(t *testing.T, nodeID int, rethBody, member0Body, member1Body string, zoneRefs []string) *config.Config {
	t.Helper()
	var refs strings.Builder
	for _, r := range zoneRefs {
		refs.WriteString("                " + r + ";\n")
	}
	src := `
chassis {
    cluster {
        cluster-id 1;
        authentication-key "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        no-private-rg-election;
        redundancy-group 1 {
            node 0 priority 200;
            node 1 priority 100;
        }
    }
}
interfaces {
    ge-0/0/2 {
        gigether-options { redundant-parent reth0; }
` + member0Body + `
    }
    ge-7/0/2 {
        gigether-options { redundant-parent reth0; }
` + member1Body + `
    }
    reth0 {
        redundant-ether-options { redundancy-group 1; }
` + rethBody + `
    }
}
security {
    zones {
        security-zone trust {
            interfaces {
` + refs.String() + `
            }
        }
    }
}
`
	tree, errs := config.NewParser(src).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse: %v", errs)
	}
	cfg, err := config.CompileConfigForNode(tree, nodeID)
	if err != nil {
		t.Fatalf("compile node %d: %v", nodeID, err)
	}
	return cfg
}

type rethTestDP19478 struct {
	DataPlane
}

func (rethTestDP19478) SetZoneConfig(uint32, ZoneConfig) error                           { return nil }
func (rethTestDP19478) SetZone(int, uint16, uint32, uint32, uint8, uint8, uint32) error  { return nil }
func (rethTestDP19478) AddTxPort(int) error                                              { return nil }
func (rethTestDP19478) SetVlanIfaceInfo(int, int, uint16) error                          { return nil }
func (rethTestDP19478) IterateIfaceZones(func(IfaceZoneKey, IfaceZoneValue) error) error { return nil }
func (rethTestDP19478) IterateVlanIfaces(func(uint32, VlanIfaceInfo) error) error        { return nil }

type zoneRunResult19478 struct {
	result       *CompileResult
	xdpIfindexes []int
	ups          []string
	downs        []string
	vlanCalls    []struct {
		parent   string
		vlanID   int
		disabled bool
	}
	ethtoolSetCalls [][]string
	ethtoolAllCalls [][]string
}

func runZoneMapsForReth19478(t *testing.T, cfg *config.Config, phys string, ifindex int, failEthtool func(args []string) error) zoneRunResult19478 {
	t.Helper()
	var out zoneRunResult19478

	origUp, origDown, origEnsure := zoneLinkSetUpSeam, zoneLinkSetDownSeam, ensureVLANSubInterfaceFn
	t.Cleanup(func() {
		zoneLinkSetUpSeam, zoneLinkSetDownSeam, ensureVLANSubInterfaceFn = origUp, origDown, origEnsure
	})
	zoneLinkSetUpSeam = func(l netlink.Link) error {
		out.ups = append(out.ups, l.Attrs().Name)
		return nil
	}
	zoneLinkSetDownSeam = func(l netlink.Link) error {
		out.downs = append(out.downs, l.Attrs().Name)
		return nil
	}
	ensureVLANSubInterfaceFn = func(parent string, vlanID int, disabled bool) (int, bool, error) {
		out.vlanCalls = append(out.vlanCalls, struct {
			parent   string
			vlanID   int
			disabled bool
		}{parent: parent, vlanID: vlanID, disabled: disabled})
		return ifindex*100 + vlanID, false, nil
	}

	mockEthtool(t, func(args ...string) ([]byte, error) {
		cp := append([]string(nil), args...)
		out.ethtoolAllCalls = append(out.ethtoolAllCalls, cp)
		if len(args) > 0 && args[0] == "-s" {
			out.ethtoolSetCalls = append(out.ethtoolSetCalls, cp)
		}
		if failEthtool != nil {
			if err := failEthtool(cp); err != nil {
				return []byte("boom"), err
			}
		}
		// Answer -k queries cleanly so rxvlan/stag preconditions succeed on enabled ports.
		if len(args) > 0 && args[0] == "-k" {
			return []byte("rx-vlan-offload: off\nrx-vlan-stag-hw-parse: off\n"), nil
		}
		return nil, nil
	})

	link := &netlink.Device{LinkAttrs: netlink.LinkAttrs{
		Index:     ifindex,
		Name:      phys,
		EncapType: "ether",
		MTU:       1500,
	}}
	res := &CompileResult{
		ZoneIDs:             map[string]uint32{"trust": 1},
		screenIDs:           make(map[string]uint16),
		rxTagStripOffCache:  make(map[string]bool),
		ifCache:             map[string]*net.Interface{phys: {Index: ifindex, Name: phys, HardwareAddr: net.HardwareAddr{0x52, 0x54, 0, 0, 0, byte(ifindex)}}},
		linkCache:           map[string]netlink.Link{phys: link},
		linkIdxMap:          map[int]netlink.Link{ifindex: link},
		ethtoolApplied:      map[string]bool{"buffers:" + phys: true},
		genericXDPIfindexes: make(map[int]bool),
	}
	st, err := programZoneMaps(rethTestDP19478{}, cfg, res)
	if err != nil {
		t.Fatalf("programZoneMaps: %v", err)
	}
	out.result = res
	out.xdpIfindexes = st.xdpIfindexes
	return out
}

func isolateEthtoolState19478(t *testing.T) (registryPath, linkDir string) {
	t.Helper()
	oldReg := configstore.EthtoolForcedRegistryPath
	oldLink := ethtoolLinkDir
	tmp := t.TempDir()
	registryPath = filepath.Join(tmp, "state", "ethtool-forced.json")
	linkDir = filepath.Join(tmp, "networkd")
	configstore.EthtoolForcedRegistryPath = registryPath
	ethtoolLinkDir = linkDir
	resetEthtoolForcedForTest()
	t.Cleanup(func() {
		resetEthtoolForcedForTest()
		configstore.EthtoolForcedRegistryPath = oldReg
		ethtoolLinkDir = oldLink
	})
	return registryPath, linkDir
}

func networkdModelsByName19478(cfg *config.Config, phys string, ifindex int) map[string]networkd.InterfaceConfig {
	res := &CompileResult{
		ifCache: map[string]*net.Interface{
			phys: {Index: ifindex, Name: phys, HardwareAddr: net.HardwareAddr{0x52, 0x54, 0, 0, 0, byte(ifindex)}},
		},
	}
	buildInterfaceNetworkdModels(cfg, res, map[string]bool{})
	byName := make(map[string]networkd.InterfaceConfig, len(res.ManagedInterfaces))
	for _, m := range res.ManagedInterfaces {
		byName[m.Name] = m
	}
	return byName
}

// #19478: speed/duplex/description single stanza of record for RETH members.
// Member stanza is authoritative (standard Junos location) with RETH fallback,
// used identically by mapZoneInterface -> applyEthtoolLeaves and
// buildInterfaceNetworkdModels.
func TestRethMemberSpeedDuplexAppliedLiveAndReverted_19478(t *testing.T) {
	t.Run("member speed and duplex apply live and revert to autoneg on delete", func(t *testing.T) {
		isolateEthtoolState19478(t)

		cfgSet := clusterRethCfg19478(t, 0,
			`unit 0 { family inet { address 10.0.1.1/24; } }`,
			`speed 100m; duplex half; description "member-uplink";`,
			``,
			[]string{"reth0.0"},
		)
		run1 := runZoneMapsForReth19478(t, cfgSet, "ge-0-0-2", 7, nil)
		wantSet := [][]string{{"-s", "ge-0-0-2", "speed", "100", "duplex", "half"}}
		if !reflect.DeepEqual(run1.ethtoolSetCalls, wantSet) {
			t.Fatalf("set ethtool -s calls = %v, want %v", run1.ethtoolSetCalls, wantSet)
		}
		if !ethtoolForcedContains("ge-0-0-2") {
			t.Fatal("ge-0-0-2 was not recorded in ethtoolForced after live apply")
		}
		models := networkdModelsByName19478(cfgSet, "ge-0-0-2", 7)
		m := models["ge-0-0-2"]
		if m.Speed != "100m" || m.Duplex != "half" || m.Description != "member-uplink" {
			t.Fatalf("networkd model = speed:%q duplex:%q desc:%q, want 100m/half/member-uplink",
				m.Speed, m.Duplex, m.Description)
		}

		// Delete speed/duplex on member -> must restore autoneg on live once.
		cfgDeleted := clusterRethCfg19478(t, 0,
			`unit 0 { family inet { address 10.0.1.1/24; } }`,
			``,
			``,
			[]string{"reth0.0"},
		)
		run2 := runZoneMapsForReth19478(t, cfgDeleted, "ge-0-0-2", 7, nil)
		wantRevert := [][]string{{"-s", "ge-0-0-2", "autoneg", "on"}}
		if !reflect.DeepEqual(run2.ethtoolSetCalls, wantRevert) {
			t.Fatalf("delete ethtool -s calls = %v, want %v", run2.ethtoolSetCalls, wantRevert)
		}
		if ethtoolForcedContains("ge-0-0-2") {
			t.Fatal("ge-0-0-2 remained in ethtoolForced after autoneg restore")
		}

		// Second auto compile is silent (no repeated ethtool -s write).
		run3 := runZoneMapsForReth19478(t, cfgDeleted, "ge-0-0-2", 7, nil)
		if len(run3.ethtoolSetCalls) != 0 {
			t.Fatalf("post-revert ethtool -s calls = %v, want none", run3.ethtoolSetCalls)
		}
	})

	t.Run("reth fallback applies to both live ethtool and networkd when member omits leaves", func(t *testing.T) {
		isolateEthtoolState19478(t)

		for _, tc := range []struct {
			name     string
			rethBody string
			zoneRefs []string
		}{
			{
				name:     "untagged reth",
				rethBody: `speed 1g; duplex full; description "reth-fallback"; unit 0 { family inet { address 10.0.1.1/24; } }`,
				zoneRefs: []string{"reth0.0"},
			},
			{
				name:     "vlan-tagged reth",
				rethBody: `vlan-tagging; speed 1g; duplex full; description "reth-fallback"; unit 50 { vlan-id 50; family inet { address 10.0.50.1/24; } }`,
				zoneRefs: []string{"reth0.50"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				isolateEthtoolState19478(t)
				cfg := clusterRethCfg19478(t, 0, tc.rethBody, ``, ``, tc.zoneRefs)
				run := runZoneMapsForReth19478(t, cfg, "ge-0-0-2", 7, nil)
				want := [][]string{{"-s", "ge-0-0-2", "speed", "1000", "duplex", "full"}}
				if !reflect.DeepEqual(run.ethtoolSetCalls, want) {
					t.Fatalf("%s ethtool -s calls = %v, want %v", tc.name, run.ethtoolSetCalls, want)
				}
				m := networkdModelsByName19478(cfg, "ge-0-0-2", 7)["ge-0-0-2"]
				if m.Speed != "1g" || m.Duplex != "full" || m.Description != "reth-fallback" {
					t.Fatalf("%s networkd model = speed:%q duplex:%q desc:%q, want 1g/full/reth-fallback",
						tc.name, m.Speed, m.Duplex, m.Description)
				}
			})
		}
	})

	t.Run("member overrides reth leaves including explicit auto", func(t *testing.T) {
		isolateEthtoolState19478(t)

		cfgOverride := clusterRethCfg19478(t, 0,
			`speed 1g; duplex full; description "reth-desc"; unit 0 { family inet { address 10.0.1.1/24; } }`,
			`speed 100m; duplex half; description "member-desc";`,
			``,
			[]string{"reth0.0"},
		)
		run := runZoneMapsForReth19478(t, cfgOverride, "ge-0-0-2", 7, nil)
		want := [][]string{{"-s", "ge-0-0-2", "speed", "100", "duplex", "half"}}
		if !reflect.DeepEqual(run.ethtoolSetCalls, want) {
			t.Fatalf("override ethtool -s calls = %v, want %v", run.ethtoolSetCalls, want)
		}
		m := networkdModelsByName19478(cfgOverride, "ge-0-0-2", 7)["ge-0-0-2"]
		if m.Speed != "100m" || m.Duplex != "half" || m.Description != "member-desc" {
			t.Fatalf("override networkd = speed:%q duplex:%q desc:%q, want 100m/half/member-desc",
				m.Speed, m.Duplex, m.Description)
		}

		// Explicit member auto overrides reth forced speed/duplex and restores autoneg.
		cfgAuto := clusterRethCfg19478(t, 0,
			`speed 1g; duplex full; unit 0 { family inet { address 10.0.1.1/24; } }`,
			`speed auto; duplex auto;`,
			``,
			[]string{"reth0.0"},
		)
		runAuto := runZoneMapsForReth19478(t, cfgAuto, "ge-0-0-2", 7, nil)
		wantRevert := [][]string{{"-s", "ge-0-0-2", "autoneg", "on"}}
		if !reflect.DeepEqual(runAuto.ethtoolSetCalls, wantRevert) {
			t.Fatalf("member-auto override ethtool -s calls = %v, want %v", runAuto.ethtoolSetCalls, wantRevert)
		}
		mAuto := networkdModelsByName19478(cfgAuto, "ge-0-0-2", 7)["ge-0-0-2"]
		if mAuto.Speed != "auto" || mAuto.Duplex != "auto" {
			t.Fatalf("member-auto networkd = speed:%q duplex:%q, want auto/auto", mAuto.Speed, mAuto.Duplex)
		}
	})
}

// #19478: boot-applied .link files (BitsPerSecond=/Duplex=full|half) must seed
// the forced-ethtool registry on daemon startup so deleting speed/duplex after
// boot restores autonegotiation live even when ethtool-forced.json was empty.
func TestEthtoolBootAppliedLinkSeedsForcedRegistry_19478(t *testing.T) {
	t.Run("boot link with BitsPerSecond/Duplex triggers live autoneg restore on delete", func(t *testing.T) {
		_, linkDir := isolateEthtoolState19478(t)
		if err := os.MkdirAll(linkDir, 0o755); err != nil {
			t.Fatal(err)
		}
		linkContent := "# Managed by xpfd — do not edit\n[Match]\nOriginalName=enp6s0\n\n[Link]\nName=ge-0-0-2\nBitsPerSecond=100000000\nDuplex=half\n"
		if err := os.WriteFile(filepath.Join(linkDir, networkd.FilePrefix+"ge-0-0-2.link"), []byte(linkContent), 0o644); err != nil {
			t.Fatal(err)
		}
		// Independent positive fixtures: BitsPerSecond-only (no Duplex),
		// AutoNegotiation=no, and AutoNegotiation=off.
		bpsOnlyLink := "[Match]\nOriginalName=enp6s1\n\n[Link]\nName=ge-0-0-5\nBitsPerSecond=1000000000\n"
		if err := os.WriteFile(filepath.Join(linkDir, networkd.FilePrefix+"ge-0-0-5.link"), []byte(bpsOnlyLink), 0o644); err != nil {
			t.Fatal(err)
		}
		autonegNoLink := "[Match]\nOriginalName=enp6s2\n\n[Link]\nName=ge-0-0-6\nAutoNegotiation=no\n"
		if err := os.WriteFile(filepath.Join(linkDir, networkd.FilePrefix+"ge-0-0-6.link"), []byte(autonegNoLink), 0o644); err != nil {
			t.Fatal(err)
		}
		autonegOffLink := "[Match]\nOriginalName=enp6s3\n\n[Link]\nName=ge-0-0-7\nAutoNegotiation=off\n"
		if err := os.WriteFile(filepath.Join(linkDir, networkd.FilePrefix+"ge-0-0-7.link"), []byte(autonegOffLink), 0o644); err != nil {
			t.Fatal(err)
		}
		// Negative controls: AutoNegotiation=yes without BitsPerSecond/Duplex,
		// BitsPerSecond=0, and mismatched [Link] Name= must NOT be seeded.
		autoLink := "# Managed by xpfd — do not edit\n[Match]\nOriginalName=enp7s0\n\n[Link]\nName=ge-0-0-3\nAutoNegotiation=yes\n"
		if err := os.WriteFile(filepath.Join(linkDir, networkd.FilePrefix+"ge-0-0-3.link"), []byte(autoLink), 0o644); err != nil {
			t.Fatal(err)
		}
		zeroBpsLink := "[Match]\nOriginalName=enp7s1\n\n[Link]\nName=ge-0-0-8\nBitsPerSecond=0\n"
		if err := os.WriteFile(filepath.Join(linkDir, networkd.FilePrefix+"ge-0-0-8.link"), []byte(zeroBpsLink), 0o644); err != nil {
			t.Fatal(err)
		}
		mismatchLink := "# Managed by xpfd — do not edit\n[Match]\nOriginalName=enp8s0\n\n[Link]\nName=other0\nBitsPerSecond=100000000\n"
		if err := os.WriteFile(filepath.Join(linkDir, networkd.FilePrefix+"ge-0-0-4.link"), []byte(mismatchLink), 0o644); err != nil {
			t.Fatal(err)
		}

		// Simulate fresh process startup (registry empty, lazy load unrun).
		ethtoolForcedMu.Lock()
		ethtoolForcedLive = make(map[string]bool)
		ethtoolForcedLoaded = false
		ethtoolForcedMu.Unlock()

		for _, wantSeeded := range []string{"ge-0-0-2", "ge-0-0-5", "ge-0-0-6", "ge-0-0-7"} {
			if !ethtoolForcedContains(wantSeeded) {
				t.Fatalf("boot-applied forced .link did not seed %s", wantSeeded)
			}
		}
		for _, wantUnseeded := range []string{"ge-0-0-3", "ge-0-0-4", "ge-0-0-8"} {
			if ethtoolForcedContains(wantUnseeded) {
				t.Fatalf("negative-control .link falsely seeded %s", wantUnseeded)
			}
		}

		cfgAuto := clusterRethCfg19478(t, 0,
			`unit 0 { family inet { address 10.0.1.1/24; } }`,
			``,
			``,
			[]string{"reth0.0"},
		)
		run := runZoneMapsForReth19478(t, cfgAuto, "ge-0-0-2", 7, nil)
		want := [][]string{{"-s", "ge-0-0-2", "autoneg", "on"}}
		if !reflect.DeepEqual(run.ethtoolSetCalls, want) {
			t.Fatalf("boot-seeded autoneg restore calls = %v, want %v", run.ethtoolSetCalls, want)
		}
		// Converged now: subsequent compile is a no-op.
		run2 := runZoneMapsForReth19478(t, cfgAuto, "ge-0-0-2", 7, nil)
		if len(run2.ethtoolSetCalls) != 0 {
			t.Fatalf("post-converge calls = %v, want none", run2.ethtoolSetCalls)
		}
	})

	t.Run("seeded boot mark persists across restart if initial autoneg restore fails", func(t *testing.T) {
		_, linkDir := isolateEthtoolState19478(t)
		if err := os.MkdirAll(linkDir, 0o755); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(linkDir, networkd.FilePrefix+"ge-0-0-2.link")
		linkContent := "[Match]\nOriginalName=enp6s0\n\n[Link]\nName=ge-0-0-2\nDuplex=full\n"
		if err := os.WriteFile(linkPath, []byte(linkContent), 0o644); err != nil {
			t.Fatal(err)
		}

		ethtoolForcedMu.Lock()
		ethtoolForcedLive = make(map[string]bool)
		ethtoolForcedLoaded = false
		ethtoolForcedMu.Unlock()

		cfgAuto := clusterRethCfg19478(t, 0,
			`unit 0 { family inet { address 10.0.1.1/24; } }`,
			``,
			``,
			[]string{"reth0.0"},
		)
		// First boot compile: autoneg restore fails.
		run1 := runZoneMapsForReth19478(t, cfgAuto, "ge-0-0-2", 7, func(args []string) error {
			if len(args) > 0 && args[0] == "-s" {
				return errors.New("temporary ethtool failure")
			}
			return nil
		})
		want := [][]string{{"-s", "ge-0-0-2", "autoneg", "on"}}
		if !reflect.DeepEqual(run1.ethtoolSetCalls, want) {
			t.Fatalf("first attempt calls = %v, want %v", run1.ethtoolSetCalls, want)
		}

		// Simulate networkd.Apply rewriting .link without Duplex= AND daemon restart.
		if err := os.WriteFile(linkPath, []byte("[Match]\nOriginalName=enp6s0\n\n[Link]\nName=ge-0-0-2\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		ethtoolForcedMu.Lock()
		ethtoolForcedLive = make(map[string]bool)
		ethtoolForcedLoaded = false
		ethtoolForcedMu.Unlock()

		run2 := runZoneMapsForReth19478(t, cfgAuto, "ge-0-0-2", 7, nil)
		if !reflect.DeepEqual(run2.ethtoolSetCalls, want) {
			t.Fatalf("post-restart retry calls = %v, want %v", run2.ethtoolSetCalls, want)
		}
	})

	t.Run("buildInterfaceNetworkdModels eagerly seeds boot link before networkd overwrites it", func(t *testing.T) {
		_, linkDir := isolateEthtoolState19478(t)
		if err := os.MkdirAll(linkDir, 0o755); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(linkDir, networkd.FilePrefix+"ge-0-0-2.link")
		if err := os.WriteFile(linkPath, []byte("[Match]\nOriginalName=enp6s0\n\n[Link]\nName=ge-0-0-2\nBitsPerSecond=100000000\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// Unzoned RETH on first compile: applyEthtool does not run yet, only
		// buildInterfaceNetworkdModels runs before networkd.Apply overwrites .link.
		ethtoolForcedMu.Lock()
		ethtoolForcedLive = make(map[string]bool)
		ethtoolForcedLoaded = false
		ethtoolForcedMu.Unlock()

		cfgUnzoned := clusterRethCfg19478(t, 0,
			`unit 0 { family inet { address 10.0.1.1/24; } }`,
			``,
			``,
			nil,
		)
		_ = networkdModelsByName19478(cfgUnzoned, "ge-0-0-2", 7)

		// Overwrite .link without BitsPerSecond= and simulate a restart before
		// the interface is zoned and applyEthtool runs.
		if err := os.WriteFile(linkPath, []byte("[Match]\nOriginalName=enp6s0\n\n[Link]\nName=ge-0-0-2\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		ethtoolForcedMu.Lock()
		ethtoolForcedLive = make(map[string]bool)
		ethtoolForcedLoaded = false
		ethtoolForcedMu.Unlock()

		cfgZoned := clusterRethCfg19478(t, 0,
			`unit 0 { family inet { address 10.0.1.1/24; } }`,
			``,
			``,
			[]string{"reth0.0"},
		)
		run := runZoneMapsForReth19478(t, cfgZoned, "ge-0-0-2", 7, nil)
		want := [][]string{{"-s", "ge-0-0-2", "autoneg", "on"}}
		if !reflect.DeepEqual(run.ethtoolSetCalls, want) {
			t.Fatalf("eager-seeded autoneg restore calls = %v, want %v", run.ethtoolSetCalls, want)
		}
	})
}

// #19478: disable logical-OR across RETH and member stanzas on live actuators
// (mapZoneInterface, ensureVLANSubInterface, rxVlanCompileExempt,
// ensureBridgeDomainMemberVLANs) AND buildInterfaceNetworkdModels (including
// rendered ActivationPolicy=always-down for parent and VLAN children).
func TestRethAdminDisableSingleSourceLiveAndNetworkd_19478(t *testing.T) {
	cases := []struct {
		name         string
		nodeID       int
		phys         string
		rethDisable  bool
		mem0Disable  bool
		wantDisabled bool
	}{
		{name: "reth-only disable disables node 0", nodeID: 0, phys: "ge-0-0-2", rethDisable: true, mem0Disable: false, wantDisabled: true},
		{name: "member-only disable disables node 0", nodeID: 0, phys: "ge-0-0-2", rethDisable: false, mem0Disable: true, wantDisabled: true},
		{name: "both disabled disables node 0", nodeID: 0, phys: "ge-0-0-2", rethDisable: true, mem0Disable: true, wantDisabled: true},
		{name: "neither disabled enables node 0 (control)", nodeID: 0, phys: "ge-0-0-2", rethDisable: false, mem0Disable: false, wantDisabled: false},
		{name: "node 0 member-only disable keeps node 1 active (HA isolation)", nodeID: 1, phys: "ge-7-0-2", rethDisable: false, mem0Disable: true, wantDisabled: false},
	}

	for _, tc := range cases {
		t.Run("untagged/"+tc.name, func(t *testing.T) {
			isolateEthtoolState19478(t)
			rethExtra := ""
			if tc.rethDisable {
				rethExtra = "disable;\n"
			}
			mem0Extra := ""
			if tc.mem0Disable {
				mem0Extra = "disable;\n"
			}
			cfg := clusterRethCfg19478(t, tc.nodeID,
				rethExtra+`unit 0 { family inet { address 10.0.1.1/24; } }`,
				mem0Extra,
				``,
				[]string{"reth0.0"},
			)

			run := runZoneMapsForReth19478(t, cfg, tc.phys, 7, nil)
			if tc.wantDisabled {
				if len(run.downs) != 1 || run.downs[0] != tc.phys || len(run.ups) != 0 {
					t.Fatalf("live admin state: ups=%v downs=%v, want down=%s only", run.ups, run.downs, tc.phys)
				}
				if len(run.xdpIfindexes) != 0 {
					t.Fatalf("disabled RETH scheduled XDP attach on %v, want none", run.xdpIfindexes)
				}
				// rxVlanCompileExempt must skip ethtool -k probes on disabled member.
				for _, call := range run.ethtoolAllCalls {
					if len(call) > 0 && (call[0] == "-k" || call[0] == "-K") {
						t.Fatalf("disabled RETH ran rxvlan ethtool %v, want exempt", call)
					}
				}
			} else {
				if len(run.ups) != 1 || run.ups[0] != tc.phys || len(run.downs) != 0 {
					t.Fatalf("enabled control admin state: ups=%v downs=%v, want up=%s only", run.ups, run.downs, tc.phys)
				}
				if len(run.xdpIfindexes) != 1 || run.xdpIfindexes[0] != 7 {
					t.Fatalf("enabled control XDP ifindexes = %v, want [7]", run.xdpIfindexes)
				}
			}

			// Networkd model + rendered .network agreement.
			models := networkdModelsByName19478(cfg, tc.phys, 7)
			row, ok := models[tc.phys]
			if !ok {
				t.Fatalf("missing networkd model for %s", tc.phys)
			}
			if row.Disable != tc.wantDisabled {
				t.Fatalf("networkd[%s].Disable = %t, want %t", tc.phys, row.Disable, tc.wantDisabled)
			}
			if tc.wantDisabled {
				if row.KeepAddresses || row.KeepForeignStatic || len(row.Addresses) != 0 {
					t.Fatalf("disabled networkd row leaked keep/addrs: keep=%t foreign=%t addrs=%v",
						row.KeepAddresses, row.KeepForeignStatic, row.Addresses)
				}
			} else if !row.KeepAddresses || len(row.Addresses) != 1 {
				t.Fatalf("enabled control networkd row lost VRRP placeholder/keep: keep=%t addrs=%v",
					row.KeepAddresses, row.Addresses)
			}

			binDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(binDir, "networkctl"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
				t.Fatalf("write networkctl stub: %v", err)
			}
			t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Cleanup(networkd.ResetReloadDebtForTest)
			netDir := t.TempDir()
			mgr := networkd.NewInDir(netDir)
			if err := mgr.Apply([]networkd.InterfaceConfig{row}); err != nil {
				t.Fatalf("networkd.Apply: %v", err)
			}
			data, err := os.ReadFile(filepath.Join(netDir, networkd.FilePrefix+tc.phys+".network"))
			if err != nil {
				t.Fatalf("read .network: %v", err)
			}
			hasAlwaysDown := strings.Contains(string(data), "ActivationPolicy=always-down")
			if hasAlwaysDown != tc.wantDisabled {
				t.Fatalf(".network ActivationPolicy=always-down = %t, want %t\n%s", hasAlwaysDown, tc.wantDisabled, data)
			}
		})

		t.Run("vlan-tagged/"+tc.name, func(t *testing.T) {
			isolateEthtoolState19478(t)
			rethExtra := "vlan-tagging;\n"
			if tc.rethDisable {
				rethExtra += "disable;\n"
			}
			mem0Extra := ""
			if tc.mem0Disable {
				mem0Extra = "disable;\n"
			}
			cfg := clusterRethCfg19478(t, tc.nodeID,
				rethExtra+`
unit 50 { vlan-id 50; family inet { address 10.0.50.1/24; } }
unit 80 { vlan-id 80; disable; family inet { address 10.0.80.1/24; } }`,
				mem0Extra,
				``,
				[]string{"reth0.50", "reth0.80"},
			)

			run := runZoneMapsForReth19478(t, cfg, tc.phys, 7, nil)
			if tc.wantDisabled {
				if len(run.downs) != 1 || run.downs[0] != tc.phys || len(run.ups) != 0 {
					t.Fatalf("VLAN parent live admin state: ups=%v downs=%v, want down=%s only", run.ups, run.downs, tc.phys)
				}
				if len(run.xdpIfindexes) != 0 {
					t.Fatalf("disabled VLAN RETH scheduled XDP on %v, want none (no parent or VLAN child XDP)", run.xdpIfindexes)
				}
			} else {
				if len(run.ups) != 1 || run.ups[0] != tc.phys || len(run.downs) != 0 {
					t.Fatalf("VLAN parent enabled control: ups=%v downs=%v, want up=%s only", run.ups, run.downs, tc.phys)
				}
				// Enabled control: parent (7) and enabled child (750) are queued;
				// unit-disabled child (780) must NOT be queued for XDP.
				hasParent, has50, has80 := false, false, false
				for _, idx := range run.xdpIfindexes {
					switch idx {
					case 7:
						hasParent = true
					case 750:
						has50 = true
					case 780:
						has80 = true
					}
				}
				if !hasParent || !has50 || has80 {
					t.Fatalf("enabled VLAN control XDP ifindexes = %v, want parent(7) and vlan50(750) only, never disabled vlan80(780)", run.xdpIfindexes)
				}
			}
			// Check ensureVLANSubInterfaceFn received the unified disable for each VLAN child.
			gotVLAN := map[int]bool{}
			for _, vc := range run.vlanCalls {
				gotVLAN[vc.vlanID] = vc.disabled
			}
			if gotVLAN[50] != tc.wantDisabled {
				t.Fatalf("ensureVLANSubInterface(vlan 50) disabled = %t, want %t", gotVLAN[50], tc.wantDisabled)
			}
			if !gotVLAN[80] {
				t.Fatalf("ensureVLANSubInterface(vlan 80, unit disabled) disabled = false, want true")
			}

			// Networkd models for parent, vlan 50 child, and unit-disabled vlan 80 child.
			models := networkdModelsByName19478(cfg, tc.phys, 7)
			parent := models[tc.phys]
			child50 := models[tc.phys+".50"]
			child80 := models[tc.phys+".80"]
			if parent.Disable != tc.wantDisabled {
				t.Fatalf("networkd parent[%s].Disable = %t, want %t", tc.phys, parent.Disable, tc.wantDisabled)
			}
			if child50.Disable != tc.wantDisabled {
				t.Fatalf("networkd child[%s.50].Disable = %t, want %t", tc.phys, child50.Disable, tc.wantDisabled)
			}
			if !child80.Disable {
				t.Fatalf("networkd child[%s.80].Disable = false, want true (unit disabled)", tc.phys)
			}
			if tc.wantDisabled {
				if child50.KeepAddresses || len(child50.Addresses) != 0 {
					t.Fatalf("disabled child %s.50 leaked keep/addrs: keep=%t addrs=%v", tc.phys, child50.KeepAddresses, child50.Addresses)
				}
			}
			// Verify rendered .network files carry ActivationPolicy=always-down on
			// both VLAN parent and VLAN child when disabled, and omit it when active.
			binDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(binDir, "networkctl"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
				t.Fatalf("write networkctl stub: %v", err)
			}
			t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Cleanup(networkd.ResetReloadDebtForTest)
			netDir := t.TempDir()
			if err := networkd.NewInDir(netDir).Apply([]networkd.InterfaceConfig{parent, child50, child80}); err != nil {
				t.Fatalf("networkd.Apply VLAN models: %v", err)
			}
			for _, check := range []struct {
				name string
				want bool
			}{
				{tc.phys, tc.wantDisabled},
				{tc.phys + ".50", tc.wantDisabled},
				{tc.phys + ".80", true},
			} {
				data, err := os.ReadFile(filepath.Join(netDir, networkd.FilePrefix+check.name+".network"))
				if err != nil {
					t.Fatalf("read %s .network: %v", check.name, err)
				}
				gotDown := strings.Contains(string(data), "ActivationPolicy=always-down")
				if gotDown != check.want {
					t.Fatalf("%s .network ActivationPolicy=always-down = %t, want %t\n%s",
						check.name, gotDown, check.want, data)
				}
			}
		})
	}

	t.Run("bridge-domain RETH member honours member-only disable", func(t *testing.T) {
		isolateEthtoolState19478(t)
		cfg := clusterRethCfg19478(t, 0,
			`vlan-tagging; unit 50 { vlan-id 50; }`,
			`disable;`,
			``,
			nil,
		)
		cfg.BridgeDomains = []*config.BridgeDomainConfig{{
			Name:    "bd0",
			VlanIDs: []int{50},
			Members: []string{"reth0.50"},
		}}
		var gotDisabled *bool
		origEnsure := ensureVLANSubInterfaceFn
		t.Cleanup(func() { ensureVLANSubInterfaceFn = origEnsure })
		ensureVLANSubInterfaceFn = func(parent string, vlanID int, disabled bool) (int, bool, error) {
			d := disabled
			gotDisabled = &d
			return 750, false, nil
		}
		res := &CompileResult{
			ZoneIDs:             map[string]uint32{},
			screenIDs:           make(map[string]uint16),
			ifCache:             map[string]*net.Interface{"ge-0-0-2": {Index: 7, Name: "ge-0-0-2"}},
			ethtoolApplied:      make(map[string]bool),
			genericXDPIfindexes: make(map[int]bool),
		}
		st := &zoneMapState{
			physDesired:      map[string]*physDesired{},
			writtenVlanIface: map[uint32]bool{},
		}
		if err := st.ensureBridgeDomainMemberVLANs(rethTestDP19478{}, cfg, res); err != nil {
			t.Fatalf("ensureBridgeDomainMemberVLANs: %v", err)
		}
		if gotDisabled == nil || !*gotDisabled {
			t.Fatalf("bridge-domain RETH member vlanDisabled = %v, want true from member disable", gotDisabled)
		}
	})

	t.Run("mixed tagged+untagged VLAN parent clears VLANParentAddresses and keep flags when disabled", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			rethDisable bool
			memDisable  bool
			wantClear   bool
		}{
			{name: "reth disabled", rethDisable: true, wantClear: true},
			{name: "member disabled", memDisable: true, wantClear: true},
			{name: "enabled control", wantClear: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				isolateEthtoolState19478(t)
				rethExtra := "vlan-tagging;\n"
				if tc.rethDisable {
					rethExtra += "disable;\n"
				}
				memExtra := ""
				if tc.memDisable {
					memExtra = "disable;\n"
				}
				cfg := clusterRethCfg19478(t, 0,
					rethExtra+`
unit 0 { family inet { address 10.0.1.1/24; } }
unit 50 { vlan-id 50; family inet { address 10.0.50.1/24; } }`,
					memExtra,
					``,
					[]string{"reth0.0", "reth0.50"},
				)
				parent := networkdModelsByName19478(cfg, "ge-0-0-2", 7)["ge-0-0-2"]
				if tc.wantClear {
					if !parent.Disable || len(parent.VLANParentAddresses) != 0 || parent.KeepAddresses || parent.KeepForeignStatic {
						t.Fatalf("disabled mixed VLAN parent leaked state: %+v", parent)
					}
				} else {
					if parent.Disable || len(parent.VLANParentAddresses) == 0 || !parent.KeepAddresses {
						t.Fatalf("enabled mixed VLAN parent lost advert/keep: %+v", parent)
					}
				}
			})
		}
	})

	t.Run("planPhysDesired drops standalone VRRP keepAddrs on member-disabled RETH", func(t *testing.T) {
		mkCfg := func(memDisable bool) *config.Config {
			return &config.Config{
				Security: config.SecurityConfig{Zones: map[string]*config.ZoneConfig{
					"trust": {Name: "trust", Interfaces: []string{"reth0.0"}},
				}},
				Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
					"ge-0/0/2": {Name: "ge-0/0/2", RedundantParent: "reth0", Disable: memDisable},
					"reth0": {
						Name: "reth0",
						Units: map[int]*config.InterfaceUnit{
							0: {
								Number:    0,
								Addresses: []string{"10.0.1.10/24"},
								VRRPGroups: map[string]*config.VRRPGroup{
									"10.0.1.10/24_grp1": {ID: 1, VirtualAddresses: []string{"10.0.1.1/24"}},
								},
							},
						},
					},
				}},
			}
		}
		if pdOff := planPhysDesired(mkCfg(true))["ge-0-0-2"]; pdOff == nil || len(pdOff.keepAddrs) != 0 {
			t.Fatalf("member-disabled RETH planPhysDesired keepAddrs = %+v, want empty", pdOff)
		}
		if pdOn := planPhysDesired(mkCfg(false))["ge-0-0-2"]; pdOn == nil || len(pdOn.keepAddrs) != 1 || pdOn.keepAddrs[0] != "10.0.1.1/24" {
			t.Fatalf("enabled control RETH planPhysDesired keepAddrs = %+v, want [10.0.1.1/24]", pdOn)
		}
	})
}

// #19478 + #19477 parity: combining member physical leaves (speed/duplex/desc)
// with RETH MTU and member stale MTU keeps MTU single-sourced on RETH while
// physical link leaves come from the member stanza identically across live
// actuators and networkd.
func TestRethMTUSingleSourceWithPhysicalLeaves_19478(t *testing.T) {
	isolateEthtoolState19478(t)
	cfg := clusterRethCfg19478(t, 0,
		`vlan-tagging; mtu 1518; unit 50 { vlan-id 50; family inet { address 10.0.50.1/24; mtu 1400; } }`,
		`mtu 1414; speed 1g; duplex full; description "wan-port";`,
		``,
		[]string{"reth0.50"},
	)

	pd := planPhysDesired(cfg)["ge-0-0-2"]
	if pd == nil || pd.mtu != 1500 || !pd.mtuExplicit {
		t.Fatalf("planPhysDesired[ge-0-0-2] = %+v, want mtu 1500 explicit from reth0 (1518-18)", pd)
	}
	run := runZoneMapsForReth19478(t, cfg, "ge-0-0-2", 7, nil)
	wantEthtool := [][]string{{"-s", "ge-0-0-2", "speed", "1000", "duplex", "full"}}
	if !reflect.DeepEqual(run.ethtoolSetCalls, wantEthtool) {
		t.Fatalf("ethtool -s calls = %v, want %v", run.ethtoolSetCalls, wantEthtool)
	}
	models := networkdModelsByName19478(cfg, "ge-0-0-2", 7)
	parent := models["ge-0-0-2"]
	if parent.MTU != 1500 || parent.Speed != "1g" || parent.Duplex != "full" || parent.Description != "wan-port" {
		t.Fatalf("parent networkd model = mtu:%d speed:%q duplex:%q desc:%q, want 1500/1g/full/wan-port",
			parent.MTU, parent.Speed, parent.Duplex, parent.Description)
	}
	child := models["ge-0-0-2.50"]
	if child.MTU != 1400 {
		t.Fatalf("child networkd model MTU = %d, want 1400", child.MTU)
	}
}
