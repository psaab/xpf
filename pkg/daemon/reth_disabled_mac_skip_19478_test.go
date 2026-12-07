package daemon

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

type deferTracingTestDP19478 struct {
	leaseTracingTestDP
	deferStates []bool
}

func (d *deferTracingTestDP19478) SetDeferWorkers(v bool) {
	d.deferStates = append(d.deferStates, v)
}

// #19478 R1 fold (Seat 2 MAJOR-3): Step 1.9 (rethMACPending) and Step 2.6
// (programRethMemberMAC) must skip administratively disabled RETHs and local
// RETH members so programRethMAC never calls ops.setUp(link) on a down,
// XDP-less member and Step 1.9 never defers AF_XDP workers for it, while an
// enabled peer member on node 1 (or enabled control on node 0) still programs
// its virtual MAC normally.
func TestDisabledRethMemberSkipsMACProgrammingAndLinkUp_19478(t *testing.T) {
	cases := []struct {
		name        string
		nodeID      int
		physLinux   string
		rethDisable bool
		mem0Disable bool
		wantProgram bool
	}{
		{name: "reth-only disable skips MAC and LinkSetUp on node 0", nodeID: 0, physLinux: "ge-0-0-2", rethDisable: true, mem0Disable: false, wantProgram: false},
		{name: "member-only disable skips MAC and LinkSetUp on node 0", nodeID: 0, physLinux: "ge-0-0-2", rethDisable: false, mem0Disable: true, wantProgram: false},
		{name: "enabled control programs MAC and cycles on node 0", nodeID: 0, physLinux: "ge-0-0-2", rethDisable: false, mem0Disable: false, wantProgram: true},
		{name: "node 0 member-only disable still programs node 1 local member", nodeID: 1, physLinux: "ge-7-0-2", rethDisable: false, mem0Disable: true, wantProgram: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withTempLinkDir(t)
			origMAC := net.HardwareAddr{0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc}
			link := &fakeRethLink{attrs: netlink.LinkAttrs{
				Index: 7, Name: tc.physLinux, HardwareAddr: append(net.HardwareAddr(nil), origMAC...),
			}}

			var ops []string
			firstSet := true
			originalOps := rethLinkOpsFn
			t.Cleanup(func() { rethLinkOpsFn = originalOps })
			rethLinkOpsFn = rethLinkOps{
				interfaces: func() ([]net.Interface, error) {
					return []net.Interface{{
						Index: link.attrs.Index, Name: link.attrs.Name,
						HardwareAddr: append(net.HardwareAddr(nil), link.attrs.HardwareAddr...),
					}}, nil
				},
				byName: func(name string) (netlink.Link, error) {
					if name == link.attrs.Name {
						return link, nil
					}
					return nil, errStep0NoLink
				},
				byIndex: func(index int) (netlink.Link, error) {
					if index == link.attrs.Index {
						return link, nil
					}
					return nil, errStep0NoLink
				},
				setDown: func(l netlink.Link) error {
					ops = append(ops, "down:"+l.Attrs().Name)
					return nil
				},
				setUp: func(l netlink.Link) error {
					ops = append(ops, "up:"+l.Attrs().Name)
					return nil
				},
				setName: func(l netlink.Link, name string) error {
					ops = append(ops, "name:"+l.Attrs().Name+"->"+name)
					l.Attrs().Name = name
					return nil
				},
				setHardwareAddr: func(l netlink.Link, mac net.HardwareAddr) error {
					// Refuse the initial live set so any attempted programming
					// enters the DOWN/MAC/UP cycle path that would re-UP a
					// disabled member without XDP attached.
					if firstSet {
						firstSet = false
						ops = append(ops, "mac-live-refused:"+l.Attrs().Name)
						return errors.New("device or resource busy")
					}
					ops = append(ops, "mac:"+l.Attrs().Name)
					l.Attrs().HardwareAddr = append(net.HardwareAddr(nil), mac...)
					return nil
				},
			}

			originalRun := runCommandTimeout
			runCommandTimeout = func(name string, args ...string) ([]byte, error) {
				if name == "ethtool" && len(args) > 0 && args[0] == "-k" {
					return []byte("rx-vlan-offload: off\nrx-vlan-stag-hw-parse: off\n"), nil
				}
				return nil, nil
			}
			t.Cleanup(func() { runCommandTimeout = originalRun })

			lc := &leaseTracingLinkController{}
			d := twoMemberRethDaemon(t, lc)
			d.cluster = cluster.NewManager(tc.nodeID, 1)
			dp := &deferTracingTestDP19478{leaseTracingTestDP: leaseTracingTestDP{link: lc}}
			d.setDataplane(dp)

			cfg := &config.Config{
				Chassis: config.ChassisConfig{
					Cluster: &config.ClusterConfig{ClusterID: 1, NodeID: tc.nodeID},
				},
				Interfaces: config.InterfacesConfig{
					Interfaces: map[string]*config.InterfaceConfig{
						"reth0":    {Name: "reth0", RedundancyGroup: 1, Disable: tc.rethDisable},
						"ge-0/0/2": {Name: "ge-0/0/2", RedundantParent: "reth0", Disable: tc.mem0Disable},
						"ge-7/0/2": {Name: "ge-7/0/2", RedundantParent: "reth0"},
					},
				},
			}

			if err := d.applyConfigLocked(context.Background(), cfg); err != nil {
				t.Fatalf("applyConfigLocked: %v", err)
			}

			sawUp := contains12157(ops, "up:"+tc.physLinux)
			sawMAC := contains12157(ops, "mac:"+tc.physLinux)
			sawDeferTrue := false
			for _, v := range dp.deferStates {
				if v {
					sawDeferTrue = true
				}
			}

			if !tc.wantProgram {
				if sawUp || sawMAC || len(ops) != 0 {
					t.Fatalf("disabled RETH member touched link ops %v, want none (never LinkSetUp without XDP)", ops)
				}
				if sawDeferTrue {
					t.Fatalf("disabled RETH member deferred workers in Step 1.9: deferStates=%v", dp.deferStates)
				}
			} else {
				if !sawUp || !sawMAC {
					t.Fatalf("enabled RETH member did not cycle/program MAC: ops=%v", ops)
				}
				if !sawDeferTrue {
					t.Fatalf("enabled RETH member did not defer workers in Step 1.9: deferStates=%v", dp.deferStates)
				}
			}
		})
	}
}
