package daemon

import (
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/config"
)

// #9946. The link down/up cycle programRethMAC requires RESETS the member NIC's
// ethtool features, so `rx-vlan-offload` comes back ON. finishRethMemberLinkTail
// re-disables it — and when that re-disable FAILS it logs a warning and the
// apply reports success.
//
// The consequence is the one #5268 already fails the COMPILE closed for: XDP
// derives 802.1Q identity solely from the in-frame tag, so a NIC that strips
// tags into skb->vlan_tci makes every tagged frame parse as vlan_id=0 and fall
// back to the PHYSICAL parent ifindex — untrusted VLAN traffic classified into
// the parent's zone. #5268 made that an activation precondition at compile
// time; this path re-opens it AFTER activation and only warns.
//
// The window is unbounded. `ensureRxVlanOff` has exactly one production caller
// (pkg/dataplane/compiler_iface.go, inside the per-phys compile setup) and no
// ticker reaches applyConfigLocked — the daemon's periodic work is per-subsystem
// (DDNS, IPsec rebind, RA, HA reconcile) and none of it re-runs the config
// apply. So nothing re-asserts `rxvlan off` until the next apply EVENT: an
// operator commit, a reboot, or a peer's config sync. Measured, not assumed.

// rxvlanCall is one recorded external command from the member tail.
type rxvlanCall9946 struct {
	name string
	args []string
}

// stubRxVlanSeams9946 fails the ethtool -K rxvlan off call for iface and lets
// every other external command succeed, so the assertion is about THIS command
// and not about the rest of the tail.
//
// The netlink seams are stubbed to SUCCEED with no children: that is the #6980
// path's clean case, which returns nil on its own. Without that, a nil return
// would be ambiguous between "rxvlan was tolerated" and "the tail failed for an
// unrelated reason", and a non-nil return would not be attributable either.
func stubRxVlanSeams9946(t *testing.T, iface string, kOut []byte, kErr, dashKErr error) *[]rxvlanCall9946 {
	t.Helper()
	calls := &[]rxvlanCall9946{}

	origRun := runCommandTimeout
	runCommandTimeout = func(name string, args ...string) ([]byte, error) {
		*calls = append(*calls, rxvlanCall9946{name: name, args: args})
		if name == "ethtool" && len(args) >= 2 && args[0] == "-k" && args[1] == iface {
			return kOut, kErr
		}
		if name == "ethtool" && len(args) >= 4 && args[0] == "-K" && args[1] == iface &&
			args[2] == "rxvlan" && args[3] == "off" {
			return []byte("netlink error: Operation not supported"), dashKErr
		}
		return nil, nil
	}
	t.Cleanup(func() { runCommandTimeout = origRun })

	origByName, origList := rethParentLinkByName, rethLinkLister
	rethParentLinkByName = func(string) (netlink.Link, error) {
		return &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 9946, Name: iface}}, nil
	}
	rethLinkLister = func() ([]netlink.Link, error) { return nil, nil }
	t.Cleanup(func() { rethParentLinkByName, rethLinkLister = origByName, origList })

	return calls
}

// vlanCarryingReth9946 is a RETH that classifies traffic by in-frame tag — the
// reference topology's shape (reth0.50 transit, reth0.80 the data path).
func vlanCarryingReth9946() *config.InterfaceConfig {
	return &config.InterfaceConfig{
		Units: map[int]*config.InterfaceUnit{
			50: {VlanID: 50},
			80: {VlanID: 180},
		},
	}
}

// plainReth9946 carries no 802.1Q units; since #10656/#19474 it still enforces
// unknown-VID drops via in-frame C-tags, so an undisableable rx-vlan-offload
// fails closed here too.
func plainReth9946() *config.InterfaceConfig {
	return &config.InterfaceConfig{
		Units: map[int]*config.InterfaceUnit{0: {}},
	}
}

var errRxVlan9946 = errors.New("xpf9946 ethtool refused")

// THE REPRODUCTION. A VLAN-carrying RETH whose member NIC reports the offload
// ON and whose re-disable fails must fail the apply.
func TestPostCycleRxVlanFailureFailsTheApply_9946(t *testing.T) {
	const iface = "xpf9946-member"
	d := &Daemon{}
	stubRxVlanSeams9946(t, iface, []byte("rx-vlan-offload: on\n"), nil, errRxVlan9946)

	err := d.finishRethMemberLinkTail(iface, net.HardwareAddr{2, 0xbf, 0x72, 1, 2, 3}, vlanCarryingReth9946())
	if err == nil {
		t.Fatal("#9946: finishRethMemberLinkTail returned nil after the post-cycle " +
			"`ethtool -K rxvlan off` failed on a RETH carrying configured VLAN units. " +
			"The NIC keeps stripping 802.1Q tags, so every tagged frame parses as " +
			"vlan_id=0 and falls back to the parent ifindex — untrusted VLAN traffic " +
			"classified into the parent's zone, which is the cross-zone bypass #5268 " +
			"fails the COMPILE closed for. The apply reports success and nothing " +
			"re-asserts the knob until the next commit")
	}
	if !errors.Is(err, errRxVlan9946) {
		t.Errorf("returned error does not wrap the ethtool failure: %v", err)
	}
	// An operator reading a failed commit needs to know WHICH member, exactly as
	// #6980 requires for the LinkList failure.
	if !strings.Contains(err.Error(), iface) {
		t.Errorf("returned error does not name the member interface: %v", err)
	}
}

// #19474 FAIL-ON-REVERT: a PLAIN RETH (no configured 802.1Q units) whose
// member NIC reports rx-vlan-offload ON and whose post-cycle re-disable fails
// MUST ALSO fail the apply — otherwise HW tag stripping defeats the #10656
// unknown-VID drop on plain ports.
//
// POSITIVE CONTROLS in the same test verify that a plain RETH on a NIC without
// the knob (absent/virtio), already off / off-[fixed], or whose `-K` succeeds
// still passes without error.
func TestPostCycleRxVlanFailureFailsPlainParent_19474(t *testing.T) {
	t.Run("on and disable fails on plain RETH fails apply", func(t *testing.T) {
		const iface = "xpf19474-plain"
		d, lc := newAbortRecoveryDaemon(nil)
		stubRxVlanSeams9946(t, iface, []byte("rx-vlan-offload: on\n"), nil, errRxVlan9946)

		err := d.finishRethMemberLinkTail(iface, net.HardwareAddr{2, 0xbf, 0x72, 1, 2, 3}, plainReth9946())
		if err == nil {
			t.Fatal("#19474: a plain RETH whose post-cycle `ethtool -K rxvlan off` fails MUST fail the apply closed")
		}
		if !errors.Is(err, errRxVlan9946) || !strings.Contains(err.Error(), iface) {
			t.Fatalf("returned error must wrap cause and name %s; got: %v", iface, err)
		}
		if lc.renewCalls != 2 {
			t.Fatalf("plain RETH rxvlan failure must not skip the rest of the tail; RenewLinkCycle calls = %d, want 2", lc.renewCalls)
		}
	})

	t.Run("absent, off, off-fixed, and successful disable on plain RETH pass", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			kOut      string
			wantDashK bool
		}{
			{name: "absent virtio", kOut: "Features for xpf19474:\nrx-checksumming: on\n", wantDashK: false},
			{name: "already off", kOut: "rx-vlan-offload: off\n", wantDashK: false},
			{name: "off fixed", kOut: "rx-vlan-offload: off [fixed]\n", wantDashK: false},
			{name: "on disabled ok", kOut: "rx-vlan-offload: on\n", wantDashK: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				const iface = "xpf19474-plain-ok"
				d := &Daemon{}
				calls := stubRxVlanSeams9946(t, iface, []byte(tc.kOut), nil, nil)
				if err := d.finishRethMemberLinkTail(iface, net.HardwareAddr{2, 0xbf, 0x72, 1, 2, 3}, plainReth9946()); err != nil {
					t.Fatalf("plain RETH %s must succeed, got: %v", tc.name, err)
				}
				sawDashK := false
				for _, c := range *calls {
					if c.name == "ethtool" && len(c.args) > 0 && c.args[0] == "-K" {
						sawDashK = true
					}
				}
				if sawDashK != tc.wantDashK {
					t.Fatalf("sawDashK = %v, want %v (calls=%v)", sawDashK, tc.wantDashK, *calls)
				}
			})
		}
	})

	t.Run("disabled RETH, disabled member, and control-plane member skip ethtool and renew lease", func(t *testing.T) {
		cases := []struct {
			name    string
			iface   string
			cfg     *config.Config
			rethCfg *config.InterfaceConfig
		}{
			{
				name:    "disabled logical RETH",
				iface:   "ge-0-0-1",
				rethCfg: &config.InterfaceConfig{Disable: true, Units: map[int]*config.InterfaceUnit{0: {}}},
			},
			{
				name:  "disabled physical member",
				iface: "ge-0-0-1",
				cfg: &config.Config{Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
					"ge-0/0/1": {Name: "ge-0/0/1", Disable: true, RedundantParent: "reth0"},
				}}},
				rethCfg: plainReth9946(),
			},
			{
				name:    "control-plane em0 member",
				iface:   "em0",
				rethCfg: plainReth9946(),
			},
			{
				name:    "control-plane fxp0 member",
				iface:   "fxp0",
				rethCfg: plainReth9946(),
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				d, lc := newAbortRecoveryDaemon(nil)
				calls := stubRxVlanSeams9946(t, tc.iface, []byte("rx-vlan-offload: on\n"), nil, errRxVlan9946)
				if err := d.finishRethMemberLinkTailWithConfig(tc.cfg, tc.iface, net.HardwareAddr{2, 0xbf, 0x72, 1, 2, 3}, tc.rethCfg); err != nil {
					t.Fatalf("%s must not fail apply, got %v", tc.name, err)
				}
				for _, c := range *calls {
					if c.name == "ethtool" {
						t.Fatalf("%s must not invoke ethtool, got calls %v", tc.name, *calls)
					}
				}
				if lc.renewCalls != 1 {
					t.Fatalf("%s must preserve final tail lease renewal; renewCalls = %d, want 1", tc.name, lc.renewCalls)
				}
			})
		}
	})

	t.Run("absent RETH member skips fail-closed without ethtool while non-absence lookup error still fails closed", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			linkErr  error
			wantFail bool
		}{
			{name: "LinkNotFoundError", linkErr: netlink.LinkNotFoundError{}, wantFail: false},
			{name: "ENODEV", linkErr: unix.ENODEV, wantFail: false},
			{name: "transient EPERM lookup failure", linkErr: unix.EPERM, wantFail: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				const iface = "xpf19474-absent"
				d, lc := newAbortRecoveryDaemon(nil)
				calls := stubRxVlanSeams9946(t, iface, nil, errors.New("ethtool -k failed"), errRxVlan9946)
				rethParentLinkByName = func(string) (netlink.Link, error) { return nil, tc.linkErr }
				err := d.finishRethMemberLinkTail(iface, net.HardwareAddr{2, 0xbf, 0x72, 1, 2, 3}, plainReth9946())
				if tc.wantFail {
					if err == nil {
						t.Fatalf("%s: expected fail-closed error, got nil", tc.name)
					}
					return
				}
				if err != nil {
					t.Fatalf("%s: absent RETH member must not fail apply closed, got %v", tc.name, err)
				}
				for _, c := range *calls {
					if c.name == "ethtool" {
						t.Fatalf("%s: absent member must skip ethtool, got %v", tc.name, *calls)
					}
				}
				if lc.renewCalls != 1 {
					t.Fatalf("%s: final tail lease renewal must still run; renewCalls = %d, want 1", tc.name, lc.renewCalls)
				}
			})
		}
	})
}

// A NIC that does not have the feature at all (virtio) must not be probed with
// `-K`, which would fail "not supported" and trip the fail-closed gate on a
// parent that never strips a tag. This is the trap ensureRxVlanOff documents
// and the reason the post-cycle site cannot simply promote its warning.
func TestPostCycleRxVlanAbsentFeatureIsNotAFailure_9946(t *testing.T) {
	const iface = "xpf9946-virtio"
	d := &Daemon{}
	calls := stubRxVlanSeams9946(t, iface,
		[]byte("Features for xpf9946-virtio:\nrx-checksumming: on\ntx-checksumming: on\n"),
		nil, errRxVlan9946)

	if err := d.finishRethMemberLinkTail(iface, net.HardwareAddr{2, 0xbf, 0x72, 1, 2, 3}, vlanCarryingReth9946()); err != nil {
		t.Fatalf("#9946: a NIC whose ethtool -k lists no rx-vlan-offload feature never "+
			"strips tags, so there is nothing to fail closed about. Got: %v", err)
	}
	for _, c := range *calls {
		if c.name == "ethtool" && len(c.args) > 0 && c.args[0] == "-K" {
			t.Errorf("#9946: attempted `ethtool -K` on a NIC that has no rx-vlan-offload "+
				"feature. On virtio that fails \"not supported\" and would falsely trip "+
				"the fail-closed gate for a VLAN parent that never strips a tag. Calls: %v", *calls)
		}
	}
}

// Already off — including "off [fixed]" — is the ordinary post-cycle outcome on
// a NIC that does not reset the feature. No -K, no error.
func TestPostCycleRxVlanAlreadyOffIsNotAFailure_9946(t *testing.T) {
	for _, value := range []string{"off", "off [fixed]"} {
		t.Run(value, func(t *testing.T) {
			const iface = "xpf9946-alreadyoff"
			d := &Daemon{}
			calls := stubRxVlanSeams9946(t, iface,
				[]byte("rx-vlan-offload: "+value+"\n"), nil, errRxVlan9946)

			if err := d.finishRethMemberLinkTail(iface, net.HardwareAddr{2, 0xbf, 0x72, 1, 2, 3}, vlanCarryingReth9946()); err != nil {
				t.Fatalf("#9946: rx-vlan-offload is %q, so no tag is stripped. Got: %v", value, err)
			}
			for _, c := range *calls {
				if c.name == "ethtool" && len(c.args) > 0 && c.args[0] == "-K" {
					t.Errorf("#9946: ran `ethtool -K` though the feature already reads %q: %v", value, *calls)
				}
			}
		})
	}
}

// The query itself failing leaves the state UNKNOWN. `ensureRxVlanOff` attempts
// the disable in that case and lets the caller fail closed if it does not take.
// The post-cycle path must reach the same verdict: unknown-then-failed is a
// failure on a VLAN-carrying parent.
func TestPostCycleRxVlanUnknownStateThenFailedDisableFailsTheApply_9946(t *testing.T) {
	const iface = "xpf9946-unknown"
	d := &Daemon{}
	calls := stubRxVlanSeams9946(t, iface, nil, errors.New("xpf9946 query failed"), errRxVlan9946)

	err := d.finishRethMemberLinkTail(iface, net.HardwareAddr{2, 0xbf, 0x72, 1, 2, 3}, vlanCarryingReth9946())
	if err == nil {
		t.Fatal("#9946: the ethtool query failed (state unknown) AND the disable failed, " +
			"on a RETH carrying VLAN units. The knob cannot be shown off, so this must " +
			"fail closed exactly as the compile-time gate does")
	}
	sawDashK := false
	for _, c := range *calls {
		if c.name == "ethtool" && len(c.args) > 0 && c.args[0] == "-K" {
			sawDashK = true
		}
	}
	if !sawDashK {
		t.Error("#9946: an unknown state must still ATTEMPT the disable — otherwise a NIC " +
			"whose query is flaky would keep stripping tags with no attempt made")
	}
}

// The fail-closed verdict must NOT short-circuit the rest of the member tail.
//
// An early `return err` at the rxvlan step is the obvious way to write this fix
// and it is wrong: it skips the VLAN MAC propagation loop below, which is what
// #6980 made mandatory — every sub-interface keeps its STALE MAC while the
// parent has the new one, so peers ARP to an address the node no longer answers
// on until the entry ages out. That trades one silent misforwarding for another,
// and the commit failing does not undo it. The error belongs in the
// "fail-closed but complete" accumulator, like every other error on this path.
//
// The observable is the tail's FINAL lease renewal: it is the last statement of
// finishRethMemberLinkTail, so it runs if and only if the function did not
// return early. Two renewals means the tail completed — one from the split
// between the query and the disable, one at the end.
func TestPostCycleRxVlanFailureDoesNotSkipTheTail_9946(t *testing.T) {
	const iface = "xpf9946-notskipped"
	d, lc := newAbortRecoveryDaemon(nil)
	stubRxVlanSeams9946(t, iface, []byte("rx-vlan-offload: on\n"), nil, errRxVlan9946)

	err := d.finishRethMemberLinkTail(iface, net.HardwareAddr{2, 0xbf, 0x72, 1, 2, 3}, vlanCarryingReth9946())
	if err == nil {
		t.Fatal("premise: this cell needs the fail-closed verdict to fire, and it did not")
	}
	if lc.renewCalls != 2 {
		t.Errorf("#9946: RenewLinkCycle calls = %d, want 2. The tail returned EARLY on the "+
			"rxvlan failure instead of accumulating it, so the VLAN MAC propagation loop "+
			"never ran — reintroducing the #6980 stale-MAC blackhole on exactly the "+
			"VLAN-carrying parents this fix is about, and dropping the final lease renewal "+
			"with it", lc.renewCalls)
	}
}

// A successful disable on a VLAN-carrying parent is the common post-cycle case
// and must not fail the apply. This is what separates "the fix works" from "the
// fix fails every RETH commit"; without it every assertion above is also
// satisfied by returning an error unconditionally.
func TestPostCycleRxVlanSuccessfulDisableIsNotAFailure_9946(t *testing.T) {
	const iface = "xpf9946-recovers"
	d := &Daemon{}
	calls := stubRxVlanSeams9946(t, iface, []byte("rx-vlan-offload: on\n"), nil, nil)

	if err := d.finishRethMemberLinkTail(iface, net.HardwareAddr{2, 0xbf, 0x72, 1, 2, 3}, vlanCarryingReth9946()); err != nil {
		t.Fatalf("#9946: the re-disable SUCCEEDED; the apply must not fail. Got: %v", err)
	}
	sawDashK := false
	for _, c := range *calls {
		if c.name == "ethtool" && len(c.args) > 0 && c.args[0] == "-K" {
			sawDashK = true
		}
	}
	if !sawDashK {
		t.Error("premise: the offload read `on` and no `ethtool -K` was attempted, so this " +
			"cell is not exercising the re-disable at all")
	}
}
