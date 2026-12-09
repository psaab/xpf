// #19352: `show|clear security flow session interface <ifd>.0` missed every
// forward session that arrived on untagged unit 0 because SessionIfaceTableFor
// renders untagged unit 0 as the bare IFD name ("reth1" / "ge-0/0/0") while the
// interface filter matcher was strictly one-way (exact or candidate prefixed by
// filter+".").
//
// FAIL-ON-REVERT: restoring one-way `ifName == f.iface || strings.HasPrefix(ifName, f.iface+".")`
// makes the corroborated untagged unit-0 ".0" subtests across matchesV4/matchesV6,
// show/summary/top-talkers, and clear go RED while preserving the #16065 shared-TUN
// refusal guard (wg0.0/wg0.1 must still not select the ambiguous parent).
package cli

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

const (
	unit0TrustZone19352   uint16 = 1
	unit0UntrustZone19352 uint16 = 2
)

type unit0CLIDP19352 struct {
	*dataplane.Manager
	apply     *dataplane.ApplyResult
	v4        map[dataplane.SessionKey]dataplane.SessionValue
	v6        map[dataplane.SessionKeyV6]dataplane.SessionValueV6
	deleted   []dataplane.SessionKey
	deletedV6 []dataplane.SessionKeyV6
}

func (d *unit0CLIDP19352) IsLoaded() bool { return true }
func (d *unit0CLIDP19352) LastApplyResult() *dataplane.ApplyResult {
	return d.apply
}
func (d *unit0CLIDP19352) IterateSessions(fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	for k, v := range d.v4 {
		if !fn(k, v) {
			break
		}
	}
	return nil
}
func (d *unit0CLIDP19352) IterateSessionsFrom(cursor *dataplane.SessionKey, fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	if cursor != nil {
		// All keys fit in one batch for this fixture; cursor resume means done.
		return nil
	}
	return d.IterateSessions(fn)
}
func (d *unit0CLIDP19352) IterateSessionsV6(fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	for k, v := range d.v6 {
		if !fn(k, v) {
			break
		}
	}
	return nil
}
func (d *unit0CLIDP19352) IterateSessionsV6From(cursor *dataplane.SessionKeyV6, fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	if cursor != nil {
		return nil
	}
	return d.IterateSessionsV6(fn)
}
func (d *unit0CLIDP19352) DeleteSession(key dataplane.SessionKey) error {
	if _, ok := d.v4[key]; ok {
		d.deleted = append(d.deleted, key)
		delete(d.v4, key)
	}
	return nil
}
func (d *unit0CLIDP19352) DeleteSessionV6(key dataplane.SessionKeyV6) error {
	if _, ok := d.v6[key]; ok {
		d.deletedV6 = append(d.deletedV6, key)
		delete(d.v6, key)
	}
	return nil
}

func unit0FixtureCLI19352(t *testing.T, dp *unit0CLIDP19352) *CLI {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if _, err := store.LoadSet(`set system host-name fw-unit0-19352
set chassis cluster cluster-id 1 node 0
set chassis cluster reth-count 2
set chassis cluster no-private-rg-election
set chassis cluster redundancy-group 1 node 0 priority 200
set chassis cluster redundancy-group 1 node 1 priority 100
set chassis cluster authentication-key test-cluster-psk-19352-abcdef0123456789
set interfaces ge-0/0/0 gigether-options redundant-parent reth1
set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/24
set interfaces reth1 redundant-ether-options redundancy-group 1
set interfaces reth1 vlan-tagging
set interfaces reth1 unit 0 family inet address 10.0.1.1/24
set interfaces reth1 unit 50 vlan-id 50
set interfaces reth1 unit 50 family inet address 10.0.50.1/24
set interfaces reth1 unit 100 vlan-id 100
set interfaces reth1 unit 100 family inet address 10.0.100.1/24
set security zones security-zone trust interfaces reth1.0
set security zones security-zone trust interfaces reth1.50
set security zones security-zone trust interfaces reth1.100
set security zones security-zone untrust interfaces ge-0/0/1.0
set security policies default-policy deny-all`); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	// Add a sibling IFD with a prefix-overlapping name (reth10) and a declared
	// dotted IFD (eth0.10) with untagged unit 0.
	cfg := store.ActiveConfig()
	cfg.Interfaces.Interfaces["reth10"] = &config.InterfaceConfig{
		Name:  "reth10",
		Units: map[int]*config.InterfaceUnit{0: {Number: 0}},
	}
	cfg.Interfaces.Interfaces["eth0.10"] = &config.InterfaceConfig{
		Name:  "eth0.10",
		Units: map[int]*config.InterfaceUnit{0: {Number: 0}},
	}
	cfg.Security.Zones["trust"].Interfaces = append(cfg.Security.Zones["trust"].Interfaces, "reth10.0", "eth0.10.0")

	dp.Manager = dataplane.New()
	dp.apply = &dataplane.ApplyResult{
		ZoneIDs: map[string]uint32{
			"trust":   uint32(unit0TrustZone19352),
			"untrust": uint32(unit0UntrustZone19352),
		},
	}
	return &CLI{store: store, dp: dp}
}

func withUnit0Lookup19352(t *testing.T) {
	t.Helper()
	prev := cliIfindexByName
	cliIfindexByName = func(name string) (int, error) {
		switch name {
		case "ge-0-0-0":
			return 11, nil // reth1 parent / untagged unit 0
		case "ge-0-0-0.50":
			return 15, nil
		case "ge-0-0-0.100":
			return 16, nil
		case "ge-0-0-1":
			return 12, nil // untrust ge-0/0/1 unit 0
		case "reth10":
			return 21, nil
		case "eth0.10":
			return 22, nil
		}
		return 0, net.UnknownNetworkError(name)
	}
	t.Cleanup(func() { cliIfindexByName = prev })
}

func captureStdout19352(t *testing.T, fn func() error) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	runErr := fn()
	_ = w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	if runErr != nil {
		t.Fatalf("command failed: %v (output=%q)", runErr, buf.String())
	}
	return buf.String()
}

func TestUntaggedUnitZeroInterfaceFilterCLIMatchesV4V6_19352(t *testing.T) {
	withUnit0Lookup19352(t)
	c := unit0FixtureCLI19352(t, &unit0CLIDP19352{})

	key4 := dataplane.SessionKey{Protocol: 6, SrcPort: ntohs(41000), DstPort: ntohs(443)}
	key6 := dataplane.SessionKeyV6{Protocol: 6, SrcPort: ntohs(41000), DstPort: ntohs(443)}

	// Userspace locally installed forward row shape: ingress stamped, fib_ifindex=0, fib_vlan_id=0.
	untaggedRow4 := dataplane.SessionValue{
		IngressZone:    unit0TrustZone19352,
		EgressZone:     unit0UntrustZone19352,
		IngressIfindex: 11,
		IngressVlanID:  0,
		FibIfindex:     0,
		FibVlanID:      0,
	}
	untaggedRow6 := dataplane.SessionValueV6{
		IngressZone:    unit0TrustZone19352,
		EgressZone:     unit0UntrustZone19352,
		IngressIfindex: 11,
		IngressVlanID:  0,
		FibIfindex:     0,
		FibVlanID:      0,
	}

	// Sibling tagged VLAN 50 and 100 rows on the same trunk parent ifindex 11.
	vlan50Row4 := untaggedRow4
	vlan50Row4.IngressVlanID = 50
	vlan50Row6 := untaggedRow6
	vlan50Row6.IngressVlanID = 50

	vlan100Row4 := untaggedRow4
	vlan100Row4.IngressVlanID = 100
	vlan100Row6 := untaggedRow6
	vlan100Row6.IngressVlanID = 100

	// Prefix-overlapping sibling IFD reth10 untagged unit 0.
	reth10Row4 := untaggedRow4
	reth10Row4.IngressIfindex = 21
	reth10Row6 := untaggedRow6
	reth10Row6.IngressIfindex = 21

	// Declared dotted IFD eth0.10 untagged unit 0.
	dottedRow4 := untaggedRow4
	dottedRow4.IngressIfindex = 22
	dottedRow6 := untaggedRow6
	dottedRow6.IngressIfindex = 22

	// Egress-stamped untagged unit 0 row (ingress on reth1.50, FIB egress on ge-0/0/1 unit 0).
	egressUnit0Row4 := vlan50Row4
	egressUnit0Row4.FibIfindex = 12
	egressUnit0Row4.FibVlanID = 0
	egressUnit0Row6 := vlan50Row6
	egressUnit0Row6.FibIfindex = 12
	egressUnit0Row6.FibVlanID = 0

	// Non-vacuous premise: untagged unit 0 is rendered bare ("reth1") in ifaceNamesByKey.
	probe := c.parseSessionFilter([]string{"interface", "reth1.0"})
	probe.populateIfaceMaps(c)
	if got := probe.ifaceNamesByKey[sessionIfaceKey{Ifindex: 11, VlanID: 0}]; got != "reth1" {
		t.Fatalf("premise: {11,0} = %q, want bare reth1 (table=%v)", got, probe.ifaceNamesByKey)
	}

	cases := []struct {
		name   string
		filter string
		row4   dataplane.SessionValue
		row6   dataplane.SessionValueV6
		want   bool
	}{
		{"untagged unit0 matches explicit .0", "reth1.0", untaggedRow4, untaggedRow6, true},
		{"untagged unit0 matches bare IFD", "reth1", untaggedRow4, untaggedRow6, true},
		{"untagged unit0 does not match sibling .50", "reth1.50", untaggedRow4, untaggedRow6, false},
		{"untagged unit0 does not match sibling .100", "reth1.100", untaggedRow4, untaggedRow6, false},
		{"untagged unit0 does not match .0.0", "reth1.0.0", untaggedRow4, untaggedRow6, false},
		{"untagged unit0 does not match sibling IFD reth10.0", "reth10.0", untaggedRow4, untaggedRow6, false},
		{"tagged .50 does not match .0", "reth1.0", vlan50Row4, vlan50Row6, false},
		{"tagged .50 matches bare IFD", "reth1", vlan50Row4, vlan50Row6, true},
		{"tagged .50 matches exact .50", "reth1.50", vlan50Row4, vlan50Row6, true},
		{"tagged .50 does not match .50.0", "reth1.50.0", vlan50Row4, vlan50Row6, false},
		{"tagged .100 does not match .0", "reth1.0", vlan100Row4, vlan100Row6, false},
		{"tagged .100 does not match .10", "reth1.10", vlan100Row4, vlan100Row6, false},
		{"sibling IFD reth10 does not match reth1.0", "reth1.0", reth10Row4, reth10Row6, false},
		{"sibling IFD reth10 does not match reth1", "reth1", reth10Row4, reth10Row6, false},
		{"sibling IFD reth10 matches reth10.0", "reth10.0", reth10Row4, reth10Row6, true},
		{"declared dotted IFD eth0.10 matches eth0.10.0", "eth0.10.0", dottedRow4, dottedRow6, true},
		{"declared dotted IFD eth0.10 matches eth0.10", "eth0.10", dottedRow4, dottedRow6, true},
		{"declared dotted IFD eth0.10 does not match eth0.10.20", "eth0.10.20", dottedRow4, dottedRow6, false},
		{"precise egress untagged unit0 matches ge-0/0/1.0", "ge-0/0/1.0", egressUnit0Row4, egressUnit0Row6, true},
		{"precise egress untagged unit0 matches ge-0/0/1", "ge-0/0/1", egressUnit0Row4, egressUnit0Row6, true},
		{"precise egress untagged unit0 does not match ge-0/0/1.50", "ge-0/0/1.50", egressUnit0Row4, egressUnit0Row6, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := c.parseSessionFilter([]string{"interface", tc.filter})
			if err := f.validate(); err != nil {
				t.Fatalf("validate(%q): %v", tc.filter, err)
			}
			f.populateIfaceMaps(c)
			if got := f.matchesV4(key4, tc.row4); got != tc.want {
				t.Errorf("v4 filter=%q: got %v, want %v", tc.filter, got, tc.want)
			}
			if got := f.matchesV6(key6, tc.row6); got != tc.want {
				t.Errorf("v6 filter=%q: got %v, want %v", tc.filter, got, tc.want)
			}
		})
	}
}

func TestUntaggedUnitZeroCLIShowSummaryTopTalkersAndClear_19352(t *testing.T) {
	withUnit0Lookup19352(t)

	kUnit0 := dataplane.SessionKey{Protocol: 6, SrcPort: ntohs(42000), DstPort: ntohs(443)}
	copy(kUnit0.SrcIP[:], net.IPv4(10, 0, 1, 10).To4())
	copy(kUnit0.DstIP[:], net.IPv4(10, 0, 2, 10).To4())

	kVlan50 := dataplane.SessionKey{Protocol: 6, SrcPort: ntohs(42050), DstPort: ntohs(443)}
	copy(kVlan50.SrcIP[:], net.IPv4(10, 0, 50, 10).To4())
	copy(kVlan50.DstIP[:], net.IPv4(10, 0, 2, 20).To4())

	kUnit0V6 := dataplane.SessionKeyV6{Protocol: 6, SrcPort: ntohs(42000), DstPort: ntohs(443)}
	copy(kUnit0V6.SrcIP[:], net.ParseIP("2001:db8:1::10").To16())
	copy(kUnit0V6.DstIP[:], net.ParseIP("2001:db8:2::10").To16())

	kVlan50V6 := dataplane.SessionKeyV6{Protocol: 6, SrcPort: ntohs(42050), DstPort: ntohs(443)}
	copy(kVlan50V6.SrcIP[:], net.ParseIP("2001:db8:50::10").To16())
	copy(kVlan50V6.DstIP[:], net.ParseIP("2001:db8:2::20").To16())

	dp := &unit0CLIDP19352{
		v4: map[dataplane.SessionKey]dataplane.SessionValue{
			kUnit0: {
				IngressZone: unit0TrustZone19352, EgressZone: unit0UntrustZone19352,
				IngressIfindex: 11, IngressVlanID: 0, FibIfindex: 0, FibVlanID: 0,
				FwdBytes: 5000, FwdPackets: 10, State: dataplane.SessStateEstablished,
			},
			kVlan50: {
				IngressZone: unit0TrustZone19352, EgressZone: unit0UntrustZone19352,
				IngressIfindex: 11, IngressVlanID: 50, FibIfindex: 0, FibVlanID: 0,
				FwdBytes: 9000, FwdPackets: 20, State: dataplane.SessStateEstablished,
			},
		},
		v6: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{
			kUnit0V6: {
				IngressZone: unit0TrustZone19352, EgressZone: unit0UntrustZone19352,
				IngressIfindex: 11, IngressVlanID: 0, FibIfindex: 0, FibVlanID: 0,
				FwdBytes: 4000, FwdPackets: 8, State: dataplane.SessStateEstablished,
			},
			kVlan50V6: {
				IngressZone: unit0TrustZone19352, EgressZone: unit0UntrustZone19352,
				IngressIfindex: 11, IngressVlanID: 50, FibIfindex: 0, FibVlanID: 0,
				FwdBytes: 8000, FwdPackets: 18, State: dataplane.SessStateEstablished,
			},
		},
	}
	c := unit0FixtureCLI19352(t, dp)

	// 1. Show detail with interface reth1.0: must include untagged unit 0 (v4+v6) and exclude vlan 50.
	showOut := captureStdout19352(t, func() error {
		return c.showFlowSession([]string{"interface", "reth1.0"})
	})
	if !strings.Contains(showOut, "10.0.1.10/42000") || !strings.Contains(showOut, "2001:db8:1::10/42000") {
		t.Fatalf("show interface reth1.0 missed untagged unit-0 session(s):\n%s", showOut)
	}
	if strings.Contains(showOut, "10.0.50.10/42050") || strings.Contains(showOut, "2001:db8:50::10/42050") {
		t.Fatalf("show interface reth1.0 leaked tagged vlan-50 session(s):\n%s", showOut)
	}
	if !strings.Contains(showOut, "Total sessions: 2") {
		t.Fatalf("show interface reth1.0 total != 2:\n%s", showOut)
	}

	// 2. Summary with interface reth1.0: must count 2 (v4+v6 untagged unit 0 only).
	sumOut := captureStdout19352(t, func() error {
		return c.showFlowSession([]string{"interface", "reth1.0", "summary"})
	})
	if !strings.Contains(sumOut, "Unicast-sessions: 2") {
		t.Fatalf("show interface reth1.0 summary expected 2 sessions:\n%s", sumOut)
	}

	// 3. Top-talkers with interface reth1.0: must include only untagged unit 0 rows.
	topOut := captureStdout19352(t, func() error {
		return c.showFlowSession([]string{"interface", "reth1.0", "sort-by", "bytes"})
	})
	if !strings.Contains(topOut, "of 2 total") || !strings.Contains(topOut, "10.0.1.10:42000") || !strings.Contains(topOut, "[2001:db8:1::10]:42000") {
		t.Fatalf("show interface reth1.0 sort-by bytes missed untagged unit-0 session:\n%s", topOut)
	}
	if strings.Contains(topOut, "10.0.50.10:42050") || strings.Contains(topOut, "[2001:db8:50::10]:42050") {
		t.Fatalf("show interface reth1.0 sort-by bytes leaked tagged vlan-50 session:\n%s", topOut)
	}

	// 4. Peer show/summary/clear request builders preserve "reth1.0" verbatim.
	fShow := c.parseSessionFilter([]string{"interface", "reth1.0"})
	if got := buildPeerShowRequest(fShow).GetInterfaceFilter(); got != "reth1.0" {
		t.Errorf("buildPeerShowRequest InterfaceFilter = %q, want reth1.0", got)
	}
	if got := buildPeerSummaryRequest(fShow).GetInterfaceFilter(); got != "reth1.0" {
		t.Errorf("buildPeerSummaryRequest InterfaceFilter = %q, want reth1.0", got)
	}
	fClear := c.parseClearSessionFilter([]string{"interface", "reth1.0"})
	if got := buildPeerClearRequest(&fClear).GetInterface(); got != "reth1.0" {
		t.Errorf("buildPeerClearRequest Interface = %q, want reth1.0", got)
	}

	// 5. Clear with interface reth1.0: must delete ONLY untagged unit 0 rows (v4+v6), sparing vlan 50.
	_ = captureStdout19352(t, func() error {
		return c.handleClearSecurity([]string{"flow", "session", "interface", "reth1.0"})
	})
	if len(dp.deleted) != 1 || dp.deleted[0] != kUnit0 {
		t.Fatalf("v4 cleared = %v, want exactly untagged unit-0 key %v", dp.deleted, kUnit0)
	}
	if len(dp.deletedV6) != 1 || dp.deletedV6[0] != kUnit0V6 {
		t.Fatalf("v6 cleared = %v, want exactly untagged unit-0 key %v", dp.deletedV6, kUnit0V6)
	}
	if _, ok := dp.v4[kVlan50]; !ok {
		t.Fatal("clear interface reth1.0 deleted sibling tagged vlan-50 v4 session")
	}
	if _, ok := dp.v6[kVlan50V6]; !ok {
		t.Fatal("clear interface reth1.0 deleted sibling tagged vlan-50 v6 session")
	}
}
