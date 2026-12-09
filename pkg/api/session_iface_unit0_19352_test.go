// #19352: REST `/api/v1/security/sessions?interface=<ifd>.0` must match
// corroborated untagged unit-0 sessions (v4 + v6, ingress + egress) while
// excluding sibling tagged units, prefix-overlapping IFDs, and preserving
// #16065 shared-TUN refused-key narrowing ("wg0.0" / "wg0.1" must not match
// the ambiguous parent; bare "wg0" must match).
//
// FAIL-ON-REVERT: restoring one-way `sessionIfaceMatches` in pkg/api/sessions.go
// makes the untagged unit-0 ".0" subtests below go RED.
package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

const (
	unit0RESTTrust19352   uint16 = 1
	unit0RESTUntrust19352 uint16 = 2
)

type unit0RESTDP19352 struct {
	*dataplane.Manager
	result *dataplane.ApplyResult
	v4     map[dataplane.SessionKey]dataplane.SessionValue
	v6     map[dataplane.SessionKeyV6]dataplane.SessionValueV6
}

func (d *unit0RESTDP19352) IsLoaded() bool                          { return true }
func (d *unit0RESTDP19352) LastApplyResult() *dataplane.ApplyResult { return d.result }
func (d *unit0RESTDP19352) IterateSessions(fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	for k, v := range d.v4 {
		if !fn(k, v) {
			break
		}
	}
	return nil
}
func (d *unit0RESTDP19352) IterateSessionsV6(fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	for k, v := range d.v6 {
		if !fn(k, v) {
			break
		}
	}
	return nil
}

func unit0RESTServer19352(t *testing.T, dp *unit0RESTDP19352) *Server {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if _, err := store.LoadSet(`set system host-name fw-rest-19352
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
	dp.result = &dataplane.ApplyResult{
		ZoneIDs: map[string]uint32{
			"trust":   uint32(unit0RESTTrust19352),
			"untrust": uint32(unit0RESTUntrust19352),
		},
	}
	return &Server{
		store: store,
		dp:    dp,
		ifindexByName: func(name string) (int, error) {
			switch name {
			case "ge-0-0-0":
				return 11, nil
			case "ge-0-0-0.50":
				return 15, nil
			case "ge-0-0-0.100":
				return 16, nil
			case "ge-0-0-1":
				return 12, nil
			case "reth10":
				return 21, nil
			case "eth0.10":
				return 22, nil
			}
			return 0, net.UnknownNetworkError(name)
		},
	}
}

func TestRESTUntaggedUnitZeroInterfaceFilter_19352(t *testing.T) {
	kUnit0 := dataplane.SessionKey{Protocol: 6, SrcPort: ntohs(46000), DstPort: ntohs(443)}
	copy(kUnit0.SrcIP[:], net.IPv4(10, 0, 1, 10).To4())
	copy(kUnit0.DstIP[:], net.IPv4(10, 0, 2, 10).To4())

	kVlan50 := dataplane.SessionKey{Protocol: 6, SrcPort: ntohs(46050), DstPort: ntohs(443)}
	copy(kVlan50.SrcIP[:], net.IPv4(10, 0, 50, 10).To4())
	copy(kVlan50.DstIP[:], net.IPv4(10, 0, 2, 20).To4())

	kReth10 := dataplane.SessionKey{Protocol: 6, SrcPort: ntohs(46010), DstPort: ntohs(443)}
	copy(kReth10.SrcIP[:], net.IPv4(10, 0, 10, 10).To4())
	copy(kReth10.DstIP[:], net.IPv4(10, 0, 2, 30).To4())

	kDotted := dataplane.SessionKey{Protocol: 6, SrcPort: ntohs(46022), DstPort: ntohs(443)}
	copy(kDotted.SrcIP[:], net.IPv4(10, 0, 22, 10).To4())
	copy(kDotted.DstIP[:], net.IPv4(10, 0, 2, 40).To4())

	kUnit0V6 := dataplane.SessionKeyV6{Protocol: 6, SrcPort: ntohs(46000), DstPort: ntohs(443)}
	copy(kUnit0V6.SrcIP[:], net.ParseIP("2001:db8:1::10").To16())
	copy(kUnit0V6.DstIP[:], net.ParseIP("2001:db8:2::10").To16())

	kVlan100V6 := dataplane.SessionKeyV6{Protocol: 6, SrcPort: ntohs(46100), DstPort: ntohs(443)}
	copy(kVlan100V6.SrcIP[:], net.ParseIP("2001:db8:100::10").To16())
	copy(kVlan100V6.DstIP[:], net.ParseIP("2001:db8:2::20").To16())

	dp := &unit0RESTDP19352{
		v4: map[dataplane.SessionKey]dataplane.SessionValue{
			kUnit0:  {IngressZone: unit0RESTTrust19352, EgressZone: unit0RESTUntrust19352, IngressIfindex: 11, IngressVlanID: 0, FibIfindex: 0},
			kVlan50: {IngressZone: unit0RESTTrust19352, EgressZone: unit0RESTUntrust19352, IngressIfindex: 11, IngressVlanID: 50, FibIfindex: 0},
			kReth10: {IngressZone: unit0RESTTrust19352, EgressZone: unit0RESTUntrust19352, IngressIfindex: 21, IngressVlanID: 0, FibIfindex: 0},
			kDotted: {IngressZone: unit0RESTTrust19352, EgressZone: unit0RESTUntrust19352, IngressIfindex: 22, IngressVlanID: 0, FibIfindex: 0},
		},
		v6: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{
			kUnit0V6:   {IngressZone: unit0RESTTrust19352, EgressZone: unit0RESTUntrust19352, IngressIfindex: 11, IngressVlanID: 0, FibIfindex: 0},
			kVlan100V6: {IngressZone: unit0RESTTrust19352, EgressZone: unit0RESTUntrust19352, IngressIfindex: 11, IngressVlanID: 100, FibIfindex: 0},
		},
	}
	s := unit0RESTServer19352(t, dp)

	// Non-vacuous premise: untagged unit 0 renders bare "reth1" in sessionView,
	// and declared dotted IFD "eth0.10" unit 0 is wired into untaggedUnitZeroKeys.
	v := s.buildSessionView()
	if got := v.egressIfaces[sessionEgressKey{Ifindex: 11, VlanID: 0}]; got != "reth1" {
		t.Fatalf("premise: {11,0} = %q, want bare reth1 (table=%v)", got, v.egressIfaces)
	}
	if _, ok := v.untaggedUnitZeroKeys[sessionEgressKey{Ifindex: 22, VlanID: 0}]; !ok {
		t.Fatalf("premise: {22,0} (eth0.10 unit 0) must be wired into REST sessionView.untaggedUnitZeroKeys")
	}

	// Declared dotted IFD eth0.10 untagged unit 0: pins v.untaggedUnitZeroKeys wiring
	// fail-on-revert (without UntaggedUnitZero, "eth0.10" contains a dot and misses "eth0.10.0").
	reqDot := httptest.NewRequest(http.MethodGet, "/api/v1/security/sessions?interface=eth0.10.0", nil)
	rrDot := httptest.NewRecorder()
	s.sessionsHandler(rrDot, reqDot)
	if rrDot.Code != http.StatusOK {
		t.Fatalf("GET ?interface=eth0.10.0 status = %d, body = %s", rrDot.Code, rrDot.Body.String())
	}
	var envDot struct {
		Data struct {
			Total    int            `json:"total"`
			Sessions []SessionEntry `json:"sessions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rrDot.Body.Bytes(), &envDot); err != nil {
		t.Fatalf("decode dotted response: %v", err)
	}
	if envDot.Data.Total != 1 || len(envDot.Data.Sessions) != 1 || envDot.Data.Sessions[0].SrcPort != 46022 {
		t.Fatalf("GET ?interface=eth0.10.0 total=%d sessions=%+v, want only eth0.10 unit-0 row (port 46022)",
			envDot.Data.Total, envDot.Data.Sessions)
	}

	// HTTP GET /api/v1/security/sessions?interface=reth1.0 -> exactly 2 untagged unit-0 rows (v4 + v6).
	req := httptest.NewRequest(http.MethodGet, "/api/v1/security/sessions?interface=reth1.0", nil)
	rr := httptest.NewRecorder()
	s.sessionsHandler(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET ?interface=reth1.0 status = %d, body = %s", rr.Code, rr.Body.String())
	}
	var env struct {
		Success bool `json:"success"`
		Data    struct {
			Total    int            `json:"total"`
			Sessions []SessionEntry `json:"sessions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode response: %v (body=%s)", err, rr.Body.String())
	}
	if env.Data.Total != 2 || len(env.Data.Sessions) != 2 {
		t.Fatalf("GET ?interface=reth1.0 total=%d len=%d, want 2 (v4+v6 untagged unit 0 only); sessions=%+v",
			env.Data.Total, len(env.Data.Sessions), env.Data.Sessions)
	}
	for _, se := range env.Data.Sessions {
		if se.SrcPort != 46000 {
			t.Errorf("GET ?interface=reth1.0 leaked non-unit0 session: %+v", se)
		}
	}

	// Bare IFD filter ?interface=reth1 matches all reth1 units (4 total) and excludes reth10.
	reqBare := httptest.NewRequest(http.MethodGet, "/api/v1/security/sessions?interface=reth1", nil)
	rrBare := httptest.NewRecorder()
	s.sessionsHandler(rrBare, reqBare)
	if rrBare.Code != http.StatusOK {
		t.Fatalf("GET ?interface=reth1 status = %d", rrBare.Code)
	}
	var envBare struct {
		Data struct {
			Total int `json:"total"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rrBare.Body.Bytes(), &envBare); err != nil {
		t.Fatalf("decode bare response: %v", err)
	}
	if envBare.Data.Total != 4 {
		t.Fatalf("GET ?interface=reth1 total=%d, want 4", envBare.Data.Total)
	}

	// peerSessionsRequest forwards interface=reth1.0 verbatim.
	if got := peerSessionsRequest(req).GetInterfaceFilter(); got != "reth1.0" {
		t.Errorf("peerSessionsRequest InterfaceFilter = %q, want reth1.0", got)
	}

	// Egress untagged unit-0 match control (FibIfindex=12 -> bare ge-0/0/1).
	qEgr := &sessionQuery{iface: "ge-0/0/1.0", view: v}
	egrVal := dataplane.SessionValue{
		IngressZone: unit0RESTTrust19352, EgressZone: unit0RESTUntrust19352,
		IngressIfindex: 11, IngressVlanID: 50, FibIfindex: 12, FibVlanID: 0,
	}
	if !qEgr.matchV4(kVlan50, egrVal) {
		t.Error("REST egress untagged unit 0 (FibIfindex=12) must match filter ge-0/0/1.0")
	}
}

func TestRESTSharedWireGuardRefusedKeyPreserved_19352(t *testing.T) {
	const wgPriv = "21a8e89546569ec63441fbc82a72e6a59c0528cb39896d0adf84e77c4758e6b3"
	const wgPeer = "00bedd4ed26623ab2f765d16af2dcba4f6dbe17c284a66c6494b48b823f4c654"
	store := newConfigStore(t, filepath.Join(t.TempDir(), "wg-rest.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if _, err := store.LoadSet(`set interfaces wg0 tunnel mode wireguard
set interfaces wg0 tunnel wireguard listen-port 51820
set interfaces wg0 tunnel wireguard private-key ` + wgPriv + `
set interfaces wg0 tunnel wireguard peer ` + wgPeer + ` allowed-ips 10.100.0.0/24
set interfaces wg0 unit 0 family inet address 10.66.0.1/24
set interfaces wg0 unit 1 family inet address 10.66.1.1/24
set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.10/24
set security zones security-zone trust interfaces wg0.0
set security zones security-zone trust interfaces wg0.1
set security zones security-zone untrust interfaces ge-0/0/1.0
set security policies default-policy deny-all`); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	s := &Server{
		store: store,
		dp: &unit0RESTDP19352{
			Manager: dataplane.New(),
			result: &dataplane.ApplyResult{ZoneIDs: map[string]uint32{
				"trust": uint32(unit0RESTTrust19352), "untrust": uint32(unit0RESTUntrust19352),
			}},
		},
		ifindexByName: func(name string) (int, error) {
			switch name {
			case "wg0":
				return 20, nil
			case "ge-0-0-1":
				return 12, nil
			}
			return 0, net.UnknownNetworkError(name)
		},
	}
	v := s.buildSessionView()
	if _, refused := v.ambiguousKeys[sessionEgressKey{Ifindex: 20, VlanID: 0}]; !refused {
		t.Fatalf("premise: {20,0} must be ambiguous in REST view, table=%v amb=%v", v.egressIfaces, v.ambiguousKeys)
	}
	key := dataplane.SessionKey{Protocol: 6}
	val := dataplane.SessionValue{
		IngressZone: unit0RESTTrust19352, EgressZone: unit0RESTUntrust19352,
		IngressIfindex: 20, IngressVlanID: 0, FibIfindex: 12,
	}
	for _, unitFilter := range []string{"wg0.0", "wg0.1"} {
		q := &sessionQuery{iface: unitFilter, view: v}
		if q.matchV4(key, val) {
			t.Errorf("REST filter %q matched refused shared-TUN row (#16065 F2 regression)", unitFilter)
		}
	}
	qParent := &sessionQuery{iface: "wg0", view: v}
	if !qParent.matchV4(key, val) {
		t.Error("REST bare parent filter wg0 must still match refused shared-TUN row")
	}
}
