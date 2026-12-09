package frr

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// ClusterNull0AdminDistance is the FRR administrative distance rendered by
// renderClusterModeDefaults for the internal cluster-mode Null0 defaults
// (`ip route 0.0.0.0/0 Null0 tag 2500 250` / `ipv6 route ::/0 Null0 tag 2500 250`).
// Exported so pkg/dataplane/userspace can enforce the matching config-side
// operator-default precedence boundary without duplicating the constant (#19081).
const ClusterNull0AdminDistance = 250

const clusterNull0MainTableID19081 = 254

// clusterNull0QueryTimeout19081 bounds a single zebra RIB provenance lookup.
// Var so unit tests can tighten it without waiting seconds.
var clusterNull0QueryTimeout19081 = 2 * time.Second

type frrClusterNull0RouteJSON19081 struct {
	Prefix       string                            `json:"prefix"`
	Protocol     string                            `json:"protocol"`
	Selected     bool                              `json:"selected"`
	DestSelected bool                              `json:"destSelected"`
	Installed    bool                              `json:"installed"`
	Distance     int                               `json:"distance"`
	Tag          uint32                            `json:"tag"`
	Table        int                               `json:"table"`
	VRFName      string                            `json:"vrfName"`
	VRF          string                            `json:"vrf"`
	NextHops     []frrClusterNull0NextHopJSON19081 `json:"nexthops"`
}

type frrClusterNull0NextHopJSON19081 struct {
	IP              string `json:"ip"`
	Blackhole       bool   `json:"blackhole"`
	Unreachable     bool   `json:"unreachable"`
	Reject          bool   `json:"reject"`
	AdminProhibited bool   `json:"adminProhibited"`
	Type            string `json:"type"`
}

func clusterNull0QueryForFamily19081(family int) (cmd, prefix string, ok bool) {
	switch family {
	case unix.AF_INET:
		return "show ip route 0.0.0.0/0 json", "0.0.0.0/0", true
	case unix.AF_INET6:
		return "show ipv6 route ::/0 json", "::/0", true
	default:
		return "", "", false
	}
}

// ClusterNull0DefaultInstalledForLifetime19081 runs
// ClusterNull0DefaultInstalled19081 under the manager's lifetime context so
// Stop() cancels any in-flight provenance query without passing a nil context
// across package boundaries (#19081).
func (m *Manager) ClusterNull0DefaultInstalledForLifetime19081(family int) (bool, error) {
	if m == nil {
		return false, nil
	}
	return m.ClusterNull0DefaultInstalled19081(m.lifetimeCtx(), family)
}

// ClusterNull0DefaultInstalled19081 reports whether zebra's default-VRF RIB
// currently has the internal cluster-mode Null0 default (protocol static,
// tag 2500 / clusterNull0Tag15158, distance 250, blackhole nexthop) installed
// (or selected) for family (unix.AF_INET or unix.AF_INET6).
//
// Why (#19081): FRR installs every staticd route with RTPROT_ZSTATIC (196) and
// kernel metric 20 (NL_DEFAULT_ROUTE_METRIC), and Linux netlink routes do not
// carry FRR's route tag 2500. Querying zebra's RIB for the exact default prefix
// distinguishes the internal cluster Null0 from an operator `0.0.0.0/0 discard`
// / `reject`, `generate route 0.0.0.0/0`, a covering-discard-resolved default
// static, or a manual `ip route add blackhole default proto static metric 20`.
//
// Calls m.executor().Vtysh directly (bypassing diagcmd.VtyshLimiter, matching
// readStaticNHTBinding19083) with a bounded timeout and without holding
// reloadMu, so diagnostic CLI storms or an in-flight reload cannot wedge FIB
// provenance checks.
func (m *Manager) ClusterNull0DefaultInstalled19081(ctx context.Context, family int) (bool, error) {
	if m == nil {
		return false, nil
	}
	cmd, prefix, ok := clusterNull0QueryForFamily19081(family)
	if !ok {
		return false, nil
	}
	if ctx == nil {
		ctx = m.lifetimeCtx()
	}
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("%q: %w", cmd, err)
	}
	qctx, cancel := context.WithTimeout(ctx, clusterNull0QueryTimeout19081)
	defer cancel()
	out, err := m.executor().Vtysh(qctx, cmd)
	if err != nil {
		return false, fmt.Errorf("%q: %w", cmd, err)
	}
	return parseClusterNull0DefaultJSON19081(out, prefix)
}

// parseClusterNull0DefaultJSON19081 inspects zebra's JSON output for
// `show ip route 0.0.0.0/0 json` or `show ipv6 route ::/0 json` and reports
// whether the active default-VRF route is exclusively the internal tag-2500
// cluster Null0 default.
func parseClusterNull0DefaultJSON19081(data, wantPrefix string) (bool, error) {
	trimmed := strings.TrimSpace(data)
	if trimmed == "" {
		return false, nil
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &top); err != nil {
		return false, err
	}
	if len(top) == 0 {
		return false, nil
	}

	var entries []frrClusterNull0RouteJSON19081
	if raw, ok := top[wantPrefix]; ok {
		if err := json.Unmarshal(raw, &entries); err != nil {
			return false, err
		}
	} else if raw, ok := top["default"]; ok {
		var byPrefix map[string][]frrClusterNull0RouteJSON19081
		if err := json.Unmarshal(raw, &byPrefix); err != nil {
			return false, err
		}
		entries = byPrefix[wantPrefix]
	} else {
		return false, nil
	}

	var installed []frrClusterNull0RouteJSON19081
	var selected []frrClusterNull0RouteJSON19081
	for _, e := range entries {
		if !isDefaultVRFMainEntry19081(e, wantPrefix) {
			continue
		}
		if e.Installed {
			installed = append(installed, e)
		}
		if e.Selected || e.DestSelected {
			selected = append(selected, e)
		}
	}

	active := installed
	if len(active) == 0 {
		active = selected
	}
	if len(active) == 0 {
		return false, nil
	}
	for _, e := range active {
		if !isClusterNull0Entry19081(e) {
			return false, nil
		}
	}
	return true, nil
}

func isDefaultVRFMainEntry19081(e frrClusterNull0RouteJSON19081, wantPrefix string) bool {
	if e.Prefix != "" && e.Prefix != wantPrefix {
		return false
	}
	if e.Table != 0 && e.Table != clusterNull0MainTableID19081 {
		return false
	}
	if e.VRFName != "" && e.VRFName != "default" {
		return false
	}
	if e.VRF != "" && e.VRF != "default" {
		return false
	}
	return true
}

func isClusterNull0Entry19081(e frrClusterNull0RouteJSON19081) bool {
	if e.Protocol != "static" {
		return false
	}
	if e.Tag != clusterNull0Tag15158 {
		return false
	}
	if e.Distance != ClusterNull0AdminDistance {
		return false
	}
	if len(e.NextHops) == 0 {
		return false
	}
	for _, nh := range e.NextHops {
		if !isBlackholeNextHop19081(nh) {
			return false
		}
	}
	return true
}

// isBlackholeNextHop19081 matches FRR's BLACKHOLE_NULL nexthop encoding
// (both FRR 10.5.1/10.6.0 `"unreachable": true, "blackhole": true` and
// `"type": "blackhole"`), rejecting unicast, interface-only, reject, and
// admin-prohibited nexthops.
func isBlackholeNextHop19081(nh frrClusterNull0NextHopJSON19081) bool {
	if nh.IP != "" || nh.Reject || nh.AdminProhibited {
		return false
	}
	return nh.Blackhole || nh.Type == "blackhole"
}
