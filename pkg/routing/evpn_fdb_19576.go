package routing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	// EVPNMaxRemoteVTEPs bounds how many dynamic EVPN remote VTEPs one bridge domain
	// will program (DoS / head-end replication fan-out guard, matching Teraplane).
	EVPNMaxRemoteVTEPs = 512

	// EVPNMaxRemoteMACs bounds how many dynamic EVPN Type-2 remote MAC entries one
	// bridge domain will push in a single control request (prevents exceeding
	// MAX_CONTROL_REQUEST_BYTES on large fabrics; #19576).
	EVPNMaxRemoteMACs = 4096

	defaultEVPNResyncInterval = 5 * time.Second
	defaultFRRVtyshTimeout    = 3 * time.Second
)

// EVPNFDBEntry represents one EVPN control-plane FDB observation:
//   - Type-3 IMET entry: IsIMET == true (MAC is 00:00:00:00:00:00), RemoteVTEP is peer VTEP.
//   - Type-2 MAC/IP entry: IsIMET == false (MAC is unicast), RemoteVTEP is peer VTEP.
type EVPNFDBEntry struct {
	VNI        uint32
	MAC        string
	RemoteVTEP netip.Addr
	IsIMET     bool
	Bestpath   bool
}

// EVPNRemoteMAC represents a Type-2 EVPN learned MAC behind a remote VTEP.
type EVPNRemoteMAC struct {
	MAC        string `json:"mac"`
	RemoteVTEP string `json:"remote_vtep"`
	VNI        uint32 `json:"vni"`
}

// EVPNDomainState is the reconciled control-plane EVPN/VXLAN state for one bridge domain.
type EVPNDomainState struct {
	BridgeDomain       string          `json:"bridge_domain"`
	VNI                uint32          `json:"vni"`
	LocalVTEP          string          `json:"local_vtep"`
	DstPort            int             `json:"dst_port"`
	EVPNEnabled        bool            `json:"evpn_enabled"`
	StaticRemoteVTEPs  []string        `json:"static_remote_vteps,omitempty"`
	LearnedRemoteVTEPs []string        `json:"learned_remote_vteps,omitempty"`
	MergedRemoteVTEPs  []string        `json:"merged_remote_vteps,omitempty"`
	RemoteMACs         []EVPNRemoteMAC `json:"remote_macs,omitempty"`
	RefusedVTEPs       int             `json:"refused_vteps,omitempty"`
}

// EVPNFDBProvider supplies dynamic EVPN Type-2/Type-3 FDB entries (injectable for tests).
type EVPNFDBProvider interface {
	ListEVPNFDB(ctx context.Context, vnis []uint32) ([]EVPNFDBEntry, error)
}

// NetlinkEVPNFDBProvider reads AF_BRIDGE FDB entries installed by FRR zebra/bgpd
// on Linux VXLAN netdevices matching the configured VNIs.
type NetlinkEVPNFDBProvider struct{}

// ListEVPNFDB dumps Linux VXLAN bridge FDB entries without blocking after ctx cancellation.
func (NetlinkEVPNFDBProvider) ListEVPNFDB(ctx context.Context, vnis []uint32) ([]EVPNFDBEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(vnis) == 0 {
		return nil, nil
	}
	wantVNI := make(map[uint32]bool, len(vnis))
	for _, v := range vnis {
		if v > 0 {
			wantVNI[v] = true
		}
	}
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ifindexToVNI := make(map[int]uint32)
	for _, l := range links {
		vx, ok := l.(*netlink.Vxlan)
		if !ok || vx == nil {
			continue
		}
		vni := uint32(vx.VxlanId)
		if wantVNI[vni] {
			ifindexToVNI[vx.Attrs().Index] = vni
		}
	}
	if len(ifindexToVNI) == 0 {
		return nil, nil
	}
	fdb, err := netlink.NeighList(0, unix.AF_BRIDGE)
	if err != nil {
		return nil, err
	}
	var out []EVPNFDBEntry
	for i := range fdb {
		vni, ok := ifindexToVNI[fdb[i].LinkIndex]
		if !ok {
			continue
		}
		// Skip failed or incomplete bridge FDB entries.
		if fdb[i].State&(netlink.NUD_FAILED|netlink.NUD_INCOMPLETE) != 0 {
			continue
		}
		// Loop-prevention (#19809): never import bridge-side local static entries
		// (`master static` / NUD_NOARP without NUD_PERMANENT or NTF_SELF) as remote VTEPs.
		if fdb[i].Flags&unix.NTF_SELF == 0 && fdb[i].State&unix.NUD_NOARP != 0 && fdb[i].State&unix.NUD_PERMANENT == 0 {
			continue
		}
		if len(fdb[i].IP) == 0 || len(fdb[i].HardwareAddr) != 6 {
			continue
		}
		addr, ok := netip.AddrFromSlice(fdb[i].IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
			continue
		}
		mac := fdb[i].HardwareAddr
		if isAllZeroMAC19576(mac) {
			out = append(out, EVPNFDBEntry{
				VNI:        vni,
				MAC:        "00:00:00:00:00:00",
				RemoteVTEP: addr,
				IsIMET:     true,
			})
			continue
		}
		// Reject multicast/broadcast MACs for Type-2 unicast entries.
		if mac[0]&0x01 != 0 {
			continue
		}
		out = append(out, EVPNFDBEntry{
			VNI:        vni,
			MAC:        strings.ToLower(mac.String()),
			RemoteVTEP: addr,
			IsIMET:     false,
		})
	}
	return out, nil
}

// FRREVPNFDBProvider queries FRR bgpd's L2VPN EVPN RIB directly via `vtysh`
// (`show bgp l2vpn evpn route json`), enabling dynamic EVPN Type-2 (MAC/IP)
// and Type-3 (IMET) learning on pure-userspace deployments without Linux VXLAN
// kernel netdevices (#19576).
type FRREVPNFDBProvider struct {
	// RunVtysh executes `vtysh` with the supplied args; injectable for unit tests.
	RunVtysh func(ctx context.Context, args ...string) ([]byte, error)
	// Timeout bounds each vtysh invocation (default 3s).
	Timeout time.Duration
}

// ListEVPNFDB parses FRR `show bgp l2vpn evpn route json` for Type-2 and Type-3 routes.
func (p FRREVPNFDBProvider) ListEVPNFDB(ctx context.Context, vnis []uint32) ([]EVPNFDBEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(vnis) == 0 {
		return nil, nil
	}
	wantVNI := make(map[uint32]bool, len(vnis))
	for _, v := range vnis {
		if v > 0 {
			wantVNI[v] = true
		}
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = defaultFRRVtyshTimeout
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	runner := p.RunVtysh
	if runner == nil {
		runner = defaultRunFRRVtysh19576
	}
	raw, err := runner(callCtx, "-c", "show bgp l2vpn evpn route json")
	if err != nil {
		return nil, err
	}
	return parseFRREVPNRoutesJSON19576(raw, wantVNI)
}

func defaultRunFRRVtysh19576(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, "vtysh", args...).Output()
}

type frrBestpathFlag bool

func (f *frrBestpathFlag) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = false
		return nil
	}
	var b bool
	if err := json.Unmarshal(data, &b); err == nil {
		*f = frrBestpathFlag(b)
		return nil
	}
	var obj struct {
		Overall bool `json:"overall"`
	}
	if err := json.Unmarshal(data, &obj); err == nil {
		*f = frrBestpathFlag(obj.Overall)
		return nil
	}
	return fmt.Errorf("invalid frr bestpath flag: %s", trimmed)
}

type frrExtCommField string

func (f *frrExtCommField) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*f = frrExtCommField(s)
		return nil
	}
	var obj struct {
		String string `json:"string"`
	}
	if err := json.Unmarshal(data, &obj); err == nil {
		*f = frrExtCommField(obj.String)
		return nil
	}
	return fmt.Errorf("invalid frr extendedCommunity: %s", trimmed)
}

type frrUint32Field uint32

func (f *frrUint32Field) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = 0
		return nil
	}
	var n uint32
	if err := json.Unmarshal(data, &n); err == nil {
		*f = frrUint32Field(n)
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			*f = 0
			return nil
		}
		if v, err := strconv.ParseUint(s, 10, 32); err == nil {
			*f = frrUint32Field(v)
			return nil
		}
	}
	return fmt.Errorf("invalid frr uint32 field: %s", trimmed)
}

type frrVNIField []uint32

func (f *frrVNIField) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = nil
		return nil
	}
	var n uint32
	if err := json.Unmarshal(data, &n); err == nil {
		*f = frrVNIField{n}
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			*f = nil
			return nil
		}
		toks := strings.FieldsFunc(s, func(r rune) bool {
			return r == '/' || r == ',' || r == ' ' || r == '\t'
		})
		if len(toks) == 0 {
			*f = nil
			return nil
		}
		out := make([]uint32, 0, len(toks))
		for _, tok := range toks {
			v, err := strconv.ParseUint(tok, 10, 32)
			if err != nil {
				return fmt.Errorf("invalid frr vni field: %s", trimmed)
			}
			out = append(out, uint32(v))
		}
		*f = frrVNIField(out)
		return nil
	}
	return fmt.Errorf("invalid frr vni field: %s", trimmed)
}

type frrEVPNRoutePath19576 struct {
	Valid    bool             `json:"valid"`
	Bestpath frrBestpathFlag  `json:"bestpath"`
	Local    bool             `json:"local"`
	Nexthops []frrEVPNNextHop `json:"nexthops"`
	ExtComm  frrExtCommField  `json:"extendedCommunity"`
	VNI      frrVNIField      `json:"vni"`
	VNIs     []frrUint32Field `json:"vnis"`
	Labels   []frrUint32Field `json:"labels"`
}

type frrEVPNNextHop struct {
	IP string `json:"ip"`
}

// parseFRREVPNRoutesJSON19576 decodes FRR's `show bgp l2vpn evpn route json` output
// (which nests `rd -> prefix -> [][]path` or `rd -> prefix -> []path`) into Type-2
// MAC/IP and Type-3 IMET EVPNFDBEntry records filtered to wantVNI.
func parseFRREVPNRoutesJSON19576(raw []byte, wantVNI map[uint32]bool) ([]EVPNFDBEntry, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, errors.New("parse frr evpn route json: empty output")
	}
	if trimmed == "{}" {
		return nil, nil
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("parse frr evpn route json: %w", err)
	}
	if top == nil {
		return nil, errors.New("parse frr evpn route json: null top-level object")
	}
	var out []EVPNFDBEntry
	type type2MacKey struct {
		vni uint32
		mac string
	}
	type type2Key struct {
		vni  uint32
		mac  string
		isV4 bool
	}
	type2Candidates := make(map[type2Key][]EVPNFDBEntry)
	type2HasBest := make(map[type2Key]bool)
	type2LocalBest := make(map[type2MacKey]bool)
	for key, val := range top {
		if !strings.Contains(key, ":") {
			// Skip metadata keys like "numPrefix", "numPaths", "vni", etc.
			continue
		}
		var rdMap map[string]json.RawMessage
		if err := json.Unmarshal(val, &rdMap); err != nil || rdMap == nil {
			return nil, fmt.Errorf("parse frr evpn route json rd %q: invalid route map", key)
		}
		for prefix, pRaw := range rdMap {
			if !strings.HasPrefix(prefix, "[2]:") && !strings.HasPrefix(prefix, "[3]:") {
				continue
			}
			paths, err := decodeFRREVPNPaths19576(pRaw)
			if err != nil {
				return nil, fmt.Errorf("parse frr evpn route json rd %q prefix %q: %w", key, prefix, err)
			}
			for _, path := range paths {
				isBest := bool(path.Bestpath)
				if path.Local {
					// Record local bestpath for Type-2 MACs so a stale non-best remote
					// backup cannot hijack a locally-owned MAC during mobility (#19660).
					if isBest && strings.HasPrefix(prefix, "[2]:") {
						if mac, ok := extractFRREVPNType2MAC19576(prefix); ok {
							for _, vni := range extractFRREVPNVNIs19576(path) {
								if wantVNI[vni] {
									type2LocalBest[type2MacKey{vni: vni, mac: mac}] = true
								}
							}
						}
					}
					continue
				}
				if !path.Valid && !isBest {
					continue
				}
				vtep := extractFRREVPNNextHop19576(path)
				if !vtep.IsValid() || vtep.IsUnspecified() || vtep.IsMulticast() || vtep.IsLoopback() {
					continue
				}
				routeVNIs := extractFRREVPNVNIs19576(path)
				if strings.HasPrefix(prefix, "[3]:") {
					// Type-3 IMET: `[3]:[<etag>]:[<iplen>]:[<vtep_ip>]`
					if ip := extractFRREVPNType3IP19576(prefix); ip.IsValid() && !ip.IsUnspecified() {
						vtep = ip
					}
					for _, vni := range routeVNIs {
						if wantVNI[vni] {
							out = append(out, EVPNFDBEntry{
								VNI:        vni,
								MAC:        "00:00:00:00:00:00",
								RemoteVTEP: vtep,
								IsIMET:     true,
								Bestpath:   isBest,
							})
						}
					}
					continue
				}
				// Type-2 MAC/IP: `[2]:[<etag>]:[48]:[<mac>](:[<iplen>]:[<ip>])?`
				mac, ok := extractFRREVPNType2MAC19576(prefix)
				if !ok {
					continue
				}
				for _, vni := range routeVNIs {
					if wantVNI[vni] {
						k := type2Key{vni: vni, mac: mac, isV4: vtep.Is4()}
						if isBest {
							type2HasBest[k] = true
						}
						type2Candidates[k] = append(type2Candidates[k], EVPNFDBEntry{
							VNI:        vni,
							MAC:        mac,
							RemoteVTEP: vtep,
							IsIMET:     false,
							Bestpath:   isBest,
						})
					}
				}
			}
		}
	}
	// Preserve FRR bestpath selection per (VNI, MAC, family) before flattening (#19660):
	// when any accepted same-family path or a local path for a Type-2 MAC is marked
	// bestpath, drop valid non-best remote backup paths so they never displace FRR's
	// selected VTEP or hijack a locally-owned MAC.
	for k, cands := range type2Candidates {
		preferBest := type2HasBest[k] || type2LocalBest[type2MacKey{vni: k.vni, mac: k.mac}]
		for _, c := range cands {
			if preferBest && !c.Bestpath {
				continue
			}
			out = append(out, c)
		}
	}
	return out, nil
}

func decodeFRREVPNPaths19576(raw json.RawMessage) ([]frrEVPNRoutePath19576, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, errors.New("empty or null path payload")
	}
	var nested [][]frrEVPNRoutePath19576
	if err := json.Unmarshal(raw, &nested); err == nil {
		var flat []frrEVPNRoutePath19576
		for _, grp := range nested {
			flat = append(flat, grp...)
		}
		return flat, nil
	}
	var flat []frrEVPNRoutePath19576
	if err := json.Unmarshal(raw, &flat); err == nil {
		return flat, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err == nil && obj != nil {
		if pathsRaw, hasPaths := obj["paths"]; hasPaths {
			pt := strings.TrimSpace(string(pathsRaw))
			if pt != "" && pt != "null" {
				var nestedObj [][]frrEVPNRoutePath19576
				if err := json.Unmarshal(pathsRaw, &nestedObj); err == nil {
					var flatObj []frrEVPNRoutePath19576
					for _, grp := range nestedObj {
						flatObj = append(flatObj, grp...)
					}
					return flatObj, nil
				}
				var flatObj []frrEVPNRoutePath19576
				if err := json.Unmarshal(pathsRaw, &flatObj); err == nil {
					return flatObj, nil
				}
			}
		}
	}
	return nil, errors.New("unrecognized frr evpn path payload")
}

func extractFRREVPNNextHop19576(p frrEVPNRoutePath19576) netip.Addr {
	for _, nh := range p.Nexthops {
		if a, err := netip.ParseAddr(strings.TrimSpace(nh.IP)); err == nil {
			a = a.Unmap()
			if a.IsValid() && !a.IsUnspecified() {
				return a
			}
		}
	}
	return netip.Addr{}
}

func extractFRREVPNVNIs19576(p frrEVPNRoutePath19576) []uint32 {
	var vnis []uint32
	add := func(v uint32) {
		if v == 0 || v > 16777215 {
			return
		}
		for _, existing := range vnis {
			if existing == v {
				return
			}
		}
		vnis = append(vnis, v)
	}
	for _, v := range p.VNI {
		add(v)
	}
	for _, v := range p.VNIs {
		add(uint32(v))
	}
	for _, l := range p.Labels {
		add(uint32(l))
	}
	// Parse `RT:<asn>:<vni>` fallback only when explicit VNI/label fields are absent.
	if len(vnis) == 0 && p.ExtComm != "" {
		for _, tok := range strings.Fields(string(p.ExtComm)) {
			if strings.HasPrefix(tok, "RT:") {
				parts := strings.Split(tok, ":")
				if len(parts) == 3 {
					if v, err := strconv.ParseUint(parts[2], 10, 32); err == nil {
						add(uint32(v))
					}
				}
			}
		}
	}
	return vnis
}

func extractFRREVPNType2MAC19576(prefix string) (string, bool) {
	// Format: `[2]:[0]:[48]:[aa:bb:cc:dd:ee:ff]` or `[2]:[0]:[48]:[aa:bb:cc:dd:ee:ff]:[32]:[10.0.0.1]`
	parts := strings.Split(prefix, "]:[")
	if len(parts) < 4 {
		return "", false
	}
	macRaw := strings.TrimSuffix(strings.TrimPrefix(parts[3], "["), "]")
	hw, err := net.ParseMAC(strings.TrimSpace(macRaw))
	if err != nil || len(hw) != 6 || hw[0]&0x01 != 0 || isAllZeroMAC19576(hw) {
		return "", false
	}
	return strings.ToLower(hw.String()), true
}

func extractFRREVPNType3IP19576(prefix string) netip.Addr {
	// Format: `[3]:[0]:[32]:[10.255.0.2]` or `[3]:[0]:[128]:[2001:db8::2]`
	parts := strings.Split(prefix, "]:[")
	if len(parts) < 4 {
		return netip.Addr{}
	}
	ipRaw := strings.TrimSuffix(strings.TrimPrefix(parts[3], "["), "]")
	a, err := netip.ParseAddr(strings.TrimSpace(ipRaw))
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

// CompositeEVPNFDBProvider merges EVPN Type-2/Type-3 observations from multiple
// providers (FRR BGP EVPN RIB + Linux netlink VXLAN FDB) while retaining each
// provider's last successful snapshot across transient single-provider failures
// (#19661). Only an authoritative successful empty result from a provider
// withdraws that provider's prior observations.
type CompositeEVPNFDBProvider struct {
	Providers []EVPNFDBProvider

	mu        sync.Mutex
	lastGood  map[int][]EVPNFDBEntry
	staleErrs map[int]error
}

// ListEVPNFDB queries every configured provider, updates per-provider last-good
// snapshots on success, retains last-good rows (filtered to requested VNIs) and
// records staleness on per-provider failure, and succeeds whenever at least one
// provider succeeds.
func (c *CompositeEVPNFDBProvider) ListEVPNFDB(ctx context.Context, vnis []uint32) ([]EVPNFDBEntry, error) {
	if c == nil {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wantVNI := make(map[uint32]bool, len(vnis))
	for _, v := range vnis {
		if v > 0 {
			wantVNI[v] = true
		}
	}
	type providerResult struct {
		idx     int
		entries []EVPNFDBEntry
		err     error
	}
	results := make([]providerResult, 0, len(c.Providers))
	for idx, p := range c.Providers {
		if p == nil {
			continue
		}
		entries, err := p.ListEVPNFDB(ctx, vnis)
		results = append(results, providerResult{idx: idx, entries: entries, err: err})
	}
	// Never mutate lastGood/staleErrs when cancellation aborted the poll (#19661).
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lastGood == nil {
		c.lastGood = make(map[int][]EVPNFDBEntry, len(results))
	}
	if c.staleErrs == nil {
		c.staleErrs = make(map[int]error)
	}

	var all []EVPNFDBEntry
	var lastErr error
	succeeded := 0
	for _, r := range results {
		if r.err != nil {
			lastErr = r.err
			c.staleErrs[r.idx] = r.err
			if len(wantVNI) > 0 && len(c.lastGood[r.idx]) > 0 {
				kept := make([]EVPNFDBEntry, 0, len(c.lastGood[r.idx]))
				for _, cached := range c.lastGood[r.idx] {
					if wantVNI[cached.VNI] {
						kept = append(kept, cached)
						all = append(all, cached)
					}
				}
				c.lastGood[r.idx] = kept
			} else {
				all = append(all, c.lastGood[r.idx]...)
			}
			continue
		}
		succeeded++
		delete(c.staleErrs, r.idx)
		c.lastGood[r.idx] = append([]EVPNFDBEntry(nil), r.entries...)
		all = append(all, r.entries...)
	}
	if succeeded == 0 && lastErr != nil {
		return nil, lastErr
	}
	return all, nil
}

// Stale reports whether any constituent provider failed on its latest poll and
// is currently serving retained last-good observations (#19661).
func (c *CompositeEVPNFDBProvider) Stale() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.staleErrs) > 0
}

// StaleErrors returns per-provider errors from the latest poll in provider order.
func (c *CompositeEVPNFDBProvider) StaleErrors() []error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.staleErrs) == 0 {
		return nil
	}
	idxs := make([]int, 0, len(c.staleErrs))
	for idx := range c.staleErrs {
		idxs = append(idxs, idx)
	}
	sort.Ints(idxs)
	out := make([]error, 0, len(idxs))
	for _, idx := range idxs {
		out = append(out, c.staleErrs[idx])
	}
	return out
}

// PruneVNIs removes retained last-good entries for VNIs no longer present in
// activeVNIs so VNI edits or removals cannot resurrect stale observations on a
// subsequent provider failure (#19661/#19662).
func (c *CompositeEVPNFDBProvider) PruneVNIs(activeVNIs map[uint32]bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for idx, rows := range c.lastGood {
		if len(rows) == 0 {
			continue
		}
		if len(activeVNIs) == 0 {
			c.lastGood[idx] = nil
			continue
		}
		kept := make([]EVPNFDBEntry, 0, len(rows))
		for _, row := range rows {
			if activeVNIs[row.VNI] {
				kept = append(kept, row)
			}
		}
		c.lastGood[idx] = kept
	}
}

// ResetCache drops retained per-provider snapshots and staleness errors.
func (c *CompositeEVPNFDBProvider) ResetCache() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.lastGood)
	clear(c.staleErrs)
}

type evpnProviderStaleReporter19661 interface {
	Stale() bool
	StaleErrors() []error
}

type evpnProviderCacheResetter19661 interface {
	ResetCache()
}

type evpnProviderVNIPruner19661 interface {
	PruneVNIs(activeVNIs map[uint32]bool)
}

func isAllZeroMAC19576(mac net.HardwareAddr) bool {
	if len(mac) != 6 {
		return false
	}
	for _, b := range mac {
		if b != 0 {
			return false
		}
	}
	return true
}

type evpnDomainDesired struct {
	bdName            string
	vni               uint32
	localVTEP         netip.Addr
	dstPort           int
	evpnEnabled       bool
	staticRemoteVTEPs []netip.Addr
}

// EVPNFDBMirror reconciles configured VXLAN bridge domains with dynamic EVPN
// Type-2 (MAC/IP) & Type-3 (IMET) FDB entries in a non-blocking, context-cancellable
// background loop that runs ONLY when EVPN is configured (#19576).
type EVPNFDBMirror struct {
	provider       EVPNFDBProvider
	resyncInterval time.Duration
	onUpdate       func([]EVPNDomainState) error
	nudgeCh        chan struct{}

	lifecycleMu       sync.Mutex // serializes Apply/Stop/Cancel (outer to mu)
	stopped           bool
	mu                sync.RWMutex
	desired           map[string]evpnDomainDesired // bdName -> desired config
	localAddrs        map[netip.Addr]bool          // all local router IPs (self-VTEP loop guard)
	exportedLocalMACs map[uint32]map[string]bool   // VNI -> lowercase MAC actively exported locally (#19809)
	state             []EVPNDomainState            // last successfully pushed sorted snapshot
	lastSyncErr       error                        // non-nil when latest provider poll or push failed
	publishDirty      bool                         // true after onUpdate failure until current state is acknowledged (#19876)
	cancel            context.CancelFunc
	wg                sync.WaitGroup
	running           atomic.Bool
}

// NewEVPNFDBMirror creates a new idle EVPN FDB mirror. No goroutines are spawned
// until Apply sees at least one EVPN-enabled VXLAN bridge domain.
func NewEVPNFDBMirror(provider EVPNFDBProvider, resyncInterval time.Duration, onUpdate func([]EVPNDomainState) error) *EVPNFDBMirror {
	if provider == nil {
		provider = &CompositeEVPNFDBProvider{
			Providers: []EVPNFDBProvider{
				FRREVPNFDBProvider{},
				NetlinkEVPNFDBProvider{},
			},
		}
	}
	if resyncInterval <= 0 {
		resyncInterval = defaultEVPNResyncInterval
	}
	return &EVPNFDBMirror{
		provider:       provider,
		resyncInterval: resyncInterval,
		onUpdate:       onUpdate,
		nudgeCh:        make(chan struct{}, 1),
		desired:        make(map[string]evpnDomainDesired),
		localAddrs:     make(map[netip.Addr]bool),
	}
}

// Running reports whether the background EVPN FDB poll loop is active.
func (m *EVPNFDBMirror) Running() bool {
	return m != nil && m.running.Load()
}

// SetExportedLocalMACs updates the set of locally learned MACs currently
// exported to Linux/FRR per VNI so mergeLocked never re-imports our own
// exported local MACs back as remote VTEP routes (#19809).
func (m *EVPNFDBMirror) SetExportedLocalMACs(byVNI map[uint32]map[string]bool) {
	if m == nil {
		return
	}
	norm := make(map[uint32]map[string]bool, len(byVNI))
	for vni, macs := range byVNI {
		if vni == 0 || len(macs) == 0 {
			continue
		}
		cp := make(map[string]bool, len(macs))
		for mac, ok := range macs {
			if !ok {
				continue
			}
			if hw, err := net.ParseMAC(strings.TrimSpace(mac)); err == nil && len(hw) == 6 {
				cp[strings.ToLower(hw.String())] = true
			}
		}
		if len(cp) > 0 {
			norm[vni] = cp
		}
	}
	m.mu.Lock()
	changed := !reflect.DeepEqual(m.exportedLocalMACs, norm)
	m.exportedLocalMACs = norm
	running := m.running.Load()
	m.mu.Unlock()
	if changed && running {
		select {
		case m.nudgeCh <- struct{}{}:
		default:
		}
	}
}

// Stale reports whether the mirror is serving retained EVPN state due to a
// partial or complete provider failure on the latest sync (#19661).
func (m *EVPNFDBMirror) Stale() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	syncErr := m.lastSyncErr
	m.mu.RUnlock()
	if syncErr != nil {
		return true
	}
	if sr, ok := m.provider.(evpnProviderStaleReporter19661); ok {
		return sr.Stale()
	}
	return false
}

// StaleErrors returns any current provider staleness or sync errors (#19661).
func (m *EVPNFDBMirror) StaleErrors() []error {
	if m == nil {
		return nil
	}
	if sr, ok := m.provider.(evpnProviderStaleReporter19661); ok {
		if errs := sr.StaleErrors(); len(errs) > 0 {
			return errs
		}
	}
	m.mu.RLock()
	syncErr := m.lastSyncErr
	m.mu.RUnlock()
	if syncErr != nil {
		return []error{syncErr}
	}
	return nil
}

// Snapshot returns a deep copy of the last successfully reconciled EVPN domain states.
func (m *EVPNFDBMirror) Snapshot() []EVPNDomainState {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.state) == 0 {
		return nil
	}
	out := make([]EVPNDomainState, len(m.state))
	for i, s := range m.state {
		cp := s
		cp.StaticRemoteVTEPs = append([]string(nil), s.StaticRemoteVTEPs...)
		cp.LearnedRemoteVTEPs = append([]string(nil), s.LearnedRemoteVTEPs...)
		cp.MergedRemoteVTEPs = append([]string(nil), s.MergedRemoteVTEPs...)
		cp.RemoteMACs = append([]EVPNRemoteMAC(nil), s.RemoteMACs...)
		out[i] = cp
	}
	return out
}

// Apply updates desired VXLAN/EVPN bridge domains from cfg.
// If zero domains have EVPN enabled, any running background poller is stopped
// immediately (zero background polling when unconfigured).
// Apply never blocks on network/netlink I/O and nudges an already-running loop
// immediately so day-2 config edits take effect without waiting for the ticker.
func (m *EVPNFDBMirror) Apply(parentCtx context.Context, cfg *config.Config) {
	if m == nil {
		return
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	desired, localAddrs, hasEVPN := extractDesiredEVPNDomains19576(cfg)

	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	m.desired = desired
	m.localAddrs = localAddrs
	if !hasEVPN {
		cancel := m.cancel
		m.cancel = nil
		m.mu.Unlock()
		// Wait for any active poll loop to exit BEFORE computing staticState/changed
		// so an in-flight SyncOnce cannot race and overwrite m.state after teardown (#19661).
		if cancel != nil {
			cancel()
			m.wg.Wait()
		}
		if r, ok := m.provider.(evpnProviderCacheResetter19661); ok {
			r.ResetCache()
		}
		m.mu.Lock()
		staticState := m.mergeLocked(nil)
		changed := !reflect.DeepEqual(m.state, staticState)
		dirty := m.publishDirty
		cb := m.onUpdate
		if !changed && !dirty {
			m.state = staticState
		}
		m.lastSyncErr = nil
		m.mu.Unlock()
		if changed || dirty {
			var pushErr error
			if cb != nil {
				if err := cb(cloneEVPNDomainStates(staticState)); err != nil {
					pushErr = err
					slog.Debug("evpn fdb mirror static teardown push failed", "err", err)
				}
			}
			m.mu.Lock()
			if pushErr == nil {
				m.state = staticState
				m.publishDirty = false
			} else {
				m.publishDirty = true
				m.lastSyncErr = pushErr
			}
			m.mu.Unlock()
		}
		return
	}

	activeVNIs := make(map[uint32]bool, len(desired))
	for _, d := range desired {
		if d.evpnEnabled && d.vni > 0 {
			activeVNIs[d.vni] = true
		}
	}
	needStart := m.cancel == nil
	var loopCtx context.Context
	if needStart {
		if parentCtx == nil {
			parentCtx = context.Background()
		}
		var cancel context.CancelFunc
		loopCtx, cancel = context.WithCancel(parentCtx)
		m.cancel = cancel
		m.running.Store(true)
		m.wg.Add(1)
	}
	m.mu.Unlock()

	if p, ok := m.provider.(evpnProviderVNIPruner19661); ok {
		p.PruneVNIs(activeVNIs)
	}

	if needStart {
		go m.runLoop(loopCtx)
	} else {
		// Wake already-running loop immediately for day-2 config changes.
		select {
		case m.nudgeCh <- struct{}{}:
		default:
		}
	}
}

// Cancel non-blockingly latches shutdown and cancels any active poll loop (Tier 0 shutdown, #19108/#19809).
func (m *EVPNFDBMirror) Cancel() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.stopped = true
	cancel := m.cancel
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Stop cancels any active EVPN FDB poll loop and waits for it to exit.
func (m *EVPNFDBMirror) Stop() {
	if m == nil {
		return
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.mu.Lock()
	m.stopped = true
	cancel := m.cancel
	m.cancel = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
		m.wg.Wait()
	}
	if r, ok := m.provider.(evpnProviderCacheResetter19661); ok {
		r.ResetCache()
	}
	m.mu.Lock()
	m.lastSyncErr = nil
	m.mu.Unlock()
}

func (m *EVPNFDBMirror) runLoop(ctx context.Context) {
	defer func() {
		m.running.Store(false)
		m.wg.Done()
	}()
	if err := m.SyncOnce(ctx); err != nil && ctx.Err() == nil {
		slog.Debug("evpn fdb mirror initial sync failed (will retry)", "err", err)
	}
	ticker := time.NewTicker(m.resyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.nudgeCh:
			if err := m.SyncOnce(ctx); err != nil && ctx.Err() == nil {
				slog.Debug("evpn fdb mirror nudged sync failed (will retry)", "err", err)
			}
		case <-ticker.C:
			if err := m.SyncOnce(ctx); err != nil && ctx.Err() == nil {
				slog.Debug("evpn fdb mirror resync failed", "err", err)
			}
		}
	}
}

// SyncOnce performs one deterministic level-triggered mark-and-sweep pass against
// the EVPNFDBProvider and invokes onUpdate only when the merged state changed.
// Only commits m.state after onUpdate returns nil so transient IPC/boot errors
// automatically retry on the next tick (#19576).
func (m *EVPNFDBMirror) SyncOnce(ctx context.Context) error {
	if m == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	m.mu.RLock()
	vnis := make([]uint32, 0, len(m.desired))
	for _, d := range m.desired {
		if d.evpnEnabled && d.vni > 0 {
			vnis = append(vnis, d.vni)
		}
	}
	m.mu.RUnlock()

	var entries []EVPNFDBEntry
	if len(vnis) > 0 {
		var err error
		entries, err = m.provider.ListEVPNFDB(ctx, vnis)
		if err != nil {
			if ctx.Err() == nil {
				m.mu.Lock()
				m.lastSyncErr = err
				m.mu.Unlock()
			}
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if sr, ok := m.provider.(evpnProviderStaleReporter19661); ok && sr.Stale() {
			slog.Debug("evpn fdb mirror partial provider failure; retaining last-good rows", "stale_errors", len(sr.StaleErrors()))
		}
	}

	m.mu.RLock()
	next := m.mergeLocked(entries)
	changed := !reflect.DeepEqual(m.state, next)
	dirty := m.publishDirty
	cb := m.onUpdate
	m.mu.RUnlock()

	if (changed || dirty) && cb != nil {
		if err := cb(cloneEVPNDomainStates(next)); err != nil {
			m.mu.Lock()
			m.lastSyncErr = err
			m.publishDirty = true
			m.mu.Unlock()
			return err
		}
	}

	m.mu.Lock()
	m.state = next
	m.lastSyncErr = nil
	m.publishDirty = false
	m.mu.Unlock()
	return nil
}

// mergeLocked declaratively merges static VXLAN config with dynamic EVPN entries.
// Caller must hold m.mu (read or write).
func (m *EVPNFDBMirror) mergeLocked(entries []EVPNFDBEntry) []EVPNDomainState {
	if len(m.desired) == 0 {
		return nil
	}
	vniToBD := make(map[uint32]string, len(m.desired))
	bdNames := make([]string, 0, len(m.desired))
	for name, d := range m.desired {
		bdNames = append(bdNames, name)
		if d.evpnEnabled && d.vni > 0 {
			vniToBD[d.vni] = name
		}
	}
	sort.Strings(bdNames)

	learnedVTEPs := make(map[string]map[netip.Addr]bool)
	learnedMACs := make(map[string]map[string]netip.Addr)
	learnedMACBest := make(map[string]map[string]bool)
	refusedVTEPs := make(map[string]map[netip.Addr]bool)

	// Sort incoming entries deterministically with bestpath preferred first (#19660)
	// so cap enforcement and per-MAC selection always favor FRR's bestpath.
	sortedEntries := append([]EVPNFDBEntry(nil), entries...)
	sort.Slice(sortedEntries, func(i, j int) bool {
		if sortedEntries[i].VNI != sortedEntries[j].VNI {
			return sortedEntries[i].VNI < sortedEntries[j].VNI
		}
		if sortedEntries[i].Bestpath != sortedEntries[j].Bestpath {
			return sortedEntries[i].Bestpath
		}
		if sortedEntries[i].RemoteVTEP != sortedEntries[j].RemoteVTEP {
			return sortedEntries[i].RemoteVTEP.Less(sortedEntries[j].RemoteVTEP)
		}
		return sortedEntries[i].MAC < sortedEntries[j].MAC
	})

	for _, e := range sortedEntries {
		bdName, ok := vniToBD[e.VNI]
		if !ok {
			continue
		}
		d := m.desired[bdName]
		addr := e.RemoteVTEP.Unmap()
		if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() {
			continue
		}
		// Never create a VXLAN tunnel pointing back to any local router IP.
		if m.localAddrs[addr] || (d.localVTEP.IsValid() && addr == d.localVTEP) {
			continue
		}
		// Require address-family parity with local VTEP when local VTEP is known.
		if d.localVTEP.IsValid() && addr.Is4() != d.localVTEP.Is4() {
			continue
		}
		// Loop-prevention (#19809): suppress stale/reflected non-best Type-2 entries
		// for MACs actively exported locally, without blocking an authoritative
		// remote Bestpath=true MAC-mobility update (local -> remote move).
		if !e.IsIMET && !e.Bestpath && e.MAC != "" {
			if hw, err := net.ParseMAC(strings.TrimSpace(e.MAC)); err == nil && len(hw) == 6 {
				if m.exportedLocalMACs[e.VNI][strings.ToLower(hw.String())] {
					continue
				}
			}
		}
		vset := learnedVTEPs[bdName]
		if vset == nil {
			vset = make(map[netip.Addr]bool)
			learnedVTEPs[bdName] = vset
		}
		if !vset[addr] {
			if len(vset) >= EVPNMaxRemoteVTEPs {
				rset := refusedVTEPs[bdName]
				if rset == nil {
					rset = make(map[netip.Addr]bool)
					refusedVTEPs[bdName] = rset
				}
				rset[addr] = true
				continue
			}
			vset[addr] = true
		}
		if !e.IsIMET && e.MAC != "" {
			hw, err := net.ParseMAC(strings.TrimSpace(e.MAC))
			if err != nil || len(hw) != 6 || hw[0]&0x01 != 0 || isAllZeroMAC19576(hw) {
				continue
			}
			mset := learnedMACs[bdName]
			if mset == nil {
				mset = make(map[string]netip.Addr)
				learnedMACs[bdName] = mset
			}
			mbest := learnedMACBest[bdName]
			if mbest == nil {
				mbest = make(map[string]bool)
				learnedMACBest[bdName] = mbest
			}
			macKey := strings.ToLower(hw.String())
			if _, exists := mset[macKey]; !exists {
				if len(mset) >= EVPNMaxRemoteMACs {
					continue
				}
				mset[macKey] = addr
				mbest[macKey] = e.Bestpath
			} else if e.Bestpath && !mbest[macKey] {
				mset[macKey] = addr
				mbest[macKey] = true
			}
		}
	}

	out := make([]EVPNDomainState, 0, len(bdNames))
	for _, name := range bdNames {
		d := m.desired[name]
		mergedMap := make(map[netip.Addr]bool)
		staticList := make([]string, 0, len(d.staticRemoteVTEPs))
		for _, a := range d.staticRemoteVTEPs {
			staticList = append(staticList, a.String())
			mergedMap[a] = true
		}
		sort.Strings(staticList)

		learnedAddrs := make([]netip.Addr, 0, len(learnedVTEPs[name]))
		for a := range learnedVTEPs[name] {
			learnedAddrs = append(learnedAddrs, a)
			mergedMap[a] = true
		}
		sort.Slice(learnedAddrs, func(i, j int) bool { return learnedAddrs[i].Less(learnedAddrs[j]) })
		learnedList := make([]string, 0, len(learnedAddrs))
		for _, a := range learnedAddrs {
			learnedList = append(learnedList, a.String())
		}

		mergedAddrs := make([]netip.Addr, 0, len(mergedMap))
		for a := range mergedMap {
			mergedAddrs = append(mergedAddrs, a)
		}
		sort.Slice(mergedAddrs, func(i, j int) bool { return mergedAddrs[i].Less(mergedAddrs[j]) })
		mergedList := make([]string, 0, len(mergedAddrs))
		for _, a := range mergedAddrs {
			mergedList = append(mergedList, a.String())
		}

		macList := make([]EVPNRemoteMAC, 0, len(learnedMACs[name]))
		for mac, vtep := range learnedMACs[name] {
			macList = append(macList, EVPNRemoteMAC{
				MAC:        mac,
				RemoteVTEP: vtep.String(),
				VNI:        d.vni,
			})
		}
		sort.Slice(macList, func(i, j int) bool {
			if macList[i].MAC != macList[j].MAC {
				return macList[i].MAC < macList[j].MAC
			}
			return macList[i].RemoteVTEP < macList[j].RemoteVTEP
		})

		localStr := ""
		if d.localVTEP.IsValid() {
			localStr = d.localVTEP.String()
		}
		out = append(out, EVPNDomainState{
			BridgeDomain:       name,
			VNI:                d.vni,
			LocalVTEP:          localStr,
			DstPort:            d.dstPort,
			EVPNEnabled:        d.evpnEnabled,
			StaticRemoteVTEPs:  staticList,
			LearnedRemoteVTEPs: learnedList,
			MergedRemoteVTEPs:  mergedList,
			RemoteMACs:         macList,
			RefusedVTEPs:       len(refusedVTEPs[name]),
		})
	}
	return out
}

func extractDesiredEVPNDomains19576(cfg *config.Config) (map[string]evpnDomainDesired, map[netip.Addr]bool, bool) {
	desired := make(map[string]evpnDomainDesired)
	localAddrs := make(map[netip.Addr]bool)
	if cfg == nil {
		return desired, localAddrs, false
	}
	for _, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		for _, u := range ifc.Units {
			if u == nil {
				continue
			}
			for _, raw := range u.Addresses {
				if pfx, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
					localAddrs[pfx.Addr().Unmap()] = true
				} else if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
					localAddrs[a.Unmap()] = true
				}
			}
		}
	}

	hasEVPN := false
	for _, bd := range cfg.BridgeDomains {
		if bd == nil || bd.Name == "" || bd.VXLAN == nil || bd.VXLAN.VNI == 0 {
			continue
		}
		vx := bd.VXLAN
		localIP, _ := config.ResolveBridgeVXLANLocalIP(cfg, vx)
		if localIP.IsValid() {
			localAddrs[localIP] = true
		}
		evpnEnabled := config.BridgeDomainEVPNEnabled(cfg, bd)
		if evpnEnabled {
			hasEVPN = true
		}
		statics := make([]netip.Addr, 0, len(vx.StaticRemoteVTEPs))
		for _, raw := range vx.StaticRemoteVTEPs {
			if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
				statics = append(statics, a.Unmap())
			}
		}
		desired[bd.Name] = evpnDomainDesired{
			bdName:            bd.Name,
			vni:               vx.VNI,
			localVTEP:         localIP,
			dstPort:           vx.EffectiveDstPort(),
			evpnEnabled:       evpnEnabled,
			staticRemoteVTEPs: statics,
		}
	}
	return desired, localAddrs, hasEVPN
}

func cloneEVPNDomainStates(in []EVPNDomainState) []EVPNDomainState {
	if len(in) == 0 {
		return nil
	}
	out := make([]EVPNDomainState, len(in))
	for i, s := range in {
		cp := s
		cp.StaticRemoteVTEPs = append([]string(nil), s.StaticRemoteVTEPs...)
		cp.LearnedRemoteVTEPs = append([]string(nil), s.LearnedRemoteVTEPs...)
		cp.MergedRemoteVTEPs = append([]string(nil), s.MergedRemoteVTEPs...)
		cp.RemoteMACs = append([]EVPNRemoteMAC(nil), s.RemoteMACs...)
		out[i] = cp
	}
	return out
}

// String summarizes one EVPNDomainState for diagnostics.
func (s EVPNDomainState) String() string {
	return fmt.Sprintf("bd=%s vni=%d local=%s remotes=%d macs=%d",
		s.BridgeDomain, s.VNI, s.LocalVTEP, len(s.MergedRemoteVTEPs), len(s.RemoteMACs))
}
