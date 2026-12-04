package userspace

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

// #19110: a configured RETH data member with NO XDP shim attached is a
// takeover-readiness reason, from LIVE kernel state. Fail-closed.
//
// The refresh path never waits (zero refresh budgets), so a refused or failed
// attach of a recreated member leaves it with no XDP, and the #10302 fence
// drops its transit. NOTHING retries that attach automatically. Two earlier
// designs did: a record of failed attaches, then a background per-name attach
// worker. Review found the record could be erased by a partial pass and the
// worker could attach a reused index, escape config, program and Close
// fencing, and bypass structural admission (codex-e, codex-f). The user chose
// to remove both. Recovery is the next compile (an operator commit) or a later
// link-refresh event for the member. This file only makes the state visible.
//
// The observation runs on its own dedicated memberObsLoop goroutine (#19207),
// OFF m.mu, guarded only by the leaf lock memberObsMu. Readiness
// (takeoverReadyLocked) runs under m.mu, which UpdateRGActive (the HA cutover)
// also needs. Its callers are the daemon's RG reconcile loop (reconcileRGState:
// every 2 s and on every triggered pass, once per RG; the result reaches the
// election through SetRGReady) and the metrics scrape. So:
//   - Once per tick on memberObsLoop, completely off m.mu, observeDataMembers
//     reads the shim's entry program ID (a syscall, cached per loaded program
//     and made only on the observation pass) and looks up each configured local
//     RETH data member by NAME on a netlink handle with a 250 ms socket
//     timeout. Every observation carries its OWN timestamp, taken before its
//     lookup.
//   - It publishes ONE verdict per pass. The verdict records the config
//     authority and the program it was made against, and it is aged from its
//     EARLIEST observation. Old evidence is never re-stamped at publish time.
//   - Readiness SERVES that verdict and makes no syscall. The member is
//     "unverified" (NOT ready) when the verdict was made against another config
//     or another program, when the loaded program could not be identified,
//     when its earliest observation is older than memberVerdictMaxAge, or when
//     it lacks this member.
//   - Positive evidence: XDP attached to the member's CURRENT ifindex with the
//     shim's own program ID. Absent, not attached, a foreign program or a
//     failed lookup is the reason "<name> has no XDP shim attached (<kind>)",
//     blocker xdp_missing_data_member. Its scope is F4's: with the peer alive
//     it blocks; a lone owner gets the ERROR log and the peer-alive-form metric.
//   - "Attachment REQUIRED?" is classified separately from attachment
//     freshness. Not required, and so never a blocker:
//       - a member whose base row is administratively disabled
//         (baseRowAdminDisabled: its own `disable`, or a disabled unit 0 on the
//         same netdev). This is pure config, so it holds under any verdict;
//       - a member with known non-Ethernet framing (dataplane.ShimAttachRefused),
//         classified from every lookup, whether or not the program could be
//         identified. Framing is a property of the DEVICE, not of attachment,
//         so the exclusion is kept across verdict staleness, but only while
//         the verdict was made against the CURRENT config AND the member's
//         device is the one observed. Device identity is the member's LINK
//         GENERATION (memberLinkState, user decision after codex-h): the
//         link-refresh path bumps it on any device change for the member
//         (noteDataMemberLinksObsLocked), and every observation is stamped with
//         the generation read at pass start, BEFORE its lookup. Readiness
//         keeps the exclusion only while the stamp equals the current
//         generation, a plain comparison with no I/O. A replaced member
//         becomes a blocker at once, within the freshness window too, and
//         stays one with the tick loop stalled. An observation that races a
//         replacement carries the OLD generation, so it cannot publish an
//         exemption for the new device.
//     These are the refresh path's structural attach exclusions
//     (refreshStructuralAttachAdmission).
//   - NO shim program loaded is its own state: the check is skipped, because
//     other reasons already block. A loaded program that cannot be identified
//     is NOT that state: its members are "unverified".
//
// Cost: per tick, one netlink lookup per configured member, plus one program
// info query when the loaded program changed. All of it runs off m.mu, and
// each lookup is bounded by its socket timeout. The tick logs on change only,
// keyed on a stable kind.

// missingDataMemberReasonMarker is the substring MapHATakeoverBlocker keys on.
const missingDataMemberReasonMarker = "has no XDP shim attached"

const (
	memberXDPQueryTimeout = 250 * time.Millisecond
	// memberVerdictMaxAge bounds the age of a verdict's EARLIEST observation:
	// one 1 s observation tick plus the pass's own lookups and scheduling slack.
	memberVerdictMaxAge = 3 * time.Second
)

// memberObsInterval is the dedicated RETH data-member observation cadence
// (#19207). It is a package var purely as a test seam; production leaves it 1s.
var memberObsInterval = time.Second

// errMemberAbsent: the member's netdev does not exist (yet) in this netns.
var errMemberAbsent = errors.New("data member netdev absent")

// memberXDPState is the kernel's view of one member, read by NAME.
type memberXDPState struct {
	Ifindex  int
	Attached bool
	ProgID   uint32
	// NotAttachable: known non-Ethernet framing; the shim never attaches it.
	NotAttachable bool
}

// memberXDPStateFn reads the member's current ifindex, framing and IFLA_XDP by
// name. It is a seam for the cells.
var memberXDPStateFn = func(name string) (memberXDPState, error) {
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return memberXDPState{}, err
	}
	defer h.Close()
	if err := h.SetSocketTimeout(memberXDPQueryTimeout); err != nil {
		return memberXDPState{}, err
	}
	l, err := h.LinkByName(name)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) {
			return memberXDPState{}, errMemberAbsent
		}
		return memberXDPState{}, err
	}
	a := l.Attrs()
	st := memberXDPState{Ifindex: a.Index, NotAttachable: dataplane.ShimAttachRefused(l, nil)}
	if a.Xdp != nil && a.Xdp.Attached {
		st.Attached, st.ProgID = true, a.Xdp.ProgId
	}
	return st, nil
}

// programIDFn reads a loaded program's kernel ID: BPF_OBJ_GET_INFO_BY_FD plus
// /proc/self/fdinfo. Only the observation loop calls it, off m.mu. A seam.
var programIDFn = func(p *ebpf.Program) (uint32, error) {
	info, err := p.Info()
	if err != nil {
		return 0, err
	}
	id, ok := info.ID()
	if !ok {
		return 0, errors.New("program info carries no ID")
	}
	return uint32(id), nil
}

// dataMember is one configured local RETH data member.
type dataMember struct {
	cfgName, linuxName string
	disabled           bool  // baseRowAdminDisabled: the snapshot's AdminDisabled for its base row
	rgs                []int // sorted unique positive RG IDs of the RETH(s) this member serves (#19176)
	rgUnknown          bool  // true when any RETH served by this member has no determinable positive RG
}

// appliesToRG reports whether this member's readiness affects rgID (#19176).
// rgID <= 0 is an unscoped (node-wide) query, so every member applies. When a
// member's owning RG could not be determined, it fails closed to every RG.
func (m dataMember) appliesToRG(rgID int) bool {
	if rgID <= 0 || m.rgUnknown || len(m.rgs) == 0 {
		return true
	}
	return slices.Contains(m.rgs, rgID)
}

// localDataMembers is the config's local RETH data members, sorted by Linux name.
func localDataMembers(cfg *config.Config) []dataMember {
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return nil
	}
	rethToPhys := cfg.RethToPhysical()
	if len(rethToPhys) == 0 {
		return nil
	}
	owners := cfg.RethRGOwners()
	reths := make([]string, 0, len(rethToPhys))
	for reth := range rethToPhys {
		reths = append(reths, reth)
	}
	sort.Strings(reths)
	seen := map[string]dataMember{}
	for _, reth := range reths {
		phys := rethToPhys[reth]
		linuxName := config.LinuxIfName(phys)
		disabled := false
		if ifc := cfg.Interfaces.Interfaces[phys]; ifc != nil {
			disabled = baseRowAdminDisabled(cfg, phys, ifc, snapshotLinuxName(cfg, phys, ifc, nil))
		}
		mem, exists := seen[linuxName]
		if !exists {
			mem = dataMember{cfgName: phys, linuxName: linuxName, disabled: disabled}
		} else {
			if phys < mem.cfgName {
				mem.cfgName = phys
			}
			// Fail closed: exclude a shared Linux netdev as administratively
			// disabled only when EVERY config stanza resolving to it is disabled.
			mem.disabled = mem.disabled && disabled
		}
		if rg, ok := cfg.RefRGFromOwners(reth, owners); ok && rg > 0 {
			if !slices.Contains(mem.rgs, rg) {
				mem.rgs = append(mem.rgs, rg)
			}
		} else {
			mem.rgUnknown = true
		}
		seen[linuxName] = mem
	}
	out := make([]dataMember, 0, len(seen))
	for _, mem := range seen {
		sort.Ints(mem.rgs)
		out = append(out, mem)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].linuxName < out[j].linuxName })
	return out
}

// localDataMemberNames is localDataMembers' Linux names.
func localDataMemberNames(cfg *config.Config) []string {
	members := localDataMembers(cfg)
	if members == nil {
		return nil
	}
	names := make([]string, len(members))
	for i, mem := range members {
		names[i] = mem.linuxName
	}
	return names
}

// entryProgram is the shim's loaded entry program, nil when none is loaded.
// It goes through EntryProgramIdentity, which has no side effect: no syscall,
// no obsolete-registry log or count. Safe to call with or without m.mu /
// m.memberObsMu (lock order: m.mu -> m.memberObsMu -> bpfShim.mu; #19207).
func (m *Manager) entryProgram() *ebpf.Program {
	if m.entryProgramHook != nil {
		return m.entryProgramHook()
	}
	if m.bpfShim == nil {
		return nil
	}
	return m.bpfShim.EntryProgramIdentity()
}

// dataMemberCfg returns the current RETH data-member membership authority
// under the leaf memberObsMu lock (#19207).
func (m *Manager) dataMemberCfg() *config.Config {
	m.memberObsMu.Lock()
	cfg := m.genericDataMemberCfg
	m.memberObsMu.Unlock()
	return cfg
}

// shimProgIDCache is the tick's identification of one loaded program.
type shimProgIDCache struct {
	prog *ebpf.Program
	id   uint32
	err  error
}

// memberObservation is one member's observation, with its own timestamp.
type memberObservation struct {
	at      time.Time
	kind    string // "" positive evidence; "excluded:*" not required; else missing
	detail  string
	linkGen uint64 // the member's link generation when the pass STARTED, before the lookup
}

// memberLinkState is one data member's device lifecycle as the attach paths
// last resolved it (#19110). gen counts device changes; ifindex is the last
// resolved index (0: absent or unresolved). Guarded by m.memberObsMu (#19207).
type memberLinkState struct {
	gen     uint64
	ifindex int
}

// noteDataMemberLinksObsLocked bumps the link generation of every configured
// data member whose device changed. resolved maps each member's Linux name to
// its ifindex as just resolved by name (absent: 0). A member's generation moves
// when the link event names it (a re-create that kept its ifindex, or any
// other change to that device), and when its ifindex differs from the last
// one recorded (add, remove, re-create). The daemon coalesces RTNL events to
// the newest name, so the ifindex comparison is what catches a member whose
// own event was coalesced away. eventName is "" for the compile, which records
// the baseline from the ifindexes it already resolved. Generations only grow,
// and names that leave the configuration keep theirs: a verdict made against
// another config is never served anyway. Caller holds m.memberObsMu (#19207).
func (m *Manager) noteDataMemberLinksObsLocked(resolved map[string]int, eventName string) {
	if len(resolved) == 0 {
		return
	}
	if m.memberLink == nil {
		m.memberLink = map[string]memberLinkState{}
	}
	for name, ifindex := range resolved {
		st := m.memberLink[name]
		if name == eventName || ifindex != st.ifindex {
			st.gen++
		}
		st.ifindex = ifindex
		m.memberLink[name] = st
	}
}

// resolveDataMemberIfindexes resolves each configured data member by name;
// an unresolvable member is 0. It takes no Manager lock.
func resolveDataMemberIfindexes(cfg *config.Config) map[string]int {
	names := localDataMemberNames(cfg)
	if names == nil {
		return nil
	}
	out := make(map[string]int, len(names))
	for _, name := range names {
		ifindex, err := ifindexByNameFn(name)
		if err != nil {
			ifindex = 0
		}
		out[name] = ifindex
	}
	return out
}

// memberXDPVerdict is one pass's verdict. Guarded by m.memberObsMu (#19207).
type memberXDPVerdict struct {
	cfg     *config.Config // the config authority it was made against
	prog    *ebpf.Program  // the loaded program it was made against
	progErr string         // identifying that loaded program failed
	obs     map[string]memberObservation
	oldest  time.Time // its EARLIEST observation
}

// memberNow is the observation and readiness clock. A seam for the cells.
var memberNow = time.Now

// classifyMember turns one lookup into a kind ("" = positive evidence). The
// framing exclusion is decided from the lookup alone; only the attachment
// check needs the program's identity (progErr non-empty: it failed).
func classifyMember(st memberXDPState, err error, progID uint32, progErr string) (kind, detail string) {
	switch {
	case errors.Is(err, errMemberAbsent):
		return "absent", "absent"
	case err != nil:
		return "unverified", "unverified: lookup failed: " + err.Error()
	case st.NotAttachable:
		return "excluded:non-ethernet", fmt.Sprintf("excluded: non-Ethernet framing, ifindex %d", st.Ifindex)
	case progErr != "":
		return "unverified", "unverified: the loaded shim program could not be identified: " + progErr
	case !st.Attached:
		kind = "not-attached"
	case st.ProgID != progID:
		kind = "foreign-program"
	default:
		return "", ""
	}
	return kind, fmt.Sprintf("%s, ifindex %d", kind, st.Ifindex)
}

// memberObsLoop runs observeDataMembersCtx on its own lightweight cadence,
// decoupled from statusLoop and m.mu (#19207) so helper round-trip stalls
// (apply_snapshot / SetRGActive / status poll) never delay XDP shim verdicts
// past memberVerdictMaxAge. interval is sampled synchronously by
// startStatusLoopLocked before spawning this goroutine.
func (m *Manager) memberObsLoop(ctx context.Context, firstPassNow bool, interval time.Duration) {
	if interval <= 0 {
		interval = time.Second
	}
	if firstPassNow {
		if ctx.Err() != nil {
			return
		}
		m.observeDataMembersCtx(ctx)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			m.observeDataMembersCtx(ctx)
		}
	}
}

// observeDataMembers is one live RETH data-member XDP observation pass.
// It delegates to observeDataMembersCtx(context.Background()) and remains
// directly callable from unit tests.
func (m *Manager) observeDataMembers() {
	m.observeDataMembersCtx(context.Background())
}

// observeDataMembersCtx is the context-aware RETH data-member XDP observation
// pass. It NEVER acquires m.mu (#19207): it takes only the leaf memberObsMu
// briefly before and after its netlink/BPF info syscalls, with memberObsPassMu
// serializing concurrent passes so verdicts never publish out of order. If ctx
// is canceled before or between syscalls, it returns early without publishing
// a partial verdict.
func (m *Manager) observeDataMembersCtx(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	m.memberObsPassMu.Lock()
	defer m.memberObsPassMu.Unlock()
	if ctx.Err() != nil {
		return
	}

	m.memberObsMu.Lock()
	cfg := m.genericDataMemberCfg
	var prog *ebpf.Program
	if cfg != nil {
		prog = m.entryProgram()
	}
	cache := m.shimProgID
	// Each member's link generation, read BEFORE any lookup: an observation
	// that races a device replacement carries the old generation, so it can
	// never publish an exemption for the new device.
	gens := make(map[string]uint64, len(m.memberLink))
	for name, st := range m.memberLink {
		gens[name] = st.gen
	}
	m.memberObsMu.Unlock()
	members := localDataMembers(cfg)
	v := memberXDPVerdict{cfg: cfg, prog: prog, obs: map[string]memberObservation{}}
	if len(members) > 0 && prog != nil {
		// One info query per loaded program; a FAILED query is retried on the
		// next tick, never cached as the program's identity.
		if cache.prog != prog || cache.err != nil {
			if ctx.Err() != nil {
				return
			}
			id, err := programIDFn(prog)
			cache = shimProgIDCache{prog: prog, id: id, err: err}
		}
		if cache.err != nil {
			v.progErr = cache.err.Error()
		}
		for _, mem := range members {
			if ctx.Err() != nil {
				return
			}
			at := memberNow() // before the lookup: the evidence is at least this old
			o := memberObservation{at: at, linkGen: gens[mem.linuxName]}
			if mem.disabled {
				o.kind, o.detail = "excluded:admin-disabled", "excluded: administratively disabled"
			} else {
				st, err := memberXDPStateFn(mem.linuxName)
				o.kind, o.detail = classifyMember(st, err, cache.id, v.progErr)
			}
			v.obs[mem.linuxName] = o
			if v.oldest.IsZero() || at.Before(v.oldest) {
				v.oldest = at
			}
		}
	}
	if ctx.Err() != nil {
		return
	}
	m.memberObsMu.Lock()
	if prog != nil && cache.prog == prog {
		m.shimProgID = cache
	}
	m.memberVerdict = v
	m.publishMemberShimVerdictObsLocked() // #19140
	logs := m.memberLogChangesObsLocked(v)
	m.memberObsMu.Unlock()
	for _, l := range logs {
		l()
	}
}

// memberLogChangesObsLocked returns the log lines owed by v, on change only,
// keyed on each member's stable kind. Caller holds m.memberObsMu; the caller
// logs after releasing it.
func (m *Manager) memberLogChangesObsLocked(v memberXDPVerdict) []func() {
	if m.memberLogged == nil {
		m.memberLogged = map[string]string{}
	}
	var out []func()
	for name := range m.memberLogged {
		if _, ok := v.obs[name]; !ok && v.prog != nil {
			delete(m.memberLogged, name)
		}
	}
	for _, name := range sortedObsNames(v.obs) {
		o := v.obs[name]
		prev, seen := m.memberLogged[name]
		if seen && prev == o.kind {
			continue
		}
		m.memberLogged[name] = o.kind
		kind, detail := o.kind, o.detail
		switch {
		case kind == "":
			if seen {
				out = append(out, func() {
					slog.Info("RETH data member has its XDP shim again; it no longer blocks takeover readiness",
						"member", name, "issue", "#19110")
				})
			}
		case strings.HasPrefix(kind, "excluded"):
			out = append(out, func() {
				slog.Info("RETH data member is not a required XDP attachment; it does not block takeover readiness",
					"member", name, "why", detail, "issue", "#19110")
			})
		case kind == "unverified":
			out = append(out, func() {
				slog.Warn("RETH data member's XDP attachment could not be verified; it blocks takeover readiness "+
					"while a peer is alive", "member", name, "detail", detail, "issue", "#19110")
			})
		default:
			out = append(out, func() {
				slog.Error("RETH data member has no XDP shim attached: this node is not takeover-ready while a "+
					"peer is alive, and as the owner it drops that member's transit. It is NOT retried "+
					"automatically: recovery is the next compile (an operator commit) or a link-refresh event "+
					"for the member", "member", name, "kind", kind, "detail", detail, "issue", "#19110")
			})
		}
	}
	return out
}

func sortedObsNames(obs map[string]memberObservation) []string {
	out := make([]string, 0, len(obs))
	for name := range obs {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// missingDataMemberReasonsLocked is the unscoped (node-wide) readiness half.
// Caller holds m.mu.
func (m *Manager) missingDataMemberReasonsLocked(peerAlive bool) []string {
	return m.missingDataMemberReasonsForRGLocked(peerAlive, 0)
}

// missingDataMemberReasonsForRGLocked is the readiness half scoped to rgID
// (#19176). It serves the last observation pass's verdict under the leaf
// memberObsMu lock and makes no syscall: every member applicable to rgID
// classified missing or unverified by classifyDataMembersObsLocked is a reason.
// When rgID <= 0 (node-wide query) or a member's owning RG cannot be
// determined, that member applies fail-closed. Caller holds m.mu (lock order:
// m.mu -> m.memberObsMu -> bpfShim.mu; #19207).
func (m *Manager) missingDataMemberReasonsForRGLocked(peerAlive bool, rgID int) []string {
	if !peerAlive {
		return nil
	}
	m.memberObsMu.Lock()
	members, checked := m.classifyDataMembersObsLocked()
	m.memberObsMu.Unlock()
	if !checked {
		return nil
	}
	var reasons []string
	for _, mem := range members {
		if !mem.AppliesToRG(rgID) {
			continue
		}
		if mem.Status != DataMemberShimMissing && mem.Status != DataMemberShimUnverified {
			continue
		}
		reasons = append(reasons, fmt.Sprintf("userspace data interface %s %s (%s); not retried automatically: "+
			"recovery is the next compile or a link-refresh event", mem.LinuxName, missingDataMemberReasonMarker,
			mem.Detail))
	}
	return reasons
}
