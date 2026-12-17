package routing

import (
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

const (
	// defaultBondMiimonMS matches pkg/networkd's MIIMonitorSec=100ms so
	// runtime-created and adopted bonds actively detect member link loss (#20241).
	defaultBondMiimonMS = 100
)

type bondLinkModifier interface {
	LinkModify(netlink.Link) error
}

// bondManager owns Linux bond device lifecycle for interfaces with
// fabric-options member-interfaces. The mu field replaces the bonds
// slice of the former shared Manager.ifaceMu.
type bondManager struct {
	ops linkOps

	// cluster/clusterNode carry the local chassis-cluster identity
	// (cluster false outside a cluster). They let Apply distinguish a
	// peer-owned fab (all members on the peer, LocalFabricMember empty
	// because the fab is not ours) from a standalone multi-member LAG
	// (no cluster, LocalFabricMember also empty) — #16587. Set by
	// ApplyCluster; plain Apply leaves them zero, and shouldBond gates
	// only when cluster is true.
	cluster     bool
	clusterNode int

	mu sync.Mutex
	// bonds tracks the currently created bond devices by name, each mapped
	// to the signature (mode, MTU, resolved member set) it was realized
	// with. The signature lets Apply detect an UNCHANGED bond and leave it
	// untouched instead of tearing it down and rebuilding it on every
	// commit (#5119).
	bonds map[string]bondSig
	// pendingGhostReap retains candidate ghost bonds whose member census
	// or deletion failed during an upgrade reap, bound to the exact
	// observed non-zero kernel ifindex (#20596).
	pendingGhostReap map[string]int
	// pendingMemberUp tracks enslaved members whose post-enslavement
	// LinkSetUp failed so a follow-up reconcile retries activation without
	// re-enslaving or flapping healthy siblings (#20770).
	pendingMemberUp map[string]map[string]bool
	// membershipUnknown records adopted real (positive-index) bonds whose
	// LinkList member census failed so the next unchanged reconcile retries
	// observation and in-place completion without LinkDel (#20740).
	membershipUnknown map[string]bool
}

// bondSig captures the parts of a fabric/ae bond's desired config that
// determine its kernel realization: the bond mode, the interface-level
// MTU, and the resolved (Linux-named) member set. Two bonds with an
// identical signature realize the same kernel device, so an unchanged
// signature means the bond must NOT be LinkDel'd and rebuilt on an
// unrelated commit — doing so re-enslaves members and forces LACP to
// re-converge, flapping the LAG (#5119). bondSig is a comparable struct
// (the member set is pre-sorted and joined into a single string) so a
// plain == is the whole diff.
type bondSig struct {
	mode     string // normalized: "active-backup" or "802.3ad"
	mtu      int    // interface-level MTU (0 = kernel default, not set)
	members  string // sorted, comma-joined resolved Linux member names
	lacpRate string // "fast" or "slow" for 802.3ad bonds (empty for active-backup)
	minLinks int    // minimum active links for 802.3ad bonds (0 for active-backup)
	sysPrio  int    // actor system priority for 802.3ad bonds (0 for active-backup)
}

func desiredBondKernelMode(sigMode string) netlink.BondMode {
	switch sigMode {
	case "active-backup":
		return netlink.BOND_MODE_ACTIVE_BACKUP
	case "balance-xor":
		return netlink.BOND_MODE_BALANCE_XOR
	default:
		return netlink.BOND_MODE_802_3AD
	}
}

// bondSigOf derives the signature of the bond an interface config would
// realize. The mode is normalized the same way Apply programs it ("active-backup",
// "balance-xor", or "802.3ad"), and members are resolved to their Linux names
// and sorted so member-order or Junos-vs-Linux spelling never registers as a
// spurious change.
func bondSigOf(ifc *config.InterfaceConfig) bondSig {
	mode := "802.3ad"
	switch ifc.BondMode {
	case "active-backup":
		mode = "active-backup"
	case "balance-xor":
		mode = "balance-xor"
	}
	members := make([]string, 0, len(ifc.FabricMembers))
	for _, m := range ifc.FabricMembers {
		members = append(members, config.LinuxIfName(m))
	}
	sort.Strings(members)
	sig := bondSig{
		mode:    mode,
		mtu:     ifc.MTU,
		members: strings.Join(members, ","),
	}
	if ifc.AggregatedEtherOpts != nil {
		if (mode == "802.3ad" || mode == "balance-xor") && ifc.AggregatedEtherOpts.MinimumLinks > 0 {
			sig.minLinks = ifc.AggregatedEtherOpts.MinimumLinks
		}
		if mode == "802.3ad" {
			sig.lacpRate = ifc.AggregatedEtherOpts.EffectiveLACPRate()
			sig.sysPrio = ifc.AggregatedEtherOpts.EffectiveLACPSystemPriority()
		}
	}
	return sig
}

// Apply reconciles the Linux bond devices for interfaces with
// fabric-options member-interfaces against the currently tracked set.
// The bond mode comes from InterfaceConfig.BondMode (active-backup for
// fabric bonds, 802.3ad for ae interfaces).
//
// Apply is invoked on EVERY config commit, not only when the bond/fabric
// config changes (daemon_apply.go always calls ApplyBonds so bonds for
// deleted fabric interfaces are torn down). It therefore reconciles the
// desired bond set differentially rather than clearing and rebuilding —
// the fix for #5119, mirroring the #2546 XFRM reconcile:
//
//   - KEEP a bond untouched when it is still desired with an identical
//     signature (mode, MTU, member set) AND its kernel device is still
//     present — no LinkDel/LinkAdd/LinkSetMaster, so an unrelated policy-only
//     commit no longer flaps the LAG (LinkDel→LinkAdd→re-enslave→LACP
//     re-converge). This was the non-idempotent anti-pattern #2546 fixed for
//     XFRM but not bonds. If a tracked, still-desired bond has VANISHED from
//     the kernel (deleted out from under the daemon), the KEEP is NOT taken:
//     the bond is RECREATED rather than reported as falsely converged
//     (#5703 / codex-review-182 M29).
//   - CREATE a bond that is newly desired (also adopts a kernel bond that
//     outlived in-memory tracking, e.g. across a daemon restart). Both the
//     create and adopt paths verify the bond's ACTUAL enslaved member set and
//     track the REALIZED signature, not the full desired one: a member absent
//     at realization time (a #4823 soft error) yields a PARTIAL sig, never a
//     full one recorded as satisfied (#5261). A fully-realized adopt tracks
//     the full desired sig and never flaps (#5259).
//   - COMPLETE a still-desired bond whose realized member set is a strict
//     SUBSET of the desired set (same mode/MTU, just missing members) IN
//     PLACE — the missing members are enslaved via the adopt branch with no
//     LinkDel/LinkAdd, so a live (degraded) fabric/RETH bond is never flapped
//     on an unrelated commit. This is the self-heal path for a partial
//     realization once the absent member appears (#5261).
//   - RECREATE (delete+create) a bond whose identity changed — a genuine
//     config change that is NOT a pure member addition (member removed, mode
//     or MTU changed). The bond mode and existing enslavement cannot be
//     changed in place while members are attached, so such a change is a
//     delete+rebuild.
//   - DELETE a bond that is no longer desired (its fabric interface was
//     removed).
//
// A no-op commit (identical desired bond set) issues zero LinkDel, zero
// LinkAdd, and zero LinkSetMaster calls.
//
// Link-creation/enslavement/bring-up failures (LinkAdd, LinkSetMaster,
// LinkSetUp) are accumulated with errors.Join and returned instead of
// silently swallowed (#4823): before that fix, every one of these netlink
// failures was logged and skipped, and Apply ALWAYS returned nil — so a
// commit whose fabric/ae bond could not be realized in the kernel still
// reported success. LinkSetDown (best-effort pre-enslave step) and a
// not-yet-present member link (LinkByName on a FabricMembers entry —
// routine during interface enumeration ordering) remain log-only.

// shouldBond reports whether ifc's fabric members justify a local bond.
// Outside a cluster every multi-member fab bonds (the #9872 standalone
// shape). In a cluster a fab bonds only when at least two members are
// LOCAL (slot maps to this node): zero local members is the peer's fab
// (#16587 phantom) and exactly one is the vSRX IPVLAN mode already
// skipped via LocalFabricMember. Members whose slot cannot be parsed
// (InterfaceSlot < 0) count as local so an unclassifiable member never
// silently suppresses a bond.
func (b *bondManager) shouldBond(ifc *config.InterfaceConfig) bool {
	if len(ifc.FabricMembers) == 0 || ifc.LocalFabricMember != "" {
		return false
	}
	if isAEBondInterface(ifc) {
		if !b.cluster {
			return true
		}
		for _, m := range ifc.FabricMembers {
			slot := config.InterfaceSlot(m)
			if slot < 0 || config.SlotToNodeID(slot) == b.clusterNode {
				return true
			}
		}
		return false
	}
	if !b.cluster {
		return true
	}
	local := 0
	for _, m := range ifc.FabricMembers {
		slot := config.InterfaceSlot(m)
		if slot < 0 || config.SlotToNodeID(slot) == b.clusterNode {
			local++
		}
	}
	return local >= 2
}

func (b *bondManager) Apply(interfaces []*config.InterfaceConfig) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.bonds == nil {
		b.bonds = map[string]bondSig{}
	}

	// Build the desired name -> signature set. Skip interfaces with no
	// fabric members, vSRX single-local-member fabric-options mode
	// (LocalFabricMember resolved via .link rename — no bond device),
	// and — in a cluster — peer-owned fabs (#16587, shouldBond).
	desired := make(map[string]bondSig, len(interfaces))
	order := make([]string, 0, len(interfaces))
	ifcByName := make(map[string]*config.InterfaceConfig, len(interfaces))
	for _, ifc := range interfaces {
		if ifc == nil || !b.shouldBond(ifc) {
			continue
		}
		if _, dup := desired[ifc.Name]; dup {
			continue
		}
		desired[ifc.Name] = bondSigOf(ifc)
		order = append(order, ifc.Name)
		ifcByName[ifc.Name] = ifc
	}

	var errs []error

	// Delete pass: remove bonds that are no longer desired OR whose identity
	// changed. A KEPT bond is left untouched — no destructive link op — so an
	// unrelated commit does not flap the LAG (#5119). A bond is KEPT when it
	// is still desired AND either:
	//   - its signature is identical (unchanged), or
	//   - it needs only a PARTIAL COMPLETION: same mode/MTU, and the tracked
	//     (realized) member set is a strict subset of the desired set. Such a
	//     bond is completed in place in the create pass (enslave the missing
	//     members, no LinkDel/LinkAdd) instead of being delete+recreated —
	//     never flap a live (degraded) fabric/RETH bond to add a member
	//     (#5261).
	// Everything else (no longer desired, or a genuine identity change: member
	// removed, mode/MTU changed) is deleted. #4901: a failed LinkDel retains
	// tracking so the next reconcile retries; a changed bond whose delete
	// failed keeps its OLD signature, so it is NOT recreated this cycle (its
	// stale kernel device is still present) and the next reconcile retries the
	// delete first.
	for name, trackedSig := range b.bonds {
		if wantSig, want := desired[name]; want &&
			(wantSig == trackedSig || isPartialCompletion(trackedSig, wantSig)) &&
			!b.hasRemovedPendingMemberUpLocked(name, ifcByName[name]) {
			continue // keep — unchanged or an in-place partial completion
		}
		if err := b.deleteLocked(name); err != nil {
			errs = append(errs, err)
		}
	}

	// Create/reconcile pass: build bonds that are newly desired or were just
	// deleted because their identity changed, and complete partial bonds in
	// place.
	for _, name := range order {
		sig := desired[name]
		if trackedSig, kept := b.bonds[name]; kept {
			// Survived the delete pass.
			if trackedSig == sig && len(b.pendingMemberUp[name]) == 0 && !b.membershipUnknown[name] {
				// Unchanged in the desired config. Verify the kernel device is
				// actually PRESENT *and is a bond* before declaring convergence.
				// If a real bond is still there, bring it up idempotently (a
				// no-op on an already-up bond, matching the XFRM keep path);
				// zero LinkDel/LinkAdd/LinkSetMaster, so no flap.
				//
				// #6402: the type re-assertion is REQUIRED here, symmetric with
				// the createLocked adopt gate. LinkByName resolves the NAME, not
				// the type, so this KEEP fast-path must NOT bring up + `continue`
				// on whatever wears the name — that would re-open the silent
				// LAG-absence bug the adopt gate closes, on two reachable
				// transitions:
				//   1. A tracked bond (b.bonds[name]==sig) is replaced by a
				//      same-name FOREIGN (non-bond) link. The KEEP path would
				//      bring the foreign link up and report convergence while the
				//      LAG is gone.
				//   2. The delete-fail loop: createLocked found a foreign link,
				//      deleteLocked FAILED (fail-closed for that reconcile) but
				//      tracking only clears after a SUCCESSFUL LinkDel, so
				//      b.bonds[name] is still == sig. Without this gate the next
				//      reconcile's KEEP path would bring the foreign link up and
				//      `continue`, never re-entering createLocked, never retrying
				//      the delete — false convergence forever.
				// So a non-bond link falls through to the recreate path below,
				// which re-enters createLocked; its #6402 adopt gate reclaims the
				// foreign link (delete+recreate) or fails closed again on a delete
				// error, so b.bonds[name] is never left == sig with a foreign link
				// presented as satisfied.
				if link, err := b.ops.LinkByName(name); err == nil {
					if bondLink, isBond := link.(*netlink.Bond); isBond && bondLink.Mode == desiredBondKernelMode(sig.mode) {
						// #9872: the bond owner converges the live MTU. The
						// dataplane no longer plans a fabric bond's MTU from a
						// tagged ref, and the signature carries no units — so a
						// unit-MTU override written while an untagged unit
						// existed would otherwise stick forever once the unit
						// is removed (same sig → KEEP, no correction anywhere).
						if err := b.reconcileBondMTU(name, link, sig); err != nil {
							errs = append(errs, err)
						}
						if err := b.reconcileBondMonitor(name, bondLink); err != nil {
							errs = append(errs, err)
						}
						if err := b.reconcileAEBondAttrs(name, bondLink, ifcByName[name], sig); err != nil {
							errs = append(errs, err)
						}
						if ifc := ifcByName[name]; ifc != nil && ifc.Disable {
							_ = b.ops.LinkSetDown(link)
						} else if err := b.ops.LinkSetUp(link); err != nil {
							slog.Warn("failed to bring up existing bond", "name", name, "err", err)
							errs = append(errs, fmt.Errorf("bond %s: bring up existing: %w", name, err))
						}
						continue
					}
					// A same-name foreign link wears the bond's name — do NOT
					// bring it up or `continue`. Fall through to the recreate
					// path below.
				}
				// The tracked bond has VANISHED from the kernel (deleted out
				// from under the daemon — an operator `ip link del`, a driver
				// reset, or a transient kernel failure) OR has been REPLACED by
				// a same-name foreign link (#6402), yet is still desired with an
				// identical signature. Treating either as "unchanged" is false
				// convergence: the reconciler reports success while no bond
				// carries the fabric/RETH members (#5703 / codex-review-182 M29,
				// extended to the foreign-replacement case in #6402). RECREATE
				// via createLocked: on a VANISHED bond it finds no kernel device
				// (LinkByName miss) and takes the create+enslave path; on a
				// foreign replacement its adopt gate reclaims the link
				// (delete+recreate) or fails closed on a delete error. Either way
				// it tracks the ACTUAL realized member set (a still-absent member
				// yields a partial sig for a later in-place completion, #5261). A
				// create/delete failure is aggregated, not swallowed.
				slog.Warn("tracked bond missing or replaced by a foreign link; recreating", "name", name)
				if err := b.createLocked(name, ifcByName[name], sig); err != nil {
					errs = append(errs, err)
				}
				continue
			}
			if isPartialCompletion(trackedSig, sig) ||
				(trackedSig == sig && (len(b.pendingMemberUp[name]) > 0 || b.membershipUnknown[name])) {
				// Same bond, missing members. Complete the enslavement IN
				// PLACE via the adopt branch of createLocked (the kernel bond
				// still exists — it was NOT deleted above), which enslaves the
				// still-missing members and re-tracks the realized member set.
				// No LinkDel/LinkAdd — the degraded bond is not flapped (#5261).
				if err := b.createLocked(name, ifcByName[name], sig); err != nil {
					errs = append(errs, err)
				}
				continue
			}
			// A genuine identity change whose LinkDel failed above (OLD sig
			// retained). Skip recreation this cycle to avoid an EEXIST LinkAdd;
			// the next reconcile retries the delete first.
			continue
		}
		if err := b.createLocked(name, ifcByName[name], sig); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ApplyCluster is Apply with the local chassis-cluster identity (#16587):
// in a cluster a fab bonds only when >=2 members are local. It also reaps
// a pre-fix ghost bond: a kernel bond named for a now-undesired interface
// that this daemon created before the fix (hence slave-less) is deleted
// even though it was never tracked in this process. Only undesired,
// zero-member bonds are reaped, and only when the caller declares an
// upgrade reap (reapGhosts) so a restart adoption that must not flap a
// live LAG is never disturbed; a same-name foreign non-bond link is
// never touched. Caller need not hold mu.
func (b *bondManager) ApplyCluster(interfaces []*config.InterfaceConfig, inCluster bool, nodeID int, reapGhosts bool) error {
	b.mu.Lock()
	b.cluster = inCluster
	b.clusterNode = nodeID
	b.mu.Unlock()
	if err := b.Apply(interfaces); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !reapGhosts && len(b.pendingGhostReap) == 0 {
		return nil
	}
	desired := make(map[string]bool, len(interfaces))
	for _, ifc := range interfaces {
		if ifc != nil && b.shouldBond(ifc) {
			desired[ifc.Name] = true
		}
	}
	candidates := make(map[string]*config.InterfaceConfig, len(interfaces))
	for _, ifc := range interfaces {
		if ifc == nil || len(ifc.FabricMembers) == 0 || desired[ifc.Name] {
			continue
		}
		if _, tracked := b.bonds[ifc.Name]; tracked {
			delete(b.pendingGhostReap, ifc.Name)
			continue // tracked undesired bonds are deleted by Apply's delete pass
		}
		candidates[ifc.Name] = ifc
	}
	// Prune stale pending identities whose interface is no longer an eligible candidate.
	for name := range b.pendingGhostReap {
		if _, ok := candidates[name]; !ok {
			delete(b.pendingGhostReap, name)
		}
	}
	var errs []error
	for _, ifc := range interfaces {
		if ifc == nil {
			continue
		}
		if _, eligible := candidates[ifc.Name]; !eligible {
			continue
		}
		pinnedIdx, isPending := b.pendingGhostReap[ifc.Name]
		if !reapGhosts && !isPending {
			continue
		}
		link, err := b.ops.LinkByName(ifc.Name)
		if err != nil {
			delete(b.pendingGhostReap, ifc.Name)
			continue
		}
		bond, isBond := link.(*netlink.Bond)
		if !isBond {
			delete(b.pendingGhostReap, ifc.Name)
			continue
		}
		idx := bond.Attrs().Index
		if !reapGhosts && pinnedIdx > 0 && idx != pinnedIdx {
			// Original candidate was replaced; never reap a different identity (#20596).
			delete(b.pendingGhostReap, ifc.Name)
			continue
		}
		observed, ok, listErr := b.observedMembersErr(bond)
		if !ok {
			// Never authorize LinkDel when membership cannot be verified (#20596).
			if idx > 0 {
				if b.pendingGhostReap == nil {
					b.pendingGhostReap = make(map[string]int)
				}
				b.pendingGhostReap[ifc.Name] = idx
			}
			if listErr != nil {
				errs = append(errs, fmt.Errorf("reap ghost bond %s: verify members: %w", ifc.Name, listErr))
			} else {
				errs = append(errs, fmt.Errorf("reap ghost bond %s: verify members: unavailable bond index", ifc.Name))
			}
			continue
		}
		if len(observed) > 0 {
			delete(b.pendingGhostReap, ifc.Name)
			continue
		}
		if err := b.ops.LinkDel(link); err != nil {
			if idx > 0 {
				if b.pendingGhostReap == nil {
					b.pendingGhostReap = make(map[string]int)
				}
				b.pendingGhostReap[ifc.Name] = idx
			}
			errs = append(errs, fmt.Errorf("reap ghost bond %s: %w", ifc.Name, err))
			continue
		}
		delete(b.pendingGhostReap, ifc.Name)
		slog.Info("reaped peer-fabric ghost bond", "name", ifc.Name)
	}
	return errors.Join(errs...)
}

// createLocked realizes a single desired bond in the kernel: it adopts an
// already-present kernel device of that name without tearing it down (one
// that outlived in-memory tracking across a daemon restart, or whose prior
// LinkDel failed), or else creates the bond, enslaves its members, and
// brings everything up. On success the bond is tracked under the signature
// of its ACTUAL realized member set (which equals sig once fully enslaved).
// Netlink failures are aggregated and returned (#4823) rather than
// swallowed; a LinkAdd / find-after-create failure leaves the bond
// UNTRACKED so the next reconcile retries. Caller must hold mu.
func (b *bondManager) createLocked(name string, ifc *config.InterfaceConfig, sig bondSig) error {
	// Adopt an existing kernel device without a destructive rebuild — but
	// verify the actual enslaved member set before accepting the KEEP.
	//
	// The adopt path is the common daemon-restart case: the bond outlived
	// in-memory tracking and must NOT be flapped (LinkDel→LinkAdd→re-enslave
	// →LACP re-converge). Tracking the FULL desired sig unconditionally,
	// however, is wrong when the bond was realized with a PARTIAL member set
	// (a member absent at realization time is a #4823 soft error — routine
	// during interface enumeration ordering). If a restart then adopts that
	// partial bond and records the full desired sig, every future reconcile
	// sees tracked == desired and KEEPs the partial bond forever, never
	// completing the missing enslavement (#5261).
	//
	// So compare the observed kernel member set to the desired set:
	//   - COMPLETE (observed covers desired) → track the full desired sig and
	//     only bring the bond up. Zero enslave/LinkDel/LinkAdd — no flap of a
	//     good bond (#5259 preserved exactly).
	//   - PARTIAL → attempt to enslave the still-missing members now (the
	//     member may have appeared since the bond was first realized — e.g. a
	//     restart that resolved the enumeration race); members still absent
	//     stay a #4823 soft error. Then track a sig derived from the ACTUAL
	//     realized member set. If completion filled the set the tracked sig
	//     equals the desired sig; otherwise it is a PARTIAL sig != desired, so
	//     the NEXT reconcile re-enters this branch (Apply routes a pure
	//     partial through the KEEP path, never the delete pass) and completes
	//     the missing enslavement IN PLACE once the member appears, instead of
	//     KEEP-ing a partial bond forever.
	// No LinkDel/LinkAdd is issued on the adopt path — the same code path
	// serves both a restart adoption and an in-place partial completion.
	//
	// #6402: the adopt path must FIRST re-assert the found link is actually a
	// bond before adopting it. LinkByName resolves the NAME, not the type: a
	// same-name FOREIGN link (an external actor's device, or a leftover of a
	// different type after a name collision) would otherwise be brought up and
	// tracked as a satisfied bond while NO bond device carries the fabric/RETH
	// members — the LAG silently does not exist yet the reconcile reports
	// success. This is the last member of the post-create/adopt readback
	// identity-assertion family: the #6396 create readback re-asserts
	// *netlink.Bond, xfrm/VRF gate both create and adopt, and this closes the
	// bond adopt gap. Reclaim the name via delete+recreate (mirroring the xfrm
	// #5523 adopt gate; VRF instead fails closed on a desired-name non-VRF)
	// rather than adopting the foreign link. If the delete fails, the kernel link
	// remains present, so LinkAdd below would EEXIST. Surface the delete failure
	// so the commit fails closed and the next reconcile retries the delete first,
	// exactly like the #5119 changed-signature and xfrm #5310 recreate paths.
	if existing, err := b.ops.LinkByName(name); err == nil {
		if existingBond, isBond := existing.(*netlink.Bond); isBond {
			wantMode := desiredBondKernelMode(sig.mode)
			if existingBond.Mode == wantMode {
				var errs []error
				trackSig := sig
				observed, ok, obsErr := b.observedMembersErr(existing)
				if ok {
					delete(b.membershipUnknown, name)
					readyObserved := make(map[string]bool, len(observed))
					pendingUp := b.pendingMemberUp[name]
					for m := range observed {
						if !pendingUp[m] {
							readyObserved[m] = true
						}
					}
					if !membersCoverDesired(ifc, readyObserved) {
						enslaved, memberErrs := b.enslaveMembers(name, existing, ifc.FabricMembers, observed)
						errs = append(errs, memberErrs...)
						for _, m := range enslaved {
							readyObserved[m] = true
						}
						trackSig = sigWithMembers(sig, readyObserved)
					}
				} else if obsErr != nil {
					// #20740: LinkList census failed on a positive-index bond.
					// Retain membershipUnknown so the next unchanged pass
					// retries member observation and completes missing members
					// in place without LinkDel instead of permanently declaring
					// a partial bond complete.
					if b.membershipUnknown == nil {
						b.membershipUnknown = make(map[string]bool)
					}
					b.membershipUnknown[name] = true
					if prevSig, had := b.bonds[name]; had {
						trackSig = prevSig
					} else if len(b.pendingMemberUp[name]) > 0 {
						ready := make(map[string]bool, len(ifc.FabricMembers))
						for _, m := range ifc.FabricMembers {
							ln := config.LinuxIfName(m)
							if !b.pendingMemberUp[name][ln] {
								ready[ln] = true
							}
						}
						trackSig = sigWithMembers(sig, ready)
					}
					errs = append(errs, fmt.Errorf("bond %s: list members: %w", name, obsErr))
				} else if len(b.pendingMemberUp[name]) > 0 {
					// Never promote trackSig to full sig when index readback
					// cannot verify members with pending LinkSetUp debt (#20770).
					if prevSig, had := b.bonds[name]; had {
						trackSig = prevSig
					} else {
						ready := make(map[string]bool, len(ifc.FabricMembers))
						for _, m := range ifc.FabricMembers {
							ln := config.LinuxIfName(m)
							if !b.pendingMemberUp[name][ln] {
								ready[ln] = true
							}
						}
						trackSig = sigWithMembers(sig, ready)
					}
					errs = append(errs, fmt.Errorf("bond %s: list members for pending activation retry: bond index unavailable", name))
				} else {
					delete(b.membershipUnknown, name)
				}
				b.bonds[name] = trackSig
				slog.Debug("bond already exists", "name", name, "complete", trackSig == sig)
				// #9872: same MTU handoff as the KEEP path — an adopted bond
				// outlived tracking, so its live MTU is whatever the last writer
				// (possibly a since-removed unit override) left behind.
				if err := b.reconcileBondMTU(name, existing, sig); err != nil {
					errs = append(errs, err)
				}
				if err := b.reconcileBondMonitor(name, existingBond); err != nil {
					errs = append(errs, err)
				}
				if err := b.reconcileAEBondAttrs(name, existingBond, ifc, sig); err != nil {
					errs = append(errs, err)
				}
				if ifc != nil && ifc.Disable {
					_ = b.ops.LinkSetDown(existing)
				} else if err := b.ops.LinkSetUp(existing); err != nil {
					slog.Warn("failed to bring up existing bond", "name", name, "err", err)
					errs = append(errs, fmt.Errorf("bond %s: bring up existing: %w", name, err))
				}
				return errors.Join(errs...)
			}
			// Existing bond has an incompatible kernel mode (#20771): replace
			// via the owned-device delete+recreate path rather than recording
			// a false complete signature.
			slog.Info("existing bond has mismatched mode, recreating",
				"name", name, "have_mode", existingBond.Mode, "want_mode", wantMode)
			if err := b.deleteLocked(name); err != nil {
				return err
			}
		} else {
			// A same-name FOREIGN (non-bond) link wears the bond's name. Do NOT
			// adopt it: reclaim the name via delete+recreate and fall through to
			// the create path below. On a delete failure the kernel link is still
			// present, so a LinkAdd below would EEXIST — return the delete error so
			// the commit fails closed and the next reconcile retries the delete.
			slog.Info("link with bond name is not a bond interface, recreating",
				"name", name, "type", existing.Type())
			if err := b.deleteLocked(name); err != nil {
				return err
			}
		}
	}

	bond := netlink.NewLinkBond(netlink.LinkAttrs{Name: name})
	bond.Mode = desiredBondKernelMode(sig.mode)
	bond.Miimon = defaultBondMiimonMS
	applyLACPBondAttrs(bond, ifc)
	// Leave bond.ArpInterval at NewLinkBond's unset sentinel (-1) so netlink
	// omits IFLA_BOND_ARP_INTERVAL: Linux bonding.ko rejects even arp_interval=0
	// with -EACCES in 802.3ad/tlb/alb modes, and new bonds already default to
	// arp_interval=0 (#20241).
	if ifc.MTU > 0 {
		bond.LinkAttrs.MTU = ifc.MTU
	}
	if err := b.ops.LinkAdd(bond); err != nil {
		slog.Warn("failed to create bond", "name", name, "err", err)
		return fmt.Errorf("bond %s: create: %w", name, err)
	}

	// Enslave member interfaces.
	bondLink, err := b.ops.LinkByName(name)
	if err != nil {
		slog.Warn("failed to find created bond", "name", name, "err", err)
		return fmt.Errorf("bond %s: find after create: %w", name, err)
	}

	// #6396: re-assert the post-create readback is the bond we just created
	// before enslaving members and bringing it up. A same-name foreign link
	// substituted in the add→readback window is only caught by enslaveMembers
	// (via a real-netlink LinkSetMaster failure) when at least one member is
	// actually enslavable; a bond whose configured members are all currently
	// absent (the #4823 soft-error enumeration case) enslaves nothing, so no
	// LinkSetMaster fires and the foreign link would be brought up and tracked
	// as a satisfied bond. The explicit type re-assertion closes that hole for
	// every member state. Fail the commit closed on the mismatch; the bond is
	// left untracked so the next reconcile retries.
	if _, ok := bondLink.(*netlink.Bond); !ok {
		slog.Warn("bond readback after create is not a bond interface",
			"name", name, "type", bondLink.Type())
		return fmt.Errorf("bond %s: readback after create is %s, not a bond",
			name, bondLink.Type())
	}

	enslaved, errs := b.enslaveMembers(name, bondLink, ifc.FabricMembers, nil)
	if ifc != nil && ifc.Disable {
		_ = b.ops.LinkSetDown(bondLink)
	} else if err := b.ops.LinkSetUp(bondLink); err != nil {
		slog.Warn("failed to bring up bond", "name", name, "err", err)
		errs = append(errs, fmt.Errorf("bond %s: bring up: %w", name, err))
	}
	// Track the ACTUAL realized member set, not the full desired set. A member
	// absent at creation (a #4823 soft error) yields a PARTIAL sig, so a later
	// reconcile completes the enslavement IN PLACE when the member appears
	// (the Apply partial-completion path) instead of KEEP-ing the bond partial
	// forever (#5261). Fully enslaved → realized == desired → this equals sig.
	realized := make(map[string]bool, len(enslaved))
	for _, m := range enslaved {
		realized[m] = true
	}
	delete(b.membershipUnknown, name)
	b.bonds[name] = sigWithMembers(sig, realized)
	slog.Info("bond created", "name", name, "mode", sig.mode, "members", ifc.FabricMembers)
	return errors.Join(errs...)
}

// reconcileBondMTU converges a KEPT or ADOPTED bond's live MTU to the
// interface-level MTU in sig (#9872). The bond signature carries no units,
// and the dataplane plans no MTU for a bond-mode fabric ref, so without this
// a unit-MTU override written while an untagged unit existed would stick
// forever once the unit is removed: same sig → KEEP, and nothing else writes
// the bond's MTU. Compare-then-write, so a converged bond sees zero netlink
// churn on unrelated commits (#5119); a zero sig MTU means kernel default,
// unmanaged here exactly as on the create path. A set failure is a hard
// #4823 error (like LinkSetUp on these paths): the bond stays tracked, so
// the next reconcile retries. Caller must hold mu.
func (b *bondManager) reconcileBondMTU(name string, link netlink.Link, sig bondSig) error {
	if sig.mtu <= 0 {
		return nil
	}
	if cur := link.Attrs().MTU; cur == sig.mtu {
		return nil
	}
	if err := b.ops.LinkSetMTU(link, sig.mtu); err != nil {
		slog.Warn("failed to converge bond MTU", "name", name, "mtu", sig.mtu, "err", err)
		return fmt.Errorf("bond %s: set MTU %d: %w", name, sig.mtu, err)
	}
	return nil
}

// reconcileBondMonitor enables MII link monitoring on an adopted or kept bond
// that currently has both MII and ARP monitoring disabled (miimon==0 &&
// arp_interval==0), matching networkd's MIIMonitorSec=100ms without flapping
// the bond (#20241).
func (b *bondManager) reconcileBondMonitor(name string, existing *netlink.Bond) error {
	if existing == nil || existing.Miimon > 0 || existing.ArpInterval > 0 {
		return nil
	}
	mod, ok := b.ops.(bondLinkModifier)
	if !ok {
		return nil
	}
	patch := netlink.NewLinkBond(netlink.LinkAttrs{
		Name:  name,
		Index: existing.Attrs().Index,
	})
	patch.Miimon = defaultBondMiimonMS
	// Leave patch.ArpInterval unset (-1): existing.ArpInterval is already 0
	// and Linux bonding.ko rejects IFLA_BOND_ARP_INTERVAL=0 with -EACCES on
	// 802.3ad bonds (#20241).
	if err := mod.LinkModify(patch); err != nil {
		slog.Warn("failed to converge bond MII monitor", "name", name, "miimon", defaultBondMiimonMS, "err", err)
		return fmt.Errorf("bond %s: set miimon %d: %w", name, defaultBondMiimonMS, err)
	}
	return nil
}

func (b *bondManager) hasRemovedPendingMemberUpLocked(bondName string, ifc *config.InterfaceConfig) bool {
	pending := b.pendingMemberUp[bondName]
	if len(pending) == 0 || ifc == nil {
		return false
	}
	desiredMembers := make(map[string]bool, len(ifc.FabricMembers))
	for _, m := range ifc.FabricMembers {
		desiredMembers[config.LinuxIfName(m)] = true
	}
	for linuxName := range pending {
		if !desiredMembers[linuxName] {
			return true
		}
	}
	return false
}

func (b *bondManager) markMemberPendingUpLocked(bondName, linuxName string) {
	if b.pendingMemberUp == nil {
		b.pendingMemberUp = make(map[string]map[string]bool)
	}
	if b.pendingMemberUp[bondName] == nil {
		b.pendingMemberUp[bondName] = make(map[string]bool)
	}
	b.pendingMemberUp[bondName][linuxName] = true
}

func (b *bondManager) clearMemberPendingUpLocked(bondName, linuxName string) {
	if m := b.pendingMemberUp[bondName]; m != nil {
		delete(m, linuxName)
		if len(m) == 0 {
			delete(b.pendingMemberUp, bondName)
		}
	}
}

// enslaveMembers enslaves the given fabric members (Junos names) into
// bondLink, skipping any whose resolved Linux name is already present in
// `already` (an already-enslaved member must NOT be flapped). It returns the
// Linux names it SUCCESSFULLY enslaved and the accumulated hard errors.
//
// A member not yet visible in the kernel (LinkByName miss) is a #4823 soft
// error: logged and skipped, the bond is still realized with the members
// that ARE present, and the caller tracks a partial sig so a later reconcile
// completes it. A LinkSetMaster failure on a member that IS present is a hard
// error, accumulated and returned. Caller must hold mu.
func (b *bondManager) enslaveMembers(name string, bondLink netlink.Link, members []string, already map[string]bool) ([]string, []error) {
	var (
		enslaved []string
		errs     []error
	)
	for _, member := range members {
		linuxName := config.LinuxIfName(member)
		if already[linuxName] {
			if !b.pendingMemberUp[name][linuxName] {
				continue // already enslaved and active — leave it in place, do not flap
			}
			// Retry only LinkSetUp on an already-enslaved member whose previous
			// bring-up failed — never re-down or re-enslave (#20770).
			memberLink, err := b.ops.LinkByName(linuxName)
			if err != nil {
				slog.Warn("bond member not found for activation retry",
					"bond", name, "member", member, "linux", linuxName, "err", err)
				continue
			}
			if err := b.ops.LinkSetUp(memberLink); err != nil {
				slog.Warn("failed to bring up bond member",
					"bond", name, "member", member, "err", err)
				errs = append(errs, fmt.Errorf("bond %s: bring up member %s: %w", name, member, err))
				continue
			}
			b.clearMemberPendingUpLocked(name, linuxName)
			enslaved = append(enslaved, linuxName)
			slog.Info("bond member activated", "bond", name, "member", member)
			continue
		}
		memberLink, err := b.ops.LinkByName(linuxName)
		if err != nil {
			slog.Warn("bond member not found",
				"bond", name, "member", member, "linux", linuxName, "err", err)
			continue
		}
		// Member must be down before enslaving.
		b.ops.LinkSetDown(memberLink)
		if err := b.ops.LinkSetMaster(memberLink, bondLink); err != nil {
			slog.Warn("failed to enslave member",
				"bond", name, "member", member, "err", err)
			errs = append(errs, fmt.Errorf("bond %s: enslave member %s: %w", name, member, err))
			continue
		}
		if err := b.ops.LinkSetUp(memberLink); err != nil {
			slog.Warn("failed to bring up bond member",
				"bond", name, "member", member, "err", err)
			b.markMemberPendingUpLocked(name, linuxName)
			errs = append(errs, fmt.Errorf("bond %s: bring up member %s: %w", name, member, err))
			continue
		}
		b.clearMemberPendingUpLocked(name, linuxName)
		enslaved = append(enslaved, linuxName)
		slog.Info("bond member added", "bond", name, "member", member)
	}
	return enslaved, errs
}

// observedMembers returns the set of Linux interface names currently
// enslaved to bondLink (their MasterIndex equals the bond's index). The
// second return is false when the member set cannot be determined — a
// LinkList failure, or a bond whose index is 0 (a real kernel bond never has
// index 0; the fallback keeps the adopt path bit-identical to the prior
// track-full-desired behavior rather than misclassifying the bond as
// partial). Caller must hold mu.
func (b *bondManager) observedMembers(bondLink netlink.Link) (map[string]bool, bool) {
	members, ok, _ := b.observedMembersErr(bondLink)
	return members, ok
}

func (b *bondManager) observedMembersErr(bondLink netlink.Link) (map[string]bool, bool, error) {
	idx := bondLink.Attrs().Index
	if idx == 0 {
		return nil, false, nil
	}
	links, err := b.ops.LinkList()
	if err != nil {
		slog.Warn("bond adopt: LinkList failed; cannot verify member set", "err", err)
		return nil, false, err
	}
	members := map[string]bool{}
	for _, l := range links {
		if l.Attrs().MasterIndex == idx {
			members[l.Attrs().Name] = true
		}
	}
	return members, true, nil
}

// membersCoverDesired reports whether every desired fabric member (resolved
// to its Linux name) is present in the observed enslaved-member set.
func membersCoverDesired(ifc *config.InterfaceConfig, observed map[string]bool) bool {
	for _, m := range ifc.FabricMembers {
		if !observed[config.LinuxIfName(m)] {
			return false
		}
	}
	return true
}

// isPartialCompletion reports whether a tracked bond differs from its desired
// signature ONLY by missing members — same mode and MTU, and the tracked
// (realized) member set is a strict subset of the desired set. Such a bond is
// completed IN PLACE (the missing members are enslaved via createLocked's
// adopt branch) rather than delete+recreated, so a live (degraded) fabric/RETH
// bond is never flapped on an unrelated commit (#5261). A member removal, a
// mode change, or an MTU change is NOT a partial completion — it changes the
// bond identity and takes the delete+recreate path.
func isPartialCompletion(tracked, want bondSig) bool {
	if tracked.mode != want.mode || tracked.mtu != want.mtu ||
		tracked.lacpRate != want.lacpRate || tracked.minLinks != want.minLinks ||
		tracked.sysPrio != want.sysPrio {
		return false
	}
	if tracked.members == want.members {
		return false
	}
	return membersSubset(tracked.members, want.members)
}

// membersSubset reports whether every member in sub is present in super (both
// are sorted, comma-joined member strings). An empty sub is a subset of
// anything (a bond realized with zero members yet is a partial of any desired
// member set).
func membersSubset(sub, super string) bool {
	if sub == "" {
		return true
	}
	set := make(map[string]bool)
	for _, m := range strings.Split(super, ",") {
		set[m] = true
	}
	for _, m := range strings.Split(sub, ",") {
		if !set[m] {
			return false
		}
	}
	return true
}

// sigWithMembers returns a copy of base whose member set is the sorted,
// comma-joined names in realized. When realized equals the desired member
// set the result equals base, so a completed adopt tracks the full desired
// sig; a still-partial adopt tracks a sig that differs from desired and thus
// triggers a follow-up reconcile (#5261).
func sigWithMembers(base bondSig, realized map[string]bool) bondSig {
	names := make([]string, 0, len(realized))
	for n := range realized {
		names = append(names, n)
	}
	sort.Strings(names)
	base.members = strings.Join(names, ",")
	return base
}

// Clear removes all previously created bond devices.
func (b *bondManager) Clear() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.clearLocked()
}

// clearLocked deletes every tracked bond. Caller must hold mu. Used by
// Clear (shutdown / full teardown). Apply no longer calls this — it
// reconciles differentially instead (#5119).
func (b *bondManager) clearLocked() error {
	var errs []error
	for name := range b.bonds {
		if err := b.deleteLocked(name); err != nil {
			errs = append(errs, err)
		}
	}
	// #4901: deleteLocked drops each successfully-removed name and RETAINS
	// the ones whose LinkDel failed so the next reconcile retries — do NOT
	// blanket-nil the map here, which would forget an orphaned bond and lose
	// ownership while reporting a clean teardown. Only clear once every
	// device is actually gone.
	if len(b.bonds) == 0 {
		b.bonds = nil
	}
	return errors.Join(errs...)
}

// deleteLocked removes a single tracked bond by name and drops it from
// tracking. Caller must hold mu. The lookup/classify/delete skeleton
// is the shared releaseOwnedLink (#17020): ownership is released ONLY
// on a genuine not-found or a successful LinkDel; a transient lookup
// error (#7529) or a failed LinkDel (#4901) retains the name so the
// next reconcile retries instead of orphaning the bond (and its
// enslaved members), and surfaces the error. bond passes alwaysOurs:
// its removal path has always deleted whatever wears the tracked
// name (#17020 recorded policy; foreign-type refusal is VRF-only).
func (b *bondManager) deleteLocked(name string) error {
	released, err := releaseOwnedLink(b.ops, "bond", name, alwaysOurs)
	if err != nil {
		return err
	}
	if released {
		delete(b.bonds, name)
		delete(b.pendingMemberUp, name)
		delete(b.membershipUnknown, name)
	}
	return nil
}
