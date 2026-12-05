package daemon

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// userspaceSessionExporter is the helper-side source of ONE complete owner-RG
// export window.
//
// #9344 removed the `max` parameter deliberately. The daemon has no basis for
// choosing a cap: the safe value depends on the helper's worker count and on
// whether the helper implements the paging contract at all, and both are facts
// the Manager holds and the daemon does not. Every caller here passed 0
// (UNBOUNDED) precisely because any other value truncated the window, and since
// #5085 the receiver DELETES every eligible session missing from the window —
// so the one knob this interface exposed had exactly one safe setting and one
// catastrophic one. It is gone; ExportOwnerRGSessionsPaged returns a complete
// window or an error.
type userspaceSessionExporter interface {
	ExportOwnerRGSessionsPagedStream(rgIDs []int, sink dpuserspace.OwnerRGExportPageSink) (dpuserspace.ProcessStatus, int, error)
}

// userspaceEventStreamExporter is retained only as the documented legacy
// probe shape (#15686): the prime-retry path no longer asserts it, because
// ExportAllSessionsViaEventStream emits unframed deltas with no BulkEnd.
// The interface stays so the Manager's conformance remains named in one
// place; no production caller type-asserts it any more.
type userspaceEventStreamExporter interface {
	ExportAllSessionsViaEventStream() error
}

// primaryOwnerRGIDs returns the redundancy-group IDs in cfg for which this node
// is the local primary. It enumerates the ACTUAL configured redundancy groups
// (from cfg, the same active config the zone IDs are built from) rather than a
// hardcoded 0..15 range. Junos redundancy-group ids are not bounded to 15 (the
// `<group-id>` config slot has no validator and is parsed via an unbounded
// strconv.Atoi), so a hardcoded 0..15 loop silently skipped any RG with id >=
// 16 — its owned sessions were never re-exported on a full resync, so the
// standby never received them and they were dropped on failover of that RG
// (#4028). Reading the configured RG set closes that hole for every id.
// Returns nil when there is no cluster manager or the config has no cluster/RGs;
// every caller must tolerate an empty slice. Nil RG entries (#3494) are skipped.
func (d *Daemon) primaryOwnerRGIDs(cfg *config.Config) []int {
	rgIDs, _ := d.primaryOwnerRGIDsWithGenerations(cfg)
	return rgIDs
}

// primaryOwnerRGIDsWithGenerations captures the redundancy groups for which
// this node is local primary along with each group's mastership generation
// (#19346), so bulk snapshot export can detect a mid-export demotion or
// flip-away/flip-back before claiming the RG in BulkStart.
func (d *Daemon) primaryOwnerRGIDsWithGenerations(cfg *config.Config) ([]int, map[int]uint64) {
	if d.cluster == nil || cfg == nil || cfg.Chassis.Cluster == nil {
		return nil, nil
	}
	var rgIDs []int
	var gens map[int]uint64
	for _, rg := range cfg.Chassis.Cluster.RedundancyGroups {
		if rg == nil {
			continue
		}
		if _, seen := gens[rg.ID]; seen {
			continue
		}
		primary, gen := d.cluster.LocalMastershipSnapshot(rg.ID)
		if primary {
			rgIDs = append(rgIDs, rg.ID)
			if gens == nil {
				gens = make(map[int]uint64)
			}
			gens[rg.ID] = gen
		}
	}
	return rgIDs, gens
}

func (d *Daemon) exportUserspaceOwnerRGSessionsWithConfig(
	exporter userspaceSessionExporter,
	cfg *config.Config,
	rgIDs []int,
) (int, error) {
	if exporter == nil || cfg == nil || len(rgIDs) == 0 {
		return 0, nil
	}
	// #16515/#9767: stream pages through the paced queue sink. The sink
	// counts every missed install across all pages; a nil return acknowledges
	// the FullResync frame, so it must also mean every page reached the queue.
	zoneIDs := buildZoneIDs(cfg)
	queued, err := d.queueUserspaceSessionDeltasCompleteStream(d.fullResyncInstallWait(), func(sink *pacedQueueDeltaSink) error {
		_, _, err := exporter.ExportOwnerRGSessionsPagedStream(rgIDs, dpuserspace.OwnerRGExportPageFunc(func(deltas []dpuserspace.SessionDeltaInfo) error {
			return d.walkPageIntoPacedSink(sink, zoneIDs, deltas)
		}))
		return err
	})
	if err != nil {
		return 0, err
	}
	return queued, nil
}

// userspaceBulkSnapshotWithConfig gathers the authoritative, owner-RG-filtered
// live session set for ONE cold-prime / re-drive bulk window from the helper's
// in-process SessionTable (#6031).
//
// This is the table-truth counterpart to cluster.SessionSync.BulkSync's walk of
// the `sessions`/`sessions_v6` BPF conntrack maps. Those maps are a best-effort
// DISPLAY mirror. Until #6965 the Rust helper published a conntrack row only on
// the host-inbound install, the missing-neighbor seed, and the reverse-companion
// repair, and the ordinary TRANSIT forward install — "the single place a locally
// learned transit forward flow is installed", userspace-dp
// afxdp/poll_descriptor — wrote only the shim steering map and the shared
// session tables, so a transit session was STRUCTURALLY absent from that walk.
// #6965 added the transit publish; the mirror is nonetheless a best-effort copy
// of a table the helper OWNS, so it is not table-truth however complete it is,
// and this export stays the authoritative source.
// Since #5085 the receiver reconciles authoritatively against the delimited
// window and DELETES every eligible session missing from it, so a mirror-framed
// cold prime wipes exactly the live peer-owned transit sessions the standby
// needs at failover.
//
// ExportOwnerRGSessionsPaged is synchronous: the helper enqueues the export to
// every worker, waits for their acks, and returns the drained delta set in the
// control response (userspace-dp afxdp/ha/export.rs,
// OwnerRgExportWait::wait_and_collect).
//
// It returns ONE COMPLETE window or an error — never a partial one. Before
// #9344 that completeness was bought by asking for the unbounded set, which
// crossed the helper's 64 MiB response cap at roughly 7.8k sessions/worker on a
// six-worker box and made this cold prime fail permanently on a busy cluster.
// It is now bought by PAGING against a helper that reports the paging contract,
// with the unbounded request kept as the fallback for one that does not. Either
// way a truncated window never reaches the receiver, because a truncated window
// is what #5085 turns into deleted live sessions on the peer.
//
// The deltas are converted through walkUserspaceSessionDeltas, the SAME walk and
// the SAME eligibility filter the incremental path uses, so the bulk window and
// the delta stream admit one set by construction.
func (d *Daemon) userspaceBulkSnapshotWithConfig(
	exporter userspaceSessionExporter,
	ss *cluster.SessionSync,
	cfg *config.Config,
	rgIDs []int,
) (cluster.BulkSnapshot, error) {
	if exporter == nil {
		return cluster.BulkSnapshot{}, errors.New("userspace session exporter not available")
	}
	if ss == nil {
		return cluster.BulkSnapshot{}, errors.New("session sync not ready")
	}
	if cfg == nil {
		return cluster.BulkSnapshot{}, errors.New("no active config")
	}
	// #16515: stream each page into the snapshot sink instead of retaining
	// the whole []SessionDeltaInfo window. On error the partial sink is
	// discarded with the (unframed) snapshot, preserving fail-closed.
	// #16753: the bulk window is a fourth producer of the same
	// SessionDeltaInfo export the #7194 gate withholds elsewhere, and the
	// receiver treats it as authoritative. Record the export's own
	// ProcessStatus fingerprint (only on success, mirroring the
	// drain/FullResync rule) and refuse when the gate withholds, so a
	// mismatch frames nothing and doBulkSync fails closed with the
	// cold-prime/resync obligation still armed.
	if !d.userspaceDeltaSchemaAdmits(0) {
		return cluster.BulkSnapshot{}, errUserspaceDeltaSchemaWithheld
	}
	sink := newSnapshotDeltaSink()
	zoneIDs := buildZoneIDs(cfg)
	status, _, err := exporter.ExportOwnerRGSessionsPagedStream(rgIDs, dpuserspace.OwnerRGExportPageFunc(func(deltas []dpuserspace.SessionDeltaInfo) error {
		d.walkUserspaceSessionDeltas(ss, zoneIDs, deltas, sink)
		return nil
	}))
	if err != nil {
		return cluster.BulkSnapshot{}, fmt.Errorf("export owner-RG sessions: %w", err)
	}
	d.recordUserspaceDeltaSchema(status.SessionDeltaSchemaFingerprint)
	if !d.userspaceDeltaSchemaAdmits(0) {
		return cluster.BulkSnapshot{}, errUserspaceDeltaSchemaWithheld
	}
	snap := sink.snapshot()
	// #19346: carry the exact exported owner-RG set on the snapshot (even when
	// empty, #6031) so BulkStart declares exactly which RGs this window covers.
	snap.OwnerRGIDs = append([]int(nil), rgIDs...)
	snap.HasOwnerRGClaim = true
	return snap, nil
}

// userspaceBulkSnapshot resolves the live daemon state and delegates to
// userspaceBulkSnapshotWithConfig. It is the function wired into
// cluster.SessionSync.BulkSnapshotSource.
//
// Every failure is returned rather than degraded into an empty or partial
// snapshot: doBulkSync fails CLOSED on an error and frames no window at all,
// leaving the caller's cold-prime / resync obligation armed for the next
// attempt. Returning an empty snapshot instead would be an ASSERTION that this
// node owns nothing, and the peer would act on it by deleting every session it
// holds for our RGs.
func (d *Daemon) userspaceBulkSnapshot() (cluster.BulkSnapshot, error) {
	ss := d.getSessionSync()
	if ss == nil {
		return cluster.BulkSnapshot{}, errors.New("session sync not ready")
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return cluster.BulkSnapshot{}, errors.New("no active config")
	}
	exporter, ok := d.dataplane().(userspaceSessionExporter)
	if !ok {
		return cluster.BulkSnapshot{}, errors.New("dataplane does not export owner-RG sessions")
	}
	rgIDs, preGens := d.primaryOwnerRGIDsWithGenerations(cfg)
	snap, err := d.userspaceBulkSnapshotWithConfig(exporter, ss, cfg, rgIDs)
	if err != nil {
		return cluster.BulkSnapshot{}, err
	}
	return d.filterStableBulkOwnerClaim(snap, rgIDs, preGens), nil
}

// filterStableBulkOwnerClaim verifies post-export that every RG claimed in
// snap remained locally primary at the exact mastership generation captured
// before ExportOwnerRGSessionsPagedStream (#19346). Any RG that demoted or
// flipped away and back during export is dropped from snap.OwnerRGIDs so
// BulkStart never claims an RG whose ownership moved mid-export.
func (d *Daemon) filterStableBulkOwnerClaim(snap cluster.BulkSnapshot, rgIDs []int, preGens map[int]uint64) cluster.BulkSnapshot {
	if d.cluster == nil || len(preGens) == 0 {
		return snap
	}
	stable := make([]int, 0, len(rgIDs))
	for _, rgID := range rgIDs {
		primaryNow, genNow := d.cluster.LocalMastershipSnapshot(rgID)
		if !primaryNow || genNow != preGens[rgID] {
			slog.Warn("cluster sync: sender RG mastership changed during bulk snapshot export; dropping RG from sender claim (#19346)",
				"rg", rgID, "primary_after", primaryNow,
				"gen_before", preGens[rgID], "gen_after", genNow)
			continue
		}
		stable = append(stable, rgID)
	}
	snap.OwnerRGIDs = stable
	return snap
}
