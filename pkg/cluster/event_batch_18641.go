package cluster

import (
	"fmt"
	"log/slog"
	"sort"
)

// pendingClusterEvent buffers one RG transition or dual-active reaffirm
// produced inside a single election pass so all events of that pass are
// published to eventCh together under the leaf eventEmitMu lock (#18641).
type pendingClusterEvent struct {
	ev     ClusterEvent
	reason string
}

// emitEventBatchLocked pushes every event in batch into m.eventCh under the
// leaf eventEmitMu lock, then invokes drop fallbacks, records history, and
// triggers GARP callbacks outside eventEmitMu (still under m.mu).
//
// Holding eventEmitMu strictly across the non-blocking channel sends (~100ns)
// lets watchClusterEvents' DrainReadyEvents synchronize with a multi-RG
// election pass without acquiring m.mu and without introducing any sleep.
func (m *Manager) emitEventBatchLocked(batch []pendingClusterEvent) {
	if len(batch) == 0 {
		return
	}
	if len(batch) > 1 {
		// m.groups is a Go map; normalize multi-RG election bursts by GroupID
		// so logs and consumer batch order are deterministic.
		sort.SliceStable(batch, func(i, j int) bool {
			return batch[i].ev.GroupID < batch[j].ev.GroupID
		})
	}

	var dropped []pendingClusterEvent
	m.eventEmitMu.Lock()
	for _, pe := range batch {
		select {
		case m.eventCh <- pe.ev:
		default:
			dropped = append(dropped, pe)
		}
	}
	m.eventEmitMu.Unlock()

	for _, pe := range dropped {
		if pe.ev.DualActiveWin {
			slog.Warn("cluster: event channel full, dropping dual-active reaffirm event; invoking reconcile + re-announce fallback",
				"rg", pe.ev.GroupID)
			if m.onEventDrop != nil {
				m.onEventDrop()
			}
			if m.onDualActiveWinDrop != nil {
				m.onDualActiveWinDrop(pe.ev.GroupID)
			}
			continue
		}
		slog.Warn("cluster: event channel full, dropping event",
			"rg", pe.ev.GroupID, "old", pe.ev.OldState, "new", pe.ev.NewState)
		if m.onEventDrop != nil {
			m.onEventDrop()
		}
	}

	for _, pe := range batch {
		if pe.ev.DualActiveWin {
			m.history.Record(EventRG, pe.ev.GroupID, "dual-active resolved: winner reaffirm")
			continue
		}
		m.history.Record(EventRG, pe.ev.GroupID, fmt.Sprintf("%s->%s, reason: %s", pe.ev.OldState, pe.ev.NewState, pe.reason))
		if pe.ev.NewState == StatePrimary && pe.ev.OldState != StatePrimary {
			m.triggerGARP(pe.ev.GroupID)
		}
	}
}

// DrainReadyEvents returns first followed by any additional ClusterEvents
// already buffered in m.eventCh, without waiting for future events (#18641).
//
// Holding the leaf eventEmitMu lock across the entire non-blocking drain loop
// guarantees that:
//   - when a multi-RG election pass (peer loss, batch failback, or heartbeat
//     election) wakes the watcher goroutine on event 0, events 1..N-1 of that
//     same pass are already in eventCh before draining;
//   - a concurrent emitEventBatchLocked cannot tear a second batch mid-drain;
//   - the drain is strictly bounded to <= cap(m.eventCh) (no starvation).
//
// Single-RG transitions incur zero added latency.
func (m *Manager) DrainReadyEvents(first ClusterEvent) []ClusterEvent {
	if m == nil {
		return []ClusterEvent{first}
	}
	m.eventEmitMu.Lock()
	defer m.eventEmitMu.Unlock()

	batch := make([]ClusterEvent, 1, 1+len(m.eventCh))
	batch[0] = first
	for {
		select {
		case ev, ok := <-m.eventCh:
			if !ok {
				return batch
			}
			batch = append(batch, ev)
		default:
			return batch
		}
	}
}
