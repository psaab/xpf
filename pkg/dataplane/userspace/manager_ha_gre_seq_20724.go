package userspace

import (
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
)

// #20724: Userspace helper IPC and restart-replay cache for RFC 2890 GRE TX
// sequence HA peer watermarks.
//
// State is stored in a leaf-locked table keyed by *Manager so Manager struct
// layout remains untouched across parallel lanes. Every lock acquisition on
// greTxSeqStatesMu is leaf-only (never calls IPC or acquires m.mu while held).
const (
	maxGreTxSeqEntries  = 4096
	maxGreTxSeqTableLen = 128
)

type greTxSeqKey struct {
	outerFamily    string
	source         string
	destination    string
	key            uint32
	transportTable string
}

type greTxSeqManagerState struct {
	entries              map[greTxSeqKey]uint32
	cacheSeq             uint64
	dirty                bool
	sentGen              uint64
	importUnsupportedGen uint64
	exportUnsupportedGen uint64
	exportHook           func() ([]GreTxSeqWire, error)
}

var (
	greTxSeqStatesMu sync.Mutex
	greTxSeqStates   = map[*Manager]*greTxSeqManagerState{}
)

func getGreTxSeqStateLocked(m *Manager, create bool) *greTxSeqManagerState {
	st := greTxSeqStates[m]
	if st == nil && create {
		st = &greTxSeqManagerState{
			entries: make(map[greTxSeqKey]uint32),
		}
		greTxSeqStates[m] = st
	}
	return st
}

func normalizeGreTxSeqEntry(e GreTxSeqWire) (greTxSeqKey, uint32, bool) {
	fam := strings.TrimSpace(e.OuterFamily)
	if fam != "inet" && fam != "inet6" {
		return greTxSeqKey{}, 0, false
	}
	src, err := netip.ParseAddr(strings.TrimSpace(e.Source))
	if err != nil {
		return greTxSeqKey{}, 0, false
	}
	dst, err := netip.ParseAddr(strings.TrimSpace(e.Destination))
	if err != nil {
		return greTxSeqKey{}, 0, false
	}
	src = src.Unmap()
	dst = dst.Unmap()
	if fam == "inet" && (!src.Is4() || !dst.Is4()) {
		return greTxSeqKey{}, 0, false
	}
	if fam == "inet6" && (!src.Is6() || !dst.Is6()) {
		return greTxSeqKey{}, 0, false
	}
	tbl := strings.TrimSpace(e.TransportTable)
	if len(tbl) > maxGreTxSeqTableLen {
		return greTxSeqKey{}, 0, false
	}
	return greTxSeqKey{
		outerFamily:    fam,
		source:         src.String(),
		destination:    dst.String(),
		key:            e.Key,
		transportTable: tbl,
	}, e.TxSeq, true
}

func greTxSeqNewer(candidate, current uint32) bool {
	return int32(candidate-current) > 0
}

func snapshotGreTxSeqMapSorted(entries map[greTxSeqKey]uint32) []GreTxSeqWire {
	if len(entries) == 0 {
		return nil
	}
	out := make([]GreTxSeqWire, 0, len(entries))
	for k, seq := range entries {
		out = append(out, GreTxSeqWire{
			OuterFamily:    k.outerFamily,
			Source:         k.source,
			Destination:    k.destination,
			Key:            k.key,
			TransportTable: k.transportTable,
			TxSeq:          seq,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].OuterFamily != out[j].OuterFamily {
			return out[i].OuterFamily < out[j].OuterFamily
		}
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		if out[i].Destination != out[j].Destination {
			return out[i].Destination < out[j].Destination
		}
		if out[i].Key != out[j].Key {
			return out[i].Key < out[j].Key
		}
		return out[i].TransportTable < out[j].TransportTable
	})
	return out
}

// ExportGreTxSeqs snapshots initialized RFC 2890 GRE TX sequence watermarks
// from the running userspace helper for HA peer replication (#20724).
// Returns (nil, nil) when no helper is running or the helper predates
// export_gre_tx_seqs.
func (m *Manager) ExportGreTxSeqs() ([]GreTxSeqWire, error) {
	if m == nil {
		return nil, nil
	}
	greTxSeqStatesMu.Lock()
	var exportHook func() ([]GreTxSeqWire, error)
	if st := greTxSeqStates[m]; st != nil {
		exportHook = st.exportHook
	}
	greTxSeqStatesMu.Unlock()

	m.mu.Lock()
	hasProc := m.proc != nil && m.proc.Process != nil
	procGen := m.procGen
	controlSocket := m.cfg.ControlSocket
	m.mu.Unlock()

	var entries []GreTxSeqWire
	if exportHook != nil {
		var err error
		entries, err = exportHook()
		if err != nil {
			return nil, err
		}
	} else {
		if !hasProc {
			return nil, nil
		}
		greTxSeqStatesMu.Lock()
		if st := greTxSeqStates[m]; st != nil && st.exportUnsupportedGen != 0 && st.exportUnsupportedGen == procGen {
			greTxSeqStatesMu.Unlock()
			return nil, nil
		}
		greTxSeqStatesMu.Unlock()

		resp, err := m.requestDetailedAtSocket(ControlRequest{
			Type:           "export_gre_tx_seqs",
			SuppressStatus: true,
		}, controlSocket)
		if err != nil {
			if strings.Contains(err.Error(), unknownVerbPrefix) {
				greTxSeqStatesMu.Lock()
				st := getGreTxSeqStateLocked(m, true)
				st.exportUnsupportedGen = procGen
				greTxSeqStatesMu.Unlock()
				slog.Debug("userspace: helper predates export_gre_tx_seqs; suppressing for current helper generation",
					"proc_gen", procGen)
				return nil, nil
			}
			return nil, err
		}
		entries = resp.GreTxSeqs
	}

	// #20724: fold locally exported active watermarks into the Manager cache
	// without marking dirty for the current helper generation. This prevents
	// >=2^31 half-space lockout on failback and preserves the active frontier
	// across an active helper restart (procGen change triggers replay).
	if len(entries) > 0 {
		greTxSeqStatesMu.Lock()
		st := getGreTxSeqStateLocked(m, true)
		for _, raw := range entries {
			k, seq, ok := normalizeGreTxSeqEntry(raw)
			if !ok {
				continue
			}
			if cur, exists := st.entries[k]; exists {
				if greTxSeqNewer(seq, cur) {
					st.entries[k] = seq
				}
			} else if len(st.entries) < maxGreTxSeqEntries {
				st.entries[k] = seq
			}
		}
		if !st.dirty && procGen != 0 {
			st.sentGen = procGen
		}
		greTxSeqStatesMu.Unlock()
	}
	return entries, nil
}

// ImportGreTxSeqs merges peer-synced RFC 2890 GRE TX sequence watermarks into
// Manager's monotonic replay cache and pushes them to the running userspace
// helper off-lock (#20724). If the helper is restarting or not yet started,
// replayPendingGreTxSeqsLocked delivers the cached watermarks before the next
// update_ha_state activates any RG.
func (m *Manager) ImportGreTxSeqs(entries []GreTxSeqWire) error {
	if m == nil || len(entries) == 0 {
		return nil
	}

	m.mu.Lock()
	hook := m.controlRequestHook
	hasProc := m.proc != nil && m.proc.Process != nil
	procGen := m.procGen
	controlSocket := m.cfg.ControlSocket
	m.mu.Unlock()

	greTxSeqStatesMu.Lock()
	st := getGreTxSeqStateLocked(m, true)
	changed := false
	for _, raw := range entries {
		k, seq, ok := normalizeGreTxSeqEntry(raw)
		if !ok {
			continue
		}
		if cur, exists := st.entries[k]; exists {
			if !greTxSeqNewer(seq, cur) {
				continue
			}
			st.entries[k] = seq
			changed = true
		} else {
			if len(st.entries) >= maxGreTxSeqEntries {
				continue
			}
			st.entries[k] = seq
			changed = true
		}
	}
	if !changed {
		if !st.dirty && st.sentGen == procGen && procGen != 0 {
			greTxSeqStatesMu.Unlock()
			return nil
		}
	} else {
		st.dirty = true
		st.cacheSeq++
	}
	if (hook == nil && !hasProc) ||
		(st.importUnsupportedGen != 0 && st.importUnsupportedGen == procGen) {
		greTxSeqStatesMu.Unlock()
		return nil
	}
	payload := snapshotGreTxSeqMapSorted(st.entries)
	origSt := st
	cacheSeq := st.cacheSeq
	greTxSeqStatesMu.Unlock()

	if len(payload) == 0 {
		return nil
	}

	req := ControlRequest{
		Type:           "import_gre_tx_seqs",
		SuppressStatus: true,
		GreTxSeqs:      payload,
	}
	if err := m.sendGreTxSeqImportOffLock(req, controlSocket, hook); err != nil {
		if strings.Contains(err.Error(), unknownVerbPrefix) {
			greTxSeqStatesMu.Lock()
			if curSt := greTxSeqStates[m]; curSt == origSt {
				curSt.importUnsupportedGen = procGen
			}
			greTxSeqStatesMu.Unlock()
			slog.Debug("userspace: helper predates import_gre_tx_seqs; suppressing for current helper generation",
				"proc_gen", procGen)
			return nil
		}
		return err
	}

	greTxSeqStatesMu.Lock()
	if curSt := greTxSeqStates[m]; curSt == origSt && curSt.cacheSeq == cacheSeq {
		curSt.sentGen = procGen
		curSt.dirty = false
	}
	greTxSeqStatesMu.Unlock()
	return nil
}

// ClearGreTxSeqCache drops all cached peer GRE TX sequence watermarks for this
// Manager (called on standalone transition or test cleanup, #20724).
func (m *Manager) ClearGreTxSeqCache() {
	if m == nil {
		return
	}
	m.clearGreTxSeqCacheLocked()
}

func (m *Manager) clearGreTxSeqCacheLocked() {
	greTxSeqStatesMu.Lock()
	delete(greTxSeqStates, m)
	greTxSeqStatesMu.Unlock()
}

// replayPendingGreTxSeqsLocked pushes any cached peer GRE TX sequence
// watermarks that have not yet been acknowledged by the current helper
// generation BEFORE update_ha_state activates an RG (#20724). Caller holds m.mu.
func (m *Manager) replayPendingGreTxSeqsLocked() {
	if m == nil || !m.clusterHA {
		return
	}
	if m.controlRequestHook == nil && (m.proc == nil || m.proc.Process == nil) {
		return
	}
	procGen := m.procGen

	greTxSeqStatesMu.Lock()
	st := greTxSeqStates[m]
	if st == nil || len(st.entries) == 0 ||
		(!st.dirty && st.sentGen == procGen && procGen != 0) ||
		(st.importUnsupportedGen != 0 && st.importUnsupportedGen == procGen) {
		greTxSeqStatesMu.Unlock()
		return
	}
	payload := snapshotGreTxSeqMapSorted(st.entries)
	origSt := st
	cacheSeq := st.cacheSeq
	greTxSeqStatesMu.Unlock()

	if len(payload) == 0 {
		return
	}
	req := ControlRequest{
		Type:           "import_gre_tx_seqs",
		SuppressStatus: true,
		GreTxSeqs:      payload,
	}
	if err := m.sendGreTxSeqImportOffLock(req, m.cfg.ControlSocket, m.controlRequestHook); err != nil {
		if strings.Contains(err.Error(), unknownVerbPrefix) {
			greTxSeqStatesMu.Lock()
			if curSt := greTxSeqStates[m]; curSt == origSt {
				curSt.importUnsupportedGen = procGen
			}
			greTxSeqStatesMu.Unlock()
			slog.Debug("userspace: helper predates import_gre_tx_seqs; suppressing for current helper generation",
				"proc_gen", procGen)
			return
		}
		slog.Debug("userspace: pre-activation GRE TX sequence replay failed", "err", err)
		return
	}
	greTxSeqStatesMu.Lock()
	if curSt := greTxSeqStates[m]; curSt == origSt && curSt.cacheSeq == cacheSeq {
		curSt.sentGen = procGen
		curSt.dirty = false
	}
	greTxSeqStatesMu.Unlock()
}

func (m *Manager) sendGreTxSeqImportOffLock(
	req ControlRequest,
	controlSocket string,
	hook func(ControlRequest, *ProcessStatus) error,
) error {
	if hook != nil {
		return hook(req, nil)
	}
	_, err := m.requestDetailedAtSocket(req, controlSocket)
	return err
}
