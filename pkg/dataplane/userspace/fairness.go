package userspace

import (
	"fmt"
	"math"
	"sort"

	"github.com/psaab/xpf/pkg/config"
	fairnesscontract "github.com/psaab/xpf/pkg/fairness"
)

const maxFairnessRSSWorkerSlots = 4096

type CoSFairnessRSSSummary struct {
	Ifindex             int
	QueueID             uint8
	ActiveFlows         uint64
	ActiveWorkers       uint64
	MinWorkerFlows      uint32
	MaxWorkerFlows      uint32
	WorkerFlowCounts    []uint32
	Cstruct             float64
	MaxWorkerFlowShare  float64
	SourceRowsTruncated bool
}

type FairnessRSSExpectation struct {
	Interface      string
	QueueID        uint8
	RSSExpectation string
}

type FairnessRSSExpectationResult struct {
	Interface string
	// Resolved reports whether Interface mapped to a live kernel ifindex
	// in the evaluated status snapshot. When false, Ifindex is the zero
	// value and callers that key on ifindex (e.g. Prometheus gauges) MUST
	// skip the row — two distinct unresolved interface names on the same
	// queue+kind would otherwise collapse to identical ifindex=0 labels
	// and 500 the whole /metrics scrape (#hb166 F2).
	Resolved            bool
	Ifindex             int
	QueueID             uint8
	Expectation         string
	ExpectationKind     string
	ExpectationValue    float64
	HasExpectationValue bool
	Pass                bool
	// Indeterminate reports that neither PASS nor FAIL can be established:
	// the CoS active-flow snapshot was truncated (#9369), so this queue's
	// per-worker distribution may be incomplete. A truncated prefix can flip
	// the verdict in EITHER direction, so it must not be reported as an
	// ordinary FAIL either. Pass is false whenever Indeterminate is true.
	Indeterminate bool
	Reason        string
	ActiveFlows   uint64
	ActiveWorkers uint64
	Cstruct       float64
}

type cosFairnessRSSKey struct {
	ifindex int
	queueID uint8
}

type cosFairnessRSSAggregate struct {
	workerFlows map[uint32]uint32
}

func (a *cosFairnessRSSAggregate) add(workerID uint32, active uint32) {
	if a.workerFlows == nil {
		a.workerFlows = make(map[uint32]uint32)
	}
	a.workerFlows[workerID] += active
}

func (a cosFairnessRSSAggregate) summary(
	key cosFairnessRSSKey,
	workers int,
	truncated bool,
) CoSFairnessRSSSummary {
	workerIDs := make([]uint32, 0, len(a.workerFlows))
	for workerID := range a.workerFlows {
		workerIDs = append(workerIDs, workerID)
	}
	sort.Slice(workerIDs, func(i, j int) bool { return workerIDs[i] < workerIDs[j] })

	workerSlots := boundedFairnessRSSWorkerSlots(workers, len(workerIDs))
	distribution := make([]uint32, workerSlots)
	var overflow []uint32
	for _, workerID := range workerIDs {
		active := a.workerFlows[workerID]
		if workerID < uint32(workerSlots) {
			distribution[workerID] = active
			continue
		}
		if active > 0 {
			overflow = append(overflow, active)
		}
	}
	distribution = append(distribution, overflow...)
	return summarizeCoSFairnessRSSDistribution(key, distribution, truncated)
}

// CoSFairnessRSSSummaries derives the production/operator RSS-structure
// view from the low-frequency per-CoS active-flow snapshot. It is status
// math only: no packet-path state, no locks, no scheduler feedback.
func CoSFairnessRSSSummaries(status ProcessStatus) []CoSFairnessRSSSummary {
	byQueue := make(map[cosFairnessRSSKey]*cosFairnessRSSAggregate)
	for _, row := range status.CoSActiveFlowCounts {
		key := cosFairnessRSSKey{ifindex: row.Ifindex, queueID: row.QueueID}
		agg := byQueue[key]
		if agg == nil {
			agg = &cosFairnessRSSAggregate{}
			byQueue[key] = agg
		}
		agg.add(row.WorkerID, row.ActiveFlowCount)
	}

	keys := make([]cosFairnessRSSKey, 0, len(byQueue))
	for key := range byQueue {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].ifindex != keys[j].ifindex {
			return keys[i].ifindex < keys[j].ifindex
		}
		return keys[i].queueID < keys[j].queueID
	})

	out := make([]CoSFairnessRSSSummary, 0, len(keys))
	for _, key := range keys {
		agg := byQueue[key]
		if agg == nil {
			continue
		}
		summary := agg.summary(key, status.Workers, status.CoSActiveFlowCountsTruncated)
		if summary.ActiveFlows == 0 {
			continue
		}
		out = append(out, summary)
	}
	return out
}

func summarizeCoSFairnessRSSDistribution(
	key cosFairnessRSSKey,
	distribution []uint32,
	truncated bool,
) CoSFairnessRSSSummary {
	var totalActiveFlows uint64
	var activeWorkers uint64
	var minWorkerFlows uint32
	var maxWorkerFlows uint32
	nonZero := make([]uint32, 0, len(distribution))
	for _, active := range distribution {
		if active == 0 {
			continue
		}
		nonZero = append(nonZero, active)
		totalActiveFlows += uint64(active)
		activeWorkers++
		if minWorkerFlows == 0 || active < minWorkerFlows {
			minWorkerFlows = active
		}
		if active > maxWorkerFlows {
			maxWorkerFlows = active
		}
	}
	cstruct := 0.0
	// #20803: compute Cstruct in canonical sorted-count order using the exact
	// algebraic identity for weights w_i=n_i and values v_i=1/n_i (mean=K/N):
	//   Cstruct^2 = (1 / (K^2 * N)) * sum((N - K*n_i)^2 / n_i).
	// Sorting nonZero guarantees permutation invariance across worker IDs and
	// eliminates incremental Welford ULP drift on inclusive threshold boundaries
	// (e.g. [179, 716] and [716, 179] both produce exact 0.75).
	if totalActiveFlows > 0 && activeWorkers > 1 {
		sort.Slice(nonZero, func(i, j int) bool { return nonZero[i] < nonZero[j] })
		nFloat := float64(totalActiveFlows)
		kFloat := float64(activeWorkers)
		var sumScaled float64
		for _, active := range nonZero {
			af := float64(active)
			diff := nFloat - kFloat*af
			sumScaled += (diff * diff) / af
		}
		cstructSq := sumScaled / (kFloat * kFloat * nFloat)
		if cstructSq > 0 {
			cstruct = math.Sqrt(cstructSq)
		}
	}
	maxWorkerFlowShare := 0.0
	if totalActiveFlows > 0 {
		maxWorkerFlowShare = float64(maxWorkerFlows) / float64(totalActiveFlows)
	}
	return CoSFairnessRSSSummary{
		Ifindex:             key.ifindex,
		QueueID:             key.queueID,
		ActiveFlows:         totalActiveFlows,
		ActiveWorkers:       activeWorkers,
		MinWorkerFlows:      minWorkerFlows,
		MaxWorkerFlows:      maxWorkerFlows,
		WorkerFlowCounts:    append([]uint32(nil), distribution...),
		Cstruct:             cstruct,
		MaxWorkerFlowShare:  maxWorkerFlowShare,
		SourceRowsTruncated: truncated,
	}
}

func FairnessRSSExpectationsFromConfig(cfg *config.Config) []FairnessRSSExpectation {
	if cfg == nil || cfg.ClassOfService == nil {
		return nil
	}
	out := make([]FairnessRSSExpectation, 0, len(cfg.ClassOfService.FairnessExpectations))
	for _, row := range cfg.ClassOfService.FairnessExpectations {
		if row == nil {
			continue
		}
		out = append(out, FairnessRSSExpectation{
			Interface:      row.Interface,
			QueueID:        row.QueueID,
			RSSExpectation: row.RSSExpectation,
		})
	}
	return out
}

// fairnessInterfaceIfindexMap resolves stable interface names to the
// current kernel ifindex from the live status snapshot. The mapping is
// re-read every evaluation, so a name-keyed rss-expectation always tracks
// the named interface across NIC re-enumeration (#hb166 G-9). Both the
// CoS-interface list and the binding list are consulted so an interface
// with active egress CoS queues resolves even if it carries no explicit
// CoS shaping binding.
func fairnessInterfaceIfindexMap(status ProcessStatus) map[string]int {
	m := make(map[string]int)
	for _, ci := range status.CoSInterfaces {
		if ci.InterfaceName != "" && ci.Ifindex > 0 {
			m[ci.InterfaceName] = ci.Ifindex
		}
	}
	for _, b := range status.Bindings {
		if b.Interface != "" && b.Ifindex > 0 {
			if _, ok := m[b.Interface]; !ok {
				m[b.Interface] = b.Ifindex
			}
		}
	}
	return m
}

func EvaluateFairnessRSSExpectations(
	status ProcessStatus,
	expectations []FairnessRSSExpectation,
) []FairnessRSSExpectationResult {
	if len(expectations) == 0 {
		return nil
	}
	summaries := CoSFairnessRSSSummaries(status)
	byQueue := make(map[cosFairnessRSSKey]CoSFairnessRSSSummary, len(summaries))
	for _, summary := range summaries {
		byQueue[cosFairnessRSSKey{ifindex: summary.Ifindex, queueID: summary.QueueID}] = summary
	}
	// #hb166 G-9: resolve each expectation's stable interface name to its
	// current kernel ifindex from THIS snapshot, so the queue lookup
	// tracks the named interface even after NIC re-enumeration.
	nameToIfindex := fairnessInterfaceIfindexMap(status)
	out := make([]FairnessRSSExpectationResult, 0, len(expectations))
	for _, expectation := range expectations {
		parsed, err := fairnesscontract.ParseRSSExpectation(expectation.RSSExpectation)
		ifindex, resolved := nameToIfindex[expectation.Interface]
		key := cosFairnessRSSKey{ifindex: ifindex, queueID: expectation.QueueID}
		var summary CoSFairnessRSSSummary
		if s, ok := byQueue[key]; ok && resolved {
			summary = s
		} else {
			summary = summarizeCoSFairnessRSSDistribution(
				key,
				make([]uint32, boundedFairnessRSSWorkerSlots(status.Workers, 0)),
				status.CoSActiveFlowCountsTruncated,
			)
		}
		result := fairnesscontract.RSSExpectationResult{Pass: false, Reason: errString(err)}
		indeterminate := false
		canonical := expectation.RSSExpectation
		kind := "invalid"
		var value float64
		hasValue := false
		if err != nil {
			// parse error already captured in result.Reason
		} else if !resolved {
			// Named interface is not present in the current dataplane
			// snapshot; report it rather than silently judging ifindex 0.
			canonical = parsed.Canonical()
			kind = parsed.MetricKind()
			value, hasValue = parsed.MetricValue()
			result = fairnesscontract.RSSExpectationResult{
				Pass:   false,
				Reason: fmt.Sprintf("interface %q not present in dataplane status", expectation.Interface),
			}
		} else {
			canonical = parsed.Canonical()
			kind = parsed.MetricKind()
			value, hasValue = parsed.MetricValue()
			result = fairnesscontract.EvaluateRSSExpectation(
				parsed,
				summary.WorkerFlowCounts,
				summary.Cstruct,
				fairnessRSSTotalWorkers(status.Workers, len(summary.WorkerFlowCounts)),
			)
			// #9369: a truncated snapshot retains only a PREFIX of the sorted
			// (ifindex, queue, worker) rows, so a resolved queue can arrive with
			// part of its distribution missing, or with none of it. A verdict
			// computed from that prefix can be a false PASS or a false FAIL, so
			// every constrained expectation is INDETERMINATE while the snapshot is
			// truncated. `any` constrains nothing and still evaluates. This is the
			// same posture as the throughput path, which excludes truncated
			// active-worker counts (fairness_throughput.go). The flag is
			// snapshot-global, so a queue whose rows were fully retained is also
			// held indeterminate: conservative, never wrong.
			if summary.SourceRowsTruncated && parsed.Kind != fairnesscontract.RSSExpectationAny {
				indeterminate = true
				result = fairnesscontract.RSSExpectationResult{
					Pass: false,
					Reason: "indeterminate: CoS active-flow snapshot truncated; this queue's per-worker " +
						"distribution may be incomplete, so neither PASS nor FAIL can be established",
				}
			}
		}
		out = append(out, FairnessRSSExpectationResult{
			Interface:           expectation.Interface,
			Resolved:            resolved,
			Ifindex:             ifindex,
			QueueID:             expectation.QueueID,
			Expectation:         canonical,
			ExpectationKind:     kind,
			ExpectationValue:    value,
			HasExpectationValue: hasValue,
			Pass:                result.Pass,
			Indeterminate:       indeterminate,
			Reason:              result.Reason,
			ActiveFlows:         summary.ActiveFlows,
			ActiveWorkers:       summary.ActiveWorkers,
			Cstruct:             summary.Cstruct,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Interface != out[j].Interface {
			return out[i].Interface < out[j].Interface
		}
		if out[i].QueueID != out[j].QueueID {
			return out[i].QueueID < out[j].QueueID
		}
		return out[i].Expectation < out[j].Expectation
	})
	return out
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func boundedFairnessRSSWorkerSlots(workers int, fallback int) int {
	if workers > 0 {
		if workers > maxFairnessRSSWorkerSlots {
			return maxFairnessRSSWorkerSlots
		}
		return workers
	}
	if fallback < 0 {
		return 0
	}
	if fallback > maxFairnessRSSWorkerSlots {
		return maxFairnessRSSWorkerSlots
	}
	return fallback
}

func fairnessRSSTotalWorkers(workers int, fallback int) uint32 {
	return uint32(boundedFairnessRSSWorkerSlots(workers, fallback))
}
