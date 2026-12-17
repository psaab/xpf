package userspace

import (
	"math"
	"sort"
	"time"
)

const (
	defaultFairnessThroughputWindow = 30 * time.Second
	// defaultFairnessThroughputMaxBaselines bounds w.prev under rapid
	// short-lived flow churn inside a single rolling window (#19558). Normal
	// untruncated snapshots hold at most 256 flows/binding, so 16384 retains
	// multiple bindings' worth of sparse/stalled baselines across scrapes
	// without allowing unbounded collector memory growth under port-scan or
	// high-frequency scrape churn.
	defaultFairnessThroughputMaxBaselines = 16384
)

type FairnessThroughputSummary struct {
	Ifindex           int
	QueueID           uint8
	FlowCount         int
	ObservedCoV       float64
	Saturated         bool
	StarvedFlowsTotal uint64
	WindowSeconds     float64
	ObservedBytes     uint64
	SourceTruncated   bool
	EqualFlowEstimate FairnessEqualFlowEstimate
}

// FairnessEqualFlowEstimate is a measurement-only model for #1304's
// equal-flow mode. It computes the per-worker caps that would align
// delivered per-flow rates to the slowest sampled active worker in the
// current rolling window. The result is telemetry only; no scheduler
// path reads it.
type FairnessEqualFlowEstimate struct {
	Valid                  bool
	TargetPerFlowBPS       float64
	ObservedBPS            float64
	CappedBPS              float64
	SuppressedBPS          float64
	ThroughputLossRatio    float64
	ActiveWorkers          int
	SampledActiveWorkers   int
	UnsampledActiveWorkers int
	Workers                []FairnessEqualFlowWorkerEstimate
}

type FairnessEqualFlowWorkerEstimate struct {
	WorkerID        uint32
	ActiveFlows     uint32
	ObservedBytes   uint64
	ObservedBPS     float64
	ObservedPerFlow float64
	CapBPS          float64
	SuppressedBPS   float64
}

// FairnessThroughputWindow tracks rolling per-queue per-flow throughput deltas
// from periodic FlowWorkerMap snapshots. FairnessThroughputWindow is not
// concurrency-safe; callers must serialize calls to Update (satisfied in
// production by xpfCollector.mu).
type FairnessThroughputWindow struct {
	window        time.Duration
	maxBaselines  int
	lastUpdate    time.Time
	prev          map[fairnessFlowCounterKey]fairnessFlowThroughputBaseline
	queues        map[fairnessQueueKey]*fairnessQueueThroughputWindow
	starvedTotals map[fairnessQueueKey]uint64 // monotonic per-configured-queue totals (#20643)
}

// fairnessFlowCounterKey identifies one FlowCacheEntry's monotonic
// ObservedBytes counter independent of its current CoS queueID (#13077,
// #13091, #19558). Because BA DSCP/PCP reclassification mutates queueID on
// the same FlowCacheEntry without resetting ObservedBytes, w.prev is keyed
// without queueID and records the last seen queueID in the baseline value so
// queue migration immediately supersedes the prior queue's baseline.
type fairnessFlowCounterKey struct {
	ifindex int
	tuple   FlowTupleStatus
	worker  uint32
	slot    uint32
}

type fairnessFlowThroughputBaseline struct {
	queueID  uint8
	bytes    uint64
	lastSeen time.Time
}

type fairnessQueueKey struct {
	ifindex int
	queueID uint8
}

// fairnessFlowThroughputKey identifies one ObservedBytes counter, not
// one wire tuple. #13091: the coordinator concatenates per-binding
// flow cache snapshots without deduplicating (egress_ifindex,
// cos_queue_id, forward_wire_key), so the same tuple can be reported by
// several bindings (RSS re-steer, multi-queue ingress, hairpin). Each
// such row is an independent counter: keying on (queue, tuple) alone
// made the rows overwrite w.prev in place within a single Update, so
// every scrape after the first re-derived a bogus "reset" delta and
// fabricated phantom throughput from completely static counters.
// worker + slot pin the key to the owning binding, restoring the
// invariant that a counter's delta is measured against its own prior
// scrape value.
type fairnessFlowThroughputKey struct {
	queue  fairnessQueueKey
	tuple  FlowTupleStatus
	worker uint32
	slot   uint32
}

type fairnessThroughputSample struct {
	at           time.Time
	duration     time.Duration
	deltas       map[fairnessFlowThroughputKey]uint64
	workerDeltas map[uint32]uint64
}

type fairnessQueueThroughputWindow struct {
	samples       []fairnessThroughputSample
	bytesByFlow   map[fairnessFlowThroughputKey]uint64
	bytesByWorker map[uint32]uint64
	starvedFlows  map[fairnessFlowThroughputKey]struct{}
	starvedTotal  uint64
}

func NewFairnessThroughputWindow(window time.Duration) *FairnessThroughputWindow {
	if window <= 0 {
		window = defaultFairnessThroughputWindow
	}
	return &FairnessThroughputWindow{
		window:        window,
		maxBaselines:  defaultFairnessThroughputMaxBaselines,
		prev:          make(map[fairnessFlowCounterKey]fairnessFlowThroughputBaseline),
		queues:        make(map[fairnessQueueKey]*fairnessQueueThroughputWindow),
		starvedTotals: make(map[fairnessQueueKey]uint64),
	}
}

func (w *FairnessThroughputWindow) Update(now time.Time, status ProcessStatus) []FairnessThroughputSummary {
	if w == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	if w.window <= 0 {
		w.window = defaultFairnessThroughputWindow
	}
	if w.maxBaselines <= 0 {
		w.maxBaselines = defaultFairnessThroughputMaxBaselines
	}
	if w.prev == nil {
		w.prev = make(map[fairnessFlowCounterKey]fairnessFlowThroughputBaseline)
	}
	if w.queues == nil {
		w.queues = make(map[fairnessQueueKey]*fairnessQueueThroughputWindow)
	}
	if w.starvedTotals == nil {
		w.starvedTotals = make(map[fairnessQueueKey]uint64)
	}
	configuredQueues := make(map[fairnessQueueKey]struct{})
	for _, ifc := range status.CoSInterfaces {
		if ifc.Ifindex <= 0 {
			continue
		}
		for _, q := range ifc.Queues {
			if q.QueueID < 0 || q.QueueID > 255 {
				continue
			}
			configuredQueues[fairnessQueueKey{ifindex: ifc.Ifindex, queueID: uint8(q.QueueID)}] = struct{}{}
		}
	}

	prevLastUpdate := w.lastUpdate
	duration := time.Duration(0)
	if !prevLastUpdate.IsZero() && now.After(prevLastUpdate) {
		duration = now.Sub(prevLastUpdate)
	}
	w.lastUpdate = now

	if status.FlowWorkerMapTruncated {
		w.resetWindowState()
		return nil
	}

	cutoff := now.Add(-w.window)
	queueRates := fairnessQueueTransmitRates(status)
	workerSlots := uint32(boundedFairnessRSSWorkerSlots(status.Workers, maxFairnessRSSWorkerSlots))
	var activeWorkerFlows map[fairnessQueueKey]map[uint32]uint32
	if !status.CoSActiveFlowCountsTruncated {
		activeWorkerFlows = fairnessQueueActiveWorkerFlows(status, workerSlots)
	}
	seen := make(map[fairnessFlowCounterKey]struct{}, len(status.FlowWorkerMap))
	// currentQueues holds the (ifindex, queueID) identities observed in
	// THIS status. A queue state is only ever created from a FlowWorkerMap
	// row (or retained while its flows hold w.prev baselines), so this set
	// plus baselineQueues is the authoritative "still live" signal used to
	// decide retirement of vanished identities below.
	currentQueues := make(map[fairnessQueueKey]struct{})
	sampleQueues := make(map[fairnessQueueKey]struct{}, len(w.queues))
	for queue := range w.queues {
		sampleQueues[queue] = struct{}{}
	}
	sampleDeltas := make(map[fairnessQueueKey]map[fairnessFlowThroughputKey]uint64)
	sampleWorkerDeltas := make(map[fairnessQueueKey]map[uint32]uint64)
	for _, row := range status.FlowWorkerMap {
		if row.CoSQueueID == nil || row.EgressIfindex == 0 {
			continue
		}
		tuple := row.ForwardWireKey
		if tuple == (FlowTupleStatus{}) {
			tuple = row.SessionKey
		}
		queueKey := fairnessQueueKey{ifindex: row.EgressIfindex, queueID: *row.CoSQueueID}
		counterKey := fairnessFlowCounterKey{
			ifindex: row.EgressIfindex,
			tuple:   tuple,
			worker:  row.WorkerID,
			slot:    row.Slot,
		}
		key := fairnessFlowThroughputKey{
			queue:  queueKey,
			tuple:  tuple,
			worker: row.WorkerID,
			slot:   row.Slot,
		}
		sampleQueues[queueKey] = struct{}{}
		currentQueues[queueKey] = struct{}{}
		seen[counterKey] = struct{}{}
		previous, ok := w.prev[counterKey]
		w.prev[counterKey] = fairnessFlowThroughputBaseline{
			queueID:  queueKey.queueID,
			bytes:    row.ObservedBytes,
			lastSeen: now,
		}
		// #19558: retain baselines across transient snapshot absences within
		// w.window so sparse or CoS-stalled flows (inter-packet gaps longer
		// than the dataplane's ~650 ms active-flow debug window) yield their
		// cumulative ObservedBytes delta on reappearance instead of being
		// endlessly re-baselined. A baseline from the immediately preceding
		// scrape also stays valid across scrape intervals longer than w.window;
		// an absent baseline aged >= w.window expires and re-baselines cleanly.
		// Requiring previous.queueID == queueKey.queueID ensures a BA-reclassified
		// flow (#13077) re-baselines on its new queue instead of attributing
		// prior-queue bytes across queues.
		validBaseline := ok &&
			previous.queueID == queueKey.queueID &&
			(previous.lastSeen.Equal(prevLastUpdate) || previous.lastSeen.After(cutoff))
		if duration <= 0 || !validBaseline {
			continue
		}
		delta := uint64(0)
		if row.ObservedBytes >= previous.bytes {
			delta = row.ObservedBytes - previous.bytes
		} else {
			delta = row.ObservedBytes
		}
		if delta == 0 {
			continue
		}
		deltas := sampleDeltas[queueKey]
		if deltas == nil {
			deltas = make(map[fairnessFlowThroughputKey]uint64)
			sampleDeltas[queueKey] = deltas
		}
		deltas[key] += delta
		if row.WorkerID < workerSlots {
			workerDeltas := sampleWorkerDeltas[queueKey]
			if workerDeltas == nil {
				workerDeltas = make(map[uint32]uint64)
				sampleWorkerDeltas[queueKey] = workerDeltas
			}
			workerDeltas[row.WorkerID] += delta
		}
	}
	baselineQueues := w.pruneBaselines(seen, cutoff)
	for queue := range baselineQueues {
		sampleQueues[queue] = struct{}{}
	}

	if duration > 0 {
		for queue := range sampleQueues {
			state := w.queueState(queue)
			state.addSample(fairnessThroughputSample{
				at:           now,
				duration:     duration,
				deltas:       sampleDeltas[queue],
				workerDeltas: sampleWorkerDeltas[queue],
			})
		}
	}
	// Prune expired samples, then retire queue identities that have
	// vanished from the current status, hold no retained w.prev baselines,
	// AND hold no live telemetry. Keeping w.queues[q] alive while any flow
	// on q holds a retained w.prev baseline (#19558) preserves the elapsed
	// wall-clock windowSeconds across transient absences so a reappearing
	// sparse flow's cumulative delta is divided by the true elapsed window
	// rather than a single scrape interval (avoiding false saturation and
	// BPS inflation). Once absent for >= w.window, both w.prev baselines
	// and rolling samples expire on the same cutoff, retiring the queue
	// identity and bounding memory identically to #5100.
	for key, state := range w.queues {
		state.prune(cutoff)
		_, current := currentQueues[key]
		_, hasBaseline := baselineQueues[key]
		if !current && !hasBaseline && state.isDrained() {
			if state.starvedTotal > w.starvedTotals[key] {
				w.starvedTotals[key] = state.starvedTotal
			}
			delete(w.queues, key)
			if _, configured := configuredQueues[key]; !configured {
				delete(w.starvedTotals, key)
			}
		}
	}
	// Reclaim retained starvation totals for queues removed from CoSInterfaces (#20643).
	for key := range w.starvedTotals {
		if _, configured := configuredQueues[key]; configured {
			continue
		}
		if _, active := w.queues[key]; active {
			continue
		}
		delete(w.starvedTotals, key)
	}

	keys := make([]fairnessQueueKey, 0, len(w.queues))
	for key := range w.queues {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].ifindex != keys[j].ifindex {
			return keys[i].ifindex < keys[j].ifindex
		}
		return keys[i].queueID < keys[j].queueID
	})

	out := make([]FairnessThroughputSummary, 0, len(keys))
	for _, key := range keys {
		state := w.queues[key]
		if state == nil || len(state.bytesByFlow) == 0 {
			continue
		}
		summary := state.summary(key, queueRates[key], activeWorkerFlows[key])
		out = append(out, summary)
	}
	return out
}

func (w *FairnessThroughputWindow) pruneBaselines(
	seen map[fairnessFlowCounterKey]struct{},
	cutoff time.Time,
) map[fairnessQueueKey]struct{} {
	for key, baseline := range w.prev {
		if _, ok := seen[key]; ok {
			continue
		}
		if !baseline.lastSeen.After(cutoff) {
			delete(w.prev, key)
		}
	}
	if len(w.prev) > w.maxBaselines {
		w.evictOldestUnseenBaselines(seen, len(w.prev)-w.maxBaselines)
	}
	baselineQueues := make(map[fairnessQueueKey]struct{}, len(w.queues))
	for key, baseline := range w.prev {
		baselineQueues[fairnessQueueKey{ifindex: key.ifindex, queueID: baseline.queueID}] = struct{}{}
	}
	return baselineQueues
}

// evictOldestUnseenBaselines trims excess unseen baselines by bucketing on
// lastSeen timestamp, dropping whole oldest timestamp buckets first and
// sorting only the single boundary timestamp bucket for deterministic
// oldest-then-key eviction without sorting all retained baselines on each
// scrape.
func (w *FairnessThroughputWindow) evictOldestUnseenBaselines(
	seen map[fairnessFlowCounterKey]struct{},
	excess int,
) {
	if excess <= 0 {
		return
	}
	buckets := make(map[time.Time][]fairnessFlowCounterKey)
	unseenCount := 0
	for key, baseline := range w.prev {
		if _, ok := seen[key]; ok {
			continue
		}
		ts := baseline.lastSeen.UTC().Round(0)
		buckets[ts] = append(buckets[ts], key)
		unseenCount++
	}
	if unseenCount <= excess {
		for _, keys := range buckets {
			for _, key := range keys {
				delete(w.prev, key)
			}
		}
		return
	}
	timestamps := make([]time.Time, 0, len(buckets))
	for ts := range buckets {
		timestamps = append(timestamps, ts)
	}
	sort.Slice(timestamps, func(i, j int) bool {
		return timestamps[i].Before(timestamps[j])
	})
	remaining := excess
	for _, ts := range timestamps {
		keys := buckets[ts]
		if len(keys) <= remaining {
			for _, key := range keys {
				delete(w.prev, key)
			}
			remaining -= len(keys)
			if remaining == 0 {
				return
			}
			continue
		}
		sort.Slice(keys, func(i, j int) bool {
			return fairnessFlowCounterKeyLess(keys[i], keys[j])
		})
		for _, key := range keys[:remaining] {
			delete(w.prev, key)
		}
		return
	}
}

func fairnessFlowCounterKeyLess(a, b fairnessFlowCounterKey) bool {
	if a.ifindex != b.ifindex {
		return a.ifindex < b.ifindex
	}
	if a.worker != b.worker {
		return a.worker < b.worker
	}
	if a.slot != b.slot {
		return a.slot < b.slot
	}
	if a.tuple.AddrFamily != b.tuple.AddrFamily {
		return a.tuple.AddrFamily < b.tuple.AddrFamily
	}
	if a.tuple.Protocol != b.tuple.Protocol {
		return a.tuple.Protocol < b.tuple.Protocol
	}
	if a.tuple.SrcIP != b.tuple.SrcIP {
		return a.tuple.SrcIP < b.tuple.SrcIP
	}
	if a.tuple.DstIP != b.tuple.DstIP {
		return a.tuple.DstIP < b.tuple.DstIP
	}
	if a.tuple.SrcPort != b.tuple.SrcPort {
		return a.tuple.SrcPort < b.tuple.SrcPort
	}
	return a.tuple.DstPort < b.tuple.DstPort
}

func (w *FairnessThroughputWindow) resetWindowState() {
	w.lastUpdate = time.Time{}
	clear(w.prev)
	for _, state := range w.queues {
		state.samples = nil
		clear(state.bytesByFlow)
		clear(state.bytesByWorker)
		clear(state.starvedFlows)
	}
}

func (w *FairnessThroughputWindow) queueState(key fairnessQueueKey) *fairnessQueueThroughputWindow {
	state := w.queues[key]
	if state == nil {
		state = &fairnessQueueThroughputWindow{
			bytesByFlow:   make(map[fairnessFlowThroughputKey]uint64),
			bytesByWorker: make(map[uint32]uint64),
			starvedFlows:  make(map[fairnessFlowThroughputKey]struct{}),
			starvedTotal:  w.starvedTotals[key],
		}
		w.queues[key] = state
	}
	return state
}

func (q *fairnessQueueThroughputWindow) addSample(sample fairnessThroughputSample) {
	if q.bytesByFlow == nil {
		q.bytesByFlow = make(map[fairnessFlowThroughputKey]uint64)
	}
	if q.bytesByWorker == nil {
		q.bytesByWorker = make(map[uint32]uint64)
	}
	if q.starvedFlows == nil {
		q.starvedFlows = make(map[fairnessFlowThroughputKey]struct{})
	}
	q.samples = append(q.samples, sample)
	for flow, delta := range sample.deltas {
		q.bytesByFlow[flow] += delta
	}
	for workerID, delta := range sample.workerDeltas {
		q.bytesByWorker[workerID] += delta
	}
}

// isDrained reports whether the queue window holds no live telemetry:
// no accumulated flow bytes, worker bytes, or starvation records. A
// drained queue's remaining samples slice can only contain empty
// idle-advancement entries, which contribute nothing to any summary
// (the scrape skips queues whose bytesByFlow is empty). Callers retire a
// drained queue that is also absent from the current active set so
// vanished identities do not accumulate for the process lifetime.
func (q *fairnessQueueThroughputWindow) isDrained() bool {
	return len(q.bytesByFlow) == 0 &&
		len(q.bytesByWorker) == 0 &&
		len(q.starvedFlows) == 0
}

func (q *fairnessQueueThroughputWindow) prune(cutoff time.Time) {
	keepFrom := 0
	for keepFrom < len(q.samples) && !q.samples[keepFrom].at.After(cutoff) {
		for flow, delta := range q.samples[keepFrom].deltas {
			if q.bytesByFlow[flow] <= delta {
				delete(q.bytesByFlow, flow)
			} else {
				q.bytesByFlow[flow] -= delta
			}
		}
		for workerID, delta := range q.samples[keepFrom].workerDeltas {
			if q.bytesByWorker[workerID] <= delta {
				delete(q.bytesByWorker, workerID)
			} else {
				q.bytesByWorker[workerID] -= delta
			}
		}
		keepFrom++
	}
	if keepFrom > 0 {
		remaining := len(q.samples) - keepFrom
		copy(q.samples, q.samples[keepFrom:])
		// #20876: zero obsolete tail slots so expired sample maps become GC-eligible.
		clear(q.samples[remaining:])
		q.samples = q.samples[:remaining]
	}
	for flow := range q.starvedFlows {
		if _, ok := q.bytesByFlow[flow]; !ok {
			delete(q.starvedFlows, flow)
		}
	}
}

func (q *fairnessQueueThroughputWindow) summary(
	key fairnessQueueKey,
	transmitRateBytes uint64,
	activeWorkerFlows map[uint32]uint32,
) FairnessThroughputSummary {
	var totalBytes uint64
	values := make([]float64, 0, len(q.bytesByFlow))
	for _, bytes := range q.bytesByFlow {
		if bytes == 0 {
			continue
		}
		totalBytes += bytes
		values = append(values, float64(bytes))
	}
	windowSeconds := q.windowSeconds()
	observedCoV := coefficientOfVariation(values)
	saturated := false
	if transmitRateBytes > 0 && windowSeconds > 0 {
		observedRate := float64(totalBytes) / windowSeconds
		saturated = observedRate >= 0.95*float64(transmitRateBytes)
	}
	q.markStarved(values)
	return FairnessThroughputSummary{
		Ifindex:           key.ifindex,
		QueueID:           key.queueID,
		FlowCount:         len(values),
		ObservedCoV:       observedCoV,
		Saturated:         saturated,
		StarvedFlowsTotal: q.starvedTotal,
		WindowSeconds:     windowSeconds,
		ObservedBytes:     totalBytes,
		EqualFlowEstimate: q.equalFlowEstimate(windowSeconds, activeWorkerFlows),
	}
}

func (q *fairnessQueueThroughputWindow) equalFlowEstimate(
	windowSeconds float64,
	activeWorkerFlows map[uint32]uint32,
) FairnessEqualFlowEstimate {
	if windowSeconds <= 0 || len(activeWorkerFlows) == 0 {
		return FairnessEqualFlowEstimate{}
	}

	workerIDs := make([]uint32, 0, len(activeWorkerFlows))
	for workerID, activeFlows := range activeWorkerFlows {
		if activeFlows > 0 {
			workerIDs = append(workerIDs, workerID)
		}
	}
	sort.Slice(workerIDs, func(i, j int) bool { return workerIDs[i] < workerIDs[j] })
	if len(workerIDs) == 0 {
		return FairnessEqualFlowEstimate{}
	}

	estimate := FairnessEqualFlowEstimate{
		ActiveWorkers: len(workerIDs),
		Workers:       make([]FairnessEqualFlowWorkerEstimate, 0, len(workerIDs)),
	}
	targetPerFlowBPS := 0.0
	for _, workerID := range workerIDs {
		activeFlows := activeWorkerFlows[workerID]
		observedBytes := q.bytesByWorker[workerID]
		observedBPS := float64(observedBytes) * 8.0 / windowSeconds
		estimate.ObservedBPS += observedBPS
		worker := FairnessEqualFlowWorkerEstimate{
			WorkerID:      workerID,
			ActiveFlows:   activeFlows,
			ObservedBytes: observedBytes,
			ObservedBPS:   observedBPS,
		}
		if observedBytes == 0 {
			estimate.UnsampledActiveWorkers++
			estimate.Workers = append(estimate.Workers, worker)
			continue
		}
		worker.ObservedPerFlow = observedBPS / float64(activeFlows)
		if estimate.SampledActiveWorkers == 0 || worker.ObservedPerFlow < targetPerFlowBPS {
			targetPerFlowBPS = worker.ObservedPerFlow
		}
		estimate.SampledActiveWorkers++
		estimate.Workers = append(estimate.Workers, worker)
	}
	if estimate.SampledActiveWorkers < 2 || targetPerFlowBPS <= 0 {
		return estimate
	}

	estimate.Valid = true
	estimate.TargetPerFlowBPS = targetPerFlowBPS
	for i := range estimate.Workers {
		worker := &estimate.Workers[i]
		if worker.ActiveFlows == 0 {
			continue
		}
		worker.CapBPS = targetPerFlowBPS * float64(worker.ActiveFlows)
		if worker.ObservedBPS > worker.CapBPS {
			worker.SuppressedBPS = worker.ObservedBPS - worker.CapBPS
		}
		estimate.SuppressedBPS += worker.SuppressedBPS
		estimate.CappedBPS += worker.ObservedBPS - worker.SuppressedBPS
	}
	if estimate.ObservedBPS > 0 {
		estimate.ThroughputLossRatio = estimate.SuppressedBPS / estimate.ObservedBPS
	}
	return estimate
}

func (q *fairnessQueueThroughputWindow) windowSeconds() float64 {
	var total time.Duration
	for _, sample := range q.samples {
		total += sample.duration
	}
	return total.Seconds()
}

func (q *fairnessQueueThroughputWindow) markStarved(values []float64) {
	if len(values) < 2 {
		return
	}
	var total float64
	for _, value := range values {
		total += value
	}
	if total <= 0 {
		return
	}
	threshold := (total / float64(len(values))) * 0.01
	for flow, bytes := range q.bytesByFlow {
		if bytes == 0 || float64(bytes) >= threshold {
			continue
		}
		if _, ok := q.starvedFlows[flow]; ok {
			continue
		}
		q.starvedFlows[flow] = struct{}{}
		q.starvedTotal++
	}
}

func coefficientOfVariation(values []float64) float64 {
	if len(values) < 2 {
		return 0
	}
	var mean float64
	var m2 float64
	for i, value := range values {
		delta := value - mean
		mean += delta / float64(i+1)
		m2 += delta * (value - mean)
	}
	if mean <= 0 {
		return 0
	}
	variance := m2 / float64(len(values))
	if variance <= 0 {
		return 0
	}
	return math.Sqrt(variance) / mean
}

func fairnessQueueTransmitRates(status ProcessStatus) map[fairnessQueueKey]uint64 {
	out := make(map[fairnessQueueKey]uint64)
	for _, iface := range status.CoSInterfaces {
		for _, queue := range iface.Queues {
			if queue.QueueID < 0 || queue.QueueID > 255 {
				continue
			}
			rate := queue.TransmitRateBytes
			if rate == 0 {
				rate = iface.ShapingRateBytes
			}
			out[fairnessQueueKey{ifindex: iface.Ifindex, queueID: uint8(queue.QueueID)}] = rate
		}
	}
	return out
}

func fairnessQueueActiveWorkerFlows(status ProcessStatus, workerSlots uint32) map[fairnessQueueKey]map[uint32]uint32 {
	out := make(map[fairnessQueueKey]map[uint32]uint32)
	for _, row := range status.CoSActiveFlowCounts {
		if row.ActiveFlowCount == 0 || row.WorkerID >= workerSlots {
			continue
		}
		key := fairnessQueueKey{ifindex: row.Ifindex, queueID: row.QueueID}
		workers := out[key]
		if workers == nil {
			workers = make(map[uint32]uint32)
			out[key] = workers
		}
		workers[row.WorkerID] += row.ActiveFlowCount
	}
	return out
}
