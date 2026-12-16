// Package daemon implements the xpf daemon lifecycle.
//
// This file implements the pure elephant-flow rebalance planning logic for
// hardware SIOCETHTOOL ntuple RX-ring steering (flow_steering.go).
package daemon

import (
	"math"
	"sort"
	"time"
)

const (
	flowSteerCPUSatHigh        = 0.80
	flowSteerCPUSatLow         = 0.65
	flowSteerCPUSkewHysteresis = 0.85
)

type activeElephant struct {
	tuple         flowSteerTuple
	queueID       uint32
	rateBPS       float64
	observedBytes uint64
}

type plannedSteerMove struct {
	fromQueue  uint32
	toQueue    uint32
	tuple      flowSteerTuple
	hasOldRule bool
	oldRuleID  uint32
	isCPUSkew  bool
}

type managedFlowRule struct {
	ruleID             uint32
	targetQueue        uint32
	steeredAt          time.Time
	lastActiveAt       time.Time
	steeredSnap        uint64
	missedTicks        int
	truncatedIdleTicks int
}

func betterElephantObservation(cand, existing activeElephant, rule *managedFlowRule) bool {
	if cand.rateBPS != existing.rateBPS {
		return cand.rateBPS > existing.rateBPS
	}
	if rule != nil {
		candMatches := cand.queueID == rule.targetQueue
		existingMatches := existing.queueID == rule.targetQueue
		if candMatches != existingMatches {
			return candMatches
		}
	}
	if cand.observedBytes != existing.observedBytes {
		return cand.observedBytes > existing.observedBytes
	}
	return cand.queueID < existing.queueID
}

// planRebalanceMoves computes up to len(validQueues) greedy elephant-flow
// moves for one physical interface in a single snapshot:
//
//   - Count-skew moves fire whenever maxCount - minCount >= 2 (which also
//     covers maxCount >= 2 && minCount == 0), converging [1, 2, 3, 6, 0, 0]
//     to [2, 2, 2, 2, 2, 2] in one tick.
//   - CPU-assisted moves (maxCount >= 2 && maxCount - minCount == 1 with
//     maxCPU >= 0.80 && minCPU <= 0.65) require:
//     (a) at least one fresh 1 Hz WorkerRuntime epoch since the last move
//     involving either maxQ or minQ (workerCPUEpoch > lastCPUMoveEpoch[q]),
//     (b) a candidate flow f whose move strictly reduces peak queue rate
//     with hysteresis: sumRate(minQ) + f.rateBPS < 0.85 * sumRate(maxQ)
//     (preventing perpetual ping-pong on homogeneous [2, 1] flows), and
//     (c) best-fit selection minimizing max(sumRate(maxQ)-f, sumRate(minQ)+f).
func planRebalanceMoves(
	validQueues []uint32,
	queueToWorker map[uint32]uint32,
	workerCPU map[uint32]float64,
	workerCPUEpoch uint64,
	lastCPUMoveEpoch map[uint32]uint64,
	elephantsByQueue map[uint32][]activeElephant,
	managed map[flowSteerTuple]*managedFlowRule,
	ineffectiveUntil map[flowSteerTuple]time.Time,
	unsupportedFlowTypes map[string]bool,
	now time.Time,
) []plannedSteerMove {
	if len(validQueues) < 2 {
		return nil
	}

	simCounts := make(map[uint32]int, len(validQueues))
	simRates := make(map[uint32]float64, len(validQueues))
	candidates := make(map[uint32][]activeElephant, len(validQueues))
	for _, q := range validQueues {
		list := append([]activeElephant(nil), elephantsByQueue[q]...)
		simCounts[q] = len(list)
		var rateSum float64
		for _, el := range list {
			rateSum += el.rateBPS
		}
		simRates[q] = rateSum
		sortQueueMoveCandidates(list, q, managed)
		candidates[q] = list
	}

	activeRuleCount := len(managed)
	movedTuples := make(map[flowSteerTuple]bool)
	cpuShedDone := make(map[uint32]bool)
	moves := make([]plannedSteerMove, 0, len(validQueues))

	cpuOf := func(q uint32) (float64, bool) {
		wid, ok := queueToWorker[q]
		if !ok {
			return 0, false
		}
		util, ok := workerCPU[wid]
		return util, ok
	}

	isEligible := func(el activeElephant) bool {
		if movedTuples[el.tuple] {
			return false
		}
		if unsupportedFlowTypes[el.tuple.flowType] {
			return false
		}
		if until, ok := ineffectiveUntil[el.tuple]; ok && now.Before(until) {
			return false
		}
		rule := managed[el.tuple]
		if rule != nil {
			if now.Sub(rule.steeredAt) < flowSteerCooldown {
				return false
			}
			// Replacing an existing rule keeps activeRuleCount unchanged.
			return true
		}
		return activeRuleCount < flowSteerMaxRulesPerIface
	}

	pickCountSkewCandidate := func(q uint32) (activeElephant, bool) {
		for _, el := range candidates[q] {
			if isEligible(el) {
				return el, true
			}
		}
		return activeElephant{}, false
	}

	// pickCPUSkewBestFit selects the eligible elephant on maxQ whose move to
	// minQ satisfies hysteresis (simRates[minQ] + f < 0.85 * simRates[maxQ])
	// and minimizes peak queue rate max(simRates[maxQ]-f, simRates[minQ]+f).
	pickCPUSkewBestFit := func(maxQ, minQ uint32) (activeElephant, bool) {
		maxRate := simRates[maxQ]
		minRate := simRates[minQ]
		if maxRate <= 0 {
			return activeElephant{}, false
		}
		threshold := flowSteerCPUSkewHysteresis * maxRate

		var (
			best     activeElephant
			bestPeak = math.Inf(1)
			bestPin  = true
			found    bool
		)
		for _, el := range candidates[maxQ] {
			if !isEligible(el) || el.rateBPS <= 0 {
				continue
			}
			newMinRate := minRate + el.rateBPS
			if newMinRate >= threshold {
				continue
			}
			newMaxRate := maxRate - el.rateBPS
			peak := math.Max(newMaxRate, newMinRate)

			rule := managed[el.tuple]
			pinnedHere := rule != nil && rule.targetQueue == maxQ

			better := !found || peak < bestPeak ||
				(peak == bestPeak && pinnedHere != bestPin && !pinnedHere) ||
				(peak == bestPeak && pinnedHere == bestPin && flowSteerTupleLess(el.tuple, best.tuple))
			if better {
				best = el
				bestPeak = peak
				bestPin = pinnedHere
				found = true
			}
		}
		return best, found
	}

	cpuEpochReady := func(q uint32) bool {
		if workerCPUEpoch == 0 {
			return false
		}
		lastEpoch, ok := lastCPUMoveEpoch[q]
		return !ok || workerCPUEpoch > lastEpoch
	}

	for step := 0; step < len(validQueues); step++ {
		// Find minQ: fewest elephants, tie-break by lowest worker CPU, then lowest queueID.
		minQ := validQueues[0]
		minCount := simCounts[minQ]
		minCPU, minCPUKnown := cpuOf(minQ)
		for _, q := range validQueues[1:] {
			c := simCounts[q]
			u, uKnown := cpuOf(q)
			if c < minCount ||
				(c == minCount && uKnown && minCPUKnown && u < minCPU) {
				minQ = q
				minCount = c
				minCPU = u
				minCPUKnown = uKnown
			}
		}

		// Find maxQ among queues with a movable elephant: most elephants,
		// tie-break by highest worker CPU, then lowest queueID.
		var (
			maxQ        uint32
			maxCount    int
			maxCPU      float64
			maxCPUKnown bool
			maxEl       activeElephant
			foundMax    bool
		)
		for _, q := range validQueues {
			if q == minQ {
				continue
			}
			el, ok := pickCountSkewCandidate(q)
			if !ok {
				continue
			}
			c := simCounts[q]
			u, uKnown := cpuOf(q)
			if !foundMax || c > maxCount ||
				(c == maxCount && uKnown && maxCPUKnown && u > maxCPU) {
				maxQ = q
				maxCount = c
				maxCPU = u
				maxCPUKnown = uKnown
				maxEl = el
				foundMax = true
			}
		}
		if !foundMax {
			break
		}

		countSkew := maxCount-minCount >= 2 || (maxCount >= 2 && minCount == 0)
		chosenEl := maxEl
		isCPUSkew := false

		if !countSkew {
			cpuCandidate := !cpuShedDone[maxQ] &&
				maxCount >= 2 &&
				minCount < maxCount &&
				maxCPUKnown && minCPUKnown &&
				maxCPU >= flowSteerCPUSatHigh &&
				minCPU <= flowSteerCPUSatLow &&
				cpuEpochReady(maxQ) &&
				cpuEpochReady(minQ)
			if !cpuCandidate {
				break
			}
			bestEl, ok := pickCPUSkewBestFit(maxQ, minQ)
			if !ok {
				break
			}
			chosenEl = bestEl
			isCPUSkew = true
		}

		mv := plannedSteerMove{
			fromQueue: maxQ,
			toQueue:   minQ,
			tuple:     chosenEl.tuple,
			isCPUSkew: isCPUSkew,
		}
		if old := managed[chosenEl.tuple]; old != nil {
			mv.hasOldRule = true
			mv.oldRuleID = old.ruleID
		} else {
			activeRuleCount++
		}
		moves = append(moves, mv)
		simCounts[maxQ]--
		simCounts[minQ]++
		simRates[maxQ] -= chosenEl.rateBPS
		if simRates[maxQ] < 0 {
			simRates[maxQ] = 0
		}
		simRates[minQ] += chosenEl.rateBPS
		movedTuples[chosenEl.tuple] = true
		if isCPUSkew {
			cpuShedDone[maxQ] = true
		}
	}

	return moves
}

// sortQueueMoveCandidates orders eligible flows on queue q deterministically:
// unmanaged (RSS-hashed) flows before flows already steered to q, then higher
// observed rate first, then canonical tuple order.
func sortQueueMoveCandidates(list []activeElephant, q uint32, managed map[flowSteerTuple]*managedFlowRule) {
	sort.Slice(list, func(i, j int) bool {
		ri := managed[list[i].tuple]
		rj := managed[list[j].tuple]
		iPinnedHere := ri != nil && ri.targetQueue == q
		jPinnedHere := rj != nil && rj.targetQueue == q
		if iPinnedHere != jPinnedHere {
			return !iPinnedHere
		}
		if list[i].rateBPS != list[j].rateBPS {
			return list[i].rateBPS > list[j].rateBPS
		}
		return flowSteerTupleLess(list[i].tuple, list[j].tuple)
	})
}
