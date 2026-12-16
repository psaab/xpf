package cluster

import (
	"log/slog"
	"strings"
)

// peerPrimaryDisarmsDegradedFallbackLocked reports whether a live peer claiming
// StatePrimary for rg should disarm this node's degraded-promotion fallback
// (#19265 / #20127).
//
// A healthy/above-floor PRIMARY peer always disarms fallback so an unready
// preempt standby never steals ownership from a working incumbent (#19265).
// On a data RG (GroupID != 0), however, a PRIMARY stuck at or below
// ArmFloorWeight (1) cannot yield to a !takeoverReady peer (#18731); when THIS
// standby is genuinely armed above the floor (rg.Weight > ArmFloorWeight and
// dataplaneArmDebt == 0), keep the degraded fallback armed so the double-fault
// state self-heals after degradedPromoteTimeout instead of stranding the RG on
// an unarmed owner indefinitely (#20127).
//
// Caller must hold m.mu.
func (m *Manager) peerPrimaryDisarmsDegradedFallbackLocked(rg *RedundancyGroupState) bool {
	if !m.peerAlive {
		return false
	}
	pg, ok := m.peerGroups[rg.GroupID]
	if !ok || pg.State != StatePrimary {
		return false
	}
	if rg.GroupID != 0 && pg.Weight <= ArmFloorWeight &&
		rg.Weight > ArmFloorWeight && m.dataplaneArmDebtLocked(rg.GroupID) == 0 {
		return false
	}
	return true
}

func readinessGateBlockedSignature(rg *RedundancyGroupState) string {
	if rg.Ready {
		return "hold:" + strings.Join(rg.ReadinessReasons, "\x00")
	}
	return "unready:" + strings.Join(rg.ReadinessReasons, "\x00")
}

// logReadinessGateBlockedLocked emits the readiness-gate block diagnostic at
// Info only on entry into the blocked state or when the blocker signature
// changes, and at Debug on repeated unchanged heartbeats (#20337).
// Caller must hold m.mu.
func (m *Manager) logReadinessGateBlockedLocked(rg *RedundancyGroupState) {
	sig := readinessGateBlockedSignature(rg)
	if !rg.readinessGateBlockedLogged || rg.readinessGateBlockedSig != sig {
		rg.readinessGateBlockedLogged = true
		rg.readinessGateBlockedSig = sig
		slog.Info("cluster: election blocked by readiness gate",
			"rg", rg.GroupID, "ready", rg.Ready,
			"readySince", rg.ReadySince,
			"holdTime", m.takeoverHoldTime,
			"reasons", rg.ReadinessReasons)
		return
	}
	slog.Debug("cluster: election blocked by readiness gate",
		"rg", rg.GroupID, "ready", rg.Ready,
		"readySince", rg.ReadySince,
		"holdTime", m.takeoverHoldTime,
		"reasons", rg.ReadinessReasons)
}

func clearReadinessGateBlockedLogLocked(rg *RedundancyGroupState) {
	rg.readinessGateBlockedLogged = false
	rg.readinessGateBlockedSig = ""
}
