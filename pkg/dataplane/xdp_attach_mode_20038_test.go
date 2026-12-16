package dataplane

import (
	"testing"

	"golang.org/x/sys/unix"
)

// TestGenericXDPAttachedTracksSupportedFallbacksAndForcedGeneric20038 pins
// #20038 on dataplane.Manager:
//   - EOPNOTSUPP generic fallback is excluded from UnintendedGenericXDP (for HA
//     takeover readiness) but IS included in GenericXDPAttached (for lower GRO).
//   - Forced-generic (tunnel / config skb) attaches are included in
//     GenericXDPAttached even without genericFallback.
//   - Native attach and detach clear the generic attachment bit.
func TestGenericXDPAttachedTracksSupportedFallbacksAndForcedGeneric20038(t *testing.T) {
	m := New()

	// 1. EOPNOTSUPP fallback on ifindex 10 (e.g. bridge/macvlan/iavf).
	m.recordXDPAttachMode(10, true)
	m.recordGenericFallback(10, unix.EOPNOTSUPP)

	// 2. Forced-generic tunnel on ifindex 20 (no genericFallback).
	m.recordXDPAttachMode(20, true)

	// 3. Unintended EINVAL fallback on ifindex 30.
	m.recordXDPAttachMode(30, true)
	m.recordGenericFallback(30, unix.EINVAL)

	// 4. Native attach on ifindex 40.
	m.recordXDPAttachMode(40, false)

	unintended := m.UnintendedGenericXDP()
	if _, ok := unintended[10]; ok {
		t.Fatal("EOPNOTSUPP fallback ifindex 10 must stay excluded from UnintendedGenericXDP")
	}
	if _, ok := unintended[20]; ok {
		t.Fatal("forced-generic tunnel ifindex 20 must stay excluded from UnintendedGenericXDP")
	}
	if _, ok := unintended[30]; !ok {
		t.Fatal("EINVAL fallback ifindex 30 must stay present in UnintendedGenericXDP")
	}

	attached := m.GenericXDPAttached()
	if !attached[10] || !attached[20] || !attached[30] {
		t.Fatalf("GenericXDPAttached() = %v, want 10, 20, 30 all true", attached)
	}
	if attached[40] {
		t.Fatalf("native ifindex 40 must NOT be in GenericXDPAttached()")
	}

	// Re-attaching native clears generic mode; detach clears generic mode.
	m.recordXDPAttachMode(10, false)
	m.clearGenericFallback(20)
	attached = m.GenericXDPAttached()
	if attached[10] || attached[20] {
		t.Fatalf("GenericXDPAttached() after native/detach = %v, want 10 and 20 cleared", attached)
	}
	if !attached[30] {
		t.Fatalf("GenericXDPAttached() lost unrelated ifindex 30: %v", attached)
	}
}
