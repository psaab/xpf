package daemon

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
)

// TestRGForwardingStatusAfterFenceNeverFabricatesDivergence20459 pins that
// InvalidateApplied on a secondary RG does not flip AppliedActive to true or
// render "forwarding for a group it does not own" DIVERGENCE, and that a
// primary RG with an unconfirmed fence renders unknown/reconciling rather than
// a fabricated "owns ... not forwarding" DIVERGENCE until re-apply converges.
func TestRGForwardingStatusAfterFenceNeverFabricatesDivergence20459(t *testing.T) {
	d := &Daemon{
		rgStates: make(map[int]*rgStateMachine),
	}

	// Secondary RG (id 1): desired=false, applied=false.
	sec := d.getOrCreateRGState(1)
	sec.SetCluster(false)
	sec.MarkApplied(false)
	sec.InvalidateApplied()

	fwdSec, ok := d.rgForwardingStatus(1)
	if !ok {
		t.Fatal("rgForwardingStatus(1) = !ok, want ok")
	}
	if fwdSec.Active {
		t.Fatal("secondary RG Active became true after InvalidateApplied (fabricated forwarding)")
	}
	if !fwdSec.Unknown {
		t.Fatal("secondary RG Unknown = false after InvalidateApplied, want true")
	}
	if v := cluster.ClassifyRGForwarding(false, fwdSec); v != cluster.RGForwardingUnknown {
		t.Fatalf("ClassifyRGForwarding(secondary, fenced) = %v, want RGForwardingUnknown", v)
	}
	lineSec := cluster.FormatRGForwarding(false, fwdSec)
	if strings.Contains(lineSec, "DIVERGENCE") || strings.Contains(lineSec, "rg-active=active") {
		t.Fatalf("fenced secondary RG fabricated divergence/active: %q", lineSec)
	}
	if !strings.Contains(lineSec, "rg-active=unknown") {
		t.Fatalf("fenced secondary RG status = %q, want rg-active=unknown", lineSec)
	}

	// Primary RG (id 2): desired=true, applied=true; fence write invalidated.
	pri := d.getOrCreateRGState(2)
	pri.SetCluster(true)
	pri.MarkApplied(true)
	pri.InvalidateApplied()

	fwdPri, ok := d.rgForwardingStatus(2)
	if !ok {
		t.Fatal("rgForwardingStatus(2) = !ok, want ok")
	}
	if !fwdPri.Active {
		t.Fatal("primary RG Active flipped to false after InvalidateApplied; must preserve last confirmed value")
	}
	if !fwdPri.Unknown {
		t.Fatal("primary RG Unknown = false after InvalidateApplied, want true")
	}
	linePri := cluster.FormatRGForwarding(true, fwdPri)
	if strings.Contains(linePri, "DIVERGENCE") {
		t.Fatalf("fenced primary RG fabricated divergence: %q", linePri)
	}

	// Once reconcile re-applies cleanly, Unknown clears and consistent status returns.
	sec.MarkApplied(false)
	fwdSecAfter, _ := d.rgForwardingStatus(1)
	if fwdSecAfter.Unknown || fwdSecAfter.Active {
		t.Fatalf("post-converge secondary fwd = %+v, want {Active:false Unknown:false}", fwdSecAfter)
	}
	if v := cluster.ClassifyRGForwarding(false, fwdSecAfter); v != cluster.RGForwardingConsistent {
		t.Fatalf("post-converge ClassifyRGForwarding = %v, want RGForwardingConsistent", v)
	}
}
