package cluster

import (
	"strings"
	"testing"
)

func TestClassifyAndFormatRGForwardingUnknown20459(t *testing.T) {
	for _, owned := range []bool{false, true} {
		fwd := RGForwarding{Active: owned, Unknown: true}
		if got := ClassifyRGForwarding(owned, fwd); got != RGForwardingUnknown {
			t.Fatalf("ClassifyRGForwarding(owned=%v, Unknown=true) = %v, want RGForwardingUnknown", owned, got)
		}
		rendered := FormatRGForwarding(owned, fwd)
		if !strings.Contains(rendered, "rg-active=unknown") {
			t.Errorf("FormatRGForwarding(owned=%v, Unknown=true) = %q, want rg-active=unknown", owned, rendered)
		}
		for _, forbidden := range []string{"DIVERGENCE", "primary", "secondary"} {
			if strings.Contains(strings.ToLower(rendered), strings.ToLower(forbidden)) {
				t.Errorf("FormatRGForwarding(owned=%v, Unknown=true) = %q must not contain %q", owned, rendered, forbidden)
			}
		}
	}

	// Partial VRRP mastership still takes precedence over Unknown.
	partial := RGForwarding{Unknown: true, AnyVRRPMaster: true, AllVRRPMaster: false}
	if got := ClassifyRGForwarding(false, partial); got != RGForwardingPartialVRRP {
		t.Fatalf("ClassifyRGForwarding(partial+unknown) = %v, want RGForwardingPartialVRRP", got)
	}
}
