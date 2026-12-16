package argforms

import (
	"slices"
	"testing"
)

// TestShowTextFilterDecodersLossProbeAndInterfacesStatistics_20366 verifies
// that ShowTextFormsFor reconstructs loss-probe filters for
// chassis-cluster-data-plane-statistics and interface filters for
// interfaces-statistics while failing closed on malformed filters (#20366).
func TestShowTextFilterDecodersLossProbeAndInterfacesStatistics_20366(t *testing.T) {
	const dpBase = "show chassis cluster data-plane statistics"
	t.Run("loss_probe_valid", func(t *testing.T) {
		forms, ok := ShowTextFormsFor(dpBase, "chassis-cluster-data-plane-statistics", "loss-baseline")
		if !ok {
			t.Fatal("loss-baseline should decode")
		}
		if forms[0] != dpBase+" loss-baseline" {
			t.Fatalf("forms[0] = %q, want %q", forms[0], dpBase+" loss-baseline")
		}
		if !slices.Contains(forms, dpBase) {
			t.Fatalf("forms %v missing bare base %q", forms, dpBase)
		}

		forms, ok = ShowTextFormsFor(dpBase, "chassis-cluster-data-plane-statistics", "loss-since tok123")
		if !ok {
			t.Fatal("loss-since tok123 should decode")
		}
		if forms[0] != dpBase+" loss-since tok123" {
			t.Fatalf("forms[0] = %q, want %q", forms[0], dpBase+" loss-since tok123")
		}

		forms, ok = ShowTextFormsFor(dpBase, "chassis-cluster-data-plane-statistics", "")
		if !ok || !slices.Contains(forms, dpBase) {
			t.Fatalf("empty filter = (%v, %v), want bare base", forms, ok)
		}
	})

	t.Run("loss_probe_malformed", func(t *testing.T) {
		for _, bad := range []string{
			"   ",
			"loss-since",
			"loss-baseline extra",
			"loss-since tok extra",
			"bogus",
		} {
			if forms, ok := ShowTextFormsFor(dpBase, "chassis-cluster-data-plane-statistics", bad); ok {
				t.Errorf("malformed filter %q unexpectedly decoded to %v", bad, forms)
			}
		}
	})

	const ifBase = "show interfaces statistics"
	t.Run("interfaces_statistics_valid", func(t *testing.T) {
		forms, ok := ShowTextFormsFor(ifBase, "interfaces-statistics", "ge-0/0/0")
		if !ok {
			t.Fatal("interfaces-statistics ge-0/0/0 should decode")
		}
		if forms[0] != ifBase+" ge-0/0/0" {
			t.Fatalf("forms[0] = %q, want %q", forms[0], ifBase+" ge-0/0/0")
		}
		if !slices.Contains(forms, "show interfaces ge-0/0/0 statistics") {
			t.Fatalf("forms %v missing alternate spelling", forms)
		}
		if !slices.Contains(forms, ifBase) {
			t.Fatalf("forms %v missing bare base %q", forms, ifBase)
		}
	})

	t.Run("interfaces_statistics_malformed", func(t *testing.T) {
		for _, bad := range []string{"   ", "ge-0/0/0 extra", "ge-0/0/0\tfoo", "ge-0/0/0\u00a0foo"} {
			if forms, ok := ShowTextFormsFor(ifBase, "interfaces-statistics", bad); ok {
				t.Errorf("malformed interfaces-statistics filter %q decoded to %v", bad, forms)
			}
		}
	})
}
