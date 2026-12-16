package config

import (
	"strings"
	"testing"
)

func TestVRRPPackedTrackInterfacePriorityCostValidated20534(t *testing.T) {
	makeCfg := func(trackLine string) string {
		return `
interfaces {
	ge-0/0/0 {
		unit 0 {
			family inet {
				address 10.0.0.2/24 {
					vrrp-group 1 {
						virtual-address 10.0.0.1/24;
						priority 200;
						` + trackLine + `
					}
				}
			}
		}
	}
	ge-0/0/1 {
		unit 0 {
			family inet {
				address 10.0.1.2/24;
			}
		}
	}
}
`
	}

	// Out-of-range and non-numeric packed costs must reject strictly and warn leniently.
	for _, bad := range []string{"0", "-1", "255", "300", "abc"} {
		packedSrc := makeCfg("track-interface ge-0/0/1 priority-cost " + bad + ";")
		bracedSrc := makeCfg("track-interface ge-0/0/1 { priority-cost " + bad + "; }")
		t.Run("strict-bad-"+bad, func(t *testing.T) {
			if _, err := CompileConfig(hierTree(t, bracedSrc)); err == nil {
				t.Fatalf("braced control %s unexpectedly succeeded", bad)
			}
			_, err := CompileConfig(hierTree(t, packedSrc))
			if err == nil {
				t.Fatalf("packed track-interface priority-cost %s bypassed strict range check", bad)
			}
			if !strings.Contains(err.Error(), "out of range") || !strings.Contains(err.Error(), "1..254") {
				t.Fatalf("packed cost %s: unexpected error %q", bad, err.Error())
			}
		})
		t.Run("lenient-bad-"+bad, func(t *testing.T) {
			cfg, err := CompileConfigLenient(hierTree(t, packedSrc))
			if err != nil {
				t.Fatalf("lenient compile must not brick for %s: %v", bad, err)
			}
			found := false
			for _, w := range cfg.Warnings {
				if strings.Contains(w, "priority-cost") && strings.Contains(w, "out of range") {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("lenient compile for %s missing range warning; warnings=%v", bad, cfg.Warnings)
			}
		})
	}

	// Duplicate invalid occurrence after a valid packed cost must also reject strictly.
	dupBadSrc := makeCfg("track-interface ge-0/0/1 priority-cost 50 priority-cost 300;")
	if _, err := CompileConfig(hierTree(t, dupBadSrc)); err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Fatalf("duplicate invalid packed cost must reject strictly, got %v", err)
	}

	// Valid boundary packed costs (1 and 254) must compile cleanly and set TrackPriorityDelta.
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{"1", 1},
		{"50", 50},
		{"254", 254},
	} {
		t.Run("valid-"+tc.raw, func(t *testing.T) {
			cfg, err := CompileConfig(hierTree(t, makeCfg("track-interface ge-0/0/1 priority-cost "+tc.raw+";")))
			if err != nil {
				t.Fatalf("valid packed cost %s failed strict compile: %v", tc.raw, err)
			}
			vgs := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0].VRRPGroups
			if len(vgs) != 1 {
				t.Fatalf("valid packed cost %s: expected 1 VRRP group, got %+v", tc.raw, vgs)
			}
			for _, vg := range vgs {
				if vg == nil || vg.TrackInterface != "ge-0/0/1" || vg.TrackPriorityDelta != tc.want {
					t.Fatalf("valid packed cost %s compiled unexpectedly: %+v", tc.raw, vg)
				}
			}
		})
	}
}
