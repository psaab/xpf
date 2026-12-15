package ra

import (
	"net"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestEffectiveAdvIntervals_ShortMaxAndTolerantMin_19905_19906 pins the
// centralized interval derivation shared by sender scheduling and Manager.Status
// for both #19905 (tolerant-loaded lone min > 0.75*600) and #19906 (accepted
// short maxima 4..8 must derive periodic min >= 3s).
func TestEffectiveAdvIntervals_ShortMaxAndTolerantMin_19905_19906(t *testing.T) {
	cases := []struct {
		name    string
		cfg     config.RAInterfaceConfig
		wantMin int
		wantMax int
	}{
		{name: "default-unset", cfg: config.RAInterfaceConfig{}, wantMin: 200, wantMax: 600},
		{name: "lone-max-4", cfg: config.RAInterfaceConfig{MaxAdvInterval: 4}, wantMin: 3, wantMax: 4},
		{name: "lone-max-8", cfg: config.RAInterfaceConfig{MaxAdvInterval: 8}, wantMin: 3, wantMax: 8},
		{name: "lone-max-9", cfg: config.RAInterfaceConfig{MaxAdvInterval: 9}, wantMin: 3, wantMax: 9},
		{name: "lone-max-600", cfg: config.RAInterfaceConfig{MaxAdvInterval: 600}, wantMin: 200, wantMax: 600},
		{name: "explicit-valid-lone-min-450", cfg: config.RAInterfaceConfig{MinAdvInterval: 450}, wantMin: 450, wantMax: 600},
		{name: "explicit-valid-pair-700-1000", cfg: config.RAInterfaceConfig{MinAdvInterval: 700, MaxAdvInterval: 1000}, wantMin: 700, wantMax: 1000},
		{name: "explicit-valid-short-pair-6-8", cfg: config.RAInterfaceConfig{MinAdvInterval: 6, MaxAdvInterval: 8}, wantMin: 6, wantMax: 8},
		{name: "tolerant-lone-min-451-fallback", cfg: config.RAInterfaceConfig{MinAdvInterval: 451}, wantMin: 200, wantMax: 600},
		{name: "tolerant-lone-min-700-fallback", cfg: config.RAInterfaceConfig{MinAdvInterval: 700}, wantMin: 200, wantMax: 600},
		{name: "tolerant-subfloor-min-1-fallback", cfg: config.RAInterfaceConfig{MinAdvInterval: 1, MaxAdvInterval: 600}, wantMin: 200, wantMax: 600},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotMin, gotMax := tc.cfg.EffectiveAdvIntervals()
			if gotMin != tc.wantMin || gotMax != tc.wantMax {
				t.Fatalf("EffectiveAdvIntervals() = (%d, %d), want (%d, %d)", gotMin, gotMax, tc.wantMin, tc.wantMax)
			}

			s := newSender(&tc.cfg, nil)
			minDur := time.Duration(tc.wantMin) * time.Second
			maxDur := time.Duration(tc.wantMax) * time.Second
			for i := 0; i < 2000; i++ {
				d := s.randomAdvInterval()
				if d < minDur || d > maxDur {
					t.Fatalf("draw %d: randomAdvInterval() = %v, want within [%v, %v]", i, d, minDur, maxDur)
				}
			}
		})
	}
}

// TestStatusMatchesEffectiveIntervals_19905_19906 verifies Manager.Status
// reports the exact same effective interval bounds that sender.randomAdvInterval
// schedules, both for tolerant-loaded lone min=700 (#19905) and lone max=4 (#19906).
func TestStatusMatchesEffectiveIntervals_19905_19906(t *testing.T) {
	if _, err := net.InterfaceByName("lo"); err != nil {
		t.Skip("lo interface unavailable")
	}
	_ = newFakeListen(t)
	m := New()
	defer func() { _ = m.Clear() }()

	// Tolerant-loaded lone min=700 against default max=600: must report (200, 600),
	// never the impossible (700, 600).
	cfg700 := &config.RAInterfaceConfig{Interface: "lo", MinAdvInterval: 700}
	if err := m.Apply([]*config.RAInterfaceConfig{cfg700}); err != nil {
		t.Fatalf("Apply(min=700): %v", err)
	}
	status := m.Status()
	if len(status) != 1 || status[0].MinInterval != 200 || status[0].MaxInterval != 600 {
		t.Fatalf("Status(min=700) = %+v, want MinInterval=200 MaxInterval=600", status)
	}

	// Lone max=4: must report (3, 4), never (1, 4).
	cfg4 := &config.RAInterfaceConfig{Interface: "lo", MaxAdvInterval: 4}
	if err := m.Apply([]*config.RAInterfaceConfig{cfg4}); err != nil {
		t.Fatalf("Apply(max=4): %v", err)
	}
	status = m.Status()
	if len(status) != 1 || status[0].MinInterval != 3 || status[0].MaxInterval != 4 {
		t.Fatalf("Status(max=4) = %+v, want MinInterval=3 MaxInterval=4", status)
	}
}
