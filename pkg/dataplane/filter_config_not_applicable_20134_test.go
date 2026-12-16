package dataplane

import (
	"errors"
	"testing"
)

// TestReadFilterConfigNotApplicableOnUserspaceShim20134 pins #20134:
//   - On a loaded userspace shim runtime (where the retired legacy
//     filter_configs map is structurally absent), ReadFilterConfig returns
//     ErrFilterConfigNotApplicable instead of an untyped missing-map error.
//   - On a fresh (not yet loaded) manager, ReadFilterConfig still returns
//     ErrDataplaneNotArmed.
func TestReadFilterConfigNotApplicableOnUserspaceShim20134(t *testing.T) {
	// 1. Fresh (unloaded) manager -> ErrDataplaneNotArmed.
	fresh := New()
	if _, err := fresh.ReadFilterConfig(0); !errors.Is(err, ErrDataplaneNotArmed) {
		t.Fatalf("fresh ReadFilterConfig err = %v, want ErrDataplaneNotArmed", err)
	}

	// 2. Loaded userspace shim without filter_configs -> ErrFilterConfigNotApplicable.
	shim := New()
	shim.SelectUserspaceXDPShimEntryProgram()
	shim.loaded.Store(true)
	if _, err := shim.ReadFilterConfig(0); !errors.Is(err, ErrFilterConfigNotApplicable) {
		t.Fatalf("userspace shim ReadFilterConfig err = %v, want ErrFilterConfigNotApplicable", err)
	}
}
