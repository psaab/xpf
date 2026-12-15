package config

import "testing"

func TestStableZoneIDFullWidthDistinct19862(t *testing.T) {
	const (
		wantDept96   uint32 = 3747813571
		wantDept772  uint32 = 2639599811
		wantDept5146 uint32 = 4065525760
	)
	got96 := StableZoneID("dept96")
	got772 := StableZoneID("dept772")
	got5146 := StableZoneID("dept5146")
	if got96 != wantDept96 {
		t.Fatalf("StableZoneID(dept96) = %d, want %d", got96, wantDept96)
	}
	if got772 != wantDept772 {
		t.Fatalf("StableZoneID(dept772) = %d, want %d", got772, wantDept772)
	}
	if got5146 != wantDept5146 {
		t.Fatalf("StableZoneID(dept5146) = %d, want %d", got5146, wantDept5146)
	}
	if uint16(got96) != uint16(got772) {
		t.Fatalf("premise: dept96 and dept772 must share low16")
	}
	if uint16(got5146) != 0 {
		t.Fatalf("premise: dept5146 must have low16 == 0")
	}
}
