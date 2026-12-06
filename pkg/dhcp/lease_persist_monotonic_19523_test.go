package dhcp

import (
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19523: re-adopting a persisted DHCPv6 lease/PD attaches the process
// monotonic clock reading to Obtained while preserving its exact wall-clock
// timestamp, so subsequent NTP wall-clock steps do not skew decay or LAN RA
// lifetimes after a daemon restart.
func TestPersistedLeaseReadoptAnchorsMonotonicClock19523(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Truncate(time.Second)
	obtained := now.Add(-2 * time.Minute)
	key := clientKey{iface: "wan0", family: AFInet6}

	m1 := persistTestManager(t, dir)
	m1.SetDHCPv6Options("wan0", &DHCPv6Options{
		IATypes:  []string{"ia-na", "ia-pd"},
		RAIface:  "trust0",
		PDSubLen: 64,
	})
	lease := &Lease{
		Interface: "wan0",
		Family:    AFInet6,
		Address:   netip.MustParsePrefix("2001:db8::5/128"),
		LeaseTime: 2 * time.Hour,
		Obtained:  obtained,
	}
	pd := DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2606:4700:1000::/56"),
		PreferredLifetime: time.Hour,
		ValidLifetime:     2 * time.Hour,
		Obtained:          obtained,
	}
	if err := m1.commitLease(key, lease, nil, []DelegatedPrefix{pd}, nil, true); err != nil {
		t.Fatalf("commitLease: %v", err)
	}

	m2 := persistTestManager(t, dir)
	loadNow := time.Now()
	loadedLease, loadedPDs, ok := m2.loadPersistedLease(key, "", loadNow)
	if !ok {
		t.Fatal("loadPersistedLease returned ok=false")
	}
	if !config.HasMonotonic(loadedLease.Obtained) {
		t.Fatal("re-adopted lease.Obtained lacks monotonic clock reading")
	}
	if loadedLease.Obtained.Unix() != obtained.Unix() {
		t.Fatalf("re-adopted lease.Obtained.Unix() = %d, want %d", loadedLease.Obtained.Unix(), obtained.Unix())
	}
	if len(loadedPDs) != 1 {
		t.Fatalf("re-adopted PDs = %d, want 1", len(loadedPDs))
	}
	if !config.HasMonotonic(loadedPDs[0].Obtained) {
		t.Fatal("re-adopted PD.Obtained lacks monotonic clock reading")
	}
	if loadedPDs[0].Obtained.Unix() != obtained.Unix() {
		t.Fatalf("re-adopted PD.Obtained.Unix() = %d, want %d", loadedPDs[0].Obtained.Unix(), obtained.Unix())
	}
	rem := loadedPDs[0].ExpiresAt().Sub(loadNow)
	wantRem := 2*time.Hour - 2*time.Minute
	if rem < wantRem-2*time.Second || rem > wantRem+time.Second {
		t.Fatalf("re-adopted monotonic remaining = %v, want ~%v", rem, wantRem)
	}
	if _, ok := config.MonotonicDeadlineNanos(loadedPDs[0].Obtained, loadedPDs[0].ValidLifetime); !ok {
		t.Fatal("re-adopted PD does not yield monotonic deadline nanos")
	}
}

// #19523: if the wall clock stepped backward before daemon restart so the
// persisted Obtained timestamp lies in the future of loadNow, anchorToMonotonic
// must clamp elapsed age to 0 (anchoring Obtained at loadNow) rather than
// baking the backward step into the monotonic clock and inflating lifetimes
// past ValidLifetime.
func TestPersistedLeaseReadoptFutureObtainedClampsToNow19523(t *testing.T) {
	dir := t.TempDir()
	futureObtained := time.Now().Truncate(time.Second).Add(2 * time.Hour)
	key := clientKey{iface: "wan0", family: AFInet6}

	m1 := persistTestManager(t, dir)
	m1.SetDHCPv6Options("wan0", &DHCPv6Options{
		IATypes:  []string{"ia-na", "ia-pd"},
		RAIface:  "trust0",
		PDSubLen: 64,
	})
	lease := &Lease{
		Interface: "wan0",
		Family:    AFInet6,
		Address:   netip.MustParsePrefix("2001:db8::5/128"),
		LeaseTime: 2 * time.Hour,
		Obtained:  futureObtained,
	}
	pd := DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2606:4700:1000::/56"),
		PreferredLifetime: time.Hour,
		ValidLifetime:     2 * time.Hour,
		Obtained:          futureObtained,
	}
	if err := m1.commitLease(key, lease, nil, []DelegatedPrefix{pd}, nil, true); err != nil {
		t.Fatalf("commitLease: %v", err)
	}

	m2 := persistTestManager(t, dir)
	loadNow := time.Now()
	loadedLease, loadedPDs, ok := m2.loadPersistedLease(key, "", loadNow)
	if !ok {
		t.Fatal("loadPersistedLease returned ok=false")
	}
	if !config.HasMonotonic(loadedLease.Obtained) || !loadedLease.Obtained.Equal(loadNow) {
		t.Fatalf("future lease.Obtained = %v, want clamped to loadNow (%v)", loadedLease.Obtained, loadNow)
	}
	if len(loadedPDs) != 1 {
		t.Fatalf("re-adopted PDs = %d, want 1", len(loadedPDs))
	}
	if !config.HasMonotonic(loadedPDs[0].Obtained) || !loadedPDs[0].Obtained.Equal(loadNow) {
		t.Fatalf("future PD.Obtained = %v, want clamped to loadNow (%v)", loadedPDs[0].Obtained, loadNow)
	}
	if rem := loadedPDs[0].ExpiresAt().Sub(loadNow); rem > pd.ValidLifetime {
		t.Fatalf("future-obtained PD remaining = %v, exceeds granted ValidLifetime %v", rem, pd.ValidLifetime)
	}
}
