package userspace

import (
	"errors"
	"os"
	"os/exec"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/geoip"
)

func TestPartialPublishRebasesGeoIPAndRecordsInstalledGeneration19848(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"trust":   {Name: "trust"},
				"untrust": {Name: "untrust"},
			},
			Policies: []*config.ZonePairPolicies{
				{
					FromZone: "trust",
					ToZone:   "untrust",
					Policies: []*config.Policy{
						{
							Name:          "sched-allow",
							SchedulerName: "biz-hours",
							Match: config.PolicyMatch{
								SourceAddresses:      []string{"any"},
								DestinationAddresses: []string{"any"},
								Applications:         []string{"any"},
							},
							Action: config.PolicyPermit,
						},
					},
				},
			},
		},
	}

	gen1 := &GeoIPTableSnapshot{
		Generation: 1,
		CountryV4:  []GeoIPCountryEntrySnapshot{{Prefix: "1.1.1.0/24", Country: "US"}},
	}

	var (
		helperLiveGeoIP *GeoIPTableSnapshot
		failApply       bool
		applySentGeoIP  []uint64
	)

	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.lastStatus.ConfigSnapshotProtocolVersion = ProtocolVersion
	m.generation = 1
	m.publishedSnapshot = 1
	m.lastSnapshot = &ConfigSnapshot{
		Version:    ProtocolVersion,
		Generation: 1,
		Config:     cfg,
		GeoIP:      gen1,
		Capabilities: UserspaceCapabilities{
			ForwardingSupported: true,
		},
	}
	m.lastGeoIP = gen1
	m.geoIPDesiredGen = 1
	m.geoIPAckedGen = 1
	m.geoIPSyncPending = false
	helperLiveGeoIP = gen1

	m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
		switch req.Type {
		case "update_geoip":
			if req.GeoIP != nil {
				helperLiveGeoIP = req.GeoIP
			}
			return nil
		case "apply_snapshot":
			if req.Snapshot != nil && req.Snapshot.GeoIP != nil {
				applySentGeoIP = append(applySentGeoIP, req.Snapshot.GeoIP.Generation)
			} else {
				applySentGeoIP = append(applySentGeoIP, 0)
			}
			if failApply {
				return errors.New("injected scheduler partial apply failure")
			}
			if req.Snapshot != nil && req.Snapshot.GeoIP != nil {
				helperLiveGeoIP = req.Snapshot.GeoIP
			}
			if status != nil {
				status.LastSnapshotGeneration = req.Snapshot.Generation
				status.Capabilities.ForwardingSupported = true
			}
			return nil
		default:
			return nil
		}
	}

	// Step 1: Direct UpdateGeoIP installs and acknowledges table 2.
	// Note m.lastSnapshot.GeoIP still holds table 1 (the pre-fix bug vector).
	table2 := &geoip.TableSnapshot{
		Generation: 2,
		CountryV4:  []geoip.CountryPrefixEntry{{Prefix: "1.1.1.0/24", Country: "DE"}},
	}
	if err := m.UpdateGeoIP(table2); err != nil {
		t.Fatalf("UpdateGeoIP(gen 2) failed: %v", err)
	}
	if d, a, p := m.GeoIPSyncGenerations(); d != 2 || a != 2 || p {
		t.Fatalf("after UpdateGeoIP(2): des=%d ack=%d pend=%v, want 2/2/false", d, a, p)
	}
	if helperLiveGeoIP == nil || helperLiveGeoIP.Generation != 2 || helperLiveGeoIP.CountryV4[0].Country != "DE" {
		t.Fatalf("helper live GeoIP after direct update = %+v, want Gen 2 (DE)", helperLiveGeoIP)
	}

	// Step 2: Failed scheduler partial apply must preserve live table 2 and ack state.
	failApply = true
	if err := m.UpdatePolicyScheduleState(cfg, map[string]bool{"biz-hours": false}); err == nil {
		t.Fatal("expected scheduler partial apply to fail when injected")
	}
	if len(applySentGeoIP) != 1 || applySentGeoIP[0] != 2 {
		t.Fatalf("failed scheduler partial sent GeoIP gens %v, want [2]", applySentGeoIP)
	}
	if helperLiveGeoIP == nil || helperLiveGeoIP.Generation != 2 || helperLiveGeoIP.CountryV4[0].Country != "DE" {
		t.Fatalf("failed partial altered helper live GeoIP: %+v", helperLiveGeoIP)
	}
	if d, a, p := m.GeoIPSyncGenerations(); d != 2 || a != 2 || p {
		t.Fatalf("failed partial altered GeoIP ack: des=%d ack=%d pend=%v, want 2/2/false", d, a, p)
	}

	// Step 3: Successful scheduler partial apply MUST ship table 2 (NOT stale table 1)
	// and keep table 2 live on the helper.
	failApply = false
	if err := m.UpdatePolicyScheduleState(cfg, map[string]bool{"biz-hours": false}); err != nil {
		t.Fatalf("UpdatePolicyScheduleState failed: %v", err)
	}
	if len(applySentGeoIP) != 2 || applySentGeoIP[1] != 2 {
		t.Fatalf("successful scheduler partial sent GeoIP gens %v, want [2, 2]", applySentGeoIP)
	}
	if helperLiveGeoIP == nil || helperLiveGeoIP.Generation != 2 || helperLiveGeoIP.CountryV4[0].Country != "DE" {
		t.Fatalf("helper live GeoIP reverted after scheduler partial: %+v, want Gen 2 (DE)", helperLiveGeoIP)
	}
	m.mu.Lock()
	retainedGen := uint64(0)
	if m.lastSnapshot != nil && m.lastSnapshot.GeoIP != nil {
		retainedGen = m.lastSnapshot.GeoIP.Generation
	}
	m.mu.Unlock()
	if retainedGen != 2 {
		t.Fatalf("m.lastSnapshot.GeoIP.Generation = %d, want 2 after partial adoption", retainedGen)
	}

	// Step 4: Any retained partial publisher (via cloneRetainedSnapshotLocked +
	// adoptPublishedSnapshotLocked) also rebases pending Gen 3 and records its ack.
	gen3 := &GeoIPTableSnapshot{
		Generation: 3,
		CountryV4:  []GeoIPCountryEntrySnapshot{{Prefix: "1.1.1.0/24", Country: "JP"}},
	}
	m.mu.Lock()
	m.lastGeoIP = gen3
	m.geoIPDesiredGen = 3
	m.geoIPSyncPending = true
	next, ok := m.cloneRetainedSnapshotLocked()
	if !ok {
		m.mu.Unlock()
		t.Fatal("cloneRetainedSnapshotLocked returned ok=false")
	}
	if next.GeoIP == nil || next.GeoIP.Generation != 3 {
		m.mu.Unlock()
		t.Fatalf("cloneRetainedSnapshotLocked GeoIP = %+v, want Gen 3", next.GeoIP)
	}
	m.bumpRetainedGenerationLocked(&next)
	pub := preparePrehashedPublish(&next)
	m.adoptPublishedSnapshotLocked(&next, pub, "test-partial", false, 0)
	m.mu.Unlock()

	if d, a, p := m.GeoIPSyncGenerations(); d != 3 || a != 3 || p {
		t.Fatalf("after partial adoption of Gen 3: des=%d ack=%d pend=%v, want 3/3/false", d, a, p)
	}
}
