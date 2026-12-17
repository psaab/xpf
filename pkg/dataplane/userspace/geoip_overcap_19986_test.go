package userspace

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/geoip"
)

// TestGeoIPOverCapDoesNotPoisonRetainedTableOrBlockCompile19986 pins #19986:
//   - Production geoIPControlRequestCap equals MaxControlRequestBytes.
//   - An UpdateGeoIP whose serialized control request exceeds the cap is
//     refused pre-send with errControlRequestTooLarge without mutating
//     m.lastGeoIP, m.geoIPDesiredGen, m.geoIPSyncPending, or
//     m.lastSnapshot.ContentDigest.
//   - A subsequent unrelated policy update publishes cleanly with the
//     previously retained good GeoIP table still attached and ctrl enabled.
//   - A deterministic errControlRequestTooLarge returned by the transport also
//     restores the previously retained GeoIP table instead of poisoning later
//     publishes.
func TestGeoIPOverCapDoesNotPoisonRetainedTableOrBlockCompile19986(t *testing.T) {
	if geoIPControlRequestCap != MaxControlRequestBytes {
		t.Fatalf("geoIPControlRequestCap = %d, want MaxControlRequestBytes (%d)",
			geoIPControlRequestCap, MaxControlRequestBytes)
	}

	prevCap := geoIPControlRequestCap
	geoIPControlRequestCap = 7000
	t.Cleanup(func() { geoIPControlRequestCap = prevCap })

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
							Name:          "allow-sched",
							SchedulerName: "biz",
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

	var updateCalls int
	var applyGeoIPGens []uint64
	var injectTooLarge bool

	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.lastStatus.ConfigSnapshotProtocolVersion = ProtocolVersion
	m.generation = 1
	m.publishedSnapshot = 1
	m.lastSnapshot = &ConfigSnapshot{
		Version:       ProtocolVersion,
		Generation:    1,
		Config:        cfg,
		ContentDigest: "digest-before-overcap",
		Capabilities: UserspaceCapabilities{
			ForwardingSupported: true,
		},
	}
	m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
		switch req.Type {
		case "update_geoip":
			updateCalls++
			if injectTooLarge {
				return &knownUnsentError{msg: "over cap", cause: errControlRequestTooLarge}
			}
			return nil
		case "apply_snapshot":
			if req.Snapshot != nil && req.Snapshot.GeoIP != nil {
				applyGeoIPGens = append(applyGeoIPGens, req.Snapshot.GeoIP.Generation)
			} else {
				applyGeoIPGens = append(applyGeoIPGens, 0)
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

	// Step 1: Install a valid Gen 1 GeoIP table well under the cap.
	goodTable := &geoip.TableSnapshot{
		Generation: 1,
		CountryV4:  []geoip.CountryPrefixEntry{{Prefix: "1.1.1.0/24", Country: "US"}},
	}
	if err := m.UpdateGeoIP(goodTable); err != nil {
		t.Fatalf("UpdateGeoIP(good gen 1) failed: %v", err)
	}
	if updateCalls != 1 {
		t.Fatalf("updateCalls = %d, want 1", updateCalls)
	}
	m.mu.Lock()
	m.lastSnapshot.ContentDigest = "digest-after-good"
	m.mu.Unlock()

	// Step 2: Attempt an oversized Gen 2 GeoIP table (> 7000 bytes).
	hugeEntries := make([]geoip.CountryPrefixEntry, 200)
	for i := range hugeEntries {
		hugeEntries[i] = geoip.CountryPrefixEntry{
			Prefix:  fmt.Sprintf("10.%d.%d.0/24", i/256, i%256),
			Country: "US",
		}
	}
	oversizedTable := &geoip.TableSnapshot{
		Generation: 2,
		CountryV4:  hugeEntries,
	}
	err := m.UpdateGeoIP(oversizedTable)
	if !errors.Is(err, errControlRequestTooLarge) {
		t.Fatalf("UpdateGeoIP(oversized) err = %v, want errControlRequestTooLarge", err)
	}
	if updateCalls != 1 {
		t.Fatalf("oversized table should be refused before RPC: updateCalls = %d, want 1", updateCalls)
	}
	des, ack, pend := m.GeoIPSyncGenerations()
	if des != 1 || ack != 1 || pend {
		t.Fatalf("after oversized refusal: desired=%d acked=%d pending=%v, want 1/1/false", des, ack, pend)
	}
	m.mu.Lock()
	gotLastGeoIP := m.lastGeoIP
	gotDigest := m.lastSnapshot.ContentDigest
	m.mu.Unlock()
	if gotLastGeoIP == nil || gotLastGeoIP.Generation != 1 {
		t.Fatalf("m.lastGeoIP = %+v, want retained gen 1", gotLastGeoIP)
	}
	if gotDigest != "digest-after-good" {
		t.Fatalf("m.lastSnapshot.ContentDigest = %q, want preserved %q", gotDigest, "digest-after-good")
	}

	// Step 3: An unrelated policy publish succeeds with retained gen 1 GeoIP.
	if err := m.UpdatePolicyScheduleState(cfg, map[string]bool{"biz": false}); err != nil {
		t.Fatalf("unrelated policy publish failed after oversized GeoIP refusal: %v", err)
	}
	if len(applyGeoIPGens) != 1 || applyGeoIPGens[0] != 1 {
		t.Fatalf("apply_snapshot GeoIP generations = %v, want [1]", applyGeoIPGens)
	}

	// Step 4: Even if the transport itself returns errControlRequestTooLarge,
	// UpdateGeoIP restores the prior retained table instead of poisoning it.
	injectTooLarge = true
	smallGen3 := &geoip.TableSnapshot{
		Generation: 3,
		CountryV4:  []geoip.CountryPrefixEntry{{Prefix: "2.2.2.0/24", Country: "DE"}},
	}
	if err := m.UpdateGeoIP(smallGen3); !errors.Is(err, errControlRequestTooLarge) {
		t.Fatalf("transport too-large err = %v, want errControlRequestTooLarge", err)
	}
	des, ack, pend = m.GeoIPSyncGenerations()
	if des != 1 || ack != 1 || pend {
		t.Fatalf("after transport too-large rollback: desired=%d acked=%d pending=%v, want 1/1/false", des, ack, pend)
	}
}
