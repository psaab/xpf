package daemon

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/logging"
)

type syncByteKeyedStore19509 struct {
	dataplane.SessionStore
	mu sync.RWMutex
	v4 map[dataplane.SessionKey]dataplane.SessionValue
	v6 map[dataplane.SessionKeyV6]dataplane.SessionValueV6
}

func (s *syncByteKeyedStore19509) GetV4(key dataplane.SessionKey) (dataplane.SessionValue, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if v, ok := s.v4[key]; ok {
		return v, nil
	}
	return dataplane.SessionValue{}, errors.New("key not found")
}

func (s *syncByteKeyedStore19509) GetV6(key dataplane.SessionKeyV6) (dataplane.SessionValueV6, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if v, ok := s.v6[key]; ok {
		return v, nil
	}
	return dataplane.SessionValueV6{}, errors.New("key not found")
}

func (s *syncByteKeyedStore19509) setV4(key dataplane.SessionKey, val dataplane.SessionValue) {
	s.mu.Lock()
	s.v4[key] = val
	s.mu.Unlock()
}

func (s *syncByteKeyedStore19509) setV6(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) {
	s.mu.Lock()
	s.v6[key] = val
	s.mu.Unlock()
}

// #19509: end-to-end daemon regression proving that the production live-counter
// feed (`liveFlowCounters` -> BPF byte-keyed session mirror) paired with
// `reconcileFlowExporters` keeps continuously active IPv4 and IPv6 flows alive
// across userspace-dp's 10s nominal and 13s 2x-HA BPF mirror refresh cycles for
// both NetFlow v9 and IPFIX, even when a leniently-loaded / peer-synced config
// carries a sub-floor `flow-inactive-timeout` (5s or 10s).
func TestDaemonFlowExportInactiveCadence19509(t *testing.T) {
	if flowLiveFeedInterval != time.Second {
		t.Fatalf("flowLiveFeedInterval = %v, want 1s (MinFlowInactiveTimeoutSeconds=15s assumes 13s mirror + 1s poll)", flowLiveFeedInterval)
	}

	buildLenientCfg := func(t *testing.T, v9Port, ipfixPort, inactiveSecs int) *config.Config {
		t.Helper()
		text := `
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet { address 10.0.0.1/24; }
            family inet6 { address 2001:db8::1/64; }
        }
    }
    ge-0/0/2 {
        unit 0 {
            family inet { address 192.0.2.1/24; sampling { output; } }
            family inet6 { address 2001:db8:1::1/64; sampling { output; } }
        }
    }
}
security {
    zones {
        security-zone trust { interfaces { ge-0/0/0.0; } }
        security-zone untrust { interfaces { ge-0/0/2.0; } }
    }
}
forwarding-options {
    sampling {
        instance s {
            input { rate 1; }
            family inet {
                output {
                    flow-server 127.0.0.1 { port ` + strconv.Itoa(v9Port) + `; version9; }
                    flow-server 127.0.0.1 { port ` + strconv.Itoa(ipfixPort) + `; version-ipfix; }
                }
            }
            family inet6 {
                output {
                    flow-server 127.0.0.1 { port ` + strconv.Itoa(v9Port) + `; version9; }
                    flow-server 127.0.0.1 { port ` + strconv.Itoa(ipfixPort) + `; version-ipfix; }
                }
            }
        }
    }
}
services {
    flow-monitoring {
        version9 { template t { flow-active-timeout 60; flow-inactive-timeout ` + strconv.Itoa(inactiveSecs) + `; } }
        version-ipfix { template t { flow-active-timeout 60; flow-inactive-timeout ` + strconv.Itoa(inactiveSecs) + `; } }
    }
}
`
		tree, errs := config.NewParser(text).Parse()
		if len(errs) > 0 {
			t.Fatalf("parse: %v", errs)
		}
		cfg, err := config.CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient(inactive=%d): %v", inactiveSecs, err)
		}
		return cfg
	}

	cases := []struct {
		name              string
		inactiveSecs      int
		mirrorCycle       time.Duration
		wantActiveFwdPkts uint64
		wantMirrorFwdPkts uint64
		wantActiveRevPkts uint64
		wantMirrorRevPkts uint64
	}{
		// 10s mirror: refreshes at 10,20,30,40,50,60,70 -> active interim at 60s sees 600/300; final mirror at 70s sees 700/350.
		{"lenient_5s_on_10s_mirror", 5, 10 * time.Second, 600, 700, 300, 350},
		// 13s mirror: refreshes at 13,26,39,52,65 -> active interim at 60s sees 520/260; final mirror at 65s sees 650/325.
		{"lenient_10s_on_13s_ha_mirror", 10, 13 * time.Second, 520, 650, 260, 325},
		{"strict_floor_15s_on_13s_ha_mirror", 15, 13 * time.Second, 520, 650, 260, 325},
		{"default_0s_on_13s_ha_mirror", 0, 13 * time.Second, 520, 650, 260, 325},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := newFlowTestDaemon()
			// Use a cancellable daemonCtx and disarm the real-time 1s
			// flowLiveFeedLoop goroutine so no background goroutine leaks or
			// races wall-clock time.Now() against our deterministic timeline.
			daemonCtx, daemonCancel := context.WithCancel(context.Background())
			d.daemonCtx = daemonCtx
			d.flowLiveFeedOnce.Do(func() {})
			t.Cleanup(func() {
				daemonCancel()
				d.stopFlowExporter()
				d.stopIPFIXExporter()
			})

			src4, dst4 := [4]byte{10, 0, 0, 102}, [4]byte{192, 0, 2, 200}
			var src6, dst6 [16]byte
			copy(src6[:], []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10})
			copy(dst6[:], []byte{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20})

			k4 := productionSessionKeyV4(src4, dst4, 34567, 443, 6)
			k6 := productionSessionKeyV6(src6, dst6, 54321, 443, 6)
			// Start with zeroed mirror counters exactly as publish_conntrack.rs initializes rows.
			store := &syncByteKeyedStore19509{
				v4: map[dataplane.SessionKey]dataplane.SessionValue{k4: {}},
				v6: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{k6: {}},
			}
			d.setDataplane(&liveFeedDP16760{store: store})
			if d.flowLiveCounters != nil {
				t.Fatal("test must exercise production liveFlowCounters path")
			}

			v9Coll, v9Port := listenUDP(t)
			t.Cleanup(func() { v9Coll.Close() })
			ipfixColl, ipfixPort := listenUDP(t)
			t.Cleanup(func() { ipfixColl.Close() })

			cfg := buildLenientCfg(t, v9Port, ipfixPort, tc.inactiveSecs)
			if !d.reconcileFlowExporters(cfg) {
				t.Fatal("reconcileFlowExporters did not publish exporters")
			}

			// Verify every published exporter group resolved to >= 15s inactive timeout.
			var groups []flowGroup
			for _, ff := range d.flowFamiliesOrNil() {
				b := ff.bundle.Load()
				if b == nil {
					t.Fatalf("%s bundle nil", ff.name)
				}
				for _, g := range b.groups {
					if g.ec.FlowInactiveTimeout < time.Duration(config.MinFlowInactiveTimeoutSeconds)*time.Second {
						t.Fatalf("%s group (v6=%v): FlowInactiveTimeout = %v, want >= 15s", ff.name, g.ec.GroupIsV6, g.ec.FlowInactiveTimeout)
					}
					groups = append(groups, g)
				}
			}
			if len(groups) != 4 {
				t.Fatalf("expected 4 groups (v9 v4/v6 + ipfix v4/v6), got %d", len(groups))
			}

			// Anchor synthetic timeline ahead of real time.Now() so each
			// exporter's background 100ms Run ticker never fires expiries on it.
			t0 := time.Now().Add(5 * time.Minute)
			fk4 := flowexport.FlowKey{SrcIP: "10.0.0.102", DstIP: "192.0.2.200", SrcPort: 34567, DstPort: 443, Protocol: 6}
			fk6 := flowexport.FlowKey{SrcIP: "2001:db8::10", DstIP: "2001:db8:1::20", SrcPort: 54321, DstPort: 443, Protocol: 6, IsIPv6: true}

			for _, g := range groups {
				if g.ec.GroupIsV6 {
					g.exp.TrackFlowOpenRecord(fk6, t0, template16760(fk6))
				} else {
					g.exp.TrackFlowOpenRecord(fk4, t0, template16760(fk4))
				}
			}

			type groupTotals struct {
				activeRecords  int
				idleRecords    int
				activeFwdPkts  uint64
				activeFwdBytes uint64
				activeRevPkts  uint64
				activeRevBytes uint64
				idleFwdPkts    uint64
				idleFwdBytes   uint64
				idleRevPkts    uint64
				idleRevBytes   uint64
			}
			totals := make([]groupTotals, len(groups))

			var liveFwdPkts, liveFwdBytes, liveRevPkts, liveRevBytes uint64
			var lastMirroredFwdPkts, lastMirroredFwdBytes, lastMirroredRevPkts, lastMirroredRevBytes uint64
			nextMirror := t0.Add(tc.mirrorCycle)
			for sec := 1; sec <= 105; sec++ {
				now := t0.Add(time.Duration(sec) * time.Second)
				// Traffic flows continuously during [1s..70s], then stops.
				// Mirror refreshes run during [1s..70s] on tc.mirrorCycle;
				// no refresh runs after t=70s so any post-mirror traffic stays
				// unmirrored until SESSION_CLOSE.
				if sec <= 70 {
					liveFwdPkts += 10
					liveFwdBytes += 1000
					liveRevPkts += 5
					liveRevBytes += 500
					if !now.Before(nextMirror) {
						store.setV4(k4, dataplane.SessionValue{
							FwdPackets: liveFwdPkts, FwdBytes: liveFwdBytes,
							RevPackets: liveRevPkts, RevBytes: liveRevBytes,
						})
						store.setV6(k6, dataplane.SessionValueV6{
							FwdPackets: liveFwdPkts, FwdBytes: liveFwdBytes,
							RevPackets: liveRevPkts, RevBytes: liveRevBytes,
						})
						lastMirroredFwdPkts, lastMirroredFwdBytes = liveFwdPkts, liveFwdBytes
						lastMirroredRevPkts, lastMirroredRevBytes = liveRevPkts, liveRevBytes
						nextMirror = nextMirror.Add(tc.mirrorCycle)
					}
				}
				d.feedFlowLiveCounters(now)
				for idx, g := range groups {
					due := g.exp.CollectDueExports(now)
					for _, rec := range due {
						if sec <= 70 {
							// During continuous traffic, only the 60s active interim may fire.
							if sec != 60 {
								t.Fatalf("group %d (v6=%v) emitted unexpected record at t=%ds during active traffic: %+v",
									idx, g.ec.GroupIsV6, sec, rec)
							}
							totals[idx].activeRecords++
							totals[idx].activeFwdPkts += rec.Packets
							totals[idx].activeFwdBytes += rec.Bytes
							totals[idx].activeRevPkts += rec.RevPackets
							totals[idx].activeRevBytes += rec.RevBytes
						} else {
							totals[idx].idleRecords++
							totals[idx].idleFwdPkts += rec.Packets
							totals[idx].idleFwdBytes += rec.Bytes
							totals[idx].idleRevPkts += rec.RevPackets
							totals[idx].idleRevBytes += rec.RevBytes
						}
					}
				}
			}

			if d.FlowLiveFeedMisses() != 0 {
				t.Fatalf("FlowLiveFeedMisses = %d, want 0", d.FlowLiveFeedMisses())
			}
			if lastMirroredFwdPkts != tc.wantMirrorFwdPkts || lastMirroredFwdBytes != tc.wantMirrorFwdPkts*100 ||
				lastMirroredRevPkts != tc.wantMirrorRevPkts || lastMirroredRevBytes != tc.wantMirrorRevPkts*100 {
				t.Fatalf("lastMirrored = (%d/%d, rev %d/%d), want (%d/%d, rev %d/%d)",
					lastMirroredFwdPkts, lastMirroredFwdBytes, lastMirroredRevPkts, lastMirroredRevBytes,
					tc.wantMirrorFwdPkts, tc.wantMirrorFwdPkts*100, tc.wantMirrorRevPkts, tc.wantMirrorRevPkts*100)
			}

			// Add a genuine unmirrored close-time tail (packets processed by the
			// dataplane after the last mirror sweep and before SESSION_CLOSE).
			const tailFwdPkts, tailFwdBytes, tailRevPkts, tailRevBytes uint64 = 25, 2500, 12, 1200
			finalFwdPkts := liveFwdPkts + tailFwdPkts
			finalFwdBytes := liveFwdBytes + tailFwdBytes
			finalRevPkts := liveRevPkts + tailRevPkts
			finalRevBytes := liveRevBytes + tailRevBytes
			wantRemFwdPkts := finalFwdPkts - tc.wantMirrorFwdPkts
			wantRemFwdBytes := finalFwdBytes - tc.wantMirrorFwdPkts*100
			wantRemRevPkts := finalRevPkts - tc.wantMirrorRevPkts
			wantRemRevBytes := finalRevBytes - tc.wantMirrorRevPkts*100

			for idx, g := range groups {
				gt := totals[idx]
				if gt.activeRecords != 1 {
					t.Errorf("group %d (v6=%v): activeRecords = %d, want 1", idx, g.ec.GroupIsV6, gt.activeRecords)
				}
				if gt.idleRecords != 1 {
					t.Errorf("group %d (v6=%v): idleRecords = %d, want 1", idx, g.ec.GroupIsV6, gt.idleRecords)
				}
				if gt.activeFwdPkts != tc.wantActiveFwdPkts || gt.activeFwdBytes != tc.wantActiveFwdPkts*100 ||
					gt.activeRevPkts != tc.wantActiveRevPkts || gt.activeRevBytes != tc.wantActiveRevPkts*100 {
					t.Errorf("group %d (v6=%v): active interim = (%d/%d, rev %d/%d), want (%d/%d, rev %d/%d)",
						idx, g.ec.GroupIsV6, gt.activeFwdPkts, gt.activeFwdBytes, gt.activeRevPkts, gt.activeRevBytes,
						tc.wantActiveFwdPkts, tc.wantActiveFwdPkts*100, tc.wantActiveRevPkts, tc.wantActiveRevPkts*100)
				}
				wantIdleFwd := tc.wantMirrorFwdPkts - tc.wantActiveFwdPkts
				wantIdleRev := tc.wantMirrorRevPkts - tc.wantActiveRevPkts
				if gt.idleFwdPkts != wantIdleFwd || gt.idleFwdBytes != wantIdleFwd*100 ||
					gt.idleRevPkts != wantIdleRev || gt.idleRevBytes != wantIdleRev*100 {
					t.Errorf("group %d (v6=%v): idle final = (%d/%d, rev %d/%d), want (%d/%d, rev %d/%d)",
						idx, g.ec.GroupIsV6, gt.idleFwdPkts, gt.idleFwdBytes, gt.idleRevPkts, gt.idleRevBytes,
						wantIdleFwd, wantIdleFwd*100, wantIdleRev, wantIdleRev*100)
				}

				fk := fk4
				sd := flowexport.SessionCloseData{
					SrcIP: net.IP(src4[:]), DstIP: net.IP(dst4[:]),
					SrcPort: 34567, DstPort: 443, Protocol: 6,
				}
				if g.ec.GroupIsV6 {
					fk = fk6
					sd = flowexport.SessionCloseData{
						SrcIP: net.IP(src6[:]), DstIP: net.IP(dst6[:]),
						SrcPort: 54321, DstPort: 443, Protocol: 6, IsIPv6: true,
					}
				}
				sampled, base := g.exp.CloseFlowOrSample(fk, nil)
				if !sampled {
					t.Fatalf("group %d (v6=%v): idle marker lost before close", idx, g.ec.GroupIsV6)
				}
				if base.Packets != tc.wantMirrorFwdPkts || base.Bytes != tc.wantMirrorFwdPkts*100 ||
					base.RevPackets != tc.wantMirrorRevPkts || base.RevBytes != tc.wantMirrorRevPkts*100 || !base.PriorExport {
					t.Fatalf("group %d (v6=%v): close baseline = %+v, want (%d/%d, rev %d/%d) prior=true",
						idx, g.ec.GroupIsV6, base,
						tc.wantMirrorFwdPkts, tc.wantMirrorFwdPkts*100, tc.wantMirrorRevPkts, tc.wantMirrorRevPkts*100)
				}
				if base.Packets >= finalFwdPkts || base.Bytes >= finalFwdBytes || base.RevPackets >= finalRevPkts || base.RevBytes >= finalRevBytes {
					t.Fatalf("group %d (v6=%v): expected non-zero unmirrored close tail (baseline %d/%d vs lifetime %d/%d)",
						idx, g.ec.GroupIsV6, base.Packets, base.RevPackets, finalFwdPkts, finalRevPkts)
				}
				if finalFwdPkts-base.Packets != wantRemFwdPkts || finalFwdBytes-base.Bytes != wantRemFwdBytes ||
					finalRevPkts-base.RevPackets != wantRemRevPkts || finalRevBytes-base.RevBytes != wantRemRevBytes {
					t.Fatalf("group %d (v6=%v): unexpected close remainder", idx, g.ec.GroupIsV6)
				}
				if g.exp.HasFlowState(fk) {
					t.Fatalf("group %d (v6=%v): CloseFlowOrSample did not consume idle marker", idx, g.ec.GroupIsV6)
				}

				closeRec := logging.EventRecord{
					Type:            "SESSION_CLOSE",
					Time:            t0.Add(110 * time.Second),
					Created:         uint32(t0.Unix()),
					ProtocolNum:     6,
					SessionPkts:     finalFwdPkts,
					SessionBytes:    finalFwdBytes,
					RevSessionPkts:  finalRevPkts,
					RevSessionBytes: finalRevBytes,
				}
				g.exp.ExportSessionCloseRemainder(closeRec, sd, base)
				if postClose := g.exp.CollectDueExports(t0.Add(200 * time.Second)); len(postClose) != 0 {
					t.Fatalf("group %d (v6=%v): post-close CollectDueExports emitted %d duplicate record(s)", idx, g.ec.GroupIsV6, len(postClose))
				}
				// All 3 records (1 active interim + 1 inactive final + 1 close remainder) must flush cleanly.
				deadline := time.Now().Add(2 * time.Second)
				var got uint64
				for time.Now().Before(deadline) {
					got, _ = g.exp.Stats()
					if got >= 3 {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				if got != 3 {
					t.Fatalf("group %d (v6=%v): exported flows = %d, want 3 (interim + idle final + close remainder)", idx, g.ec.GroupIsV6, got)
				}
			}
		})
	}
}
