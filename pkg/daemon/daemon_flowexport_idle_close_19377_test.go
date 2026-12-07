package daemon

import (
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/flowexport"
)

func listenLoopbackUDP19377(t *testing.T, ip string) (*net.UDPConn, int) {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatalf("resolve %s: %v", ip, err)
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatalf("listen %s: %v", ip, err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn, conn.LocalAddr().(*net.UDPAddr).Port
}

func dualFormatConfig19377(t *testing.T, v9Port, ipfixPort int) *config.Config {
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
                    flow-server 127.0.0.2 { port ` + strconv.Itoa(ipfixPort) + `; version-ipfix; }
                }
            }
            family inet6 {
                output {
                    flow-server 127.0.0.1 { port ` + strconv.Itoa(v9Port) + `; version9; }
                    flow-server 127.0.0.2 { port ` + strconv.Itoa(ipfixPort) + `; version-ipfix; }
                }
            }
        }
    }
}
services {
    flow-monitoring {
        version9 { template t { flow-active-timeout 60; flow-inactive-timeout 15; } }
        version-ipfix { template t { flow-active-timeout 60; flow-inactive-timeout 15; } }
    }
}
`
	tree, errs := config.NewParser(text).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse: %v", errs)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return cfg
}

// #19377 daemon integration test (deterministic, zero time.Sleep):
// Drives the real daemon SESSION_OPEN -> live-counter feed -> inactive expiry
// -> SESSION_CLOSE callbacks for both NetFlow v9 and IPFIX, across both IPv4
// and IPv6.
//  1. Idle-expired UDP session closing with no new packets MUST NOT queue or
//     export a second 0-packet/0-octet record on either v9 or IPFIX.
//  2. Idle-expired UDP session closing with post-expiry packets MUST export
//     only the remainder.
func TestDaemonIdleCloseSuppressesZeroRemainder19377(t *testing.T) {
	_, v9Port := listenLoopbackUDP19377(t, "127.0.0.1")
	_, ipfixPort := listenLoopbackUDP19377(t, "127.0.0.2")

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
	d.eventReader.SetIfNames(map[uint32]string{11: "ge-0/0/0.0", 12: "ge-0/0/2.0"})

	type counters struct{ fp, fb, rp, rb uint64 }
	var liveMu sync.RWMutex
	live := map[flowexport.FlowKey]counters{}
	d.flowLiveCounters = func(key flowexport.FlowKey) (uint64, uint64, uint64, uint64, bool) {
		liveMu.RLock()
		c, ok := live[key]
		liveMu.RUnlock()
		return c.fp, c.fb, c.rp, c.rb, ok
	}

	cfg := dualFormatConfig19377(t, v9Port, ipfixPort)
	if !d.reconcileFlowExporters(cfg) {
		t.Fatal("exporters must start")
	}

	trust, untrust := config.StableZoneID("trust"), config.StableZoneID("untrust")
	// Anchor synthetic timeline ahead of real time.Now() so each exporter's
	// background 100ms Run ticker can never prematurely fire 15s inactive
	// expiries under CPU load (#8218).
	t0 := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second)

	// IPv4 UDP flows: idle-no-progress (41001) and idle-resumed (41002).
	keyIdleV4 := flowexport.FlowKey{
		SrcIP: "10.0.0.102", DstIP: "192.0.2.200", SrcPort: 41001, DstPort: 53, Protocol: 17,
	}
	keyResumedV4 := flowexport.FlowKey{
		SrcIP: "10.0.0.102", DstIP: "192.0.2.200", SrcPort: 41002, DstPort: 53, Protocol: 17,
	}
	if !d.eventReader.ProcessRawEvent(openRawUDPV419377(t0, 41001, 53, 11, 12, uint16(trust), uint16(untrust))) {
		t.Fatal("openIdleV4 rejected")
	}
	if !d.eventReader.ProcessRawEvent(openRawUDPV419377(t0, 41002, 53, 11, 12, uint16(trust), uint16(untrust))) {
		t.Fatal("openResumedV4 rejected")
	}

	// IPv6 UDP flows: idle-no-progress (42001) and idle-resumed (42002).
	var src6, dst6 [16]byte
	copy(src6[:], net.ParseIP("2001:db8::102").To16())
	copy(dst6[:], net.ParseIP("2001:db8:1::200").To16())
	keyIdleV6 := flowexport.FlowKey{
		SrcIP: "2001:db8::102", DstIP: "2001:db8:1::200", SrcPort: 42001, DstPort: 53, Protocol: 17, IsIPv6: true,
	}
	keyResumedV6 := flowexport.FlowKey{
		SrcIP: "2001:db8::102", DstIP: "2001:db8:1::200", SrcPort: 42002, DstPort: 53, Protocol: 17, IsIPv6: true,
	}
	if !d.eventReader.ProcessRawEvent(openRawUDPV619377(t0, src6, dst6, 42001, 53, 11, 12, uint16(trust), uint16(untrust))) {
		t.Fatal("openIdleV6 rejected")
	}
	if !d.eventReader.ProcessRawEvent(openRawUDPV619377(t0, src6, dst6, 42002, 53, 11, 12, uint16(trust), uint16(untrust))) {
		t.Fatal("openResumedV6 rejected")
	}

	liveMu.Lock()
	live[keyIdleV4] = counters{fp: 2, fb: 160}
	live[keyResumedV4] = counters{fp: 2, fb: 160}
	live[keyIdleV6] = counters{fp: 2, fb: 200}
	live[keyResumedV6] = counters{fp: 2, fb: 200}
	liveMu.Unlock()
	d.feedFlowLiveCounters(t0.Add(time.Second))

	type groupEntry struct {
		label string
		isV6  bool
		exp   flowExporter
	}
	var allGroups []groupEntry
	for _, fam := range []*flowFamily{d.v9Family(), d.ipfixFamily()} {
		for _, g := range fam.bundle.Load().groups {
			allGroups = append(allGroups, groupEntry{
				label: fam.name,
				isV6:  g.ec.GroupIsV6,
				exp:   g.exp,
			})
		}
	}
	if len(allGroups) != 4 {
		t.Fatalf("expected 4 exporter groups (v9 v4/v6 + ipfix v4/v6), got %d", len(allGroups))
	}

	// Trigger inactive expiry for both flows in every group (+20s > 15s inactive timeout).
	inactiveAt := t0.Add(20 * time.Second)
	for _, g := range allGroups {
		due := g.exp.CollectDueExports(inactiveAt)
		if len(due) != 2 {
			t.Fatalf("%s v6=%v: inactive finals = %d, want 2", g.label, g.isV6, len(due))
		}
	}

	// Close idle flows with NO new packets (lifetime == baseline).
	closeIdleV4 := buildSessionCloseRawEventV4(17, [4]byte{10, 0, 0, 102}, [4]byte{192, 0, 2, 200}, 41001, 53, [4]byte{}, 0, uint16(trust), uint16(untrust))
	binary.LittleEndian.PutUint64(closeIdleV4[0:8], uint64(t0.Add(60*time.Second).UnixNano()))
	binary.LittleEndian.PutUint64(closeIdleV4[56:64], 2)
	binary.LittleEndian.PutUint64(closeIdleV4[64:72], 160)
	binary.LittleEndian.PutUint32(closeIdleV4[108:112], uint32(t0.Unix()))
	if !d.eventReader.ProcessRawEvent(closeIdleV4) {
		t.Fatal("closeIdleV4 rejected")
	}

	closeIdleV6 := buildSessionCloseRawEventV6(17, src6, dst6, 42001, 53, uint16(trust), uint16(untrust))
	binary.LittleEndian.PutUint64(closeIdleV6[0:8], uint64(t0.Add(60*time.Second).UnixNano()))
	binary.LittleEndian.PutUint64(closeIdleV6[56:64], 2)
	binary.LittleEndian.PutUint64(closeIdleV6[64:72], 200)
	binary.LittleEndian.PutUint32(closeIdleV6[108:112], uint32(t0.Unix()))
	if !d.eventReader.ProcessRawEvent(closeIdleV6) {
		t.Fatal("closeIdleV6 rejected")
	}

	// Close resumed flows with +3 post-expiry packets.
	closeResumedV4 := buildSessionCloseRawEventV4(17, [4]byte{10, 0, 0, 102}, [4]byte{192, 0, 2, 200}, 41002, 53, [4]byte{}, 0, uint16(trust), uint16(untrust))
	binary.LittleEndian.PutUint64(closeResumedV4[0:8], uint64(t0.Add(60*time.Second).UnixNano()))
	binary.LittleEndian.PutUint64(closeResumedV4[56:64], 5)
	binary.LittleEndian.PutUint64(closeResumedV4[64:72], 400)
	binary.LittleEndian.PutUint32(closeResumedV4[108:112], uint32(t0.Unix()))
	if !d.eventReader.ProcessRawEvent(closeResumedV4) {
		t.Fatal("closeResumedV4 rejected")
	}

	closeResumedV6 := buildSessionCloseRawEventV6(17, src6, dst6, 42002, 53, uint16(trust), uint16(untrust))
	binary.LittleEndian.PutUint64(closeResumedV6[0:8], uint64(t0.Add(60*time.Second).UnixNano()))
	binary.LittleEndian.PutUint64(closeResumedV6[56:64], 5)
	binary.LittleEndian.PutUint64(closeResumedV6[64:72], 500)
	binary.LittleEndian.PutUint32(closeResumedV6[108:112], uint32(t0.Unix()))
	if !d.eventReader.ProcessRawEvent(closeResumedV6) {
		t.Fatal("closeResumedV6 rejected")
	}

	for _, g := range allGroups {
		if g.isV6 {
			if g.exp.HasFlowState(keyIdleV6) || g.exp.HasFlowState(keyResumedV6) {
				t.Fatalf("%s v6: close must consume idle markers", g.label)
			}
		} else {
			if g.exp.HasFlowState(keyIdleV4) || g.exp.HasFlowState(keyResumedV4) {
				t.Fatalf("%s v4: close must consume idle markers", g.label)
			}
		}
	}

	// Synchronous stop performs final Retire + flushBatches + wg.Wait:
	// total exported flows per group MUST be exactly 3 (2 inactive finals
	// + 1 resumed close remainder; 0 for the suppressed idle close).
	d.stopFlowExporter()
	d.stopIPFIXExporter()

	for _, g := range allGroups {
		if flows, _ := g.exp.Stats(); flows != 3 {
			t.Fatalf("%s v6=%v: total exported flows = %d, want exactly 3 (2 inactive finals + 1 resumed remainder, 0 for idle close)",
				g.label, g.isV6, flows)
		}
	}
}

func openRawUDPV419377(ts time.Time, srcPort, dstPort uint16, ingressIfindex, egressIfindex uint32, ingressZone, egressZone uint16) []byte {
	buf := openRaw16303(srcPort, ingressIfindex, egressIfindex, ingressZone, egressZone)
	binary.LittleEndian.PutUint64(buf[0:8], uint64(ts.UnixNano()))
	binary.BigEndian.PutUint16(buf[42:44], dstPort)
	buf[52] = dataplane.EventTypeSessionOpen
	buf[53] = 17 // UDP
	return buf
}

func openRawUDPV619377(ts time.Time, srcIP, dstIP [16]byte, srcPort, dstPort uint16, ingressIfindex, egressIfindex uint32, ingressZone, egressZone uint16) []byte {
	buf := make([]byte, 168)
	binary.LittleEndian.PutUint64(buf[0:8], uint64(ts.UnixNano()))
	copy(buf[8:24], srcIP[:])
	copy(buf[24:40], dstIP[:])
	binary.BigEndian.PutUint16(buf[40:42], srcPort)
	binary.BigEndian.PutUint16(buf[42:44], dstPort)
	binary.LittleEndian.PutUint16(buf[48:50], ingressZone)
	binary.LittleEndian.PutUint16(buf[50:52], egressZone)
	buf[52] = dataplane.EventTypeSessionOpen
	buf[53] = 17 // UDP
	buf[55] = dataplane.AFInet6
	buf[135] = 1
	binary.LittleEndian.PutUint32(buf[128:132], ingressIfindex)
	binary.LittleEndian.PutUint32(buf[148:152], egressIfindex)
	return buf
}
