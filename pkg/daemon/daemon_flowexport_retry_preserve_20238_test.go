package daemon

import (
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/logging"
)

func twoInstanceIPFIXRetryConfig20238(portA, portB int, rateA int, srcB string) *config.Config {
	return &config.Config{
		Services: config.ServicesConfig{
			FlowMonitoring: &config.FlowMonitoringConfig{
				VersionIPFIX: &config.NetFlowIPFIXConfig{
					Templates: map[string]*config.NetFlowIPFIXTemplate{
						"t": {Name: "t"},
					},
				},
			},
		},
		ForwardingOptions: config.ForwardingOptionsConfig{
			Sampling: &config.SamplingConfig{
				Instances: map[string]*config.SamplingInstance{
					"a": {
						Name:      "a",
						InputRate: rateA,
						FamilyInet: &config.SamplingFamily{
							FlowServers: []*config.FlowServer{
								{
									Address:              "127.0.0.1",
									Port:                 portA,
									Version:              config.FlowServerVersionIPFIX,
									VersionIPFIXTemplate: "t",
								},
							},
						},
					},
					"b": {
						Name:      "b",
						InputRate: 1,
						FamilyInet: &config.SamplingFamily{
							SourceAddress: srcB,
							FlowServers: []*config.FlowServer{
								{
									Address:              "127.0.0.1",
									Port:                 portB,
									Version:              config.FlowServerVersionIPFIX,
									VersionIPFIXTemplate: "t",
								},
							},
						},
					},
				},
			},
		},
	}
}

// readNextIPFIXDataSeq20238 reads UDP packets from pc until an IPFIX packet
// containing a Data Set (>= 256) arrives, returning its header sequence number
// and source UDP port.
func readNextIPFIXDataSeq20238(t *testing.T, pc *net.UDPConn) (seq uint32, srcPort int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	buf := make([]byte, 4096)
	for time.Now().Before(deadline) {
		_ = pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, addr, err := pc.ReadFromUDP(buf)
		if err != nil || n < 20 {
			continue
		}
		off := 16
		for off+4 <= n {
			setID := binary.BigEndian.Uint16(buf[off : off+2])
			setLen := int(binary.BigEndian.Uint16(buf[off+2 : off+4]))
			if setLen < 4 || off+setLen > n {
				break
			}
			if setID == 256 {
				return binary.BigEndian.Uint32(buf[8:12]), addr.Port
			}
			off += setLen
		}
	}
	t.Fatal("timed out waiting for IPFIX v4 data set")
	return 0, 0
}

// TestPartialFailureRetryPreservesHealthyExporterState20238 pins #20238:
// while instance b stays in build failure across repeated retry ticks, healthy
// instance a must NOT be rebuilt — preserving its exporter identity, UDP
// socket, IPFIX sequence numbers, and 1-in-N sampling counter/statistics
// across retries and eventual recovery.
func TestPartialFailureRetryPreservesHealthyExporterState20238(t *testing.T) {
	pcA, portA := listenUDP(t)
	defer pcA.Close()
	pcB, portB := listenUDP(t)
	defer pcB.Close()

	d := newFlowTestDaemon()
	t.Cleanup(d.stopFlowExportRetryLoop)
	t.Cleanup(d.stopIPFIXExporter)
	t.Cleanup(d.stopFlowExporter)

	const rate = 5
	cfgFail := twoInstanceIPFIXRetryConfig20238(portA, portB, rate, "192.0.2.250")
	if !d.reconcileFlowExporters(cfgFail) {
		t.Fatal("initial partial reconcile must report a change")
	}

	b0 := d.ipfixFamily().bundle.Load()
	if b0 == nil || len(b0.groups) != 1 || b0.groups[0].ec.InstanceName != "a" {
		t.Fatalf("initial published groups = %+v, want only healthy instance a", b0)
	}
	origExp := b0.groups[0].exp
	origEC := b0.groups[0].ec

	// Emit 3 flows (< rate=5): counter reaches 3, 0 selected so far.
	emitFlow := func(port int) {
		openRec := logging.EventRecord{
			Time:        time.Now(),
			Type:        "SESSION_OPEN",
			SrcAddr:     fmt.Sprintf("10.1.0.1:%d", port),
			DstAddr:     "198.51.100.1:443",
			ProtocolNum: 6,
		}
		d.trackFlowOpen(openRec)
		closeRec := openRec
		closeRec.Type = "SESSION_CLOSE"
		closeRec.SessionPkts = 2
		closeRec.SessionBytes = 200
		d.ipfixFamily().closeCallback(closeRec, nil)
	}

	emitFlow(20001)
	emitFlow(20002)
	emitFlow(20003)

	eval1, sel1, _ := origEC.SamplingStats()
	if eval1 != 3 || sel1 != 0 {
		t.Fatalf("after 3 flows (rate=5): eval=%d sel=%d, want 3/0", eval1, sel1)
	}

	// Retry tick 1 while b still fails: a must keep exact exporter, config,
	// counter, and stats. If the counter had reset to 0 here, the next 2 flows
	// would starve instead of reaching the 5th flow.
	d.reconcileFlowExporters(cfgFail)
	b1 := d.ipfixFamily().bundle.Load()
	if b1 == nil || len(b1.groups) != 1 || b1.groups[0].exp != origExp || b1.groups[0].ec != origEC {
		t.Fatalf("retry tick 1 rebuilt healthy instance a: got exp=%p ec=%p, want %p/%p",
			b1.groups[0].exp, b1.groups[0].ec, origExp, origEC)
	}

	// Flows 4 and 5: 5th flow selects (5 % 5 == 0) and exports seq1.
	emitFlow(20004)
	emitFlow(20005)
	seq1, udpPort1 := readNextIPFIXDataSeq20238(t, pcA)
	eval2, sel2, _ := b1.groups[0].ec.SamplingStats()
	if eval2 != 5 || sel2 != 1 {
		t.Fatalf("after retry tick 1 + 2 more flows: eval=%d sel=%d, want 5/1 (sampling starved?)", eval2, sel2)
	}

	// Emit 3 more flows (6..8), then retry tick 2 while b still fails.
	emitFlow(20006)
	emitFlow(20007)
	emitFlow(20008)
	d.reconcileFlowExporters(cfgFail)
	b2 := d.ipfixFamily().bundle.Load()
	if b2 == nil || len(b2.groups) != 1 || b2.groups[0].exp != origExp {
		t.Fatalf("retry tick 2 rebuilt healthy instance a")
	}

	// Flows 9 and 10: 10th flow selects and must continue on the same UDP
	// source port with strictly advancing IPFIX sequence number.
	emitFlow(20009)
	emitFlow(20010)
	seq2, udpPort2 := readNextIPFIXDataSeq20238(t, pcA)
	if udpPort2 != udpPort1 {
		t.Fatalf("healthy instance a UDP source port changed across retries: %d -> %d", udpPort1, udpPort2)
	}
	if seq2 != seq1+1 {
		t.Fatalf("healthy instance a IPFIX sequence did not advance continuously: seq1=%d seq2=%d", seq1, seq2)
	}
	eval3, sel3, _ := b2.groups[0].ec.SamplingStats()
	if eval3 != 10 || sel3 != 2 {
		t.Fatalf("after 10 flows across 2 retries: eval=%d sel=%d, want 10/2", eval3, sel3)
	}

	// Recovery: b fixes source address. Instance a must STILL keep origExp
	// while b comes online and family error clears.
	cfgRecover := twoInstanceIPFIXRetryConfig20238(portA, portB, rate, "127.0.0.1")
	if !d.reconcileFlowExporters(cfgRecover) {
		t.Fatal("recovery reconcile must report a change")
	}
	if err := d.IPFIXExportError(); err != nil {
		t.Fatalf("recovered IPFIXExportError = %v, want nil", err)
	}
	b3 := d.ipfixFamily().bundle.Load()
	if b3 == nil || len(b3.groups) != 2 {
		t.Fatalf("recovered groups = %+v, want 2 (a+b)", b3)
	}
	var foundA bool
	for _, g := range b3.groups {
		if g.ec.InstanceName == "a" {
			foundA = true
			if g.exp != origExp {
				t.Fatalf("recovery of instance b unexpectedly rebuilt healthy instance a")
			}
		}
	}
	if !foundA {
		t.Fatal("recovered bundle missing instance a")
	}
}

// TestPartialMutationRollbackConvergesSamplingRate20238 pins the Seat 2
// rollback invariant for #20238:
//
//	T0: instance A has A-v4 + A-v6 both healthy at rate=10
//	T1: rate changes 10->20 while A-v6 fails source bind (A-v4 rebuilt at 20,
//	    A-v6 retained and mutated in place to rate=20 with hash cleared)
//	T2: rollback to rate=10 (both healthy) — A-v6 must NOT match its stale T0
//	    build hash and wedge the instance at rate=20; both A-v4 and A-v6 must
//	    converge cleanly back to rate=10.
func TestPartialMutationRollbackConvergesSamplingRate20238(t *testing.T) {
	pc4, port4 := listenUDP(t)
	defer pc4.Close()
	pc6, port6 := listenUDP(t)
	defer pc6.Close()

	mkCfg := func(rate int, v6Src string) *config.Config {
		return &config.Config{
			Services: config.ServicesConfig{
				FlowMonitoring: &config.FlowMonitoringConfig{
					VersionIPFIX: &config.NetFlowIPFIXConfig{
						Templates: map[string]*config.NetFlowIPFIXTemplate{
							"t": {Name: "t"},
						},
					},
				},
			},
			ForwardingOptions: config.ForwardingOptionsConfig{
				Sampling: &config.SamplingConfig{
					Instances: map[string]*config.SamplingInstance{
						"A": {
							Name:      "A",
							InputRate: rate,
							FamilyInet: &config.SamplingFamily{
								FlowServers: []*config.FlowServer{{
									Address: "127.0.0.1", Port: port4,
									Version: config.FlowServerVersionIPFIX, VersionIPFIXTemplate: "t",
									SourceAddress: "127.0.0.1",
								}},
							},
							FamilyInet6: &config.SamplingFamily{
								FlowServers: []*config.FlowServer{{
									Address: "127.0.0.1", Port: port6,
									Version: config.FlowServerVersionIPFIX, VersionIPFIXTemplate: "t",
									SourceAddress: v6Src,
								}},
							},
						},
					},
				},
			},
		}
	}

	d := newFlowTestDaemon()
	t.Cleanup(d.stopFlowExportRetryLoop)
	t.Cleanup(d.stopIPFIXExporter)
	t.Cleanup(d.stopFlowExporter)

	// T0: both A-v4 and A-v6 healthy at rate=10.
	if !d.reconcileFlowExporters(mkCfg(10, "127.0.0.1")) {
		t.Fatal("T0 reconcile failed")
	}

	// T1: rate=20, A-v6 fails source bind (retained and mutated to rate=20).
	if !d.reconcileFlowExporters(mkCfg(20, "203.0.113.250")) {
		t.Fatal("T1 partial reconcile failed")
	}
	b1 := d.ipfixFamily().bundle.Load()
	if b1 == nil || len(b1.groups) != 2 {
		t.Fatalf("T1 groups = %+v, want 2", b1)
	}
	for _, g := range b1.groups {
		if g.ec.SamplingRate != 20 {
			t.Fatalf("T1 group v6=%v SamplingRate = %d, want 20", g.ec.GroupIsV6, g.ec.SamplingRate)
		}
	}

	// T2: rollback to rate=10 with A-v6 healthy again; both groups must converge to 10.
	if !d.reconcileFlowExporters(mkCfg(10, "127.0.0.1")) {
		t.Fatal("T2 rollback reconcile must report a change")
	}
	b2 := d.ipfixFamily().bundle.Load()
	if b2 == nil || len(b2.groups) != 2 {
		t.Fatalf("T2 groups = %+v, want 2", b2)
	}
	for _, g := range b2.groups {
		if g.ec.SamplingRate != 10 {
			t.Fatalf("T2 rollback wedged group v6=%v at SamplingRate = %d, want 10", g.ec.GroupIsV6, g.ec.SamplingRate)
		}
	}
	if err := d.IPFIXExportError(); err != nil {
		t.Fatalf("T2 IPFIXExportError = %v, want nil", err)
	}
}
