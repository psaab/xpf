package nfqueue

import (
	"encoding/hex"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// #19391: VRF-enslaved route-based IPsec tunnels arrive in Linux netfilter
// LOCAL_IN/FORWARD with NFQA_IFINDEX_INDEV set to the VRF master ifindex
// (vrf_l3_rcv switches skb->dev to the VRF master), while the tunnel's own
// xfrmi ifindex is OwnedIfindex. ValidateProvenance must validate against
// MasterIfindex when set, AND the enforcing / D11 / wire-submit layers must
// fail closed with ReasonOtherDomain (never leaking VRF plaintext into
// main-table adjudication or xpf-usp1 TUN re-entry).

func TestCaptureOriginVRFMasterIfindexValidation19391(t *testing.T) {
	var reg OriginRegistry
	// Reject self-master (MasterIfindex == OwnedIfindex).
	if err := reg.Register(2000, CaptureOrigin{
		Family: CaptureFamilyInet, Hook: CaptureHookForward,
		Owner: "vpn-vrf", STN: "st0.0", OwnedIfindex: 11, MasterIfindex: 11,
	}); err == nil {
		t.Fatal("Register accepted MasterIfindex == OwnedIfindex, want refusal")
	}

	vrfForward := CaptureOrigin{
		Family: CaptureFamilyInet, Hook: CaptureHookForward,
		Owner: "vpn-vrf", STN: "st0.0", OwnedIfindex: 11, MasterIfindex: 22,
	}
	vrfInput := CaptureOrigin{
		Family: CaptureFamilyInet, Hook: CaptureHookInput,
		Owner: "vpn-vrf", STN: "st0.0", OwnedIfindex: 11, MasterIfindex: 22,
	}
	mainForward := CaptureOrigin{
		Family: CaptureFamilyInet, Hook: CaptureHookForward,
		Owner: "vpn-main", STN: "st1.0", OwnedIfindex: 12,
	}
	if err := reg.Register(2001, vrfForward); err != nil {
		t.Fatalf("Register vrfForward: %v", err)
	}
	if err := reg.Register(2002, vrfInput); err != nil {
		t.Fatalf("Register vrfInput: %v", err)
	}
	if err := reg.Register(2003, mainForward); err != nil {
		t.Fatalf("Register mainForward: %v", err)
	}

	if got := vrfForward.ExpectedIndevIfindex(); got != 22 {
		t.Fatalf("vrfForward.ExpectedIndevIfindex()=%d, want 22", got)
	}
	if !vrfForward.IsVRFEnslaved() {
		t.Fatal("vrfForward.IsVRFEnslaved()=false, want true")
	}
	if got := mainForward.ExpectedIndevIfindex(); got != 12 {
		t.Fatalf("mainForward.ExpectedIndevIfindex()=%d, want 12", got)
	}
	if mainForward.IsVRFEnslaved() {
		t.Fatal("mainForward.IsVRFEnslaved()=true, want false")
	}

	// Real kernel shape: parsePackets decodes NFQA_IFINDEX_INDEV=22 (vrf-blue).
	q := &Queue{id: 2001, fd: -1}
	wireMsg := buildProvenancePacketMsg(t, 2001, captureAFInet, captureHookForward, 22, 0)
	pkts, err := q.parsePackets(wireMsg)
	if err != nil || len(pkts) != 1 {
		t.Fatalf("parsePackets=%d err=%v, want 1 packet", len(pkts), err)
	}
	if err := ValidateProvenance(pkts[0], &reg); err != nil {
		t.Fatalf("ValidateProvenance rejected genuine VRF master indev=22: %v", err)
	}
	// IPv6 normalized on VRF INPUT queue.
	if err := ValidateProvenance(&Packet{queueID: 2002, nfgenFamily: captureAFInet6, hook: captureHookLocalIn, indevIfindex: 22}, &reg); err != nil {
		t.Fatalf("ValidateProvenance rejected VRF IPv6 input indev=22: %v", err)
	}
	// Control: main-table tunnel still validates against OwnedIfindex.
	if err := ValidateProvenance(&Packet{queueID: 2003, nfgenFamily: captureAFInet, hook: captureHookForward, indevIfindex: 12}, &reg); err != nil {
		t.Fatalf("ValidateProvenance rejected main-table indev=12: %v", err)
	}

	// Mismatches on VRF queue MUST still fail closed:
	// - indev == st0's OwnedIfindex (11) when queue expects VRF master (22)
	// - indev == wrong VRF (99)
	// - indev == 0
	for _, tc := range []struct {
		name  string
		indev uint32
	}{
		{"slave-ifindex-on-vrf-queue", 11},
		{"wrong-vrf-master", 99},
		{"zero-indev", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateProvenance(&Packet{
				queueID: 2001, nfgenFamily: captureAFInet, hook: captureHookForward, indevIfindex: tc.indev,
			}, &reg)
			if err == nil {
				t.Fatalf("ValidateProvenance accepted %s (indev=%d), want refusal", tc.name, tc.indev)
			}
			perr, ok := err.(*ProvenanceError)
			if !ok || perr.Field != "ifindex" || perr.Expected.MasterIfindex != 22 || perr.Got.MasterIfindex != tc.indev {
				t.Fatalf("unexpected error %#v, want ProvenanceError{Field:ifindex, Expected.MasterIfindex:22, Got.MasterIfindex:%d}", err, tc.indev)
			}
		})
	}
}

func TestCapturePipelineVRFEnforcingDeniesOtherDomainNoLeak19391(t *testing.T) {
	var reg OriginRegistry
	vrfFwd := CaptureOrigin{
		Family: CaptureFamilyInet, Hook: CaptureHookForward,
		Owner: "vpn-vrf", STN: "st0.0", OwnedIfindex: 11, MasterIfindex: 22,
	}
	vrfIn := CaptureOrigin{
		Family: CaptureFamilyInet, Hook: CaptureHookInput,
		Owner: "vpn-vrf", STN: "st0.0", OwnedIfindex: 11, MasterIfindex: 22,
	}
	vrfBridge := CaptureOrigin{
		Family: CaptureFamilyBridge, Hook: CaptureHookForward,
		Owner: "vpn-vrf", STN: "st0.0", OwnedIfindex: 11, MasterIfindex: 22,
	}
	for _, tc := range []struct {
		q uint16
		o CaptureOrigin
	}{
		{2001, vrfFwd},
		{2002, vrfIn},
		{2003, vrfBridge},
	} {
		if err := reg.Register(tc.q, tc.o); err != nil {
			t.Fatalf("Register(%d): %v", tc.q, err)
		}
	}

	sink := new(pipelineTestSink)
	submitter := new(pipelineTestSubmitter)
	minter := &queueScopedMinter{}
	var denies []IpsecInnerDeny
	denySink := DenyEventSinkFunc(func(ev IpsecInnerDeny) bool {
		denies = append(denies, ev)
		return true
	})

	p, err := NewCapturePipeline(CapturePipelineConfig{
		Registry:      &reg,
		Phase:         PipelineEnforcing,
		Sink:          sink,
		Submitter:     submitter,
		LeaseMinter:   minter,
		ZoneEvaluator: passZoneEvaluator9506{},
		ZoneSnapshot:  passZoneSnapshot9506{},
		DenyEvents:    denySink,
		HandoffCap:    8,
		BatchCap:      8,
	})
	if err != nil {
		t.Fatalf("NewCapturePipeline: %v", err)
	}

	// Genuine VRF FORWARD + INPUT + BRIDGE packets arrive with indev=22 (vrf-blue).
	for i, tc := range []struct {
		q      uint16
		family uint8
		hook   uint8
		flow   string
	}{
		{2001, captureAFInet, captureHookForward, "vrf-fwd"},
		{2002, captureAFInet, captureHookLocalIn, "vrf-in"},
		{2003, captureAFBridge, captureHookForward, "vrf-br"},
	} {
		pkt := pipelineTestPacket(tc.q, tc.family, tc.hook, 22, uint32(10+i))
		if err := p.Enqueue(CaptureFrame{
			Packet: pkt, FlowKey: tc.flow, Tunnel: 11, VRF: 22,
			Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
			QueueNumber: tc.q, QueueEpoch: 1,
		}); err != nil {
			t.Fatalf("Enqueue(%s) with VRF master indev=22 failed: %v", tc.flow, err)
		}
	}

	// Wrong indev on VRF queue (e.g. unenslaved st0 ifindex=11) MUST still fail provenance.
	wrongPkt := pipelineTestPacket(2001, captureAFInet, captureHookForward, 11, 99)
	if err := p.Enqueue(CaptureFrame{Packet: wrongPkt, FlowKey: "wrong-indev"}); err == nil {
		t.Fatal("Enqueue accepted st0 ifindex=11 on VRF-enslaved queue expecting master=22")
	}

	if got := p.Drain(8); got != 3 {
		t.Fatalf("Drain=%d, want 3", got)
	}

	// CRITICAL NON-LEAK ASSERTION: zero frames submitted to main-table Rust adjudication.
	if len(submitter.submitted) != 0 {
		t.Fatalf("VRF plaintext leaked to main-table submitter: %+v", submitter.submitted)
	}
	stats := p.Stats()
	if stats.ProvenanceMismatches != 1 {
		t.Fatalf("ProvenanceMismatches=%d, want 1 (only the wrong-indev control)", stats.ProvenanceMismatches)
	}
	if stats.OtherDomainDrops != 2 {
		t.Fatalf("OtherDomainDrops=%d, want 2 (inet forward + inet input)", stats.OtherDomainDrops)
	}
	if stats.L2Unsupported != 1 {
		t.Fatalf("L2Unsupported=%d, want 1 (bridge)", stats.L2Unsupported)
	}
	if stats.Adjudicated != 0 || stats.Written != 0 || stats.V1PermitSuppressed != 0 {
		t.Fatalf("unexpected adjudication/suppression stats: %+v", stats)
	}
	if stats.Dropped != 3 || stats.Accepted != 0 {
		t.Fatalf("Dropped=%d Accepted=%d, want 3/0", stats.Dropped, stats.Accepted)
	}
	if len(sink.verdicts) != 4 {
		t.Fatalf("verdicts=%d, want 4 terminal DROPs (3 drained + 1 provenance reject)", len(sink.verdicts))
	}
	for _, v := range sink.verdicts {
		if v.v != VerdictDrop {
			t.Fatalf("non-DROP verdict issued: %+v", v)
		}
	}

	// Verify explicit operator-visible ReasonOtherDomain deny events (not silent drop!).
	var otherDomainEvents, unsupportedEvents int
	for _, ev := range denies {
		if ev.Tunnel != "st0.0" || !ev.OriginSet || ev.Origin.OwnedIfindex != 11 || ev.Origin.MasterIfindex != 22 {
			t.Fatalf("unexpected deny event identity: %+v", ev)
		}
		switch ev.Reason {
		case ReasonOtherDomain:
			otherDomainEvents++
		case ReasonUnsupportedHook:
			unsupportedEvents++
		default:
			t.Fatalf("unexpected deny reason %v", ev.Reason)
		}
	}
	if otherDomainEvents != 2 || unsupportedEvents != 1 {
		t.Fatalf("deny events: OTHER_DOMAIN=%d UNSUPPORTED_HOOK=%d, want 2/1 (%+v)",
			otherDomainEvents, unsupportedEvents, denies)
	}
}

func TestEncodeSubmitBatchRefusesVRFEnslavedOrigin19391(t *testing.T) {
	pkt := pipelineTestPacket(2001, captureAFInet, captureHookForward, 22, 1)
	_, err := encodeSubmitBatch([]AdjudicatedFrame{{
		Frame: CaptureFrame{
			Packet: pkt, FlowKey: "vrf-wire-guard",
			SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
		},
		Origin: CaptureOrigin{
			Family: CaptureFamilyInet, Hook: CaptureHookForward,
			Owner: "vpn-vrf", STN: "st0.0", OwnedIfindex: 11, MasterIfindex: 22,
		},
		Lease:           ReinjectLease{RequestID: 1, PermitEpoch: 1, QueueNumber: 2001, QueueEpoch: 1},
		ZoneID:          1,
		IfID:            1,
		DeadlineMonoNS:  1000,
		DeadlineClockID: reinjectDeadlineClockMonotonic,
		Flags:           ReinjectSubmitFlagForward,
	}})
	if err == nil || !strings.Contains(err.Error(), "VRF-enslaved") {
		t.Fatalf("encodeSubmitBatch err=%v, want VRF-enslaved refusal", err)
	}
}

func TestD11AttestationRefusesVRFEnslavedOrigin19391(t *testing.T) {
	var reg OriginRegistry
	vrfFwd := CaptureOrigin{
		Family: CaptureFamilyInet, Hook: CaptureHookForward,
		Owner: "vpn-vrf", STN: "st0.0", OwnedIfindex: 11, MasterIfindex: 22,
	}
	if err := reg.Register(2001, vrfFwd); err != nil {
		t.Fatalf("Register: %v", err)
	}
	ledger := NewD11AttestationLedger()
	armer := NewD11AttestationArmer("node0", ledger, func(string, uint64) error { return nil })
	armer.SetEnvironmentGate(func() bool { return true })
	selectorHex := "00112233445566778899aabbccddeeff"
	if err := armer.Arm("attest-0123456789abcdef0123456789abcdef", 7, selectorHex); err != nil {
		t.Fatalf("Arm: %v", err)
	}

	sink := new(pipelineTestSink)
	submitter := new(pipelineTestSubmitter)
	var denies []IpsecInnerDeny
	p, err := NewCapturePipeline(CapturePipelineConfig{
		Registry:      &reg,
		Phase:         PipelineEnforcing,
		Sink:          sink,
		Submitter:     submitter,
		LeaseMinter:   &queueScopedMinter{},
		ZoneEvaluator: passZoneEvaluator9506{},
		ZoneSnapshot:  passZoneSnapshot9506{},
		DenyEvents: DenyEventSinkFunc(func(ev IpsecInnerDeny) bool {
			denies = append(denies, ev)
			return true
		}),
		Attestation: &D11AttestationConfig{
			Armer:            armer,
			Ledger:           ledger,
			AuthorityCurrent: func() bool { return true },
			OriginValid:      func(o CaptureOrigin) bool { return o == vrfFwd },
		},
		HandoffCap: 4,
		BatchCap:   4,
	})
	if err != nil {
		t.Fatalf("NewCapturePipeline: %v", err)
	}
	marker, err := hex.DecodeString(selectorHex)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 20+8+32)
	payload[0] = 0x45
	payload[3] = byte(len(payload))
	payload[9] = 1 // ICMP
	payload[20] = 8
	payload[21] = 0
	copy(payload[20+8+16:20+8+32], marker)
	if !armer.Matches(payload) {
		t.Fatal("premise broken: synthetic ICMP echo did not match armed D11 selector")
	}
	pkt := pipelineTestPacket(2001, captureAFInet, captureHookForward, 22, 55)
	pkt.payload = payload
	if err := p.Enqueue(CaptureFrame{
		Packet: pkt, FlowKey: "d11-vrf", Tunnel: 11, VRF: 22,
		Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
		QueueNumber: 2001, QueueEpoch: 1,
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if got := p.Drain(4); got != 1 {
		t.Fatalf("Drain=%d, want 1", got)
	}
	if len(submitter.submitted) != 0 {
		t.Fatalf("D11 submitted VRF frame to main-table worker: %+v", submitter.submitted)
	}
	if stats := p.Stats(); stats.OtherDomainDrops != 1 || stats.Dropped != 1 || stats.ProvenanceMismatches != 0 {
		t.Fatalf("stats=%+v, want OtherDomainDrops=1 Dropped=1 ProvenanceMismatches=0", stats)
	}
	if len(denies) != 1 || denies[0].Reason != ReasonOtherDomain {
		t.Fatalf("denies=%+v, want one ReasonOtherDomain", denies)
	}
	snap := ledger.Snapshot()
	if len(snap.Records) != 0 || len(snap.Failures) != 1 || !strings.Contains(snap.Failures[0].Reason, "VRF-enslaved") {
		t.Fatalf("ledger=%+v, want 0 records and 1 VRF failure", snap)
	}
}

func TestShadowPhaseRecordsDivergenceForVRFEnslavedOrigin19391(t *testing.T) {
	var reg OriginRegistry
	if err := reg.Register(2001, CaptureOrigin{
		Family: CaptureFamilyInet, Hook: CaptureHookForward,
		Owner: "vpn-vrf", STN: "st0.0", OwnedIfindex: 11, MasterIfindex: 22,
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	sink := new(pipelineTestSink)
	p, err := NewCapturePipeline(CapturePipelineConfig{
		Registry:      &reg,
		Phase:         PipelineShadow,
		Sink:          sink,
		ZoneEvaluator: passZoneEvaluator9506{},
		ZoneSnapshot:  passZoneSnapshot9506{},
		HandoffCap:    2,
		BatchCap:      2,
	})
	if err != nil {
		t.Fatalf("NewCapturePipeline: %v", err)
	}
	pkt := pipelineTestPacket(2001, captureAFInet, captureHookForward, 22, 1)
	if err := p.Enqueue(CaptureFrame{Packet: pkt, FlowKey: "shadow-vrf", Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1, QueueNumber: 2001, QueueEpoch: 1}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if got := p.Drain(2); got != 1 {
		t.Fatalf("Drain=%d, want 1", got)
	}
	if stats := p.Stats(); stats.ShadowDivergences != 1 || stats.ProvenanceMismatches != 0 {
		t.Fatalf("shadow stats=%+v, want ShadowDivergences=1 ProvenanceMismatches=0", stats)
	}
}

// TestVRFProvenanceLiveNetns19391 proves the real Linux kernel VRF+NFQUEUE
// provenance behavior inside an isolated user/net namespace:
//   - A slave interface enslaved to vrf-blue matched by
//     `iifname "vrf-blue" meta sdifname "veth-dst" queue num 63` arrives with
//     NFQA_IFINDEX_INDEV == ifindex(vrf-blue), NOT ifindex(veth-dst).
//   - The pre-#19391 registry (MasterIfindex=0, OwnedIfindex=veth-dst) fails
//     ValidateProvenance on that live kernel packet with Field="ifindex".
//   - The fixed registry (MasterIfindex=vrf-blue, OwnedIfindex=veth-dst) passes
//     ValidateProvenance (ProvenanceMismatches=0) and the Enforcing pipeline
//     fails closed with ReasonOtherDomain, OtherDomainDrops=1, Dropped=1, and
//     ZERO frames submitted to main-table adjudication.
func TestVRFProvenanceLiveNetns19391(t *testing.T) {
	if !requireNetNS(t) {
		return
	}

	vrf := &netlink.Vrf{
		LinkAttrs: netlink.LinkAttrs{Name: "vrf-blue"},
		Table:     100,
	}
	if err := netlink.LinkAdd(vrf); err != nil {
		t.Fatalf("add vrf-blue: %v", err)
	}
	vrfLink, err := netlink.LinkByName("vrf-blue")
	if err != nil {
		t.Fatalf("lookup vrf-blue: %v", err)
	}
	if err := netlink.LinkSetUp(vrfLink); err != nil {
		t.Fatalf("set vrf-blue up: %v", err)
	}

	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "veth-src"},
		PeerName:  "veth-dst",
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatalf("add veth pair: %v", err)
	}
	srcLink, err := netlink.LinkByName("veth-src")
	if err != nil {
		t.Fatalf("lookup veth-src: %v", err)
	}
	dstLink, err := netlink.LinkByName("veth-dst")
	if err != nil {
		t.Fatalf("lookup veth-dst: %v", err)
	}
	if err := netlink.LinkSetMaster(dstLink, vrfLink); err != nil {
		t.Fatalf("enslave veth-dst to vrf-blue: %v", err)
	}
	srcAddr, err := netlink.ParseAddr("198.51.100.1/30")
	if err != nil {
		t.Fatal(err)
	}
	dstAddr, err := netlink.ParseAddr("198.51.100.2/30")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(srcLink, srcAddr); err != nil {
		t.Fatalf("addr veth-src: %v", err)
	}
	if err := netlink.AddrAdd(dstLink, dstAddr); err != nil {
		t.Fatalf("addr veth-dst: %v", err)
	}
	if err := netlink.LinkSetUp(srcLink); err != nil {
		t.Fatalf("set veth-src up: %v", err)
	}
	if err := netlink.LinkSetUp(dstLink); err != nil {
		t.Fatalf("set veth-dst up: %v", err)
	}
	// Both veth ends live in one test netns, so the peer's source IP
	// (198.51.100.1 on veth-src) is locally owned. Enable accept_local,
	// disable rp_filter on the VRF receiver side, and disable IPv6 so
	// incidental RS/MLDv2 noise cannot beat the UDP probe into queue 63.
	for _, kv := range []struct{ path, val string }{
		{"/proc/sys/net/ipv4/conf/all/rp_filter", "0"},
		{"/proc/sys/net/ipv4/conf/veth-dst/rp_filter", "0"},
		{"/proc/sys/net/ipv4/conf/vrf-blue/rp_filter", "0"},
		{"/proc/sys/net/ipv4/conf/veth-dst/accept_local", "1"},
		{"/proc/sys/net/ipv4/conf/vrf-blue/accept_local", "1"},
		{"/proc/sys/net/ipv6/conf/veth-src/disable_ipv6", "1"},
		{"/proc/sys/net/ipv6/conf/veth-dst/disable_ipv6", "1"},
		{"/proc/sys/net/ipv6/conf/vrf-blue/disable_ipv6", "1"},
	} {
		if err := os.WriteFile(kv.path, []byte(kv.val), 0); err != nil {
			t.Fatalf("write %s=%s: %v", kv.path, kv.val, err)
		}
	}

	const queueID uint16 = 63
	q, err := Open(queueID)
	if err != nil {
		t.Fatalf("Open(queue %d): %v", queueID, err)
	}
	defer q.Close()

	ifname16 := func(name string) []byte {
		var b [16]byte
		copy(b[:], name)
		return b[:]
	}
	const nftMetaKeySDIFNAME = expr.MetaKey(34)

	c, err := nftables.New()
	if err != nil {
		t.Fatalf("nftables.New: %v", err)
	}
	table := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "xpf_vrf_prov_19391"})
	prio := nftables.ChainPriority(0)
	policy := nftables.ChainPolicyAccept
	chain := c.AddChain(&nftables.Chain{
		Name:     "input",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: &prio,
		Policy:   &policy,
	})
	// Exact VRF divert match shape emitted by pkg/nftables/ipsec_divert.go:875:
	// iifname "vrf-blue" meta sdifname "veth-dst" (+ UDP probe port filter so
	// unrelated netns noise cannot race into queue 63).
	const probePort uint16 = 39507
	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname16("vrf-blue")},
			&expr.Meta{Key: nftMetaKeySDIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname16("veth-dst")},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
			&expr.Payload{Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2, DestRegister: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(probePort)},
			&expr.Queue{Num: queueID, Total: 1},
		},
	})
	if err := c.Flush(); err != nil {
		t.Fatalf("install VRF divert rule: %v", err)
	}
	defer func() {
		c.DelTable(table)
		_ = c.Flush()
	}()

	dialer := net.Dialer{
		LocalAddr: &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 0},
		Control: func(_, _ string, raw syscall.RawConn) error {
			var bindErr error
			if err := raw.Control(func(fd uintptr) {
				bindErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, "veth-src")
			}); err != nil {
				return err
			}
			return bindErr
		},
	}
	sender, err := dialer.Dial("udp4", "198.51.100.2:39507")
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer sender.Close()
	if _, err := sender.Write([]byte("vrf-19391-probe")); err != nil {
		t.Fatalf("Write UDP: %v", err)
	}

	pkt, err := q.Recv(time.Now().Add(5 * time.Second))
	if err != nil {
		t.Fatalf("Recv VRF-diverted packet: %v", err)
	}

	vrfIdx := uint32(vrfLink.Attrs().Index)
	slaveIdx := uint32(dstLink.Attrs().Index)
	if pkt.IndevIfindex() != vrfIdx {
		t.Fatalf("live kernel NFQA_IFINDEX_INDEV=%d, want vrf-blue=%d (slave veth-dst=%d)",
			pkt.IndevIfindex(), vrfIdx, slaveIdx)
	}
	if pkt.IndevIfindex() == slaveIdx {
		t.Fatalf("premise broken: vrf-blue (%d) and veth-dst (%d) share ifindex", vrfIdx, slaveIdx)
	}

	// Pre-#19391 behavior: registering only OwnedIfindex=slaveIdx rejects 100%
	// of live VRF-enslaved packets with Field="ifindex".
	var legacyReg OriginRegistry
	if err := legacyReg.Register(queueID, CaptureOrigin{
		Family: CaptureFamilyInet, Hook: CaptureHookInput,
		Owner: "vpn-vrf", STN: "st0.0", OwnedIfindex: slaveIdx,
	}); err != nil {
		t.Fatalf("Register legacy: %v", err)
	}
	legacyErr := ValidateProvenance(pkt, &legacyReg)
	if perr, ok := legacyErr.(*ProvenanceError); !ok || perr.Field != "ifindex" {
		t.Fatalf("legacy ValidateProvenance=%#v, want *ProvenanceError{Field:ifindex}", legacyErr)
	}

	// #19391 fix: registering MasterIfindex=vrfIdx validates provenance cleanly
	// and fails closed in CapturePipeline with ReasonOtherDomain (zero leak).
	var fixedReg OriginRegistry
	if err := fixedReg.Register(queueID, CaptureOrigin{
		Family: CaptureFamilyInet, Hook: CaptureHookInput,
		Owner: "vpn-vrf", STN: "st0.0", OwnedIfindex: slaveIdx, MasterIfindex: vrfIdx,
	}); err != nil {
		t.Fatalf("Register fixed: %v", err)
	}
	submitter := new(pipelineTestSubmitter)
	var denies []IpsecInnerDeny
	p, err := NewCapturePipeline(CapturePipelineConfig{
		Registry:      &fixedReg,
		Phase:         PipelineEnforcing,
		Submitter:     submitter,
		LeaseMinter:   &queueScopedMinter{},
		ZoneEvaluator: passZoneEvaluator9506{},
		ZoneSnapshot:  passZoneSnapshot9506{},
		DenyEvents: DenyEventSinkFunc(func(ev IpsecInnerDeny) bool {
			denies = append(denies, ev)
			return true
		}),
		HandoffCap: 4,
		BatchCap:   4,
	})
	if err != nil {
		t.Fatalf("NewCapturePipeline: %v", err)
	}
	if err := p.Enqueue(CaptureFrame{
		Packet: pkt, FlowKey: "live-vrf-19391", Tunnel: slaveIdx, VRF: vrfIdx,
		Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
		QueueNumber: queueID, QueueEpoch: 1,
	}); err != nil {
		t.Fatalf("Enqueue live VRF packet failed: %v", err)
	}
	if drained := p.Drain(4); drained != 1 {
		t.Fatalf("Drain=%d, want 1", drained)
	}
	stats := p.Stats()
	if stats.ProvenanceMismatches != 0 || stats.OtherDomainDrops != 1 || stats.Dropped != 1 || stats.Adjudicated != 0 {
		t.Fatalf("live VRF stats=%+v, want ProvenanceMismatches=0 OtherDomainDrops=1 Dropped=1 Adjudicated=0", stats)
	}
	if len(submitter.submitted) != 0 {
		t.Fatalf("live VRF packet leaked to main-table submitter: %+v", submitter.submitted)
	}
	if len(denies) != 1 || denies[0].Reason != ReasonOtherDomain || denies[0].Tunnel != "st0.0" {
		t.Fatalf("live VRF denies=%+v, want one ReasonOtherDomain on st0.0", denies)
	}
	if qstats := q.Stats(); qstats.Dropped != 1 || qstats.Accepted != 0 {
		t.Fatalf("live kernel queue stats=%+v, want Dropped=1 Accepted=0", qstats)
	}
}
