package tailscale

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"golang.org/x/crypto/nacl/box"
)

func TestAcceptRoutesIgnoresUnapprovedHostinfoRoutableIPs19965(t *testing.T) {
	_, peerPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, peer2Pub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	var st ts2021NetmapState
	st.applyDelta(&ts2021MapResponse{
		Peers: []*ts2021Node{
			{
				ID:         1,
				Key:        formatTypedKey("nodekey:", peerPub),
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.9/32")},
				Hostinfo: &ts2021Hostinfo{
					Hostname: "unapproved-claimant",
					RoutableIPs: []netip.Prefix{
						netip.MustParsePrefix("10.20.0.0/16"),
						netip.MustParsePrefix("0.0.0.0/0"),
					},
				},
			},
			{
				ID:  2,
				Key: formatTypedKey("nodekey:", peer2Pub),
				AllowedIPs: []netip.Prefix{
					netip.MustParsePrefix("100.64.0.10/32"),
					netip.MustParsePrefix("10.30.0.0/16"),
					netip.MustParsePrefix("0.0.0.0/0"),
				},
			},
		},
	})
	snap := st.snapshot()
	if len(snap.Peers) != 2 {
		t.Fatalf("peers len = %d, want 2", len(snap.Peers))
	}
	if len(snap.Peers[0].AdvertisedRoutes) != 0 {
		t.Fatalf("unapproved Hostinfo.RoutableIPs leaked into AdvertisedRoutes: %+v", snap.Peers[0].AdvertisedRoutes)
	}
	accepted := computeAcceptedRoutes(&config.TailscaleConfig{AcceptRoutes: true}, snap.Peers)
	if len(accepted) != 1 || accepted[0] != netip.MustParsePrefix("10.30.0.0/16") {
		t.Fatalf("accepted routes = %v, want ONLY [10.30.0.0/16]", accepted)
	}

	// Defense-in-depth: even if a PeerInfo carries AdvertisedRoutes absent from
	// AllowedIPs, computeAcceptedRoutes must ignore them.
	synth := []PeerInfo{{
		PublicKeyHex:     peerPub.Hex(),
		AllowedIPs:       []netip.Prefix{netip.MustParsePrefix("100.64.0.9/32")},
		AdvertisedRoutes: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
	}}
	if got := computeAcceptedRoutes(&config.TailscaleConfig{AcceptRoutes: true}, synth); len(got) != 0 {
		t.Fatalf("unapproved AdvertisedRoutes accepted: %v", got)
	}
}

func TestTS2021PacketFilterNilVsEmptyAndIncremental19966(t *testing.T) {
	var st ts2021NetmapState

	// 1. Initial map delivers TCP/443-only PacketFilter.
	st.applyDelta(&ts2021MapResponse{
		PacketFilter: []ts2021FilterRule{{
			SrcIPs: []string{"100.64.0.2/32"},
			DstPorts: []ts2021NetPortRange{{
				IP:    "10.0.0.0/8",
				Ports: ts2021PortRange{First: 443, Last: 443},
			}},
			IPProto: []int{6},
		}},
	})
	snap1 := st.snapshot()
	if !snap1.HasPacketFilter || len(snap1.PacketFilter) != 1 {
		t.Fatalf("snap1 packet filter = (has=%v, len=%d), want (true, 1)", snap1.HasPacketFilter, len(snap1.PacketFilter))
	}

	// 2. Delta frame with nil PacketFilter MUST retain prior filter unchanged.
	st.applyDelta(&ts2021MapResponse{
		PeersRemoved: []uint64{999},
	})
	snap2 := st.snapshot()
	if !snap2.HasPacketFilter || len(snap2.PacketFilter) != 1 {
		t.Fatalf("nil delta clobbered PacketFilter: has=%v len=%d", snap2.HasPacketFilter, len(snap2.PacketFilter))
	}

	// 3. Explicit non-nil empty PacketFilter `[]` MUST enforce deny-all (HasPacketFilter=true, len=0).
	st.applyDelta(&ts2021MapResponse{
		PacketFilter: []ts2021FilterRule{},
	})
	snap3 := st.snapshot()
	if !snap3.HasPacketFilter || len(snap3.PacketFilter) != 0 {
		t.Fatalf("empty PacketFilter semantics broken: has=%v len=%d", snap3.HasPacketFilter, len(snap3.PacketFilter))
	}

	// 4. Incremental PacketFilters clears legacy PacketFilter and merges named sets.
	st.applyDelta(&ts2021MapResponse{
		PacketFilter: []ts2021FilterRule{{
			SrcIPs:   []string{"100.64.0.9/32"},
			DstPorts: []ts2021NetPortRange{{IP: "*", Ports: ts2021PortRange{First: 80, Last: 80}}},
			IPProto:  []int{6},
		}},
	})
	st.applyDelta(&ts2021MapResponse{
		PacketFilters: map[string][]ts2021FilterRule{
			"ssh": {{
				SrcIPs:   []string{"100.64.0.5"},
				DstPorts: []ts2021NetPortRange{{IP: "*", Ports: ts2021PortRange{First: 22, Last: 22}}},
				IPProto:  []int{6},
			}},
			// Out-of-range IPProto must fail closed (omitted, never widened to empty []).
			"invalid-proto": {{
				SrcIPs:   []string{"*"},
				DstPorts: []ts2021NetPortRange{{IP: "*", Ports: ts2021PortRange{First: 0, Last: 65535}}},
				IPProto:  []int{-1, 999},
			}},
		},
	})
	snap4 := st.snapshot()
	if !snap4.HasPacketFilter || len(snap4.PacketFilter) != 1 || snap4.PacketFilter[0].DstPorts[0].Ports.First != 22 {
		t.Fatalf("incremental PacketFilters failed (must drop invalid-proto rule and legacy): %+v", snap4.PacketFilter)
	}

	// 5. Upstream "*" wildcard deletion clears ALL named sets without resurrecting legacy PacketFilter!
	st.applyDelta(&ts2021MapResponse{
		PacketFilters: map[string][]ts2021FilterRule{
			"*": nil,
		},
	})
	snap5 := st.snapshot()
	if !snap5.HasPacketFilter || len(snap5.PacketFilter) != 0 {
		t.Fatalf("wildcard PacketFilters clear resurrected rules: has=%v len=%d (%+v)",
			snap5.HasPacketFilter, len(snap5.PacketFilter), snap5.PacketFilter)
	}

	// Verify Controller forwards PacketFilterEnforced + rules to DataplaneClient.
	dp := &fakeDataplane{}
	ctrl := NewController(WithDataplane(dp))
	cfg := &config.TailscaleConfig{Interface: "ts0"}
	ctrl.mu.Lock()
	ctrl.cfg = cfg
	ctrl.haActive = true
	ctrl.mu.Unlock()
	if err := ctrl.applyMapOp(cfg, snap4, true); err != nil {
		t.Fatalf("applyMapOp: %v", err)
	}
	if len(dp.peerSyncs) != 1 || !dp.peerSyncs[0].PacketFilterEnforced || len(dp.peerSyncs[0].PacketFilter) != 1 {
		t.Fatalf("dataplane did not receive PacketFilter: %+v", dp.peerSyncs)
	}
	if err := ctrl.applyMapOp(cfg, snap3, true); err != nil {
		t.Fatalf("applyMapOp empty filter: %v", err)
	}
	last := dp.peerSyncs[len(dp.peerSyncs)-1]
	if !last.PacketFilterEnforced || len(last.PacketFilter) != 0 {
		t.Fatalf("empty PacketFilter must enforce deny-all on dataplane: %+v", last)
	}
}

func TestDiscoNaClBoxInteropVectorsAndCallMeMaybe19967(t *testing.T) {
	peerPriv, peerPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	localPriv, localPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, peerNodePub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}

	// Independently seal an upstream-format DISCO Ping using stock NaCl box
	// (box.Precompute + box.SealAfterPrecomputation, NO AAD, type=1 | ver=0 | txID(12) | nodeKey(32)).
	var stockShared [32]byte
	peerPrivArr := [32]byte(peerPriv)
	localPubArr := [32]byte(localPub)
	box.Precompute(&stockShared, &localPubArr, &peerPrivArr)

	var txID [12]byte
	_, _ = rand.Read(txID[:])
	pingPlain := make([]byte, 2+12+32+4)
	pingPlain[0] = DiscoMsgPing
	pingPlain[1] = 0
	copy(pingPlain[2:14], txID[:])
	copy(pingPlain[14:46], peerNodePub[:])
	var nonce [24]byte
	_, _ = rand.Read(nonce[:])
	stockWire := make([]byte, 0, 6+32+24+len(pingPlain)+box.Overhead)
	stockWire = append(stockWire, DiscoMagic...)
	stockWire = append(stockWire, peerPub[:]...)
	stockWire = append(stockWire, nonce[:]...)
	stockWire = box.SealAfterPrecomputation(stockWire, pingPlain, &nonce, &stockShared)

	xpfShared, err := DeriveDiscoShared(localPriv, peerPub)
	if err != nil {
		t.Fatalf("DeriveDiscoShared: %v", err)
	}
	pkt, err := UnmarshalDiscoPacket(stockWire, xpfShared)
	if err != nil {
		t.Fatalf("UnmarshalDiscoPacket failed on stock NaCl-box ping: %v", err)
	}
	if pkt.Type != DiscoMsgPing || pkt.TxID != txID || pkt.NodeKey != peerNodePub || pkt.Padding != 4 {
		t.Fatalf("decoded ping mismatch: %+v", pkt)
	}

	// Verify xpf MarshalDiscoPong opens with stock box.OpenAfterPrecomputation (no AAD).
	ep := netip.MustParseAddrPort("203.0.113.55:41641")
	pongWire, err := MarshalDiscoPong(localPub, xpfShared, txID, ep)
	if err != nil {
		t.Fatalf("MarshalDiscoPong: %v", err)
	}
	var pongNonce [24]byte
	copy(pongNonce[:], pongWire[6+32:6+32+24])
	opened, ok := box.OpenAfterPrecomputation(nil, pongWire[6+32+24:], &pongNonce, &stockShared)
	if !ok || len(opened) != 32 || opened[0] != DiscoMsgPong {
		t.Fatalf("stock box.OpenAfterPrecomputation rejected xpf pong: ok=%v len=%d", ok, len(opened))
	}
	if binary.BigEndian.Uint16(opened[30:32]) != ep.Port() {
		t.Fatalf("pong port = %d, want %d", binary.BigEndian.Uint16(opened[30:32]), ep.Port())
	}

	// Verify CallMeMaybe carries multiple endpoints and triggers direct Ping hole-punches.
	ep1 := netip.MustParseAddrPort("198.51.100.11:41641")
	ep2 := netip.MustParseAddrPort("[2001:db8::2]:41641")
	cmmWire, err := MarshalDiscoCallMeMaybe(peerPub, Key(stockShared), []netip.AddrPort{ep1, ep2})
	if err != nil {
		t.Fatalf("MarshalDiscoCallMeMaybe: %v", err)
	}
	cmmPkt, err := UnmarshalDiscoPacket(cmmWire, xpfShared)
	if err != nil || cmmPkt.Type != DiscoMsgCallMeMaybe || len(cmmPkt.MyNumber) != 2 {
		t.Fatalf("CallMeMaybe decode failed: pkt=%+v err=%v", cmmPkt, err)
	}

	var punched []netip.AddrPort
	ctrl := NewController()
	ctrl.mu.Lock()
	ctrl.nodePub = localPub
	ctrl.peers = []PeerInfo{{
		PublicKeyHex: peerNodePub.Hex(),
		DiscoKeyHex:  peerPub.Hex(),
	}}
	ctrl.mu.Unlock()
	_, _ = ctrl.processAuthenticatedDisco(netip.AddrPort{}, cmmWire, localPriv, localPub, func(to netip.AddrPort, payload []byte) error {
		punched = append(punched, to)
		gotPing, err := UnmarshalDiscoPacket(payload, Key(stockShared))
		if err != nil || gotPing.Type != DiscoMsgPing || gotPing.NodeKey != localPub {
			t.Errorf("hole-punch ping invalid: pkt=%+v err=%v", gotPing, err)
		}
		return nil
	})
	if len(punched) != 2 || punched[0] != ep1 || punched[1] != ep2 {
		t.Fatalf("CallMeMaybe hole-punched %v, want [%v %v]", punched, ep1, ep2)
	}
}

func TestTS2021AuthExpiryInvalidatesCacheAndTriggersReregister19969(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	srv := newMockTS2021Server(t, "", true)
	defer srv.Close()

	_, peerPub, _ := GenerateKeypair()
	srv.AddPeer(&ts2021Node{
		ID:         7,
		Key:        formatTypedKey("nodekey:", peerPub),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.7/32")},
	})

	dp := &fakeDataplane{}
	rm := &fakeRouteMgr{}
	ctrl := NewController(
		WithDataplane(dp),
		WithRouteManager(rm),
		WithControlTLSConfig(srv.clientTLS),
	)
	cfg := &config.TailscaleConfig{
		Interface:       "ts0",
		Hostname:        "expiry-node",
		LoginServer:     srv.url,
		ControlProtocol: "ts2021",
		Ephemeral:       true,
		ListenPort:      41641,
	}
	if err := ctrl.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("initial Reconcile: %v", err)
	}
	if st := ctrl.Status(); st.State != "running" || len(st.Peers) != 1 {
		t.Fatalf("expected running with 1 peer, got %+v", st)
	}

	// Force stream close and reject reconnect with 401 Unauthorized.
	srv.rejectMapStatus.Store(401)
	srv.DropAllStreams()

	deadline := time.Now().Add(4 * time.Second)
	var syncErr error
	for time.Now().Before(deadline) {
		syncErr = ctrl.SyncMap(ctx)
		if errors.Is(syncErr, ErrControlAuthExpired) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !errors.Is(syncErr, ErrControlAuthExpired) {
		t.Fatalf("expected SyncMap to surface ErrControlAuthExpired after 401, got %v", syncErr)
	}
	st := ctrl.Status()
	if st.State == "running" {
		t.Fatalf("expired session must NOT report State=running: %+v", st)
	}
	if st.LastError == "" {
		t.Fatal("expired session must populate LastError")
	}
	if !ctrl.NeedsActiveReconcile() {
		t.Fatal("expired session must set NeedsActiveReconcile()=true to trigger Register")
	}
	// Dataplane peers must be cleared on expiry so revoked peers lose access.
	lastSync := dp.peerSyncs[len(dp.peerSyncs)-1]
	if len(lastSync.Peers) != 0 {
		t.Fatalf("expected dataplane peers cleared on session expiry, got %+v", lastSync.Peers)
	}

	// Re-allow server auth and verify RetryActiveReconcile re-registers!
	srv.rejectMapStatus.Store(0)
	if err := ctrl.RetryActiveReconcile(ctx); err != nil {
		t.Fatalf("RetryActiveReconcile after recovery: %v", err)
	}
	if srv.registerCalls.Load() < 2 {
		t.Fatalf("expected Register to be called again after expiry, got %d calls", srv.registerCalls.Load())
	}
	if st := ctrl.Status(); st.State != "running" {
		t.Fatalf("expected running after re-registration, got %+v", st)
	}
	_ = ctrl.Stop(ctx)
}

func TestMultiRegionDERPDeliveryAndPromptPreferredDERP20020(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Spin up TWO isolated mock DERP v2 servers sharing one loopback CA
	// (Region 1 = home, Region 2 = remote peer home).
	srvTLS, cliTLS := newLoopbackTLSConfig(t)
	srv1 := newMockDERPServerWithTLS(t, srvTLS, cliTLS)
	defer srv1.Close()
	srv2 := newMockDERPServerWithTLS(t, srvTLS, cliTLS)
	defer srv2.Close()

	nodePriv, nodePub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	peerPriv, peerPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}

	regions := []DERPRegion{
		srv1.Region(1),
		srv2.Region(2),
	}

	// Connect peer directly to Region 2 only.
	peerDERP, err := NewNetworkDERPClient(DERPClientConfig{
		NodePriv:  peerPriv,
		NodePub:   peerPub,
		Regions:   []DERPRegion{srv2.Region(2)},
		TLSConfig: cliTLS,
	})
	if err != nil {
		t.Fatalf("peer DERP client: %v", err)
	}
	defer peerDERP.Close()

	// Connect local node homed in Region 1 (lowest ID), with both Region 1 & 2 in DERPMap.
	localDERP, err := NewNetworkDERPClient(DERPClientConfig{
		NodePriv:  nodePriv,
		NodePub:   nodePub,
		Regions:   regions,
		TLSConfig: cliTLS,
	})
	if err != nil {
		t.Fatalf("local DERP client: %v", err)
	}
	defer localDERP.Close()

	waitReady := func(c *NetworkDERPClient, name string) {
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if c.Ready() {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("%s DERP client did not become ready", name)
	}
	waitReady(peerDERP, "peer")
	waitReady(localDERP, "local")

	if localDERP.HomeRegion() != 1 {
		t.Fatalf("local HomeRegion = %d, want 1", localDERP.HomeRegion())
	}

	// Wire Controller with localDERP and a peer homed in Region 2.
	ctrl := NewController(WithDERPTransport(localDERP))
	ctrl.mu.Lock()
	ctrl.haActive = true
	ctrl.nodePriv = nodePriv
	ctrl.nodePub = nodePub
	ctrl.peers = []PeerInfo{{
		PublicKeyHex: peerPub.Hex(),
		DERPRegion:   2,
		Online:       true,
	}}
	ctrl.mu.Unlock()

	want := []byte("cross-region-derp-payload-to-region-2")
	if err := ctrl.RelayViaDERPContext(ctx, peerPub.Hex(), want); err != nil {
		t.Fatalf("RelayViaDERPContext to region 2: %v", err)
	}

	// Wait for peer homed on Region 2 to receive the frame!
	deadline := time.Now().Add(4 * time.Second)
	var got []byte
	for time.Now().Before(deadline) {
		frames, _ := peerDERP.Recv(ctx, peerPub.Hex(), 8)
		if len(frames) > 0 {
			got = frames[0].Payload
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if string(got) != string(want) {
		t.Fatalf("peer on Region 2 received %q, want %q", string(got), string(want))
	}

	// Verify TS2021ControlClient.SetPreferredDERP publishes PreferredDERP promptly
	// without requiring a stream reconnect or config commit.
	tsSrv := newMockTS2021Server(t, "", true)
	defer tsSrv.Close()
	mPriv, mPub, _ := GenerateKeypair()
	cli := NewTS2021ControlClient(tsSrv.url,
		WithTS2021TLSConfig(tsSrv.clientTLS),
		WithTS2021MachineKey(mPriv, mPub),
	)
	defer cli.Close()
	if _, err := cli.Register(ctx, RegisterRequest{
		Hostname:     "pref-derp-test",
		PublicKeyHex: nodePub.Hex(),
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	cli.SetPreferredDERP(2)
	deadline = time.Now().Add(3 * time.Second)
	gotPref := 0
	for time.Now().Before(deadline) {
		tsSrv.mu.Lock()
		if n := tsSrv.nodes[nodePub.Hex()]; n != nil && n.Hostinfo != nil && n.Hostinfo.NetInfo != nil {
			gotPref = n.Hostinfo.NetInfo.PreferredDERP
		}
		tsSrv.mu.Unlock()
		if gotPref == 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if gotPref != 2 {
		t.Fatalf("server PreferredDERP = %d, want 2 published promptly after SetPreferredDERP", gotPref)
	}
}

func TestPeerSyncPerPeerFaultIsolation20163(t *testing.T) {
	_, pkA, _ := GenerateKeypair()
	_, pkB, _ := GenerateKeypair()
	_, pkC, _ := GenerateKeypair()
	_, pkD, _ := GenerateKeypair()

	dp := &fakeDataplane{}
	ctrl := NewController(WithDataplane(dp))
	cfg := &config.TailscaleConfig{Interface: "ts0", AcceptRoutes: true}
	ctrl.mu.Lock()
	ctrl.cfg = cfg
	ctrl.haActive = true
	ctrl.mu.Unlock()

	// Sync A + B initially.
	if err := ctrl.applyMapOp(cfg, &MapResponse{
		Peers: []PeerInfo{
			{PublicKeyHex: pkA.Hex(), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}},
			{PublicKeyHex: pkB.Hex(), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}},
		},
	}, true); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	// Build peer C with 257 AllowedIPs and peer D with unspecified + zoned IPv6 endpoints.
	tooMany := make([]netip.Prefix, 257)
	for i := range tooMany {
		tooMany[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}), 32)
	}
	zonedV6 := netip.AddrPortFrom(netip.MustParseAddr("fe80::1%eth0"), 41641)
	unspecV4 := netip.AddrPortFrom(netip.MustParseAddr("0.0.0.0"), 41641)

	if err := ctrl.applyMapOp(cfg, &MapResponse{
		Peers: []PeerInfo{
			{
				PublicKeyHex:   pkA.Hex(),
				ActiveEndpoint: netip.MustParseAddrPort("198.51.100.10:41641"),
				AllowedIPs: []netip.Prefix{
					netip.MustParsePrefix("100.64.0.1/32"),
					netip.MustParsePrefix("10.99.0.0/24"),
				},
			},
			{PublicKeyHex: pkC.Hex(), AllowedIPs: tooMany},
			{PublicKeyHex: pkD.Hex(), ActiveEndpoint: unspecV4, Endpoints: []netip.AddrPort{unspecV4, zonedV6}, DERPRegion: 900, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.4/32")}},
		},
	}, true); err != nil {
		t.Fatalf("second sync: %v", err)
	}

	last := dp.peerSyncs[len(dp.peerSyncs)-1]
	if len(last.Peers) != 2 {
		t.Fatalf("expected 2 valid wire peers (A + D, with B evicted and C omitted), got %+v", last.Peers)
	}
	for _, p := range last.Peers {
		if p.PublicKeyHex == pkB.Hex() {
			t.Fatal("revoked peer B was not evicted")
		}
		if p.PublicKeyHex == pkC.Hex() {
			t.Fatal("oversized peer C should have been refused")
		}
		if p.PublicKeyHex == pkD.Hex() && p.Endpoint != "" {
			t.Fatalf("peer D invalid endpoints must degrade to DERP-only empty endpoint, got %q", p.Endpoint)
		}
	}
	if !strings.Contains(ctrl.Status().LastError, "exceeds cap 256") {
		t.Fatalf("expected refusal reason in LastError, got %q", ctrl.Status().LastError)
	}
	// Refused oversized peer C's routes MUST NOT be installed into accepted routes (#20163).
	gotAccepted := ctrl.Status().AcceptedRoutes
	if len(gotAccepted) != 1 || gotAccepted[0] != "10.99.0.0/24" {
		t.Fatalf("AcceptedRoutes = %+v, want strictly [10.99.0.0/24] from admitted peer A", gotAccepted)
	}
}

func TestStandbyTakeoverReadinessValidation20175(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	missingKey := filepath.Join(dir, "missing-auth.key")
	stateDir := filepath.Join(dir, "state")

	ctrl := NewController()
	cfg := &config.TailscaleConfig{
		Interface:       "ts0",
		Hostname:        "ha-standby",
		StateDir:        stateDir,
		AuthKeyFile:     missingKey,
		RedundancyGroup: 1,
	}
	if err := ctrl.Reconcile(ctx, cfg, false); err != nil {
		t.Fatalf("standby Reconcile returned unexpected error: %v", err)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("standby readiness check must NOT create state-dir, stat err=%v", err)
	}
	st := ctrl.Status()
	if st.State != "standby" {
		t.Fatalf("State = %q, want standby", st.State)
	}
	if st.TakeoverReady {
		t.Fatal("standby with missing auth-key-file must report TakeoverReady=false")
	}
	if !strings.Contains(st.TakeoverReadinessError, "missing-auth.key") {
		t.Fatalf("TakeoverReadinessError = %q, want auth-key-file error", st.TakeoverReadinessError)
	}

	// Fresh persistent standby with NO persisted identity AND NO auth-key MUST NOT be TakeoverReady (#20175).
	noAuthCfg := &config.TailscaleConfig{
		Interface:       "ts0",
		Hostname:        "ha-standby",
		StateDir:        stateDir,
		RedundancyGroup: 1,
	}
	if err := ctrl.Reconcile(ctx, noAuthCfg, false); err != nil {
		t.Fatalf("standby Reconcile without auth key: %v", err)
	}
	if ctrl.Status().TakeoverReady {
		t.Fatal("fresh persistent standby with no persisted identity and no auth key must report TakeoverReady=false")
	}

	// All-zero 64-hex persisted keys MUST fail standby readiness (#20175).
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	zeroHex := strings.Repeat("00", 32)
	zeroJSON := `{"node_priv_hex":"` + zeroHex + `","disco_priv_hex":"` + zeroHex + `"}`
	if err := os.WriteFile(filepath.Join(stateDir, "node-identity.json"), []byte(zeroJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Reconcile(ctx, noAuthCfg, false); err != nil {
		t.Fatalf("standby Reconcile with zero keys: %v", err)
	}
	if ctrl.Status().TakeoverReady {
		t.Fatal("standby with all-zero persisted keys must report TakeoverReady=false")
	}
	_ = os.RemoveAll(stateDir)

	// Provision valid readable 0600 auth-key-file -> TakeoverReady becomes true!
	if err := os.WriteFile(missingKey, []byte("tskey-valid-standby\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Reconcile(ctx, cfg, false); err != nil {
		t.Fatalf("standby Reconcile with valid key: %v", err)
	}
	st = ctrl.Status()
	if !st.TakeoverReady || st.TakeoverReadinessError != "" {
		t.Fatalf("expected TakeoverReady=true, got ready=%v err=%q", st.TakeoverReady, st.TakeoverReadinessError)
	}
}

type failOnceReleaseDP struct {
	fakeDataplane
	failReleaseRemaining atomic.Int32
	releaseCalls         atomic.Int32
}

func (f *failOnceReleaseDP) TailscaleClaim(req dpuserspace.TailscaleClaimRequest) (*dpuserspace.TailscaleStatusWire, error) {
	if req.Release {
		f.releaseCalls.Add(1)
		if f.failReleaseRemaining.Add(-1) >= 0 {
			return nil, errors.New("transient helper socket error on release")
		}
	}
	return f.fakeDataplane.TailscaleClaim(req)
}

func TestDeleteServiceRetainsFailedDataplaneReleaseAndRetries20184(t *testing.T) {
	ctx := context.Background()
	srv := NewLocalControlServer("tskey-del")
	defer srv.Close()

	dp := &failOnceReleaseDP{}
	dp.failReleaseRemaining.Store(1)
	ctrl := NewController(WithDataplane(dp))
	cfg := &config.TailscaleConfig{
		Interface:   "ts0",
		Hostname:    "del-test",
		AuthKey:     config.NewSecret("tskey-del"),
		LoginServer: srv.URL(),
		Ephemeral:   true,
		ListenPort:  41641,
	}
	if err := ctrl.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("active Reconcile: %v", err)
	}

	// First deletion (Reconcile nil) fails dataplane release -> MUST return error and retain pendingRelease.
	if err := ctrl.Reconcile(ctx, nil, false); err == nil {
		t.Fatal("expected Reconcile(nil) to return error when dataplane Release fails")
	}
	if !ctrl.HasPendingRelease() {
		t.Fatal("expected HasPendingRelease()=true after failed release")
	}
	if dp.releaseCalls.Load() != 1 {
		t.Fatalf("releaseCalls = %d, want 1", dp.releaseCalls.Load())
	}

	// Second deletion/retry issues a second Release:true RPC and clears pendingRelease!
	if err := ctrl.Reconcile(ctx, nil, false); err != nil {
		t.Fatalf("second Reconcile(nil) retry failed: %v", err)
	}
	if dp.releaseCalls.Load() != 2 {
		t.Fatalf("releaseCalls after retry = %d, want 2", dp.releaseCalls.Load())
	}
	if ctrl.HasPendingRelease() {
		t.Fatal("expected HasPendingRelease()=false after successful retry")
	}
}

func TestAutoControlClientRecoversFromTransientKeyProbe404_20217(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tsSrv := newMockTS2021Server(t, "", true)
	defer tsSrv.Close()
	tsSrv.failNextKey404.Store(1)

	mPriv, mPub, _ := GenerateKeypair()
	_, nodePub, _ := GenerateKeypair()

	ac := NewAutoControlClient(tsSrv.url,
		WithTS2021TLSConfig(tsSrv.clientTLS),
		WithTS2021MachineKey(mPriv, mPub),
	)
	defer ac.Close()

	// First Register hits 404 on /key, tries lab HTTP /api/v1/register (404 on Headscale),
	// MUST fail AND clear the unconfirmed HTTP latch so the next retry re-probes /key!
	req := RegisterRequest{
		Hostname:     "headscale-node",
		PublicKeyHex: nodePub.Hex(),
		Ephemeral:    true,
	}
	if _, err := ac.Register(ctx, req); err == nil {
		t.Fatal("expected first Register to fail when /key transiently returned 404")
	}
	if got := ac.ResolvedProtocol(); got != "" {
		t.Fatalf("unconfirmed lab HTTP fallback must unlatch on register failure, got ResolvedProtocol=%q", got)
	}

	// Second Register re-probes /key -> 200 -> registers cleanly over ts2021!
	if _, err := ac.Register(ctx, req); err != nil {
		t.Fatalf("second Register failed to recover ts2021: %v", err)
	}
	if got := ac.ResolvedProtocol(); got != "ts2021" {
		t.Fatalf("ResolvedProtocol = %q, want ts2021", got)
	}

	// Verify Controller.Status exposes ResolvedProtocol.
	ctrl := NewController(WithControlFactory(func(string) ControlClient { return ac }))
	ctrl.mu.Lock()
	ctrl.cfg = &config.TailscaleConfig{Interface: "ts0", ControlProtocol: "auto"}
	ctrl.control = ac
	ctrl.haActive = true
	ctrl.registered = true
	ctrl.mu.Unlock()
	if st := ctrl.Status(); st.ControlProtocol != "ts2021" {
		t.Fatalf("Status().ControlProtocol = %q, want ts2021", st.ControlProtocol)
	}
	if !strings.Contains(RenderStatus(ctrl.Status()), "Control protocol:   ts2021") {
		t.Fatalf("RenderStatus missing Control protocol line:\n%s", RenderStatus(ctrl.Status()))
	}
}
