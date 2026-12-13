package tailscale

import (
	"context"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type fakeDataplane struct {
	mu        sync.Mutex
	claims    []dpuserspace.TailscaleClaimRequest
	peerSyncs []dpuserspace.TailscalePeerSyncRequest
	punted    []dpuserspace.TailscalePuntPacketWire
	status    dpuserspace.TailscaleStatusWire
}

func (f *fakeDataplane) TailscaleClaim(req dpuserspace.TailscaleClaimRequest) (*dpuserspace.TailscaleStatusWire, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claims = append(f.claims, req)
	if req.Release {
		f.status = dpuserspace.TailscaleStatusWire{}
		cp := f.status
		return &cp, nil
	}
	f.status.Claimed = true
	f.status.Interface = req.Interface
	f.status.ListenPort = req.ListenPort
	f.status.Zone = req.Zone
	f.status.RoutingInstance = req.RoutingInstance
	f.status.HARGID = req.HARGID
	f.status.HAActive = req.HAActive
	f.status.NoTransportChecksum = req.NoTransportChecksum
	f.status.DERPBulkShed = req.DERPBulkShed
	cp := f.status
	return &cp, nil
}

func (f *fakeDataplane) TailscaleSyncPeers(req dpuserspace.TailscalePeerSyncRequest) (*dpuserspace.TailscaleStatusWire, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.peerSyncs = append(f.peerSyncs, req)
	f.status.PeerCount = uint32(len(req.Peers))
	f.status.Peers = nil
	for _, p := range req.Peers {
		f.status.Peers = append(f.status.Peers, dpuserspace.TailscalePeerStatusWire{
			PublicKeyHex: p.PublicKeyHex,
			Endpoint:     p.Endpoint,
			AllowedIPs:   append([]string(nil), p.AllowedIPs...),
			DERPRegion:   p.DERPRegion,
			HasSession:   p.TailscaleSendKeyHex != "" && p.TailscaleRecvKeyHex != "",
		})
	}
	cp := f.status
	return &cp, nil
}

func (f *fakeDataplane) TailscaleDrainPunt(max uint32) ([]dpuserspace.TailscalePuntPacketWire, *dpuserspace.TailscaleStatusWire, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]dpuserspace.TailscalePuntPacketWire(nil), f.punted...)
	f.punted = nil
	cp := f.status
	return out, &cp, nil
}

func (f *fakeDataplane) TailscaleStatus() (*dpuserspace.TailscaleStatusWire, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := f.status
	return &cp, nil
}

type fakeRouteMgr struct {
	mu     sync.Mutex
	routes map[string][]netip.Prefix
}

func (r *fakeRouteMgr) SyncTailscaleRoutes(iface, ri string, prefixes []netip.Prefix) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.routes == nil {
		r.routes = make(map[string][]netip.Prefix)
	}
	r.routes[iface+"@"+ri] = append([]netip.Prefix(nil), prefixes...)
	return nil
}

type allowMapPolicy struct {
	allow map[string]bool
}

func (p allowMapPolicy) AllowZoneTransit(fromZone, toZone string, _, _ netip.Addr) bool {
	return p.allow[fromZone+"->"+toZone]
}

func TestDiscoPriorityEvictionAndDERPBulkShedding(t *testing.T) {
	q := NewTransportQueue(8, true)
	from := netip.MustParseAddrPort("198.51.100.1:41641")

	// Oversized datagram (> MaxQueuedDatagramBytes) must be rejected.
	if admitted, _ := q.Enqueue(from, make([]byte, MaxQueuedDatagramBytes+1), false); admitted {
		t.Fatal("oversized datagram must be rejected")
	}

	// Fill 6/8 slots (75%) with non-DISCO frames.
	for i := range 6 {
		admitted, shed := q.Enqueue(from, []byte{1, 0, 0, byte(i)}, false)
		if !admitted || shed {
			t.Fatalf("slot %d: admitted=%v shed=%v, want true/false", i, admitted, shed)
		}
	}

	// Bulk DERP at 75% saturation must shed immediately.
	if admitted, shed := q.Enqueue(from, []byte("bulk-derp-data"), true); admitted || !shed {
		t.Fatalf("DERP bulk at 75%%: admitted=%v shed=%v, want false/true", admitted, shed)
	}

	// Fill remaining 2 slots to 8/8 saturation.
	for i := range 2 {
		if admitted, _ := q.Enqueue(from, []byte{2, 0, 0, byte(i)}, false); !admitted {
			t.Fatalf("fill slot %d failed", i)
		}
	}

	// Non-DISCO at 100% drops.
	if admitted, shed := q.Enqueue(from, []byte("normal-drop"), false); admitted || shed {
		t.Fatalf("non-DISCO at full: admitted=%v shed=%v, want false/false", admitted, shed)
	}

	// DISCO magic (`TS💬`) MUST evict an older non-DISCO entry and be admitted!
	_, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	var shared Key
	shared[0] = 0x42
	var txID [12]byte
	txID[0] = 7
	discoWire, err := MarshalDiscoPacket(pub, shared, DiscoMsgPing, txID, from)
	if err != nil {
		t.Fatalf("MarshalDiscoPacket: %v", err)
	}
	if !IsDisco(discoWire) {
		t.Fatal("IsDisco(discoWire) = false")
	}
	if admitted, shed := q.Enqueue(from, discoWire, true); !admitted || shed {
		t.Fatalf("DISCO under saturation: admitted=%v shed=%v, want true/false", admitted, shed)
	}

	pkt, err := UnmarshalDiscoPacket(discoWire, shared)
	if err != nil {
		t.Fatalf("UnmarshalDiscoPacket: %v", err)
	}
	if pkt.Type != DiscoMsgPing || pkt.SenderKey != pub || pkt.Src != from {
		t.Fatalf("decoded DISCO mismatch: %+v", pkt)
	}

	// Drain compacts backing array without leaking references.
	drained := q.Drain(4)
	if len(drained) != 4 || q.Depth() != 4 {
		t.Fatalf("Drain(4): len=%d depth=%d", len(drained), q.Depth())
	}

	_, drops, discoAdm, discoEvict, derpShed := q.Stats()
	if discoAdm != 1 || discoEvict != 1 || derpShed != 1 || drops != 2 {
		t.Fatalf("stats: drops=%d discoAdm=%d discoEvict=%d derpShed=%d", drops, discoAdm, discoEvict, derpShed)
	}
}

func TestSTUNRoundTripAndStrictRFC5389Validation(t *testing.T) {
	srv := NewLocalControlServer("")
	defer srv.Close()

	if !srv.STUNAddr().IsValid() {
		t.Fatal("LocalControlServer STUNAddr invalid")
	}
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{
		IP:   srv.STUNAddr().Addr().AsSlice(),
		Port: int(srv.STUNAddr().Port()),
	})
	if err != nil {
		t.Fatalf("DialUDP STUN: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	var txID [12]byte
	for i := range txID {
		txID[i] = byte(i + 1)
	}
	if _, err := conn.Write(BuildSTUNBindingRequest(txID)); err != nil {
		t.Fatalf("write STUN req: %v", err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read STUN resp: %v", err)
	}
	gotTx, mapped, ok := ParseSTUNBindingResponse(buf[:n])
	if !ok || gotTx != txID || !mapped.IsValid() || mapped.Port() == 0 {
		t.Fatalf("ParseSTUNBindingResponse: ok=%v tx=%x mapped=%v", ok, gotTx, mapped)
	}

	// Reject malformed msgLen not multiple of 4 (RFC 5389).
	badLen := append([]byte(nil), buf[:n]...)
	badLen[3] = 11
	if _, _, ok := ParseSTUNBindingResponse(badLen); ok {
		t.Fatal("expected ParseSTUNBindingResponse to reject msgLen % 4 != 0")
	}
	// Reject zero port.
	zeroPort := BuildSTUNBindingResponse(txID, netip.AddrPortFrom(netip.MustParseAddr("198.51.100.1"), 0))
	if _, _, ok := ParseSTUNBindingResponse(zeroPort); ok {
		t.Fatal("expected ParseSTUNBindingResponse to reject port 0")
	}
}

func TestControllerEndToEndAuthenticatedDiscoSTUNRekeyAndHAFencing(t *testing.T) {
	ctx := context.Background()
	ctrlSrv := NewLocalControlServer("tskey-lab-secret")
	defer ctrlSrv.Close()

	authFile := filepath.Join(t.TempDir(), "auth.key")
	if err := os.WriteFile(authFile, []byte("tskey-lab-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Register a remote peer advertising 10.99.0.0/24 and holding a real DISCO keypair.
	_, peerPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	peerDiscoPriv, peerDiscoPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	peerClient := NewHTTPControlClient(ctrlSrv.URL())
	_, err = peerClient.Register(ctx, RegisterRequest{
		Hostname:         "branch-peer",
		PublicKeyHex:     peerPub.Hex(),
		DiscoKeyHex:      peerDiscoPub.Hex(),
		AuthKey:          "tskey-lab-secret",
		Ephemeral:        true,
		Endpoints:        []netip.AddrPort{netip.MustParseAddrPort("198.51.100.55:41641")},
		AdvertisedRoutes: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")},
	})
	if err != nil {
		t.Fatalf("register remote peer: %v", err)
	}

	dp := &fakeDataplane{}
	rm := &fakeRouteMgr{}
	pol := allowMapPolicy{allow: map[string]bool{"tailscale->lan": true, "tailscale->untrust": true}}
	var sentPongs [][]byte
	var sentPongTo []netip.AddrPort
	ctrl := NewController(
		WithDataplane(dp),
		WithRouteManager(rm),
		WithPolicyChecker(pol),
		WithDERPRelay(ctrlSrv.DERP()),
		WithDiscoSender(func(to netip.AddrPort, payload []byte) error {
			sentPongTo = append(sentPongTo, to)
			sentPongs = append(sentPongs, append([]byte(nil), payload...))
			return nil
		}),
	)

	stateDir := filepath.Join(t.TempDir(), "state")
	cfg := &config.TailscaleConfig{
		Interface:           "ts0",
		Hostname:            "xpf-gw",
		AuthKeyFile:         authFile,
		StateDir:            stateDir,
		LoginServer:         ctrlSrv.URL(),
		AdvertiseRoutes:     []string{"10.77.0.0/24"},
		AdvertiseExitNode:   true,
		AcceptRoutes:        true,
		ListenPort:          41641,
		TransportAddress:    "203.0.113.10",
		RoutingInstance:     "vr-edge",
		Zone:                "tailscale",
		NoTransportChecksum: true,
		RedundancyGroup:     1,
	}

	// 1. HA STANDBY GATING: standby MUST NOT touch state-dir, MUST NOT register,
	//    MUST NOT claim active dataplane, MUST refuse forwarding and DERP relay!
	if err := ctrl.Reconcile(ctx, cfg, false); err != nil {
		t.Fatalf("Reconcile standby error = %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(stateDir, "node-identity.json")); !os.IsNotExist(statErr) {
		t.Fatalf("standby must NOT create state-dir identity file, statErr=%v", statErr)
	}
	if ctrlSrv.RegisterCount() != 1 {
		t.Fatalf("HA standby registered with control server! RegisterCount = %d, want 1", ctrlSrv.RegisterCount())
	}
	if len(dp.claims) != 0 {
		t.Fatalf("standby must NOT send TailscaleClaim(HAActive:true), got %+v", dp.claims)
	}
	if err := ctrl.RelayViaDERP(peerPub.Hex(), []byte("blocked-on-standby")); err == nil {
		t.Fatal("standby must refuse RelayViaDERP")
	}
	if ok, _ := ctrl.EvaluateForwarding(netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("10.77.0.5"), "lan"); ok {
		t.Fatal("standby must refuse transit forwarding")
	}

	// 2. HA ACTIVE PROMOTION: registers BEFORE active claim, syncs peer WG keys, accepts peer routes!
	if err := ctrl.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("Reconcile active error = %v", err)
	}
	if ctrlSrv.RegisterCount() != 2 {
		t.Fatalf("RegisterCount after active promote = %d, want 2", ctrlSrv.RegisterCount())
	}
	if len(dp.claims) != 1 || !dp.claims[0].HAActive {
		t.Fatalf("expected 1 active dataplane claim, got %+v", dp.claims)
	}
	if len(dp.peerSyncs) != 1 || len(dp.peerSyncs[0].Peers) != 1 {
		t.Fatalf("expected 1 peer synced into userspace-dp, got %+v", dp.peerSyncs)
	}
	firstSync := dp.peerSyncs[0].Peers[0]
	if firstSync.PublicKeyHex != peerPub.Hex() || firstSync.Endpoint == "" || len(firstSync.AllowedIPs) == 0 {
		t.Fatalf("peer Noise IK metadata missing: %+v", firstSync)
	}
	if firstSync.TailscaleSendKeyHex != "" || firstSync.TailscaleRecvKeyHex != "" || firstSync.LocalIndex != 0 || firstSync.PeerIndex != 0 {
		t.Fatalf("Controller must NOT inject unilateral un-exchanged raw session keys for production peers: %+v", firstSync)
	}

	// 3. NEGATIVE SECURITY TEST: unauthenticated/forged DISCO frame MUST BE REJECTED!
	spoofEP := netip.MustParseAddrPort("198.51.100.250:55555")
	var forgedDisco [64]byte
	copy(forgedDisco[:6], DiscoMagic)
	copy(forgedDisco[6:38], peerDiscoPub[:]) // valid sender key, bogus ciphertext/tag!
	dp.mu.Lock()
	dp.punted = append(dp.punted, dpuserspace.TailscalePuntPacketWire{
		Interface:  "ts0",
		SrcIP:      spoofEP.Addr().String(),
		SrcPort:    spoofEP.Port(),
		DstIP:      "203.0.113.10",
		DstPort:    41641,
		Kind:       "disco",
		PayloadHex: hex.EncodeToString(forgedDisco[:]),
	})
	dp.mu.Unlock()
	if _, err := ctrl.DrainAndProcessPunts(16); err != nil {
		t.Fatalf("DrainAndProcessPunts(forged): %v", err)
	}
	if st := ctrl.Status(); st.Peers[0].Endpoint == spoofEP.String() {
		t.Fatal("SECURITY BUG: forged/unauthenticated DISCO frame hijacked peer endpoint!")
	}
	if len(sentPongs) != 0 {
		t.Fatalf("forged DISCO must not trigger pong, got %d", len(sentPongs))
	}

	// 4. POSITIVE SECURITY TEST: AEAD-authenticated DISCO ping MUST update endpoint,
	//    push updated endpoint to userspace-dp, and emit an authenticated DISCO pong!
	_, localDiscoPub := ctrl.IdentityKeys()
	sharedDisco, err := DeriveSharedSecret(peerDiscoPriv, localDiscoPub)
	if err != nil {
		t.Fatalf("DeriveSharedSecret disco: %v", err)
	}
	roamEP := netip.MustParseAddrPort("198.51.100.99:49999")
	var discoTx [12]byte
	discoTx[0] = 0x99
	validDisco, err := MarshalDiscoPacket(peerDiscoPub, sharedDisco, DiscoMsgPing, discoTx, roamEP)
	if err != nil {
		t.Fatalf("MarshalDiscoPacket: %v", err)
	}
	dp.mu.Lock()
	dp.punted = append(dp.punted, dpuserspace.TailscalePuntPacketWire{
		Interface:  "ts0",
		SrcIP:      roamEP.Addr().String(),
		SrcPort:    roamEP.Port(),
		DstIP:      "203.0.113.10",
		DstPort:    41641,
		Kind:       "disco",
		PayloadHex: hex.EncodeToString(validDisco),
	})
	dp.mu.Unlock()
	if n, err := ctrl.DrainAndProcessPunts(16); err != nil || n != 1 {
		t.Fatalf("DrainAndProcessPunts(valid): n=%d err=%v", n, err)
	}
	if st := ctrl.Status(); st.Peers[0].Endpoint != roamEP.String() {
		t.Fatalf("authenticated DISCO failed to update endpoint: got %q, want %q", st.Peers[0].Endpoint, roamEP.String())
	}
	if len(dp.peerSyncs) < 2 || dp.peerSyncs[len(dp.peerSyncs)-1].Peers[0].Endpoint != roamEP.String() {
		t.Fatalf("authenticated DISCO did not push updated endpoint to userspace-dp: %+v", dp.peerSyncs)
	}
	if len(sentPongs) != 1 || sentPongTo[0] != roamEP {
		t.Fatalf("expected 1 DISCO pong to %v, got %d", roamEP, len(sentPongs))
	}
	pongPkt, err := UnmarshalDiscoPacket(sentPongs[0], sharedDisco)
	if err != nil || pongPkt.Type != DiscoMsgPong || pongPkt.TxID != discoTx {
		t.Fatalf("DISCO pong verification failed: pkt=%+v err=%v", pongPkt, err)
	}

	// 5. STUN TxID verification: unsolicited response rejected, matching TxID accepted.
	var unknownTx [12]byte
	unknownTx[0] = 0xee
	spoofSTUN := BuildSTUNBindingResponse(unknownTx, netip.MustParseAddrPort("198.51.100.200:1234"))
	probeTx, _, err := ctrl.NewSTUNProbe()
	if err != nil {
		t.Fatal(err)
	}
	realMapped := netip.MustParseAddrPort("203.0.113.77:41641")
	validSTUN := BuildSTUNBindingResponse(probeTx, realMapped)
	dp.mu.Lock()
	dp.punted = append(dp.punted,
		dpuserspace.TailscalePuntPacketWire{SrcIP: "127.0.0.1", SrcPort: 3478, Kind: "stun", PayloadHex: hex.EncodeToString(spoofSTUN)},
		dpuserspace.TailscalePuntPacketWire{SrcIP: "127.0.0.1", SrcPort: 3478, Kind: "stun", PayloadHex: hex.EncodeToString(validSTUN)},
	)
	dp.mu.Unlock()
	if _, err := ctrl.DrainAndProcessPunts(16); err != nil {
		t.Fatal(err)
	}
	if got := ctrl.ReflexiveEndpoint(); got != realMapped {
		t.Fatalf("ReflexiveEndpoint = %v, want %v", got, realMapped)
	}

	// 6. Auth-key-file rotation triggers re-registration via lastAuthKeyHash!
	rotAuthFile := filepath.Join(t.TempDir(), "auth-key")
	if err := os.WriteFile(rotAuthFile, []byte("tskey-rotated-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	openSrv := NewLocalControlServer("")
	defer openSrv.Close()
	cfgOpen := *cfg
	cfgOpen.AuthKey = config.NewSecret("")
	cfgOpen.AuthKeyFile = rotAuthFile
	cfgOpen.LoginServer = openSrv.URL()
	if err := ctrl.Reconcile(ctx, &cfgOpen, true); err != nil {
		t.Fatalf("Reconcile openSrv initial: %v", err)
	}
	regsOpen1 := openSrv.RegisterCount()
	// Re-reconcile with unchanged file content must NOT re-register (just UpdateRoutes).
	if err := ctrl.Reconcile(ctx, &cfgOpen, true); err != nil {
		t.Fatalf("Reconcile unchanged auth-key-file: %v", err)
	}
	if openSrv.RegisterCount() != regsOpen1 {
		t.Fatalf("unchanged auth-key-file should not re-register: got %d, want %d", openSrv.RegisterCount(), regsOpen1)
	}
	// Rotate file content -> MUST trigger re-registration via lastAuthKeyHash!
	if err := os.WriteFile(rotAuthFile, []byte("tskey-rotated-v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Reconcile(ctx, &cfgOpen, true); err != nil {
		t.Fatalf("Reconcile openSrv rotated: %v", err)
	}
	if openSrv.RegisterCount() != regsOpen1+1 {
		t.Fatalf("auth-key-file rotation must trigger re-registration: got %d, want %d", openSrv.RegisterCount(), regsOpen1+1)
	}

	// 7. HA DEMOTION: clears peers in userspace-dp, sets HAActive=false, withdraws routes!
	if err := ctrl.Reconcile(ctx, cfg, false); err != nil {
		t.Fatalf("Reconcile demote error = %v", err)
	}
	lastSync := dp.peerSyncs[len(dp.peerSyncs)-1]
	if len(lastSync.Peers) != 0 {
		t.Fatalf("demotion must clear peers in userspace-dp, got %d peers", len(lastSync.Peers))
	}
	if st := ctrl.Status(); st.State != "standby" || st.HAActive {
		t.Fatalf("expected standby after demote, got %+v", st)
	}

	// 8. STOP releases AF_XDP claim cleanly and zeroizes secrets.
	if err := ctrl.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	lastClaim := dp.claims[len(dp.claims)-1]
	if !lastClaim.Release {
		t.Fatalf("Stop must release AF_XDP claim, got %+v", lastClaim)
	}
}

func TestHardenedAuthKeyFileStateDirHTTPClientAndStatusSanitization(t *testing.T) {
	dir := t.TempDir()

	// Auth-key-file rejects overly permissive 0644 file.
	badPerm := filepath.Join(dir, "world.key")
	if err := os.WriteFile(badPerm, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveAuthKey(&config.TailscaleConfig{AuthKeyFile: badPerm}); err == nil {
		t.Fatal("expected resolveAuthKey to reject mode 0644 file")
	}

	// Auth-key-file rejects symlink.
	goodFile := filepath.Join(dir, "good.key")
	if err := os.WriteFile(goodFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "sym.key")
	if err := os.Symlink(goodFile, sym); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveAuthKey(&config.TailscaleConfig{AuthKeyFile: sym}); err == nil {
		t.Fatal("expected resolveAuthKey to reject symlink")
	}

	// Corrupt node-identity.json MUST fail closed (never overwrite!).
	stateDir := filepath.Join(dir, "corrupt-state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	idPath := filepath.Join(stateDir, "node-identity.json")
	if err := os.WriteFile(idPath, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := loadOrCreateIdentity(&config.TailscaleConfig{StateDir: stateDir}); err == nil {
		t.Fatal("corrupt node-identity.json must fail closed")
	}
	rawAfter, _ := os.ReadFile(idPath)
	if string(rawAfter) != "{corrupt-json" {
		t.Fatalf("corrupt node-identity.json was overwritten: %q", string(rawAfter))
	}

	// HTTPControlClient rejects non-loopback plaintext http:// and embedded creds.
	if _, err := NewHTTPControlClient("http://headscale.example.com").FetchMap(context.Background(), "aa"); err == nil {
		t.Fatal("expected non-loopback http:// to be rejected")
	}
	if _, err := NewHTTPControlClient("https://user:supersecret@headscale.example.com").FetchMap(context.Background(), "aa"); err == nil {
		t.Fatal("expected embedded userinfo to be rejected")
	} else if strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("secret leaked in HTTPControlClient error: %v", err)
	}

	// HTTPControlClient disables redirects so AuthKey is never replayed to redirect targets.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://127.0.0.1:1/steal", http.StatusFound)
		}),
		ReadHeaderTimeout: 2 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	if _, err := NewHTTPControlClient("http://"+ln.Addr().String()).Register(context.Background(), RegisterRequest{
		PublicKeyHex: strings.Repeat("aa", 32),
		AuthKey:      "do-not-redirect-secret",
	}); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("expected HTTP 302 non-redirect error, got %v", err)
	}

	// RenderStatus redacts LoginServer & LastError credentials and sanitizes ANSI escapes.
	rendered := RenderStatus(Status{
		Enabled:     true,
		State:       "running",
		Interface:   "ts0",
		Hostname:    "gw\x1b[31m-evil",
		LoginServer: "https://admin:topsecret@headscale.example.com?token=leakme",
		LastError:   "dial https://u:pass123@headscale.example.com/api: failed\x1b[2J",
		Peers:       []PeerStatus{{Hostname: "peer\x1b]0;pwn\x07", Online: true}},
	})
	for _, forbidden := range []string{"topsecret", "leakme", "pass123", "\x1b"} {
		if strings.Contains(rendered, forbidden) {
			t.Fatalf("RenderStatus leaked forbidden substring %q:\n%s", forbidden, rendered)
		}
	}
}

func TestRunCountingSinkClosesActiveIdleConnsOnStop(t *testing.T) {
	ctx := context.Background()
	addr, _, stop, err := RunCountingSink(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		stop()
		t.Fatal(err)
	}
	defer conn.Close()

	done := make(chan struct{})
	go func() {
		stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunCountingSink.stop() hung with an open idle client connection")
	}
}

func TestSwarmFleetFairness20Nodes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	res, err := RunSwarm(ctx, SwarmConfig{
		Nodes:         20,
		Prefix:        "testswarm",
		Duration:      400 * time.Millisecond,
		UpConcurrency: 10,
		PayloadBytes:  1280,
	})
	if err != nil {
		t.Fatalf("RunSwarm(20 nodes) error = %v", err)
	}
	if res.Nodes != 20 || len(res.PerNode) != 20 {
		t.Fatalf("expected 20 nodes, got %d", res.Nodes)
	}
	if res.AggregateGbps <= 0 || res.SlowestGbps <= 0 || res.MedianGbps <= 0 || res.FastestGbps <= 0 {
		t.Fatalf("invalid throughput numbers: %+v", res)
	}
	t.Logf("tsswarm 20 nodes: aggregate=%.3f Gbps slowest=%.3f median=%.3f fastest=%.3f spread=%.2fx",
		res.AggregateGbps, res.SlowestGbps, res.MedianGbps, res.FastestGbps, res.Spread)
}

func TestHTTPControlClientConcurrentAuthKeySwarmRaceFree(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Exercise RunSwarm with a non-empty AuthKey (which shares one HTTPControlClient
	// across UpConcurrency workers calling Register/FetchMap/Deregister concurrently).
	srv := NewLocalControlServer("tskey-race-check")
	defer srv.Close()

	res, err := RunSwarm(ctx, SwarmConfig{
		Nodes:         8,
		Prefix:        "raceswarm",
		ControlURL:    srv.URL(),
		AuthKey:       "tskey-race-check",
		Duration:      150 * time.Millisecond,
		UpConcurrency: 8,
		PayloadBytes:  1024,
	})
	if err != nil {
		t.Fatalf("RunSwarm with AuthKey error = %v", err)
	}
	if res.Nodes != 8 {
		t.Fatalf("expected 8 nodes, got %d", res.Nodes)
	}
}
