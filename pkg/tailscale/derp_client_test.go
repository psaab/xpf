package tailscale

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type mockDERPPeer struct {
	pub     Key
	conn    net.Conn
	writeMu sync.Mutex
}

func (p *mockDERPPeer) writeFrame(frameType byte, payload []byte) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return WriteDERPFrame(p.conn, frameType, payload)
}

func (p *mockDERPPeer) writeRecvPacket(src Key, pkt []byte) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return WriteDERPRecvPacket(p.conn, src, pkt)
}

// mockDERPServer implements a real TLS + HTTP/1.1 Upgrade: DERP v2 relay server
// for deterministic loopback verification under -race.
type mockDERPServer struct {
	serverPriv Key
	serverPub  Key
	clientTLS  *tls.Config
	ln         net.Listener
	port       uint16
	wg         sync.WaitGroup

	mu                sync.Mutex
	peers             map[Key]*mockDERPPeer
	preferredNotified map[Key]bool
	pongsFromClient   chan [8]byte
	closed            bool

	handshakes   atomic.Uint64
	keepAlivesRx atomic.Uint64
	pingsRx      atomic.Uint64
	packetsFwd   atomic.Uint64
	dropPings    atomic.Bool
}

func newMockDERPServer(t *testing.T) *mockDERPServer {
	t.Helper()
	srvTLS, cliTLS := newLoopbackTLSConfig(t)
	return newMockDERPServerWithTLS(t, srvTLS, cliTLS)
}

func newMockDERPServerWithTLS(t *testing.T, srvTLS, cliTLS *tls.Config) *mockDERPServer {
	t.Helper()
	priv, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("generate mock DERP server key: %v", err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock DERP: %v", err)
	}
	_, portStr, _ := net.SplitHostPort(rawLn.Addr().String())
	portNum, _ := strconv.Atoi(portStr)

	s := &mockDERPServer{
		serverPriv:        priv,
		serverPub:         pub,
		clientTLS:         cliTLS,
		ln:                tls.NewListener(rawLn, srvTLS),
		port:              uint16(portNum),
		peers:             make(map[Key]*mockDERPPeer),
		preferredNotified: make(map[Key]bool),
		pongsFromClient:   make(chan [8]byte, 16),
	}

	s.wg.Add(1)
	go s.acceptLoop()
	return s
}

func (s *mockDERPServer) Region(regionID uint16) DERPRegion {
	return DERPRegion{
		RegionID:   regionID,
		RegionCode: "mock",
		RegionName: "Mock TLS DERP",
		HostName:   "127.0.0.1",
		IPv4:       "127.0.0.1",
		DERPPort:   s.port,
	}
}

func (s *mockDERPServer) Close() {
	s.mu.Lock()
	s.closed = true
	for _, p := range s.peers {
		_ = p.conn.Close()
	}
	s.mu.Unlock()
	_ = s.ln.Close()
	s.wg.Wait()
}

func (s *mockDERPServer) DropClient(pub Key) {
	s.mu.Lock()
	p := s.peers[pub]
	s.mu.Unlock()
	if p != nil {
		_ = p.conn.Close()
	}
}

func (s *mockDERPServer) SendFrameTo(pub Key, frameType byte, payload []byte) error {
	s.mu.Lock()
	p := s.peers[pub]
	s.mu.Unlock()
	if p == nil {
		return errors.New("mock DERP: peer not connected")
	}
	return p.writeFrame(frameType, payload)
}

func (s *mockDERPServer) PreferredNotified(pub Key) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.preferredNotified[pub]
}

func (s *mockDERPServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.serveConn(c)
		}(conn)
	}
}

func (s *mockDERPServer) serveConn(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.URL.Path != "/derp" || !strings.EqualFold(strings.TrimSpace(req.Header.Get("Upgrade")), "DERP") {
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
		return
	}
	_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n"))

	// 1. Send FrameServerKey (0x01).
	if err := WriteDERPServerKey(conn, s.serverPub); err != nil {
		return
	}
	// 2. Read and authenticate FrameClientInfo (0x02).
	ft, payload, err := ReadDERPFrame(br)
	if err != nil || ft != DERPFrameClientInfo {
		return
	}
	clientPub, info, err := OpenDERPClientInfo(payload, s.serverPriv)
	if err != nil || info.Version != DERPProtocolVersion {
		return
	}
	// 3. Send FrameServerInfo (0x03).
	if err := WriteDERPServerInfo(conn, s.serverPriv, clientPub, DERPServerInfo{Version: DERPProtocolVersion}); err != nil {
		return
	}

	peer := &mockDERPPeer{pub: clientPub, conn: conn}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.peers[clientPub] = peer
	s.mu.Unlock()
	s.handshakes.Add(1)

	defer func() {
		s.mu.Lock()
		if s.peers[clientPub] == peer {
			delete(s.peers, clientPub)
		}
		s.mu.Unlock()
	}()

	for {
		ft, payload, err := ReadDERPFrame(br)
		if err != nil {
			return
		}
		switch ft {
		case DERPFrameNotePreferred:
			if len(payload) >= 1 && payload[0] == 0x01 {
				s.mu.Lock()
				s.preferredNotified[clientPub] = true
				s.mu.Unlock()
			}
		case DERPFrameSendPacket:
			dstPub, pkt, err := ParseDERPSendPacket(payload)
			if err != nil {
				continue
			}
			s.mu.Lock()
			dst := s.peers[dstPub]
			s.mu.Unlock()
			if dst != nil {
				if err := dst.writeRecvPacket(clientPub, pkt); err == nil {
					s.packetsFwd.Add(1)
				}
			}
		case DERPFrameKeepAlive:
			s.keepAlivesRx.Add(1)
		case DERPFramePing:
			s.pingsRx.Add(1)
			if !s.dropPings.Load() && len(payload) == 8 {
				_ = peer.writeFrame(DERPFramePong, payload)
			}
		case DERPFramePong:
			if len(payload) == 8 {
				var tok [8]byte
				copy(tok[:], payload)
				select {
				case s.pongsFromClient <- tok:
				default:
				}
			}
		}
	}
}

func waitDERPReady(t *testing.T, cli *NetworkDERPClient, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cli.Ready() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("NetworkDERPClient did not become ready within %v", timeout)
}

func TestNetworkDERPClientTLSUpgradeHandshakeAndBidirectionalRelay(t *testing.T) {
	srv := newMockDERPServer(t)
	defer srv.Close()

	privA, pubA, _ := GenerateKeypair()
	privB, pubB, _ := GenerateKeypair()
	defer privA.Zero()
	defer privB.Zero()

	cliA, err := NewNetworkDERPClient(DERPClientConfig{
		NodePriv:      privA,
		NodePub:       pubA,
		Regions:       []DERPRegion{srv.Region(901)},
		TLSConfig:     srv.clientTLS,
		ReconnectBase: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNetworkDERPClient A: %v", err)
	}
	defer cliA.Close()

	cliB, err := NewNetworkDERPClient(DERPClientConfig{
		NodePriv:      privB,
		NodePub:       pubB,
		Regions:       []DERPRegion{srv.Region(901)},
		TLSConfig:     srv.clientTLS,
		ReconnectBase: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNetworkDERPClient B: %v", err)
	}
	defer cliB.Close()

	waitDERPReady(t, cliA, 3*time.Second)
	waitDERPReady(t, cliB, 3*time.Second)

	if cliA.HomeRegion() != 901 || cliB.HomeRegion() != 901 {
		t.Fatalf("HomeRegion A=%d B=%d, want 901", cliA.HomeRegion(), cliB.HomeRegion())
	}

	// Verify FrameNotePreferred(true) was delivered.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.PreferredNotified(pubA) && srv.PreferredNotified(pubB) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !srv.PreferredNotified(pubA) || !srv.PreferredNotified(pubB) {
		t.Fatalf("FrameNotePreferred not observed: A=%v B=%v", srv.PreferredNotified(pubA), srv.PreferredNotified(pubB))
	}

	ctx := context.Background()
	msgAB := []byte{0x04, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef}
	if err := cliA.Send(ctx, pubA.Hex(), pubB.Hex(), msgAB); err != nil {
		t.Fatalf("cliA.Send: %v", err)
	}

	var gotB []QueuedDatagram
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		gotB, err = cliB.Recv(ctx, pubB.Hex(), 16)
		if err != nil {
			t.Fatalf("cliB.Recv: %v", err)
		}
		if len(gotB) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(gotB) != 1 || gotB[0].FromPubHex != pubA.Hex() || string(gotB[0].Payload) != string(msgAB) {
		t.Fatalf("unexpected B recv: %+v", gotB)
	}

	// Reverse direction B -> A.
	msgBA := []byte{0x04, 0x00, 0x00, 0x00, 0xca, 0xfe, 0xba, 0xbe}
	if err := cliB.Send(ctx, pubB.Hex(), pubA.Hex(), msgBA); err != nil {
		t.Fatalf("cliB.Send: %v", err)
	}
	var gotA []QueuedDatagram
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		gotA, err = cliA.Recv(ctx, pubA.Hex(), 16)
		if err != nil {
			t.Fatalf("cliA.Recv: %v", err)
		}
		if len(gotA) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(gotA) != 1 || gotA[0].FromPubHex != pubB.Hex() || string(gotA[0].Payload) != string(msgBA) {
		t.Fatalf("unexpected A recv: %+v", gotA)
	}
}

func TestNetworkDERPClientKeepAlivePingPongRestartingAndReconnect(t *testing.T) {
	srv := newMockDERPServer(t)
	defer srv.Close()

	priv, pub, _ := GenerateKeypair()
	defer priv.Zero()

	cli, err := NewNetworkDERPClient(DERPClientConfig{
		NodePriv:          priv,
		NodePub:           pub,
		Regions:           []DERPRegion{srv.Region(902)},
		TLSConfig:         srv.clientTLS,
		KeepAliveInterval: 40 * time.Millisecond,
		PingInterval:      50 * time.Millisecond,
		PingTimeout:       500 * time.Millisecond,
		ReconnectBase:     20 * time.Millisecond,
		ReconnectMax:      80 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNetworkDERPClient: %v", err)
	}
	defer cli.Close()

	waitDERPReady(t, cli, 3*time.Second)

	// Wait for client KeepAlive + Ping/Pong round-trip.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := cli.Stats()
		if srv.keepAlivesRx.Load() >= 1 && st.PingsSent >= 1 && st.PongsReceived >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	st := cli.Stats()
	if srv.keepAlivesRx.Load() == 0 || st.PingsSent == 0 || st.PongsReceived == 0 {
		t.Fatalf("expected keepalive & ping/pong liveness: ka=%d pings=%d pongs=%d",
			srv.keepAlivesRx.Load(), st.PingsSent, st.PongsReceived)
	}

	// Server-initiated FramePing must be echoed as FramePong.
	serverTok := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	if err := srv.SendFrameTo(pub, DERPFramePing, serverTok[:]); err != nil {
		t.Fatalf("SendFrameTo Ping: %v", err)
	}
	select {
	case gotTok := <-srv.pongsFromClient:
		if gotTok != serverTok {
			t.Fatalf("client pong token = %x, want %x", gotTok, serverTok)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for client FramePong")
	}

	// Exercise FrameKeepAlive, FrameHealth, FramePeerGone, FramePeerPresent.
	_ = srv.SendFrameTo(pub, DERPFrameKeepAlive, nil)
	_ = srv.SendFrameTo(pub, DERPFrameHealth, []byte("ok-healthy"))
	_, otherPub, _ := GenerateKeypair()
	_ = srv.SendFrameTo(pub, DERPFramePeerPresent, otherPub[:])
	_ = srv.SendFrameTo(pub, DERPFramePeerGone, otherPub[:])

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st = cli.Stats()
		if st.KeepAlives >= 1 && st.LastHealth == "ok-healthy" && st.PeerPresentCount >= 1 && st.PeerGoneEvents >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st.LastHealth != "ok-healthy" || st.PeerPresentCount == 0 || st.PeerGoneEvents == 0 {
		t.Fatalf("control frames not processed: %+v", st)
	}

	// Server FrameRestarting (25ms reconnectIn) must cleanly reconnect!
	var restartPayload [8]byte
	binary.BigEndian.PutUint32(restartPayload[0:4], 25)
	binary.BigEndian.PutUint32(restartPayload[4:8], 500)
	if err := srv.SendFrameTo(pub, DERPFrameRestarting, restartPayload[:]); err != nil {
		t.Fatalf("SendFrameTo Restarting: %v", err)
	}

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Stats().Reconnects >= 1 && cli.Ready() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if cli.Stats().Reconnects < 1 || !cli.Ready() {
		t.Fatalf("expected reconnect after FrameRestarting: stats=%+v", cli.Stats())
	}

	// Abrupt TCP drop must also reconnect automatically.
	prevReconn := cli.Stats().Reconnects
	srv.DropClient(pub)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Stats().Reconnects > prevReconn && cli.Ready() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if cli.Stats().Reconnects <= prevReconn || !cli.Ready() {
		t.Fatalf("expected reconnect after abrupt drop: prev=%d cur=%+v", prevReconn, cli.Stats())
	}

	// Ping-timeout watchdog: when server stops answering FramePing, client must
	// close the wedged session after PingTimeout and reconnect cleanly.
	srv.dropPings.Store(true)
	prevReconn = cli.Stats().Reconnects
	prevHandshakes := srv.handshakes.Load()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.handshakes.Load() > prevHandshakes {
			srv.dropPings.Store(false)
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	srv.dropPings.Store(false)
	if srv.handshakes.Load() <= prevHandshakes {
		t.Fatalf("ping watchdog did not force reconnect: handshakes=%d prev=%d stats=%+v",
			srv.handshakes.Load(), prevHandshakes, cli.Stats())
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Ready() && cli.Stats().Reconnects > prevReconn {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !cli.Ready() || cli.Stats().Reconnects <= prevReconn {
		t.Fatalf("client did not recover after ping watchdog reconnect: stats=%+v", cli.Stats())
	}
}

func TestDERPProtoMalformedAndTamperRejection(t *testing.T) {
	// Pin real Tailscale DERP v2 opcodes (0x14 Health, 0x15 Restarting).
	if DERPFrameHealth != 0x14 || DERPFrameRestarting != 0x15 {
		t.Fatalf("DERP v2 opcodes mismatch: Health=0x%02x Restarting=0x%02x, want 0x14/0x15",
			DERPFrameHealth, DERPFrameRestarting)
	}

	// Bad magic and zero key in FrameServerKey.
	if _, err := ParseDERPServerKey(append([]byte("BADMAGIC"), make([]byte, 32)...)); err == nil {
		t.Fatal("expected ParseDERPServerKey to reject bad magic")
	}
	if _, err := ParseDERPServerKey(append([]byte(DERPMagic), make([]byte, 32)...)); err == nil {
		t.Fatal("expected ParseDERPServerKey to reject zero server key")
	}

	// Zero keys in Send/Recv packets.
	if _, _, err := ParseDERPRecvPacket(make([]byte, 40)); err == nil {
		t.Fatal("expected ParseDERPRecvPacket to reject zero src key")
	}
	if _, _, err := ParseDERPSendPacket(make([]byte, 40)); err == nil {
		t.Fatal("expected ParseDERPSendPacket to reject zero dst key")
	}

	// Tampered NaCl box in FrameClientInfo & FrameServerInfo.
	srvPriv, srvPub, _ := GenerateKeypair()
	cliPriv, cliPub, _ := GenerateKeypair()
	defer srvPriv.Zero()
	defer cliPriv.Zero()

	var buf bytes.Buffer
	if err := WriteDERPClientInfo(&buf, cliPriv, cliPub, srvPub, DERPClientInfo{Version: DERPProtocolVersion}); err != nil {
		t.Fatal(err)
	}
	_, payload, err := ReadDERPFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	payload[len(payload)-1] ^= 0xff
	if _, _, err := OpenDERPClientInfo(payload, srvPriv); err == nil {
		t.Fatal("expected OpenDERPClientInfo to reject tampered NaCl box")
	}

	buf.Reset()
	if err := WriteDERPServerInfo(&buf, srvPriv, cliPub, DERPServerInfo{Version: DERPProtocolVersion}); err != nil {
		t.Fatal(err)
	}
	_, payload, err = ReadDERPFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	payload[len(payload)-1] ^= 0xff
	if _, err := OpenDERPServerInfo(payload, cliPriv, srvPub); err == nil {
		t.Fatal("expected OpenDERPServerInfo to reject tampered NaCl box")
	}

	// Oversized frame header (> DERPMaxFrameSize) and truncated frame must fail.
	var hdr [5]byte
	hdr[0] = DERPFrameRecvPacket
	binary.BigEndian.PutUint32(hdr[1:5], DERPMaxFrameSize+1)
	if _, _, err := ReadDERPFrame(bytes.NewReader(hdr[:])); err == nil {
		t.Fatal("expected ReadDERPFrame to reject oversized frame length")
	}
	binary.BigEndian.PutUint32(hdr[1:5], 100)
	if _, _, err := ReadDERPFrame(bytes.NewReader(append(hdr[:], make([]byte, 10)...))); err == nil {
		t.Fatal("expected ReadDERPFrame to reject truncated frame")
	}
}

func TestNetworkDERPClientHomeRegionSelectionAndFailover(t *testing.T) {
	// SelectHomeDERPRegion skips Avoid and port-0 regions.
	regions := []DERPRegion{
		{RegionID: 1, HostName: "avoid.example.com", DERPPort: 443, Avoid: true},
		{RegionID: 2, HostName: "stun-only.example.com", DERPPort: 0, STUNPort: 3478},
		{RegionID: 5, HostName: "east.example.com", DERPPort: 443},
		{RegionID: 3, HostName: "west.example.com", DERPPort: 443},
	}
	got, ok := SelectHomeDERPRegion(regions, 0)
	if !ok || got.RegionID != 3 {
		t.Fatalf("SelectHomeDERPRegion = (%+v, %v), want region 3", got, ok)
	}
	gotPref, ok := SelectHomeDERPRegion(regions, 5)
	if !ok || gotPref.RegionID != 5 {
		t.Fatalf("SelectHomeDERPRegion(preferred=5) = (%+v, %v), want region 5", gotPref, ok)
	}

	// Live failover: region 10 is dead/closed port, region 20 is healthy mockDERPServer.
	srv20 := newMockDERPServer(t)
	defer srv20.Close()

	// Allocate a guaranteed-closed loopback port for dead region 10.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, deadPortStr, _ := net.SplitHostPort(deadLn.Addr().String())
	deadPort, _ := strconv.Atoi(deadPortStr)
	_ = deadLn.Close()

	priv, pub, _ := GenerateKeypair()
	defer priv.Zero()

	cli, err := NewNetworkDERPClient(DERPClientConfig{
		NodePriv: priv,
		NodePub:  pub,
		Regions: []DERPRegion{
			{RegionID: 10, HostName: "127.0.0.1", IPv4: "127.0.0.1", DERPPort: uint16(deadPort)},
			srv20.Region(20),
		},
		TLSConfig:     srv20.clientTLS,
		DialTimeout:   300 * time.Millisecond,
		ReconnectBase: 20 * time.Millisecond,
		ReconnectMax:  60 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNetworkDERPClient: %v", err)
	}
	defer cli.Close()

	waitDERPReady(t, cli, 3*time.Second)
	if cli.HomeRegion() != 20 {
		t.Fatalf("expected failover to region 20, got %d", cli.HomeRegion())
	}

	// UpdateRegions removes region 20 and advertises region 30 -> client switches cleanly!
	// Use a combined RootCA pool trusting both srv20 and srv30 by swapping client TLS on a fresh client,
	// or verifying UpdateRegions marks region 20 Avoid and reconnects to region 25 on same server cert.
	reg25 := srv20.Region(25)
	cli.UpdateRegions([]DERPRegion{reg25})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Ready() && cli.HomeRegion() == 25 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if cli.HomeRegion() != 25 || !cli.Ready() {
		t.Fatalf("expected switch to region 25 after UpdateRegions, got region=%d ready=%v", cli.HomeRegion(), cli.Ready())
	}
}

func TestNetworkDERPClientSendQueueBulkSheddingAndDiscoPriority(t *testing.T) {
	q := newDERPSendQueue(8, true)
	_, dst, _ := GenerateKeypair()

	// First 6 bulk frames (< 75% of 8 = 6) are admitted.
	bulk := []byte{0x04, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44}
	for i := range 6 {
		if err := q.enqueue(dst, bulk); err != nil {
			t.Fatalf("bulk frame %d unexpectedly rejected: %v", i, err)
		}
	}
	// 7th bulk frame hits >= 75% saturation -> shed with ErrDERPBulkShed!
	if err := q.enqueue(dst, bulk); !errors.Is(err, ErrDERPBulkShed) {
		t.Fatalf("expected ErrDERPBulkShed at 75%% fill, got %v", err)
	}
	if q.shedPackets.Load() != 1 {
		t.Fatalf("shedPackets = %d, want 1", q.shedPackets.Load())
	}

	// DISCO frames bypass 75% bulk shedding AND evict non-DISCO frames when 100% full!
	discoPayload := append([]byte(DiscoMagic), make([]byte, 64)...)
	for i := range 4 {
		if err := q.enqueue(dst, discoPayload); err != nil {
			t.Fatalf("DISCO frame %d rejected under bulk saturation: %v", i, err)
		}
	}
	if q.depth() != 8 {
		t.Fatalf("queue depth = %d, want 8", q.depth())
	}
	if q.discoEvictions.Load() != 2 {
		t.Fatalf("discoEvictions = %d, want 2", q.discoEvictions.Load())
	}

	// pop() MUST dequeue DISCO frames BEFORE older queued bulk frames!
	first, ok := q.pop()
	if !ok || !first.isDisco {
		t.Fatalf("expected pop() to prioritize DISCO frame first, got ok=%v isDisco=%v", ok, first.isDisco)
	}

	// Fill all 8 slots with DISCO; a 9th DISCO must fail cleanly and increment droppedPackets.
	qFull := newDERPSendQueue(8, true)
	for i := range 8 {
		if err := qFull.enqueue(dst, discoPayload); err != nil {
			t.Fatalf("DISCO slot %d failed: %v", i, err)
		}
	}
	if err := qFull.enqueue(dst, discoPayload); err == nil {
		t.Fatal("expected 9th DISCO on full all-DISCO queue to fail")
	}
	if qFull.droppedPackets.Load() != 1 {
		t.Fatalf("droppedPackets = %d, want 1", qFull.droppedPackets.Load())
	}
}

type derpInjectFakeDataplane struct {
	*fakeDataplane
	injectMu     sync.Mutex
	derpInjected []dpuserspace.TailscaleDerpInjectRequest
}

func (d *derpInjectFakeDataplane) TailscaleInjectDERP(req dpuserspace.TailscaleDerpInjectRequest) (*dpuserspace.TailscaleStatusWire, error) {
	d.injectMu.Lock()
	d.derpInjected = append(d.derpInjected, req)
	d.injectMu.Unlock()
	return d.TailscaleStatus()
}

func TestControllerEndToEndTS2021AndNetworkDERPWithUserspaceDP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Start mock TLS DERP server and mock TLS ts2021 control server.
	derpSrv := newMockDERPServer(t)
	defer derpSrv.Close()

	tsSrv := newMockTS2021Server(t, "tskey-e2e-derp", true)
	defer tsSrv.Close()

	// Seed a remote peer that has NO direct endpoint (DERP-only peer!).
	peerPriv, peerPub, _ := GenerateKeypair()
	defer peerPriv.Zero()
	online := true
	tsSrv.AddPeer(&ts2021Node{
		ID:         77,
		Name:       "derp-only-peer.tailnet.ts.net.",
		Key:        formatTypedKey("nodekey:", peerPub),
		Addresses:  []netip.Prefix{netip.MustParsePrefix("100.64.0.77/32")},
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.77/32")},
		HomeDERP:   905,
		Online:     &online,
	})
	tsSrv.SetDERPMap(&ts2021DERPMap{
		Regions: map[int]*ts2021DERPRegion{
			905: {
				RegionID:   905,
				RegionCode: "e2e",
				RegionName: "E2E TLS DERP",
				Nodes: []*ts2021DERPNode{{
					Name:     "905a",
					RegionID: 905,
					HostName: "127.0.0.1",
					IPv4:     "127.0.0.1",
					DERPPort: int(derpSrv.port),
					STUNPort: -1,
				}},
			},
		},
	})

	// 2. Connect remote peer to mockDERPServer.
	peerDERP, err := NewNetworkDERPClient(DERPClientConfig{
		NodePriv:      peerPriv,
		NodePub:       peerPub,
		Regions:       []DERPRegion{derpSrv.Region(905)},
		TLSConfig:     derpSrv.clientTLS,
		ReconnectBase: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("peer NetworkDERPClient: %v", err)
	}
	defer peerDERP.Close()
	waitDERPReady(t, peerDERP, 3*time.Second)

	// 3. Start Controller with mock dataplane (supporting TailscaleInjectDERP) and TLS configs.
	dp := &derpInjectFakeDataplane{fakeDataplane: &fakeDataplane{}}
	ctrl := NewController(
		WithDataplane(dp),
		WithControlTLSConfig(tsSrv.clientTLS),
		WithDERPTLSConfig(derpSrv.clientTLS),
	)
	defer ctrl.Stop(context.Background())

	cfg := &config.TailscaleConfig{
		Interface:   "ts0",
		Hostname:    "xpf-ts2021-gw",
		LoginServer: tsSrv.url,
		AuthKey:     config.NewSecret("tskey-e2e-derp"),
		Ephemeral:   true,
		ListenPort:  41641,
	}
	if err := ctrl.Reconcile(ctx, cfg, true); err != nil {
		t.Fatalf("Controller.Reconcile: %v", err)
	}
	selfPub, _ := ctrl.IdentityKeys()

	// Wait for Controller's auto-attached NetworkDERPClient to finish TLS/DERP handshake.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ctrl.Status().DERPReady {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !ctrl.Status().DERPReady {
		t.Fatalf("Controller DERPReady = false, want true (lastErr=%q)", ctrl.Status().LastError)
	}

	// 4. Egress path: userspace-dp punts "derp_egress" -> Controller relays via TLS DERP -> peerDERP receives it!
	wgOut := []byte{0x04, 0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd}
	egressFrame := make([]byte, 0, 4+32+len(wgOut))
	egressFrame = append(egressFrame, "DERP"...)
	egressFrame = append(egressFrame, peerPub[:]...)
	egressFrame = append(egressFrame, wgOut...)

	dp.mu.Lock()
	dp.punted = append(dp.punted, dpuserspace.TailscalePuntPacketWire{
		Kind:       "derp_egress",
		SrcIP:      "127.0.0.1",
		SrcPort:    41641,
		PayloadHex: hex.EncodeToString(egressFrame),
	})
	dp.mu.Unlock()

	n, err := ctrl.DrainAndProcessPuntsContext(ctx, 16)
	if err != nil || n != 1 {
		t.Fatalf("DrainAndProcessPuntsContext = (%d, %v), want (1, nil)", n, err)
	}

	var peerGot []QueuedDatagram
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		peerGot, err = peerDERP.Recv(ctx, peerPub.Hex(), 16)
		if err != nil {
			t.Fatalf("peerDERP.Recv: %v", err)
		}
		if len(peerGot) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(peerGot) != 1 || peerGot[0].FromPubHex != selfPub.Hex() || string(peerGot[0].Payload) != string(wgOut) {
		t.Fatalf("peerDERP got %+v, want from=%s payload=%x", peerGot, selfPub.Hex(), wgOut)
	}

	// 5. Ingress path: peerDERP replies via TLS DERP -> Controller.DrainDERPRelay -> dp.TailscaleInjectDERP!
	wgIn := []byte{0x04, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44}
	if err := peerDERP.Send(ctx, peerPub.Hex(), selfPub.Hex(), wgIn); err != nil {
		t.Fatalf("peerDERP.Send: %v", err)
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		drained, err := ctrl.DrainDERPRelay(ctx, 16)
		if err != nil {
			t.Fatalf("DrainDERPRelay: %v", err)
		}
		if drained > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	dp.injectMu.Lock()
	injected := append([]dpuserspace.TailscaleDerpInjectRequest(nil), dp.derpInjected...)
	dp.injectMu.Unlock()
	if len(injected) != 1 || injected[0].FromPubHex != peerPub.Hex() || injected[0].PayloadHex != hex.EncodeToString(wgIn) {
		t.Fatalf("mockDataplane TailscaleInjectDERP = %+v, want from=%s payload=%x",
			injected, peerPub.Hex(), wgIn)
	}

	// 6. Status must report DERPReady=true and DERPPeers=1!
	st := ctrl.Status()
	if !st.DERPReady || st.DERPPeers != 1 {
		t.Fatalf("Status DERPReady=%v DERPPeers=%d, want true/1 (peers=%+v)", st.DERPReady, st.DERPPeers, st.Peers)
	}

	// 7. HA standby demotion cleanly tears down network DERP and refuses further relay!
	if err := ctrl.Reconcile(ctx, cfg, false); err != nil {
		t.Fatalf("standby demotion Reconcile: %v", err)
	}
	if ctrl.Status().DERPReady {
		t.Fatal("expected DERPReady=false after HA standby demotion")
	}
	if err := ctrl.RelayViaDERPContext(ctx, peerPub.Hex(), wgOut); err == nil {
		t.Fatal("expected RelayViaDERPContext to fail on HA standby")
	}
}
