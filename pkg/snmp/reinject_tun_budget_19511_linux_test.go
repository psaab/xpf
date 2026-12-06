//go:build linux

package snmp

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestIsUserspaceReinjectTUNNoLinkDump19511 pins that isUserspaceReinjectTUN
// and isUserspaceReinjectTUNOnConn use a targeted O(1) kernel lookup
// (SIOCGIFNAME) rather than a full RTM_GETLINK netlink dump
// (net.InterfaceByIndex), which allocates a page-sized netlink RIB buffer plus
// per-interface structs on every SNMP reply (#19511).
func TestIsUserspaceReinjectTUNNoLinkDump19511(t *testing.T) {
	// Direct name matching contract.
	for _, want := range []string{reinjectTUNUSP0, reinjectTUNUSP1, reinjectTUNUSP2} {
		if !isReinjectTUNName(want) {
			t.Fatalf("isReinjectTUNName(%q) = false, want true", want)
		}
	}
	for _, other := range []string{"", "lo", "trust0", "xpf-usp", "xpf-usp3", "xpf-usp00"} {
		if isReinjectTUNName(other) {
			t.Fatalf("isReinjectTUNName(%q) = true, want false", other)
		}
	}

	// Invalid / vanished ifindex fail-closed cases.
	for _, bad := range []int{0, -1, math.MaxInt32} {
		if isUserspaceReinjectTUN(bad) {
			t.Fatalf("isUserspaceReinjectTUN(%d) = true, want false", bad)
		}
	}

	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatalf("lookup lo interface: %v", err)
	}
	if isUserspaceReinjectTUN(lo.Index) {
		t.Fatalf("lo (ifindex %d) falsely matched as userspace reinjection TUN", lo.Index)
	}

	// Targeted SIOCGIFNAME on an open UDPv4 listener rawConn.
	lc := net.ListenConfig{Control: snmpListenSocketControl()}
	pc4, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	conn4 := pc4.(*net.UDPConn)
	defer conn4.Close()
	raw4, err := conn4.SyscallConn()
	if err != nil {
		t.Fatalf("udp4 SyscallConn: %v", err)
	}
	if isUserspaceReinjectTUNOnConn(raw4, lo.Index) {
		t.Fatalf("udp4 rawConn: lo (ifindex %d) falsely matched reinjection TUN", lo.Index)
	}
	if isUserspaceReinjectTUNOnConn(raw4, 0) || isUserspaceReinjectTUNOnConn(raw4, -1) || isUserspaceReinjectTUNOnConn(raw4, math.MaxInt32) {
		t.Fatal("udp4 rawConn: invalid/missing ifindex falsely matched reinjection TUN")
	}
	if isUserspaceReinjectTUNOnConn(nil, lo.Index) {
		t.Fatalf("nil rawConn fallback: lo (ifindex %d) falsely matched reinjection TUN", lo.Index)
	}

	// Verify IPv6 dual-stack socket when IPv6 loopback is available.
	if pc6, err6 := lc.ListenPacket(context.Background(), "udp6", "[::1]:0"); err6 == nil {
		conn6 := pc6.(*net.UDPConn)
		defer conn6.Close()
		raw6, err := conn6.SyscallConn()
		if err != nil {
			t.Fatalf("udp6 SyscallConn: %v", err)
		}
		if isUserspaceReinjectTUNOnConn(raw6, lo.Index) {
			t.Fatalf("udp6 rawConn: lo (ifindex %d) falsely matched reinjection TUN", lo.Index)
		}
	}

	// Closed rawConn must fail closed to false without panicking.
	closedPC, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen closed test udp4: %v", err)
	}
	closedConn := closedPC.(*net.UDPConn)
	closedRaw, err := closedConn.SyscallConn()
	if err != nil {
		t.Fatalf("closed udp4 SyscallConn: %v", err)
	}
	_ = closedConn.Close()
	if isUserspaceReinjectTUNOnConn(closedRaw, lo.Index) {
		t.Fatal("closed rawConn must fail closed to false")
	}

	// Targeted SIOCGIFNAME allocates at most a couple of tiny objects;
	// net.InterfaceByIndex allocates a full NetlinkRIB dump (20+ allocs).
	allocsDirect := testing.AllocsPerRun(20, func() {
		if isUserspaceReinjectTUN(lo.Index) {
			t.Fatal("lo unexpectedly matched reinjection TUN")
		}
	})
	if allocsDirect > 4 {
		t.Fatalf("isUserspaceReinjectTUN(lo) did %.1f allocs/run (want <= 4): full RTM_GETLINK dump?", allocsDirect)
	}
	allocsConn := testing.AllocsPerRun(20, func() {
		if isUserspaceReinjectTUNOnConn(raw4, lo.Index) {
			t.Fatal("lo unexpectedly matched reinjection TUN on rawConn")
		}
	})
	if allocsConn > 4 {
		t.Fatalf("isUserspaceReinjectTUNOnConn(lo) did %.1f allocs/run (want <= 4): full RTM_GETLINK dump?", allocsConn)
	}
	t.Logf("SIOCGIFNAME allocs/run: direct=%.1f rawConn=%.1f", allocsDirect, allocsConn)
}

func buildV3DiscoveryPacket19511(engineID []byte, userName string, flags byte) []byte {
	usmFields := berEncodeTLV(tagOctetString, engineID)
	usmFields = append(usmFields, berEncodeIntegerTLV(0)...)
	usmFields = append(usmFields, berEncodeIntegerTLV(0)...)
	usmFields = append(usmFields, berEncodeTLV(tagOctetString, []byte(userName))...)
	usmFields = append(usmFields, berEncodeTLV(tagOctetString, nil)...)
	usmFields = append(usmFields, berEncodeTLV(tagOctetString, nil)...)
	usmOctet := berEncodeTLV(tagOctetString, berEncodeTLV(tagSequence, usmFields))

	hdr := berEncodeIntegerTLV(19511)
	hdr = append(hdr, berEncodeIntegerTLV(maxPacketSize)...)
	hdr = append(hdr, berEncodeTLV(tagOctetString, []byte{flags})...)
	hdr = append(hdr, berEncodeIntegerTLV(usmSecurityModel)...)
	hdrSeq := berEncodeTLV(tagSequence, hdr)

	scopedBody := berEncodeTLV(tagOctetString, nil)
	scopedBody = append(scopedBody, berEncodeTLV(tagOctetString, nil)...)
	scopedBody = append(scopedBody, berEncodeTLV(pduGetRequest, nil)...)
	scopedPDU := berEncodeTLV(tagSequence, scopedBody)

	msgBody := berEncodeIntegerTLV(snmpVersion3)
	msgBody = append(msgBody, hdrSeq...)
	msgBody = append(msgBody, usmOctet...)
	msgBody = append(msgBody, scopedPDU...)
	return berEncodeTLV(tagSequence, msgBody)
}

// TestServeBudgetAccountsReplyPath19511 verifies end-to-end on a PKTINFO-armed
// listener that serveOne measures the reply-path egress-pinning lookup INSIDE
// the #9917 service-time debit window — including for unauthenticated SNMPv3
// discovery Reports (empty userName and foreign engineID) as well as v2c GETs —
// and that dropped (unreportable) and shed requests never invoke the lookup.
func TestServeBudgetAccountsReplyPath19511(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatalf("lookup lo interface: %v", err)
	}

	newAgentAndListener := func(t *testing.T, lookupCost time.Duration) (
		*Agent, *net.UDPConn, *atomic.Int64, *atomic.Int64, chan struct{},
	) {
		t.Helper()
		a := NewAgentWithPaths(&config.SNMPConfig{
			Communities: map[string]*config.SNMPCommunity{
				"public": {Name: "public", Authorization: "read-only"},
			},
			V3Users: map[string]*config.SNMPv3User{
				"netops": {
					Name:         "netops",
					AuthProtocol: "sha256",
					AuthPassword: config.NewSecret("test-auth-password-19511"),
					PrivProtocol: "aes128",
					PrivPassword: config.NewSecret("test-priv-password-19511"),
				},
			},
		}, filepath.Join(t.TempDir(), "engineboots"), filepath.Join(t.TempDir(), "engine-id"))

		var clockMu sync.Mutex
		now := time.Unix(1_700_000_000, 0)
		a.serveBudget.now = func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}

		var lookupCalls atomic.Int64
		var lastIfindex atomic.Int64
		a.reinjectTUNLookup = func(ifindex int) bool {
			lookupCalls.Add(1)
			lastIfindex.Store(int64(ifindex))
			if lookupCost > 0 {
				clockMu.Lock()
				now = now.Add(lookupCost)
				clockMu.Unlock()
			}
			return false
		}

		lc := net.ListenConfig{Control: snmpListenSocketControl()}
		pc, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen pktinfo udp4: %v", err)
		}
		srv := pc.(*net.UDPConn)
		a.conn = srv
		done := make(chan struct{})
		go func() {
			defer close(done)
			a.Serve()
		}()
		return a, srv, &lookupCalls, &lastIfindex, done
	}

	cases := []struct {
		name     string
		clientIP string
		pkt      []byte
	}{
		{
			name:     "v3_discovery_empty_user_reportable",
			clientIP: "127.0.0.10",
			pkt:      buildV3DiscoveryPacket19511(nil, "", msgFlagReportable),
		},
		{
			name:     "v3_discovery_foreign_engine_reportable",
			clientIP: "127.0.0.11",
			pkt:      buildV3DiscoveryPacket19511([]byte{0x80, 0x00, 0x13, 0x70, 0xde, 0xad, 0xbe, 0xef}, "unauth-probe", msgFlagReportable),
		},
		{
			name:     "v2c_sysuptime_get",
			clientIP: "127.0.0.12",
			pkt:      buildV2cGetRequest("public", 19511, oidSysUpTime),
		},
	}

	const lookupCost = 125 * time.Millisecond // binary-exact: 125 per-source tokens @ 10x, 500 global tokens @ 2x
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, srv, lookupCalls, lastIfindex, done := newAgentAndListener(t, lookupCost)
			srvAddr := srv.LocalAddr().(*net.UDPAddr)

			cli, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(tc.clientIP)}, srvAddr)
			if err != nil {
				a.Stop()
				<-done
				t.Fatalf("dial %s: %v", tc.clientIP, err)
			}
			defer cli.Close()

			if _, err := cli.Write(tc.pkt); err != nil {
				a.Stop()
				<-done
				t.Fatalf("write request: %v", err)
			}
			if err := cli.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				a.Stop()
				<-done
				t.Fatal(err)
			}
			buf := make([]byte, maxPacketSize)
			n, _, err := cli.ReadFromUDP(buf)
			// Stop and wait for Serve() to exit: happens-before edge after
			// serveOne finishes serveBudget.account for the served datagram.
			a.Stop()
			<-done
			if err != nil || n == 0 {
				t.Fatalf("expected non-empty reply, got n=%d err=%v", n, err)
			}

			if got := lookupCalls.Load(); got != 1 {
				t.Fatalf("reinjectTUNLookup calls = %d, want 1", got)
			}
			if got := int(lastIfindex.Load()); got != lo.Index {
				t.Fatalf("reinjectTUNLookup ifindex = %d, want lo (%d) from IP_PKTINFO", got, lo.Index)
			}

			var key [16]byte
			copy(key[:], net.ParseIP(tc.clientIP).To16())
			a.serveBudget.mu.Lock()
			bkt := a.serveBudget.perSource[key]
			activeExp := a.serveBudget.activeExpensive
			globalTokens := a.serveBudget.globalTokens
			a.serveBudget.mu.Unlock()

			if bkt == nil {
				t.Fatalf("no per-source bucket recorded for %s", tc.clientIP)
			}
			if !bkt.expensive || activeExp != 1 {
				t.Fatalf("reply-path lookup (%v) was NOT classified expensive: bkt.expensive=%v activeExpensive=%d",
					lookupCost, bkt.expensive, activeExp)
			}
			// 200 burst - 1 admission - 125 service charge (0.125s * 100 * 10) = 74.
			const wantPerSource = float64(snmpServeBurstPerSource - 1 - 125)
			if bkt.tokens != wantPerSource {
				t.Fatalf("per-source tokens = %.3f, want %.3f (reply-path time must be debited)", bkt.tokens, wantPerSource)
			}
			// 4000 global burst - 1 admission - 500 global service charge (0.125s * 2000 * 2) = 3499.
			const wantGlobal = float64(snmpServeGlobalBurst - 1 - 500)
			if globalTokens != wantGlobal {
				t.Fatalf("global tokens = %.3f, want %.3f (reply-path time must debit global backstop)", globalTokens, wantGlobal)
			}
		})
	}

	t.Run("unreportable_v3_discovery_skips_lookup", func(t *testing.T) {
		a, srv, lookupCalls, _, done := newAgentAndListener(t, lookupCost)
		srvAddr := srv.LocalAddr().(*net.UDPAddr)

		dropIP := "127.0.0.13"
		cliDrop, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(dropIP)}, srvAddr)
		if err != nil {
			a.Stop()
			<-done
			t.Fatal(err)
		}
		defer cliDrop.Close()
		// Unreportable discovery (flags=0) produces resp==nil and must not call lookup.
		if _, err := cliDrop.Write(buildV3DiscoveryPacket19511(nil, "", 0)); err != nil {
			a.Stop()
			<-done
			t.Fatal(err)
		}
		// Follow with a control v2c poll from another IP to fence delivery cleanly.
		cliCtrl, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.14")}, srvAddr)
		if err != nil {
			a.Stop()
			<-done
			t.Fatal(err)
		}
		defer cliCtrl.Close()
		if _, err := cliCtrl.Write(buildV2cGetRequest("public", 19512, oidSysUpTime)); err != nil {
			a.Stop()
			<-done
			t.Fatal(err)
		}
		if err := cliCtrl.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			a.Stop()
			<-done
			t.Fatal(err)
		}
		buf := make([]byte, maxPacketSize)
		if _, _, err := cliCtrl.ReadFromUDP(buf); err != nil {
			a.Stop()
			<-done
			t.Fatalf("control poll failed: %v", err)
		}
		a.Stop()
		<-done

		if got := lookupCalls.Load(); got != 1 {
			t.Fatalf("reinjectTUNLookup calls = %d, want 1 (only control poll, not dropped unreportable v3)", got)
		}
		var key [16]byte
		copy(key[:], net.ParseIP(dropIP).To16())
		a.serveBudget.mu.Lock()
		bkt := a.serveBudget.perSource[key]
		a.serveBudget.mu.Unlock()
		if bkt != nil && bkt.expensive {
			t.Fatal("dropped unreportable v3 discovery unexpectedly marked expensive")
		}
	})

	t.Run("shed_v3_discovery_skips_lookup", func(t *testing.T) {
		a, srv, lookupCalls, _, done := newAgentAndListener(t, lookupCost)
		srvAddr := srv.LocalAddr().(*net.UDPAddr)

		shedIP := net.ParseIP("127.0.0.15")
		for range snmpServeBurstPerSource {
			if !a.serveBudget.allow(shedIP) {
				a.Stop()
				<-done
				t.Fatal("failed to drain source bucket in setup")
			}
		}

		cliShed, err := net.DialUDP("udp4", &net.UDPAddr{IP: shedIP}, srvAddr)
		if err != nil {
			a.Stop()
			<-done
			t.Fatal(err)
		}
		defer cliShed.Close()
		if _, err := cliShed.Write(buildV3DiscoveryPacket19511(nil, "", msgFlagReportable)); err != nil {
			a.Stop()
			<-done
			t.Fatal(err)
		}
		// Wait until the shed counter records the drop.
		deadline := time.Now().Add(2 * time.Second)
		for a.serveBudget.shed.Load() < 1 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		a.Stop()
		<-done

		if got := a.serveBudget.shed.Load(); got != 1 {
			t.Fatalf("shed = %d, want 1", got)
		}
		if got := lookupCalls.Load(); got != 0 {
			t.Fatalf("shed v3 discovery invoked reinjectTUNLookup %d times, want 0", got)
		}
	})
}

// TestServeOneBudgetAccountsReplyPathOrder19511 pins two structural invariants
// for #19511:
//  1. pkg/snmp/pktinfo_linux.go must not call net.InterfaceByIndex (which issues
//     a full RTM_GETLINK NLM_F_DUMP on Linux).
//  2. In Agent.serveOne (pkg/snmp/agent.go), a.serveBudget.account(...) must
//     close the service-time debit window AFTER the `if resp != nil` reply
//     block (egress-pin lookup + WriteMsgUDP), never before it.
func TestServeOneBudgetAccountsReplyPathOrder19511(t *testing.T) {
	fset := token.NewFileSet()

	pktFile, err := parser.ParseFile(fset, "pktinfo_linux.go", nil, 0)
	if err != nil {
		t.Fatalf("parse pktinfo_linux.go: %v", err)
	}
	ast.Inspect(pktFile, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == "net" && sel.Sel.Name == "InterfaceByIndex" {
			t.Errorf("pktinfo_linux.go:%d calls net.InterfaceByIndex (full RTM_GETLINK dump)", fset.Position(sel.Pos()).Line)
		}
		return true
	})

	agentFile, err := parser.ParseFile(fset, "agent.go", nil, 0)
	if err != nil {
		t.Fatalf("parse agent.go: %v", err)
	}
	var serveOneBody *ast.BlockStmt
	for _, decl := range agentFile.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && fn.Name.Name == "serveOne" {
			serveOneBody = fn.Body
			break
		}
	}
	if serveOneBody == nil {
		t.Fatal("serveOne not found in agent.go")
	}

	var accountPos, replyIfPos token.Pos
	ast.Inspect(serveOneBody, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "account" {
				if accountPos == token.NoPos {
					accountPos = node.Pos()
				}
			}
		case *ast.IfStmt:
			if bin, ok := node.Cond.(*ast.BinaryExpr); ok && bin.Op == token.NEQ {
				if x, ok := bin.X.(*ast.Ident); ok && x.Name == "resp" {
					if y, ok := bin.Y.(*ast.Ident); ok && y.Name == "nil" {
						if replyIfPos == token.NoPos {
							replyIfPos = node.End()
						}
					}
				}
			}
		}
		return true
	})
	if accountPos == token.NoPos {
		t.Fatal("serveBudget.account call not found in serveOne")
	}
	if replyIfPos == token.NoPos {
		t.Fatal("`if resp != nil` reply block not found in serveOne")
	}
	if accountPos < replyIfPos {
		t.Fatalf("serveOne calls serveBudget.account (line %d) BEFORE `if resp != nil` ends (line %d): reply-path work runs unbudgeted",
			fset.Position(accountPos).Line, fset.Position(replyIfPos).Line)
	}
}
