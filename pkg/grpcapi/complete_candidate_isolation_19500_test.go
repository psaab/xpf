package grpcapi

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19500: gRPC Complete on the PermView operational arm (`show configuration
// <path> TAB`) and non-holder ConfigMode=true calls previously sourced live
// reference values from another session's uncommitted candidate via
// wrapProvider -> valueProvider -> completionConfig -> global InConfigMode() +
// CandidateConfigForCompletion().
//
// RED-on-revert: without #19500, read-only PermView operational completion and
// non-holder PermConfig/super-user completion all return staged-zone-19500,
// STAGED-ZONE-DESC-19500, staged-addr-19500, and 198.51.100.77/32.

const complete19500Config = `
system {
    login {
        class viewer {
            permissions [ view ];
        }
        class configurator {
            permissions [ view configure ];
        }
        class net-admin {
            permissions [ view configure ];
            deny-configuration "^security address-book";
        }
        user viewuser { class viewer; }
        user cfguser1 { class configurator; }
        user cfguser2 { class configurator; }
        user netadmin { class net-admin; }
    }
}
security {
    zones {
        security-zone active-trust {
            description "ACTIVE-TRUST-DESC-19500";
            interfaces [ ge-0/0/0.0 ];
        }
        security-zone active-del-zone {
            description "ACTIVE-DEL-DESC-19500";
        }
    }
    address-book {
        global {
            address active-host 10.0.0.1/32;
        }
    }
}
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.2/24; } } }
}
applications {
    application active-app { protocol tcp; destination-port 8080; }
}
`

const complete19500Passwd = `root:x:0:0:root:/root:/bin/bash
viewuser:x:4350:4350::/home/viewuser:/bin/bash
cfguser1:x:4351:4351::/home/cfguser1:/bin/bash
cfguser2:x:4352:4352::/home/cfguser2:/bin/bash
netadmin:x:4353:4353::/home/netadmin:/bin/bash
`

const (
	uidView19500     = 4350
	uidCfg1_19500    = 4351
	uidCfg2_19500    = 4352
	uidNetAdmin19500 = 4353
)

const (
	stagedZone19500     = "staged-zone-19500"
	stagedZoneDesc19500 = "STAGED-ZONE-DESC-19500"
	stagedAddr19500     = "staged-addr-19500"
	stagedCIDR19500     = "198.51.100.77/32"
	stagedApp19500      = "staged-app-19500"
)

func setupStore19500(t *testing.T) *configstore.Store {
	t.Helper()
	passwdPath := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwdPath, []byte(complete19500Passwd), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(authz.SetPasswdPathForTest(passwdPath))

	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(complete19500Config); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	store.ExitConfigure()
	return store
}

func stageCandidateViaStore19500(t *testing.T, store *configstore.Store, sessionID string) {
	t.Helper()
	if err := store.EnterConfigureSession(sessionID); err != nil {
		t.Fatalf("EnterConfigureSession(%q): %v", sessionID, err)
	}
	for _, cmd := range []string{
		"security zones security-zone " + stagedZone19500 + " description \"" + stagedZoneDesc19500 + "\"",
		"security address-book global address " + stagedAddr19500 + " " + stagedCIDR19500,
		"applications application " + stagedApp19500 + " protocol tcp destination-port 9443",
	} {
		if err := store.SetFromInputAs(sessionID, cmd); err != nil {
			t.Fatalf("SetFromInputAs(%q): %v", cmd, err)
		}
	}
	if err := store.DeleteFromInputAs(sessionID, "security zones security-zone active-del-zone"); err != nil {
		t.Fatalf("DeleteFromInputAs: %v", err)
	}
}

func assertNoStaged19500(t *testing.T, what string, resp *pb.CompleteResponse) {
	t.Helper()
	joined := strings.Join(resp.GetCandidates(), " ") + " " + strings.Join(resp.GetDescriptions(), " ")
	for _, secret := range []string{
		stagedZone19500, stagedZoneDesc19500, stagedAddr19500, stagedCIDR19500, stagedApp19500,
	} {
		if strings.Contains(joined, secret) {
			t.Errorf("%s: leaked uncommitted candidate %q in candidates=%v descriptions=%v (#19500)",
				what, secret, resp.GetCandidates(), resp.GetDescriptions())
		}
	}
}

func hasCandidate19500(resp *pb.CompleteResponse, name string) bool {
	for _, c := range resp.GetCandidates() {
		if c == name {
			return true
		}
	}
	return false
}

func hasDescription19500(resp *pb.CompleteResponse, sub string) bool {
	for _, d := range resp.GetDescriptions() {
		if strings.Contains(d, sub) {
			return true
		}
	}
	return false
}

func ctxWithSession19500(ctx context.Context, sid string) context.Context {
	return context.WithValue(ctx, connSessionKey, &connSession{id: sid})
}

// TestCompletePermViewAndNonHolderNoCandidateLeakUnit19500 satisfies the
// direct unit/handler acceptance criterion: session "other" stages uncommitted
// zone/address/app changes without committing; a read-only (PermView) caller on
// ConfigMode=false, a non-holder PermConfig caller on ConfigMode=true, and a
// direct PermView ConfigMode=true call all see active values only and zero
// staged values.
func TestCompletePermViewAndNonHolderNoCandidateLeakUnit19500(t *testing.T) {
	store := setupStore19500(t)
	stageCandidateViaStore19500(t, store, "other")
	defer store.ExitConfigureSession("other")

	s := &Server{store: store}

	readOnlyCtx := context.WithValue(context.Background(), authorizedPrincipalKey{}, authz.Principal{
		Source: authz.SourcePeerUID, UID: uidView19500, Username: "viewuser", Class: "viewer",
	})
	nonHolderCfgUntagged := context.WithValue(context.Background(), authorizedPrincipalKey{}, authz.Principal{
		Source: authz.SourcePeerUID, UID: uidCfg2_19500, Username: "cfguser2", Class: "configurator",
	})
	nonHolderCfgTagged := ctxWithSession19500(nonHolderCfgUntagged, "conn-nonholder-19500")
	holderCfgTagged := ctxWithSession19500(nonHolderCfgUntagged, "other")

	// 1. PermView operational arm: show configuration <path> TAB.
	for _, tc := range []struct {
		name       string
		line       string
		wantActive string
	}{
		{"show-cfg-zone", "show configuration security zones security-zone ", "active-trust"},
		{"show-cfg-zone-deleted-in-cand", "show configuration security zones security-zone ", "active-del-zone"},
		{"show-cfg-addr", "show configuration security address-book global address-set ", "active-host"},
		{"show-cfg-app", "show configuration applications application ", "active-app"},
		{"show-op-policy-from-zone", "show security policies from-zone ", "active-trust"},
	} {
		resp, err := s.Complete(readOnlyCtx, &pb.CompleteRequest{
			Line: tc.line, Pos: int32(len(tc.line)), ConfigMode: false,
		})
		if err != nil {
			t.Fatalf("PermView %s: Complete error: %v", tc.name, err)
		}
		assertNoStaged19500(t, "PermView "+tc.name, resp)
		if !hasCandidate19500(resp, tc.wantActive) {
			t.Errorf("PermView %s: missing active control %q in %v", tc.name, tc.wantActive, resp.GetCandidates())
		}
	}

	// 2. Non-holder PermConfig caller on ConfigMode=true (both tagged and untagged).
	for _, ctxCase := range []struct {
		label string
		ctx   context.Context
	}{
		{"untagged-nonholder", nonHolderCfgUntagged},
		{"tagged-nonholder", nonHolderCfgTagged},
	} {
		for _, tc := range []struct {
			name       string
			line       string
			wantActive string
		}{
			{"set-zone", "set security zones security-zone ", "active-trust"},
			{"set-zone-deleted-in-cand", "set security zones security-zone ", "active-del-zone"},
			{"set-addr", "set security address-book global address-set ", "active-host"},
			{"set-policy-from-zone", "set security policies from-zone ", "active-trust"},
		} {
			resp, err := s.Complete(ctxCase.ctx, &pb.CompleteRequest{
				Line: tc.line, Pos: int32(len(tc.line)), ConfigMode: true,
			})
			if err != nil {
				t.Fatalf("%s %s: Complete error: %v", ctxCase.label, tc.name, err)
			}
			assertNoStaged19500(t, ctxCase.label+" "+tc.name, resp)
			if !hasCandidate19500(resp, tc.wantActive) {
				t.Errorf("%s %s: missing active control %q in %v", ctxCase.label, tc.name, tc.wantActive, resp.GetCandidates())
			}
		}
	}

	// 3. Defense-in-depth: direct handler call with ConfigMode=true as PermView
	// (even if the ctx somehow carried the holder's session ID) must not read
	// the candidate because PermView lacks PermConfig.
	readOnlyWithHolderSID := ctxWithSession19500(readOnlyCtx, "other")
	resp, err := s.Complete(readOnlyWithHolderSID, &pb.CompleteRequest{
		Line: "set security zones security-zone ", Pos: int32(len("set security zones security-zone ")), ConfigMode: true,
	})
	if err != nil {
		t.Fatalf("direct PermView ConfigMode=true: %v", err)
	}
	assertNoStaged19500(t, "direct PermView ConfigMode=true", resp)

	// 4. Positive control: the owning PermConfig session ("other") DOES see its
	// own uncommitted candidate on ConfigMode=true, and does NOT see it on
	// ConfigMode=false (operational show configuration renders ACTIVE).
	ownResp, err := s.Complete(holderCfgTagged, &pb.CompleteRequest{
		Line: "set security zones security-zone ", Pos: int32(len("set security zones security-zone ")), ConfigMode: true,
	})
	if err != nil {
		t.Fatalf("own holder ConfigMode=true: %v", err)
	}
	if !hasCandidate19500(ownResp, stagedZone19500) || !hasDescription19500(ownResp, stagedZoneDesc19500) {
		t.Errorf("own holder ConfigMode=true missing own staged zone/desc: cands=%v descs=%v",
			ownResp.GetCandidates(), ownResp.GetDescriptions())
	}
	if hasCandidate19500(ownResp, "active-del-zone") {
		t.Errorf("own holder ConfigMode=true still offered candidate-deleted active-del-zone: %v", ownResp.GetCandidates())
	}

	ownOpResp, err := s.Complete(holderCfgTagged, &pb.CompleteRequest{
		Line: "show configuration security zones security-zone ",
		Pos:  int32(len("show configuration security zones security-zone ")), ConfigMode: false,
	})
	if err != nil {
		t.Fatalf("own holder ConfigMode=false: %v", err)
	}
	assertNoStaged19500(t, "own holder ConfigMode=false", ownOpResp)
	if !hasCandidate19500(ownOpResp, "active-del-zone") {
		t.Errorf("own holder ConfigMode=false missing active-del-zone: %v", ownOpResp.GetCandidates())
	}
}

// TestCompletePermViewAndNonHolderNoCandidateLeakE2E19500 drives the full
// loopback gRPC primary listener (TagConn connSessionID + principalUnaryInterceptor
// + handler) across separate TCP connections for:
//   - holder (PermConfig) entering configure and staging uncommitted objects
//   - read-only (PermView) calling Complete{ConfigMode:false} and rejected on ConfigMode:true
//   - non-holder (PermConfig) calling Complete{ConfigMode:true} and ConfigMode:false
//   - non-holder (super-user) calling Complete{ConfigMode:true} and ConfigMode:false
//   - holder (PermConfig) completing its own candidate in ConfigMode:true and
//     active-only in ConfigMode:false / `run show ...`
//   - regex-restricted PermConfig holder (`deny-configuration "^security address-book"`)
//     completing its own allowed zone candidate while denied address-book stays hidden.
func TestCompletePermViewAndNonHolderNoCandidateLeakE2E19500(t *testing.T) {
	store := setupStore19500(t)

	// Queue the UID each new TCP connection will receive in TagConn.
	var mu sync.Mutex
	var nextUID uint32
	setNextUID := func(uid uint32) {
		mu.Lock()
		nextUID = uid
		mu.Unlock()
	}
	lookup := func(_, _ net.Addr) authz.PeerIdentity {
		mu.Lock()
		uid := nextUID
		mu.Unlock()
		return authz.PeerIdentity{OK: true, Local: true, UID: uid}
	}

	s := NewServer("127.0.0.1:0", Config{
		Store:        store,
		PeerLookupFn: lookup,
	})
	addr := serveAndWait(t, s)

	dialAs := func(uid uint32) pb.BpfrxServiceClient {
		t.Helper()
		setNextUID(uid)
		c := dialPrimary(t, addr)
		// Perform a lightweight PermView RPC so TagConn runs under this UID
		// before setNextUID changes for the next connection.
		if _, err := c.GetConfigModeStatus(callCtx(t), &pb.GetConfigModeStatusRequest{}); err != nil {
			t.Fatalf("warm conn uid %d: %v", uid, err)
		}
		return c
	}

	holderClient := dialAs(uidCfg1_19500)
	viewerClient := dialAs(uidView19500)
	nonHolderCfgClient := dialAs(uidCfg2_19500)
	nonHolderRootClient := dialAs(0)
	netAdminClient := dialAs(uidNetAdmin19500)

	ctx := callCtx(t)

	// Holder enters configure mode over gRPC and stages uncommitted objects.
	if _, err := holderClient.EnterConfigure(ctx, &pb.EnterConfigureRequest{}); err != nil {
		t.Fatalf("holder EnterConfigure: %v", err)
	}
	for _, input := range []string{
		"security zones security-zone " + stagedZone19500 + " description \"" + stagedZoneDesc19500 + "\"",
		"security address-book global address " + stagedAddr19500 + " " + stagedCIDR19500,
		"applications application " + stagedApp19500 + " protocol tcp destination-port 9443",
	} {
		if _, err := holderClient.Set(ctx, &pb.SetRequest{Input: input}); err != nil {
			t.Fatalf("holder Set(%q): %v", input, err)
		}
	}
	if _, err := holderClient.Delete(ctx, &pb.DeleteRequest{Input: "security zones security-zone active-del-zone"}); err != nil {
		t.Fatalf("holder Delete: %v", err)
	}

	// 1. Read-only (PermView): Complete{ConfigMode:false} sees active only, never staged.
	for _, tc := range []struct {
		name       string
		line       string
		wantActive string
	}{
		{"op-show-cfg-zone", "show configuration security zones security-zone ", "active-trust"},
		{"op-show-cfg-zone-del", "show configuration security zones security-zone ", "active-del-zone"},
		{"op-show-cfg-addr", "show configuration security address-book global address-set ", "active-host"},
		{"op-show-cfg-app", "show configuration applications application ", "active-app"},
		{"op-show-sec-policy-from-zone", "show security policies from-zone ", "active-trust"},
	} {
		resp, err := viewerClient.Complete(ctx, &pb.CompleteRequest{
			Line: tc.line, Pos: int32(len(tc.line)), ConfigMode: false,
		})
		if err != nil {
			t.Fatalf("viewer %s: %v", tc.name, err)
		}
		assertNoStaged19500(t, "E2E viewer "+tc.name, resp)
		if !hasCandidate19500(resp, tc.wantActive) {
			t.Errorf("E2E viewer %s missing active %q: %v", tc.name, tc.wantActive, resp.GetCandidates())
		}
	}
	// Read-only ConfigMode=true remains PermissionDenied (#14952).
	if _, err := viewerClient.Complete(ctx, &pb.CompleteRequest{
		Line: "set security zones security-zone ", Pos: int32(len("set security zones security-zone ")), ConfigMode: true,
	}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("E2E viewer ConfigMode=true err = %v, want PermissionDenied", err)
	}

	// 2. Non-holder PermConfig and non-holder super-user: neither ConfigMode=true
	// nor ConfigMode=false may leak the holder's uncommitted candidate.
	for _, caller := range []struct {
		name   string
		client pb.BpfrxServiceClient
	}{
		{"nonholder-configurator", nonHolderCfgClient},
		{"nonholder-superuser", nonHolderRootClient},
	} {
		for _, tc := range []struct {
			mode       bool
			line       string
			wantActive string
		}{
			{true, "set security zones security-zone ", "active-trust"},
			{true, "set security zones security-zone ", "active-del-zone"},
			{true, "set security address-book global address-set ", "active-host"},
			{true, "set security policies from-zone ", "active-trust"},
			{false, "show configuration security zones security-zone ", "active-trust"},
			{false, "show configuration security address-book global address-set ", "active-host"},
			{false, "show security policies from-zone ", "active-trust"},
		} {
			resp, err := caller.client.Complete(ctx, &pb.CompleteRequest{
				Line: tc.line, Pos: int32(len(tc.line)), ConfigMode: tc.mode,
			})
			if err != nil {
				t.Fatalf("E2E %s (cfg=%v, %q): %v", caller.name, tc.mode, tc.line, err)
			}
			assertNoStaged19500(t, caller.name+" "+tc.line, resp)
			if !hasCandidate19500(resp, tc.wantActive) {
				t.Errorf("E2E %s (cfg=%v, %q) missing active %q: %v",
					caller.name, tc.mode, tc.line, tc.wantActive, resp.GetCandidates())
			}
		}
	}

	// 3. Holder positive control: own-session ConfigMode=true sees staged objects
	// and hides candidate-deleted active-del-zone; ConfigMode=false and `run ...`
	// stay on ActiveConfig.
	zoneResp, err := holderClient.Complete(ctx, &pb.CompleteRequest{
		Line: "set security zones security-zone ", Pos: int32(len("set security zones security-zone ")), ConfigMode: true,
	})
	if err != nil {
		t.Fatalf("E2E holder set zone: %v", err)
	}
	if !hasCandidate19500(zoneResp, stagedZone19500) || !hasDescription19500(zoneResp, stagedZoneDesc19500) {
		t.Errorf("E2E holder missing own staged zone/desc: cands=%v descs=%v",
			zoneResp.GetCandidates(), zoneResp.GetDescriptions())
	}
	if hasCandidate19500(zoneResp, "active-del-zone") {
		t.Errorf("E2E holder still offered candidate-deleted active-del-zone: %v", zoneResp.GetCandidates())
	}

	addrResp, err := holderClient.Complete(ctx, &pb.CompleteRequest{
		Line: "set security address-book global address-set ", Pos: int32(len("set security address-book global address-set ")), ConfigMode: true,
	})
	if err != nil {
		t.Fatalf("E2E holder set addr: %v", err)
	}
	if !hasCandidate19500(addrResp, stagedAddr19500) || !hasDescription19500(addrResp, stagedCIDR19500) {
		t.Errorf("E2E holder missing own staged addr/CIDR: cands=%v descs=%v",
			addrResp.GetCandidates(), addrResp.GetDescriptions())
	}

	holderOpResp, err := holderClient.Complete(ctx, &pb.CompleteRequest{
		Line: "show configuration security zones security-zone ",
		Pos:  int32(len("show configuration security zones security-zone ")), ConfigMode: false,
	})
	if err != nil {
		t.Fatalf("E2E holder op show configuration: %v", err)
	}
	assertNoStaged19500(t, "E2E holder ConfigMode=false", holderOpResp)
	if !hasCandidate19500(holderOpResp, "active-del-zone") {
		t.Errorf("E2E holder ConfigMode=false missing active-del-zone: %v", holderOpResp.GetCandidates())
	}

	holderRunResp, err := holderClient.Complete(ctx, &pb.CompleteRequest{
		Line: "run show security policies from-zone ",
		Pos:  int32(len("run show security policies from-zone ")), ConfigMode: true,
	})
	if err != nil {
		t.Fatalf("E2E holder run show security policies: %v", err)
	}
	assertNoStaged19500(t, "E2E holder run show security policies", holderRunResp)
	if !hasCandidate19500(holderRunResp, "active-del-zone") {
		t.Errorf("E2E holder run show security policies missing active-del-zone: %v", holderRunResp.GetCandidates())
	}

	// Release holder's lock and verify regex-restricted PermConfig class owning
	// its own lock gets own candidate on allowed subtrees while denied subtrees
	// remain blocked.
	if _, err := holderClient.ExitConfigure(ctx, &pb.ExitConfigureRequest{}); err != nil {
		t.Fatalf("holder ExitConfigure: %v", err)
	}
	if _, err := netAdminClient.EnterConfigure(ctx, &pb.EnterConfigureRequest{}); err != nil {
		t.Fatalf("netAdmin EnterConfigure: %v", err)
	}
	defer func() { _, _ = netAdminClient.ExitConfigure(ctx, &pb.ExitConfigureRequest{}) }()
	if _, err := netAdminClient.Set(ctx, &pb.SetRequest{Input: "security zones security-zone netadmin-staged-19500"}); err != nil {
		t.Fatalf("netAdmin Set: %v", err)
	}

	naZoneResp, err := netAdminClient.Complete(ctx, &pb.CompleteRequest{
		Line: "set security zones security-zone ", Pos: int32(len("set security zones security-zone ")), ConfigMode: true,
	})
	if err != nil {
		t.Fatalf("netAdmin Complete allowed zone: %v", err)
	}
	if !hasCandidate19500(naZoneResp, "netadmin-staged-19500") {
		t.Errorf("netAdmin missing own allowed staged zone: %v", naZoneResp.GetCandidates())
	}
	naAddrResp, err := netAdminClient.Complete(ctx, &pb.CompleteRequest{
		Line:       "set security policies from-zone active-trust to-zone active-trust policy p1 match source-address ",
		Pos:        int32(len("set security policies from-zone active-trust to-zone active-trust policy p1 match source-address ")),
		ConfigMode: true,
	})
	if err != nil {
		t.Fatalf("netAdmin Complete denied hint: %v", err)
	}
	if hasCandidate19500(naAddrResp, "active-host") {
		t.Errorf("netAdmin leaked denied address-book hint: %v", naAddrResp.GetCandidates())
	}
}
