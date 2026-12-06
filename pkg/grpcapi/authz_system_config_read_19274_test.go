package grpcapi

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19274: gRPC GetSystemInfo{rescue-configuration, users} and ShowText
// {login, root-authentication, internet-options} bypassed the #14707/#14987
// allow-/deny-configuration read gate and anchored `^show configuration$`
// command denials already enforced on ShowConfig/ShowCompare/ShowRollback
// and on the on-box CLI.

const showSys19274Config = `
system {
    host-name show-sys-19274;
    root-authentication {
        encrypted-password "$6$SYS19274$ROOTHASH192740000000000000000000000000000000000000000000000000000000000000000000000000";
        ssh-ed25519 "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTKEY19274 root-sentinel@test";
    }
    internet-options {
        no-ipv6-reject-zero-hop-limit;
    }
    login {
        user opsuser { class read-only; }
        user alice { uid 2001; class read-only; }
        user denysecuser { class deny-sec; }
        user allowsysuser { class allow-sys; }
        user allowifuser { class allow-if; }
        user denyloginuser { class deny-login; }
        user denyaliceuser { class deny-alice; }
        user denyrootuser { class deny-root; }
        user denyrootpwuser { class deny-root-pw; }
        user denyinetuser { class deny-inet; }
        user denyinetleafuser { class deny-inet-leaf; }
        user denyshowcfguser { class deny-showcfg; }
        user denycmdloginuser { class deny-cmd-login; }
        user denycmdrescueuser { class deny-cmd-rescue; }
        user allowcmdusersuser { class allow-cmd-users; }
        user allowcmdloginuser { class allow-cmd-login; }
        user allowcmdsysuser { class allow-cmd-sys; }
        user allowsysdenycfguser { class allow-sys-deny-cfg; }

        class deny-sec {
            permissions [ view ];
            deny-configuration "^security";
        }
        class allow-sys {
            permissions [ view ];
            allow-configuration "^system";
        }
        class allow-if {
            permissions [ view ];
            allow-configuration "^interfaces";
        }
        class deny-login {
            permissions [ view ];
            deny-configuration "^system login";
        }
        class deny-alice {
            permissions [ view ];
            deny-configuration "^system login user alice$";
        }
        class deny-root {
            permissions [ view ];
            deny-configuration "^system root-authentication";
        }
        class deny-root-pw {
            permissions [ view ];
            deny-configuration "^system root-authentication encrypted-password";
        }
        class deny-inet {
            permissions [ view ];
            deny-configuration "^system internet-options";
        }
        class deny-inet-leaf {
            permissions [ view ];
            deny-configuration "^system internet-options no-ipv6-reject-zero-hop-limit";
        }
        class deny-showcfg {
            permissions [ view ];
            deny-commands "^show configuration$";
        }
        class deny-cmd-login {
            permissions [ view ];
            deny-commands "^show configuration system login";
        }
        class deny-cmd-rescue {
            permissions [ view ];
            deny-commands "^show system configuration rescue$";
        }
        class allow-cmd-users {
            permissions [ view ];
            allow-commands "^show system users$";
        }
        class allow-cmd-login {
            permissions [ view ];
            allow-commands "^show system login$";
        }
        class allow-cmd-sys {
            permissions [ view ];
            allow-commands "^show system";
        }
        class allow-sys-deny-cfg {
            permissions [ view ];
            allow-commands "^show system.*";
            deny-commands "^show configuration$";
        }
    }
}
security {
    zones {
        security-zone trust {
            description "SECRET-TRUST-19274";
            host-inbound-traffic { system-services [ ssh ]; }
            interfaces [ ge-0/0/0.0 ];
        }
    }
    ipsec {
        vpn vpn1 {
            bind-interface st0.0;
            ike { gateway 192.0.2.1; }
            pre-shared-key ascii-text "IKE-PSK-SENTINEL-19274";
        }
    }
}
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
}
`

const showSys19274Passwd = `root:x:0:0:root:/root:/bin/bash
opsuser:x:4242:4242::/home/opsuser:/bin/bash
denysecuser:x:4301:4301::/home/denysecuser:/bin/bash
allowsysuser:x:4302:4302::/home/allowsysuser:/bin/bash
allowifuser:x:4303:4303::/home/allowifuser:/bin/bash
denyloginuser:x:4304:4304::/home/denyloginuser:/bin/bash
denyaliceuser:x:4305:4305::/home/denyaliceuser:/bin/bash
denyrootuser:x:4306:4306::/home/denyrootuser:/bin/bash
denyrootpwuser:x:4307:4307::/home/denyrootpwuser:/bin/bash
denyinetuser:x:4308:4308::/home/denyinetuser:/bin/bash
denyinetleafuser:x:4309:4309::/home/denyinetleafuser:/bin/bash
denyshowcfguser:x:4310:4310::/home/denyshowcfguser:/bin/bash
denycmdloginuser:x:4311:4311::/home/denycmdloginuser:/bin/bash
denycmdrescueuser:x:4312:4312::/home/denycmdrescueuser:/bin/bash
allowcmdusersuser:x:4313:4313::/home/allowcmdusersuser:/bin/bash
allowcmdloginuser:x:4314:4314::/home/allowcmdloginuser:/bin/bash
allowcmdsysuser:x:4315:4315::/home/allowcmdsysuser:/bin/bash
allowsysdenycfguser:x:4316:4316::/home/allowsysdenycfguser:/bin/bash
`

const (
	uidDenySec19274         = 4301
	uidAllowSys19274        = 4302
	uidAllowIf19274         = 4303
	uidDenyLogin19274       = 4304
	uidDenyAlice19274       = 4305
	uidDenyRoot19274        = 4306
	uidDenyRootPw19274      = 4307
	uidDenyInet19274        = 4308
	uidDenyInetLeaf19274    = 4309
	uidDenyShowCfg19274     = 4310
	uidDenyCmdLogin19274    = 4311
	uidDenyCmdRescue19274   = 4312
	uidAllowCmdUsers19274   = 4313
	uidAllowCmdLogin19274   = 4314
	uidAllowCmdSys19274     = 4315
	uidAllowSysDenyCfg19274 = 4316
)

func showSys19274Server(t *testing.T, configText string) *Server {
	t.Helper()
	passwdPath := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwdPath, []byte(showSys19274Passwd), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(authz.SetPasswdPathForTest(passwdPath))

	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(configText); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	store.ExitConfigure()
	if err := store.SaveRescueConfig(); err != nil {
		t.Fatalf("SaveRescueConfig: %v", err)
	}
	return &Server{store: store}
}

func dialGRPC19274(t *testing.T, s *Server, uid uint32) pb.BpfrxServiceClient {
	t.Helper()
	s.peerLookupFn = func(net.Addr, net.Addr) authz.PeerIdentity {
		return authz.PeerIdentity{UID: uid, OK: true, Local: true}
	}
	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer(
		grpc.ChainUnaryInterceptor(s.principalUnaryInterceptor),
		grpc.StatsHandler(&peerAuthStatsHandler{s: s}),
	)
	pb.RegisterBpfrxServiceServer(gs, s)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return pb.NewBpfrxServiceClient(conn)
}

func TestGetSystemInfoRescueConfigurationEnforcesReadGate19274(t *testing.T) {
	s := showSys19274Server(t, showSys19274Config)

	for _, tc := range []struct {
		name string
		uid  uint32
	}{
		{"deny-configuration ^security", uidDenySec19274},
		{"allow-configuration ^system (whole-tree refusal)", uidAllowSys19274},
		{"allow-configuration ^interfaces", uidAllowIf19274},
		{"deny-commands ^show configuration$", uidDenyShowCfg19274},
		{"deny-commands ^show system configuration rescue$", uidDenyCmdRescue19274},
		{"allow-commands ^show system.* + deny-commands ^show configuration$", uidAllowSysDenyCfg19274},
	} {
		t.Run("denied_"+tc.name, func(t *testing.T) {
			client := dialGRPC19274(t, s, tc.uid)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			resp, err := client.GetSystemInfo(ctx, &pb.GetSystemInfoRequest{Type: "rescue-configuration"})
			wantDenied14707(t, "GetSystemInfo{rescue-configuration} for "+tc.name, err)
			if resp != nil && (strings.Contains(resp.Output, "SECRET-TRUST-19274") || strings.Contains(resp.Output, "IKE-PSK-SENTINEL-19274")) {
				t.Errorf("denied rescue-configuration leaked output: %q", resp.Output)
			}
		})
	}

	// Non-config GetSystemInfo types stay admitted for config-restricted and deny-showcfg classes.
	for _, uid := range []uint32{uidDenySec19274, uidAllowSys19274, uidAllowIf19274, uidDenyShowCfg19274, uidAllowSysDenyCfg19274} {
		if err := s.authorizeRPC(ctxWithPeerUID(uid), show14707Method("GetSystemInfo"),
			&pb.GetSystemInfoRequest{Type: "uptime"}); err != nil {
			t.Errorf("uid %d GetSystemInfo{uptime} must stay admitted: %v", uid, err)
		}
	}

	// Unrestricted read-only, allow-cmd-sys, and super-user still receive the redacted rescue config.
	for _, tc := range []struct {
		name string
		uid  uint32
	}{
		{"unrestricted read-only", authzUIDReadOnly},
		{"allow-commands ^show system", uidAllowCmdSys19274},
		{"super-user uid 0", 0},
	} {
		t.Run("allowed_"+tc.name, func(t *testing.T) {
			client := dialGRPC19274(t, s, tc.uid)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			resp, err := client.GetSystemInfo(ctx, &pb.GetSystemInfoRequest{Type: "rescue-configuration"})
			if err != nil {
				t.Fatalf("GetSystemInfo{rescue-configuration} refused for %s: %v", tc.name, err)
			}
			if !strings.Contains(resp.Output, "show-sys-19274") || !strings.Contains(resp.Output, config.SecretDataPlaceholder) {
				t.Errorf("%s rescue output missing expected redacted config:\n%s", tc.name, resp.Output)
			}
			if strings.Contains(resp.Output, "IKE-PSK-SENTINEL-19274") || strings.Contains(resp.Output, "ROOTHASH19274") {
				t.Errorf("%s rescue output leaked cleartext secret:\n%s", tc.name, resp.Output)
			}
		})
	}

	// Stale-cfg witness: authorizeRPCConfigRead must consult the store's live
	// active policy so a stale unrestricted cfg cannot admit rescue-configuration.
	staleTree, errs := config.NewParser(strings.Replace(showSys19274Config, `deny-configuration "^security";`, ``, 1)).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse stale: %v", errs)
	}
	staleCfg, err := config.CompileConfig(staleTree)
	if err != nil {
		t.Fatalf("compile stale: %v", err)
	}
	if _, err := s.authorizeRPCConfigRead(staleCfg, "deny-sec", show14707Method("GetSystemInfo"),
		&pb.GetSystemInfoRequest{Type: "rescue-configuration"}); err == nil {
		t.Error("rescue-configuration priced with stale unrestricted cfg was ADMITTED though store restricts class (#19274)")
	}
}

func TestShowTextAndUsersSystemConfigReadGate19274(t *testing.T) {
	s := showSys19274Server(t, showSys19274Config)

	type rpcCall struct {
		label  string
		method string
		req    any
	}
	loginRPC := rpcCall{"ShowText{login}", "ShowText", &pb.ShowTextRequest{Topic: "login"}}
	usersRPC := rpcCall{"GetSystemInfo{users}", "GetSystemInfo", &pb.GetSystemInfoRequest{Type: "users"}}
	rootRPC := rpcCall{"ShowText{root-authentication}", "ShowText", &pb.ShowTextRequest{Topic: "root-authentication"}}
	inetRPC := rpcCall{"ShowText{internet-options}", "ShowText", &pb.ShowTextRequest{Topic: "internet-options"}}

	// Matrix of denied calls.
	for _, tc := range []struct {
		name string
		uid  uint32
		call rpcCall
	}{
		// allow-configuration "^interfaces" excludes all system subtrees.
		{"allow-if denies login", uidAllowIf19274, loginRPC},
		{"allow-if denies users", uidAllowIf19274, usersRPC},
		{"allow-if denies root-authentication", uidAllowIf19274, rootRPC},
		{"allow-if denies internet-options", uidAllowIf19274, inetRPC},
		// Direct subtree denies.
		{"deny-login denies login", uidDenyLogin19274, loginRPC},
		{"deny-login denies users", uidDenyLogin19274, usersRPC},
		{"deny-root denies root-authentication", uidDenyRoot19274, rootRPC},
		{"deny-inet denies internet-options", uidDenyInet19274, inetRPC},
		// Strict descendant denies (#15995 parity).
		{"deny-alice denies login", uidDenyAlice19274, loginRPC},
		{"deny-alice denies users", uidDenyAlice19274, usersRPC},
		{"deny-root-pw denies root-authentication", uidDenyRootPw19274, rootRPC},
		{"deny-inet-leaf denies internet-options", uidDenyInetLeaf19274, inetRPC},
		// Operational command denies (`^show configuration$` and path-scoped).
		{"deny-showcfg denies login", uidDenyShowCfg19274, loginRPC},
		{"deny-showcfg denies users", uidDenyShowCfg19274, usersRPC},
		{"deny-showcfg denies root-authentication", uidDenyShowCfg19274, rootRPC},
		{"deny-showcfg denies internet-options", uidDenyShowCfg19274, inetRPC},
		{"deny-cmd-login denies login", uidDenyCmdLogin19274, loginRPC},
		{"deny-cmd-login denies users", uidDenyCmdLogin19274, usersRPC},
		// Wildcard allow-commands ^show system.* MUST NOT bypass deny ^show configuration$.
		{"allow-sys-deny-cfg denies login", uidAllowSysDenyCfg19274, loginRPC},
		{"allow-sys-deny-cfg denies users", uidAllowSysDenyCfg19274, usersRPC},
		{"allow-sys-deny-cfg denies root-authentication", uidAllowSysDenyCfg19274, rootRPC},
		{"allow-sys-deny-cfg denies internet-options", uidAllowSysDenyCfg19274, inetRPC},
		// Narrow allow-commands excludes other commands.
		{"allow-cmd-users denies login", uidAllowCmdUsers19274, loginRPC},
		{"allow-cmd-login denies users", uidAllowCmdLogin19274, usersRPC},
	} {
		t.Run("denied_"+tc.name, func(t *testing.T) {
			client := dialGRPC19274(t, s, tc.uid)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var err error
			switch r := tc.call.req.(type) {
			case *pb.ShowTextRequest:
				_, err = client.ShowText(ctx, r)
			case *pb.GetSystemInfoRequest:
				_, err = client.GetSystemInfo(ctx, r)
			}
			wantDenied14707(t, tc.name+" ("+tc.call.label+")", err)
		})
	}

	// Matrix of legitimate controls that MUST remain admitted and render content.
	for _, tc := range []struct {
		name     string
		uid      uint32
		call     rpcCall
		wantText string
	}{
		{"deny-sec allows login", uidDenySec19274, loginRPC, "alice"},
		{"deny-sec allows users", uidDenySec19274, usersRPC, "alice"},
		{"deny-sec allows root-authentication", uidDenySec19274, rootRPC, "Root password: configured (encrypted)"},
		{"deny-sec allows internet-options", uidDenySec19274, inetRPC, "no-ipv6-reject-zero-hop-limit: enabled"},
		{"allow-sys allows login", uidAllowSys19274, loginRPC, "alice"},
		{"allow-sys allows users", uidAllowSys19274, usersRPC, "alice"},
		{"allow-sys allows root-authentication", uidAllowSys19274, rootRPC, "root-sentinel@test"},
		{"allow-sys allows internet-options", uidAllowSys19274, inetRPC, "no-ipv6-reject-zero-hop-limit: enabled"},
		{"deny-login allows root-authentication", uidDenyLogin19274, rootRPC, "Root password: configured (encrypted)"},
		{"deny-login allows internet-options", uidDenyLogin19274, inetRPC, "no-ipv6-reject-zero-hop-limit: enabled"},
		{"deny-root allows login", uidDenyRoot19274, loginRPC, "alice"},
		{"deny-root allows users", uidDenyRoot19274, usersRPC, "alice"},
		{"deny-inet allows login", uidDenyInet19274, loginRPC, "alice"},
		{"deny-cmd-login allows internet-options", uidDenyCmdLogin19274, inetRPC, "no-ipv6-reject-zero-hop-limit: enabled"},
		// Pure allow-commands allowlists naming the invoked command must stay admitted!
		{"allow-cmd-users allows users", uidAllowCmdUsers19274, usersRPC, "alice"},
		{"allow-cmd-login allows login", uidAllowCmdLogin19274, loginRPC, "alice"},
		{"allow-cmd-sys allows login", uidAllowCmdSys19274, loginRPC, "alice"},
		{"allow-cmd-sys allows users", uidAllowCmdSys19274, usersRPC, "alice"},
		{"allow-cmd-sys allows root-authentication", uidAllowCmdSys19274, rootRPC, "root-sentinel@test"},
		{"allow-cmd-sys allows internet-options", uidAllowCmdSys19274, inetRPC, "no-ipv6-reject-zero-hop-limit: enabled"},
		{"read-only allows login", authzUIDReadOnly, loginRPC, "alice"},
		{"read-only allows users", authzUIDReadOnly, usersRPC, "alice"},
		{"read-only allows root-authentication", authzUIDReadOnly, rootRPC, "Root password: configured (encrypted)"},
		{"read-only allows internet-options", authzUIDReadOnly, inetRPC, "no-ipv6-reject-zero-hop-limit: enabled"},
		{"super-user allows login", 0, loginRPC, "alice"},
		{"super-user allows users", 0, usersRPC, "alice"},
	} {
		t.Run("allowed_"+tc.name, func(t *testing.T) {
			client := dialGRPC19274(t, s, tc.uid)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var out string
			var err error
			switch r := tc.call.req.(type) {
			case *pb.ShowTextRequest:
				var resp *pb.ShowTextResponse
				resp, err = client.ShowText(ctx, r)
				if resp != nil {
					out = resp.Output
				}
			case *pb.GetSystemInfoRequest:
				var resp *pb.GetSystemInfoResponse
				resp, err = client.GetSystemInfo(ctx, r)
				if resp != nil {
					out = resp.Output
				}
			}
			if err != nil {
				t.Fatalf("%s (%s) refused: %v", tc.name, tc.call.label, err)
			}
			if !strings.Contains(out, tc.wantText) {
				t.Errorf("%s (%s) output missing %q:\n%s", tc.name, tc.call.label, tc.wantText, out)
			}
			if strings.Contains(out, "ROOTHASH19274") || strings.Contains(out, "IKE-PSK-SENTINEL-19274") {
				t.Errorf("%s (%s) leaked secret material:\n%s", tc.name, tc.call.label, out)
			}
		})
	}
}

func TestShowTextAndUsersApplyGroupsDescendantDenied19274(t *testing.T) {
	groupCfg := `
groups {
    G {
        system {
            login {
                user alice { uid 2001; class read-only; }
            }
            root-authentication {
                encrypted-password "$6$GRP19274$ROOTHASH192740000000000000000000000000000000000000000000000000000000000000000000000000";
            }
            internet-options {
                no-ipv6-reject-zero-hop-limit;
            }
        }
    }
}
apply-groups G;
system {
    host-name group-sys-19274;
    login {
        user denyaliceuser { class deny-alice; }
        user denyrootpwuser { class deny-root-pw; }
        user denyinetleafuser { class deny-inet-leaf; }
        user denysecuser { class deny-sec; }
        class deny-alice {
            permissions [ view ];
            deny-configuration "^system login user alice$";
        }
        class deny-root-pw {
            permissions [ view ];
            deny-configuration "^system root-authentication encrypted-password";
        }
        class deny-inet-leaf {
            permissions [ view ];
            deny-configuration "^system internet-options no-ipv6-reject-zero-hop-limit";
        }
        class deny-sec {
            permissions [ view ];
            deny-configuration "^security";
        }
    }
}
`
	s := showSys19274Server(t, groupCfg)

	wantDenied14707(t, "apply-groups ShowText{login} denied user alice",
		s.authorizeRPC(ctxWithPeerUID(uidDenyAlice19274), show14707Method("ShowText"),
			&pb.ShowTextRequest{Topic: "login"}))
	wantDenied14707(t, "apply-groups GetSystemInfo{users} denied user alice",
		s.authorizeRPC(ctxWithPeerUID(uidDenyAlice19274), show14707Method("GetSystemInfo"),
			&pb.GetSystemInfoRequest{Type: "users"}))
	wantDenied14707(t, "apply-groups ShowText{root-authentication} denied encrypted-password",
		s.authorizeRPC(ctxWithPeerUID(uidDenyRootPw19274), show14707Method("ShowText"),
			&pb.ShowTextRequest{Topic: "root-authentication"}))
	wantDenied14707(t, "apply-groups ShowText{internet-options} denied no-ipv6-reject-zero-hop-limit",
		s.authorizeRPC(ctxWithPeerUID(uidDenyInetLeaf19274), show14707Method("ShowText"),
			&pb.ShowTextRequest{Topic: "internet-options"}))

	// Control: non-overlapping deny-sec still sees the apply-groups-expanded entries.
	ctx, err := s.authorizeRPCContext(ctxWithPeerUID(uidDenySec19274), show14707Method("ShowText"),
		&pb.ShowTextRequest{Topic: "login"})
	if err != nil {
		t.Fatalf("deny-sec ShowText{login}: %v", err)
	}
	resp, err := s.ShowText(ctx, &pb.ShowTextRequest{Topic: "login"})
	if err != nil {
		t.Fatalf("ShowText{login} handler: %v", err)
	}
	if !strings.Contains(resp.Output, "alice") {
		t.Errorf("apply-groups expanded login missing alice:\n%s", resp.Output)
	}
}

func TestShowTextAndUsersSnapshotPinningTOCTOU19274(t *testing.T) {
	// Start WITHOUT user alice so deny-alice is admitted at pricing time.
	withoutAlice := strings.Replace(showSys19274Config, "user alice { uid 2001; class read-only; }", "", 1)
	s := showSys19274Server(t, withoutAlice)

	loginCtx, err := s.authorizeRPCContext(ctxWithPeerUID(uidDenyAlice19274), show14707Method("ShowText"),
		&pb.ShowTextRequest{Topic: "login"})
	if err != nil {
		t.Fatalf("authorize ShowText{login} before alice committed: %v", err)
	}
	usersCtx, err := s.authorizeRPCContext(ctxWithPeerUID(uidDenyAlice19274), show14707Method("GetSystemInfo"),
		&pb.GetSystemInfoRequest{Type: "users"})
	if err != nil {
		t.Fatalf("authorize GetSystemInfo{users} before alice committed: %v", err)
	}

	// Commit user alice with a distinct UID AFTER pricing and BEFORE the handlers execute.
	if err := s.store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := s.store.SetFromInput("system login user alice uid 9876"); err != nil {
		t.Fatalf("SetFromInput alice uid: %v", err)
	}
	if err := s.store.SetFromInput("system login user alice class read-only"); err != nil {
		t.Fatalf("SetFromInput alice class: %v", err)
	}
	if _, err := s.store.Commit(); err != nil {
		t.Fatalf("Commit alice: %v", err)
	}
	s.store.ExitConfigure()

	hasUserRow := func(out, user string) bool {
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) > 0 && fields[0] == user {
				return true
			}
		}
		return false
	}

	// Both handlers must render the priced generation (without alice / uid 9876).
	loginResp, err := s.ShowText(loginCtx, &pb.ShowTextRequest{Topic: "login"})
	if err != nil {
		t.Fatalf("ShowText{login} handler: %v", err)
	}
	if hasUserRow(loginResp.Output, "alice") || strings.Contains(loginResp.Output, "9876") {
		t.Errorf("ShowText{login} rendered post-price commit containing denied user alice:\n%s", loginResp.Output)
	}
	usersResp, err := s.GetSystemInfo(usersCtx, &pb.GetSystemInfoRequest{Type: "users"})
	if err != nil {
		t.Fatalf("GetSystemInfo{users} handler: %v", err)
	}
	if hasUserRow(usersResp.Output, "alice") || strings.Contains(usersResp.Output, "9876") {
		t.Errorf("GetSystemInfo{users} rendered post-price commit containing denied user alice:\n%s", usersResp.Output)
	}

	// Control: an unrestricted reader after the commit DOES observe alice (proving commit landed).
	roResp, err := s.ShowText(ctxWithPeerUID(authzUIDReadOnly), &pb.ShowTextRequest{Topic: "login"})
	if err != nil {
		t.Fatalf("control ShowText{login}: %v", err)
	}
	if !hasUserRow(roResp.Output, "alice") || !strings.Contains(roResp.Output, "9876") {
		t.Fatalf("control ShowText{login} missing committed alice/9876:\n%s", roResp.Output)
	}

	// A new call after the commit must be denied.
	wantDenied14707(t, "post-commit ShowText{login} with alice",
		s.authorizeRPC(ctxWithPeerUID(uidDenyAlice19274), show14707Method("ShowText"),
			&pb.ShowTextRequest{Topic: "login"}))
	wantDenied14707(t, "post-commit GetSystemInfo{users} with alice",
		s.authorizeRPC(ctxWithPeerUID(uidDenyAlice19274), show14707Method("GetSystemInfo"),
			&pb.GetSystemInfoRequest{Type: "users"}))
}

func TestSystemConfigReadAbsentActiveAndFailClosed19274(t *testing.T) {
	s := showSys19274Server(t, showSys19274Config)
	cfg := s.store.ActiveConfig()

	// 1. Degraded state: compiled active config exists WITHOUT a matching AST
	// tree (tree == nil && scfg != nil). Config-restricted classes MUST fail
	// closed with #17158 and NEVER render unpriced ActiveConfig (e.g. deny-alice
	// must NOT observe alice through authorizeRPCContext + handler).
	compiledOnlyStore := &configstore.Store{}
	compiledOnlyStore.SetCompiledForTesting(cfg)
	compiledOnlyServer := &Server{store: compiledOnlyStore}

	for _, tc := range []struct {
		name   string
		method string
		req    any
	}{
		{"ShowText{login}", "ShowText", &pb.ShowTextRequest{Topic: "login"}},
		{"ShowText{root-authentication}", "ShowText", &pb.ShowTextRequest{Topic: "root-authentication"}},
		{"ShowText{internet-options}", "ShowText", &pb.ShowTextRequest{Topic: "internet-options"}},
		{"GetSystemInfo{users}", "GetSystemInfo", &pb.GetSystemInfoRequest{Type: "users"}},
	} {
		// Through full authorizeRPCContext for deny-alice: MUST be denied!
		if actx, err := compiledOnlyServer.authorizeRPCContext(ctxWithPeerUID(uidDenyAlice19274), show14707Method(tc.method), tc.req); err == nil {
			t.Errorf("compiled-only store %s ADMITTED deny-alice despite tree==nil && scfg!=nil (ctx=%v)", tc.name, actx != nil)
		} else if !strings.Contains(err.Error(), "#17158") {
			t.Errorf("compiled-only store %s err = %v, want #17158 fail-closed refusal", tc.name, err)
		}
		// Direct gate call for deny-sec (restricted) also fails closed with #17158.
		if _, err := compiledOnlyServer.authorizeRPCConfigRead(cfg, "deny-sec", show14707Method(tc.method), tc.req); err == nil || !strings.Contains(err.Error(), "#17158") {
			t.Errorf("compiled-only store %s deny-sec err = %v, want #17158 fail-closed refusal", tc.name, err)
		}
		// Unrestricted read-only (fast path, no *-configuration regexes) stays admitted.
		if _, err := compiledOnlyServer.authorizeRPCContext(ctxWithPeerUID(authzUIDReadOnly), show14707Method(tc.method), tc.req); err != nil {
			t.Errorf("compiled-only store %s read-only refused: %v", tc.name, err)
		}
		// Genuine absence (empty store: tree == nil && scfg == nil):
		// allowed path admits with ActiveCfg == nil (renders absent), denied path refuses.
		emptyStore := &configstore.Store{}
		emptyServer := &Server{store: emptyStore}
		snaps, err := emptyServer.authorizeRPCConfigRead(cfg, "deny-sec", show14707Method(tc.method), tc.req)
		if err != nil {
			t.Errorf("genuine absent active %s refused for deny-sec: %v", tc.name, err)
		}
		if !snaps.Present || snaps.ActiveCfg != nil {
			t.Errorf("genuine absent active %s snaps = (Present=%v ActiveCfg=%v), want (true, nil)", tc.name, snaps.Present, snaps.ActiveCfg != nil)
		}
		if _, err := emptyServer.authorizeRPCConfigRead(cfg, "allow-if", show14707Method(tc.method), tc.req); err == nil {
			t.Errorf("genuine absent active %s ALLOWED for allow-if", tc.name)
		}
		// #17158 fail-closed: nil store cannot capture tree, so restricted class refuses.
		noStore := &Server{}
		if _, err := noStore.authorizeRPCConfigRead(cfg, "deny-sec", show14707Method(tc.method), tc.req); err == nil || !strings.Contains(err.Error(), "#17158") {
			t.Errorf("nil store %s err = %v, want #17158 fail-closed refusal", tc.name, err)
		}
	}

	// Nil / undecodable requests fail closed for restricted classes.
	for _, method := range []string{"GetSystemInfo", "ShowText"} {
		if _, err := s.authorizeRPCConfigRead(cfg, "deny-sec", show14707Method(method), nil); err == nil {
			t.Errorf("nil request for %s ALLOWED for restricted class", method)
		}
		if _, err := s.authorizeRPCConfigRead(cfg, "read-only", show14707Method(method), nil); err != nil {
			t.Errorf("nil request for %s refused for unrestricted class: %v", method, err)
		}
	}
}

func TestCrossGenerationClassSplitAndStaleCfg19274(t *testing.T) {
	// Store holds generation 2 (showSys19274Config, where opsuser/denyloginuser
	// have their committed classes). Construct generation 1 (staleCfg) where:
	//   - "ephemeral-class" existed in gen 1 with deny-configuration, and was
	//     DELETED in gen 2 (store).
	//   - denyloginuser was in unrestricted "read-only" in gen 1, then moved to
	//     "deny-login" in gen 2 (store).
	s := showSys19274Server(t, showSys19274Config)

	staleText := strings.Replace(showSys19274Config,
		`user denyloginuser { class deny-login; }`,
		`user denyloginuser { class read-only; }`, 1)
	staleText = strings.Replace(staleText,
		`class deny-login {`,
		`class ephemeral-class { permissions [ view ]; deny-configuration "^security"; }
        class deny-login {`, 1)
	staleTree, errs := config.NewParser(staleText).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse stale: %v", errs)
	}
	staleCfg, err := config.CompileConfig(staleTree)
	if err != nil {
		t.Fatalf("compile stale: %v", err)
	}

	// 1. Stale-cfg witness for authorizeSystemConfigPathRead: caller passes
	// stale unrestricted cfg while store has restricted deny-login class.
	staleNoDenyText := strings.Replace(showSys19274Config, `deny-configuration "^system login";`, ``, 1)
	staleNoDenyTree, errs := config.NewParser(staleNoDenyText).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse staleNoDeny: %v", errs)
	}
	staleNoDenyCfg, err := config.CompileConfig(staleNoDenyTree)
	if err != nil {
		t.Fatalf("compile staleNoDeny: %v", err)
	}
	if _, err := s.authorizeRPCConfigRead(staleNoDenyCfg, "deny-login", show14707Method("ShowText"),
		&pb.ShowTextRequest{Topic: "login"}); err == nil {
		t.Error("ShowText{login} priced with stale unrestricted cfg was ADMITTED though store restricts deny-login")
	}
	if _, err := s.authorizeRPCConfigRead(staleNoDenyCfg, "deny-login", show14707Method("GetSystemInfo"),
		&pb.GetSystemInfoRequest{Type: "users"}); err == nil {
		t.Error("GetSystemInfo{users} priced with stale unrestricted cfg was ADMITTED though store restricts deny-login")
	}

	// 2. Deleted/renamed class across generation split: prevClass "ephemeral-class"
	// exists in staleCfg (gen 1) but NOT in store's ActiveConfig (gen 2). Must
	// fail closed rather than treating the missing class as unrestricted!
	for _, tc := range []struct {
		name   string
		method string
		req    any
	}{
		{"rescue-configuration", "GetSystemInfo", &pb.GetSystemInfoRequest{Type: "rescue-configuration"}},
		{"users", "GetSystemInfo", &pb.GetSystemInfoRequest{Type: "users"}},
		{"login", "ShowText", &pb.ShowTextRequest{Topic: "login"}},
		{"root-authentication", "ShowText", &pb.ShowTextRequest{Topic: "root-authentication"}},
		{"internet-options", "ShowText", &pb.ShowTextRequest{Topic: "internet-options"}},
	} {
		if _, err := s.authorizeRPCConfigRead(staleCfg, "ephemeral-class", show14707Method(tc.method), tc.req); err == nil {
			t.Errorf("deleted class ephemeral-class was ADMITTED on %s across generation split", tc.name)
		}
	}

	// 3. User reassigned across generation split: denyloginuser had class
	// "read-only" in gen 1 (staleCfg), but in gen 2 (store) denyloginuser has
	// class "deny-login". Passing ctxWithPeerUID(uidDenyLogin19274) + staleCfg +
	// prevClass "read-only" into authorizeRPCConfigReadWithContext MUST
	// re-resolve denyloginuser to "deny-login" in gen 2 and DENY!
	peerCtx := ctxWithPeerUID(uidDenyLogin19274)
	for _, tc := range []struct {
		name   string
		method string
		req    any
	}{
		{"rescue-configuration", "GetSystemInfo", &pb.GetSystemInfoRequest{Type: "rescue-configuration"}},
		{"users", "GetSystemInfo", &pb.GetSystemInfoRequest{Type: "users"}},
		{"login", "ShowText", &pb.ShowTextRequest{Topic: "login"}},
	} {
		if _, err := s.authorizeRPCConfigReadWithContext(peerCtx, staleCfg, "read-only", config.PermView,
			show14707Method(tc.method), tc.req); err == nil {
			t.Errorf("re-classed denyloginuser (read-only->deny-login) was ADMITTED on %s across generation split", tc.name)
		}
	}
}
