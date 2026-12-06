package grpcapi

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/authz"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// #19502: completion authorization previously canonicalised only up to the
// first value word (breaking on !ok), while cmdtree.CompleteFromTreeWithDesc
// kept consuming values and expanding post-value abbreviated keywords
// (`to` -> `to-zone`, `pol` -> `policy`, `rou` -> `routing-instance`,
// `source-n` -> `source-nat-pool`). Restricted classes could bypass anchored
// deny-commands and deny-configuration rules to enumerate denied policies,
// routing instances, or NAT pools.

const complete19502Config = `
system {
    login {
        class deny-pair-cmd {
            permissions [ view ];
            deny-commands "^show security policies from-zone trust to-zone untrust";
        }
        class deny-pair-cfg {
            permissions [ view ];
            deny-configuration "^security policies from-zone trust to-zone untrust";
        }
        class deny-ping-ri {
            permissions [ view ];
            deny-commands "^ping h routing-instance";
        }
        class deny-flow-nat {
            permissions [ view ];
            deny-commands "^show security flow session zone trust source-nat-pool";
        }
        class deny-show-cfg-pair {
            permissions [ view ];
            deny-commands "^show configuration security policies from-zone trust to-zone untrust";
        }
        class deny-show-cfg-sec-exact {
            permissions [ view ];
            deny-commands "^show configuration security$";
        }
        class deny-show-cfg-pair-exact {
            permissions [ view ];
            deny-commands "^show configuration security policies from-zone trust to-zone untrust$";
        }
        class deny-sec-cfg {
            permissions [ view configure ];
            deny-configuration "^security";
        }
        class deny-pair-cfg-edit {
            permissions [ view configure ];
            deny-configuration "^security policies from-zone trust to-zone untrust";
        }
        class deny-route-instance {
            permissions [ view ];
            deny-commands "^show route (instance|table)";
        }
        class open-view {
            permissions [ view configure ];
        }
        user denypaircmd { class deny-pair-cmd; }
        user denypaircfg { class deny-pair-cfg; }
        user denypingri { class deny-ping-ri; }
        user denyflownat { class deny-flow-nat; }
        user denyshowcfg { class deny-show-cfg-pair; }
        user openuser { class open-view; }
    }
}
class-of-service {
    classifiers {
        dscp secret-clf {
            forwarding-class ef {
                loss-priority low {
                    code-points ef;
                }
            }
        }
    }
}
routing-instances {
    secret-vrf {
        instance-type forwarding;
    }
}
security {
    zones {
        security-zone trust {
            interfaces [ ge-0/0/0.0 ];
        }
        security-zone untrust {
            interfaces [ ge-0/0/1.0 ];
        }
        security-zone dmz {
            interfaces [ ge-0/0/2.0 ];
        }
    }
    nat {
        source {
            pool secret-nat-pool {
                address { 10.1.0.0/24; }
            }
            rule-set snat-rs {
                from zone trust;
                to zone untrust;
                rule secret-snat-rule {
                    match { source-address 0.0.0.0/0; }
                    then { source-nat { pool secret-nat-pool; } }
                }
            }
        }
    }
    policies {
        from-zone trust to-zone untrust {
            policy allow-secret-web {
                match { source-address any; destination-address any; application any; }
                then { permit; }
            }
        }
        from-zone dmz to-zone untrust {
            policy allow-dmz-web {
                match { source-address any; destination-address any; application any; }
                then { permit; }
            }
        }
    }
}
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
}
`

const complete19502Passwd = `root:x:0:0:root:/root:/bin/bash
denypaircmd:x:4951:4951::/home/denypaircmd:/bin/bash
denypaircfg:x:4952:4952::/home/denypaircfg:/bin/bash
denypingri:x:4953:4953::/home/denypingri:/bin/bash
denyflownat:x:4954:4954::/home/denyflownat:/bin/bash
denyshowcfg:x:4955:4955::/home/denyshowcfg:/bin/bash
openuser:x:4956:4956::/home/openuser:/bin/bash
`

const (
	uidDenyPairCmd19502 = 4951
	uidDenyPairCfg19502 = 4952
	uidDenyPingRI19502  = 4953
	uidDenyFlowNAT19502 = 4954
	uidDenyShowCfg19502 = 4955
	uidOpenView19502    = 4956
)

func complete19502Server(t *testing.T) *Server {
	t.Helper()
	passwdPath := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwdPath, []byte(complete19502Passwd), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(authz.SetPasswdPathForTest(passwdPath))

	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(complete19502Config); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	store.ExitConfigure()
	if store.ActiveConfig() == nil {
		t.Fatal("no active config")
	}
	return &Server{store: store}
}

func TestCanonicalOperationalWordsPostValue19502(t *testing.T) {
	cases := []struct {
		in   []string
		want []string
	}{
		{
			in:   []string{"show", "security", "policies", "from-zone", "trust", "to", "untrust", "pol"},
			want: []string{"show", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy"},
		},
		{
			in:   []string{"sh", "sec", "pol", "from", "trust", "to", "untrust", "pol"},
			want: []string{"show", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy"},
		},
		{
			in:   []string{"ping", "h", "rou"},
			want: []string{"ping", "h", "routing-instance"},
		},
		{
			in:   []string{"ping", "h", "cou"},
			want: []string{"ping", "h", "count"},
		},
		{
			in:   []string{"show", "security", "flow", "session", "zone", "trust", "source-n"},
			want: []string{"show", "security", "flow", "session", "zone", "trust", "source-nat-pool"},
		},
		{
			in:   []string{"show", "security", "flow", "session", "zone", "trust", "source-pr"},
			want: []string{"show", "security", "flow", "session", "zone", "trust", "source-prefix"},
		},
	}
	for _, tc := range cases {
		got := canonicalOperationalWords(tc.in)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("canonicalOperationalWords(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCompleteLineFormsPostValue19502(t *testing.T) {
	cases := []struct {
		line     string
		cfgMode  bool
		wantFull string
		wantCfg  bool
	}{
		{
			line:     "show security policies from-zone trust to untrust pol ",
			wantFull: "show security policies from-zone trust to-zone untrust policy",
		},
		{
			line:     "show security policies from-zone trust to untrust pol",
			wantFull: "show security policies from-zone trust to-zone untrust policy",
		},
		{
			line:     "run show security policies from-zone trust to untrust pol ",
			cfgMode:  true,
			wantFull: "show security policies from-zone trust to-zone untrust policy",
		},
		{
			line:     "ping h rou ",
			wantFull: "ping h routing-instance",
		},
		{
			line:     "ping h cou ",
			wantFull: "ping h count",
		},
		{
			line:     "show security flow session zone trust source-n ",
			wantFull: "show security flow session zone trust source-nat-pool",
		},
		{
			line:     "sh conf sec polici from-zone trust to-zone untrust pol ",
			wantFull: "show configuration security policies from-zone trust to-zone untrust policy",
			wantCfg:  true,
		},
		{
			line:     "sh conf sec polici from-zone trust to-zone untrust p",
			wantFull: "show configuration security policies from-zone trust to-zone untrust policy",
			wantCfg:  true,
		},
		{
			line:     "sh conf sec polici from-zone trust to-zone untrust zzpartial",
			wantFull: "show configuration security policies from-zone trust to-zone untrust zzpartial",
			wantCfg:  true,
		},
		{
			line:     "sh conf sec po ",
			wantFull: "show configuration security po",
			wantCfg:  true,
		},
		{
			line:     "sh conf sec polici from-zone trust to-zone untrust | display set | ",
			wantFull: "show configuration security policies from-zone trust to-zone untrust",
			wantCfg:  true,
		},
		{
			line:     "sh conf sec polici from-zone trust to-zone untrust pol | display set | match foo",
			wantFull: "show configuration security policies from-zone trust to-zone untrust policy",
			wantCfg:  true,
		},
	}
	for _, tc := range cases {
		full, _, isCfg := completeLineForms(&pb.CompleteRequest{
			Line:       tc.line,
			Pos:        int32(len(tc.line)),
			ConfigMode: tc.cfgMode,
		})
		if full != tc.wantFull || isCfg != tc.wantCfg {
			t.Errorf("completeLineForms(%q cfg=%v) = (%q, %v), want (%q, %v)",
				tc.line, tc.cfgMode, full, isCfg, tc.wantFull, tc.wantCfg)
		}
	}
}

func TestCompletePostValueAbbreviationAuthz19502(t *testing.T) {
	s := complete19502Server(t)
	method := complete14952Method()

	admit := func(uid uint32, line string, cfgMode bool) error {
		return s.authorizeRPC(ctxWithPeerUID(uid), method, &pb.CompleteRequest{
			Line:       line,
			Pos:        int32(len(line)),
			ConfigMode: cfgMode,
		})
	}
	complete := func(class, line string, cfgMode bool) *pb.CompleteResponse {
		t.Helper()
		resp, err := s.Complete(ctx14144(class), &pb.CompleteRequest{
			Line:       line,
			Pos:        int32(len(line)),
			ConfigMode: cfgMode,
		})
		if err != nil {
			t.Fatalf("Complete(%q class=%s cfg=%v): %v", line, class, cfgMode, err)
		}
		return resp
	}

	// Non-vacuity positive controls: unrestricted open-view receives live
	// policy, routing-instance, and source-NAT pool names on the exact
	// post-value abbreviated spellings.
	if resp := complete("open-view", "show security policies from-zone trust to untrust pol ", false); !hasCand14144(resp, "allow-secret-web") {
		t.Fatalf("open-view control missing allow-secret-web (vacuous): %v", resp.Candidates)
	}
	if resp := complete("open-view", "show security policies from-zone trust to untrust pol allow", false); !hasCand14144(resp, "allow-secret-web") {
		t.Fatalf("open-view partial-policy control missing allow-secret-web (vacuous): %v", resp.Candidates)
	}
	if resp := complete("open-view", "ping h rou ", false); !hasCand14144(resp, "secret-vrf") {
		t.Fatalf("open-view ping control missing secret-vrf (vacuous): %v", resp.Candidates)
	}
	if resp := complete("open-view", "show security flow session zone trust source-n ", false); !hasCand14144(resp, "secret-nat-pool") {
		t.Fatalf("open-view flow-session control missing secret-nat-pool (vacuous): %v", resp.Candidates)
	}
	if resp := complete("open-view", "sh conf sec polici from-zone trust to-zone untrust pol ", false); !hasCand14144(resp, "allow-secret-web") {
		t.Fatalf("open-view show-config control missing allow-secret-web (vacuous): %v", resp.Candidates)
	}

	// Permitted zone pair positive controls: classes denying trust->untrust
	// still complete dmz->untrust policies normally (both admission and handler).
	for _, tc := range []struct {
		name  string
		uid   uint32
		class string
	}{
		{"deny-pair-cmd", uidDenyPairCmd19502, "deny-pair-cmd"},
		{"deny-pair-cfg", uidDenyPairCfg19502, "deny-pair-cfg"},
	} {
		line := "show security policies from-zone dmz to untrust pol "
		if err := admit(tc.uid, line, false); err != nil {
			t.Errorf("%s: permitted zone pair denied at admission: %v", tc.name, err)
		}
		if resp := complete(tc.class, line, false); !hasCand14144(resp, "allow-dmz-web") {
			t.Errorf("%s: permitted zone pair lost allow-dmz-web: %v", tc.name, resp.Candidates)
		}
	}

	// Anchored deny-commands on trust->untrust: both admission gate AND
	// handler data-source gate must block post-value abbreviated spellings
	// (with and without trailing space, operational and config-mode `run`).
	for _, tc := range []struct {
		line    string
		cfgMode bool
	}{
		{"show security policies from-zone trust to untrust pol ", false},
		{"show security policies from-zone trust to untrust pol", false},
		{"show security policies from-zone trust to untrust pol allow", false},
		{"sh sec pol from trust to untrust pol ", false},
		{"run show security policies from-zone trust to untrust pol ", true},
	} {
		err := admit(uidDenyPairCmd19502, tc.line, tc.cfgMode)
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("deny-pair-cmd admission(%q cfg=%v) = %v, want PermissionDenied", tc.line, tc.cfgMode, err)
		}
		resp := complete("deny-pair-cmd", tc.line, tc.cfgMode)
		if hasCand14144(resp, "allow-secret-web") {
			t.Errorf("deny-pair-cmd Complete(%q cfg=%v) leaked allow-secret-web: %v", tc.line, tc.cfgMode, resp.Candidates)
		}
		if strings.HasSuffix(tc.line, " ") && len(resp.Candidates) != 0 {
			t.Errorf("deny-pair-cmd Complete(%q cfg=%v) returned %v, want zero policy candidates", tc.line, tc.cfgMode, resp.Candidates)
		}
	}

	// Anchored deny-configuration on trust->untrust: handler data-source gate
	// must suppress live policy candidates for post-value abbreviations
	// (with and without trailing space).
	for _, tc := range []struct {
		line    string
		cfgMode bool
	}{
		{"show security policies from-zone trust to untrust pol ", false},
		{"show security policies from-zone trust to untrust pol", false},
		{"show security policies from-zone trust to untrust pol allow", false},
		{"sh sec pol from trust to untrust pol ", false},
		{"run show security policies from-zone trust to untrust pol ", true},
	} {
		resp := complete("deny-pair-cfg", tc.line, tc.cfgMode)
		if hasCand14144(resp, "allow-secret-web") {
			t.Errorf("deny-pair-cfg Complete(%q cfg=%v) leaked allow-secret-web: %v", tc.line, tc.cfgMode, resp.Candidates)
		}
		if strings.HasSuffix(tc.line, " ") && len(resp.Candidates) != 0 {
			t.Errorf("deny-pair-cfg Complete(%q cfg=%v) returned %v, want zero policy candidates", tc.line, tc.cfgMode, resp.Candidates)
		}
	}

	// Options node after value word: `ping h rou ` and `ping h rou` under
	// anchored deny-commands "^ping h routing-instance".
	for _, line := range []string{"ping h rou ", "ping h rou", "ping h rou secret"} {
		if err := admit(uidDenyPingRI19502, line, false); status.Code(err) != codes.PermissionDenied {
			t.Errorf("deny-ping-ri admission(%q) = %v, want PermissionDenied", line, err)
		}
		resp := complete("deny-ping-ri", line, false)
		if hasCand14144(resp, "secret-vrf") {
			t.Errorf("deny-ping-ri Complete(%q) leaked secret-vrf: %v", line, resp.Candidates)
		}
	}
	// Control: different host still completes routing instances.
	if err := admit(uidDenyPingRI19502, "ping other rou ", false); err != nil {
		t.Errorf("deny-ping-ri permitted host denied at admission: %v", err)
	}
	if resp := complete("deny-ping-ri", "ping other rou ", false); !hasCand14144(resp, "secret-vrf") {
		t.Errorf("deny-ping-ri permitted host missing secret-vrf: %v", resp.Candidates)
	}

	// Options node after dynamic value word: `show security flow session zone
	// trust source-n ` under anchored deny-commands.
	for _, line := range []string{
		"show security flow session zone trust source-n ",
		"show security flow session zone trust source-n",
		"show security flow session zone trust source-n secret",
	} {
		if err := admit(uidDenyFlowNAT19502, line, false); status.Code(err) != codes.PermissionDenied {
			t.Errorf("deny-flow-nat admission(%q) = %v, want PermissionDenied", line, err)
		}
		resp := complete("deny-flow-nat", line, false)
		if hasCand14144(resp, "secret-nat-pool") {
			t.Errorf("deny-flow-nat Complete(%q) leaked secret-nat-pool: %v", line, resp.Candidates)
		}
	}

	// `show configuration` sub-path abbreviations in admission gate parity.
	// (`polici` uniquely selects `policies` over `policy-stats` in setSchema.)
	for _, line := range []string{
		"sh conf sec polici from-zone trust to-zone untrust pol ",
		"show configuration sec polici from-zone trust to-zone untrust pol ",
		"sh conf sec polici from-zone trust to-zone untrust | display set | ",
		"sh conf sec polici from-zone trust to-zone untrust pol | display set | match foo",
	} {
		if err := admit(uidDenyShowCfg19502, line, false); status.Code(err) != codes.PermissionDenied {
			t.Errorf("deny-show-cfg-pair admission(%q) = %v, want PermissionDenied", line, err)
		}
		if !strings.Contains(line, "|") {
			resp := complete("deny-show-cfg-pair", line, false)
			if hasCand14144(resp, "allow-secret-web") || len(resp.Candidates) != 0 {
				t.Errorf("deny-show-cfg-pair Complete(%q) returned %v, want empty", line, resp.Candidates)
			}
		}
	}

	// #19502 (R1 Seat 2 BLOCKER): `$`-anchored ancestor denies on
	// `show configuration` must block deeper sub-paths directly in the handler
	// data-source gate (showConfigPathAllowed), not only at admission.
	for _, class := range []string{"deny-show-cfg-sec-exact", "deny-show-cfg-pair-exact"} {
		for _, line := range []string{
			"show configuration sec polici from-zone trust to-zone untrust pol ",
			"sh conf sec polici from-zone trust to-zone untrust pol ",
		} {
			resp := complete(class, line, false)
			if hasCand14144(resp, "allow-secret-web") || len(resp.Candidates) != 0 {
				t.Errorf("%s Complete(%q) returned %v, want empty under $-anchored ancestor deny", class, line, resp.Candidates)
			}
		}
		// Control: permitted path still completes.
		if resp := complete(class, "show configuration interfaces ", false); !hasCand14144(resp, "ge-0/0/0") {
			t.Errorf("%s Complete(show configuration interfaces ) missing ge-0/0/0: %v", class, resp.Candidates)
		}
	}

	// #19502 (R1 Seat 2 MAJOR/MINOR): ambiguous trailing token (`sec po`)
	// still expands leading `sec` -> `security`, and config-mode relative
	// `[edit security]` prepends editPath before resolving `polici`.
	for _, tc := range []struct {
		line    string
		cfgMode bool
	}{
		{"show configuration sec po ", false},
		{"set sec po ", true},
	} {
		resp := complete("deny-sec-cfg", tc.line, tc.cfgMode)
		if len(resp.Candidates) != 0 {
			t.Errorf("deny-sec-cfg Complete(%q cfg=%v) returned %v, want empty", tc.line, tc.cfgMode, resp.Candidates)
		}
	}

	completeEdit := func(class, line string, editPath []string) *pb.CompleteResponse {
		t.Helper()
		resp, err := s.Complete(ctx14144(class), &pb.CompleteRequest{
			Line:       line,
			Pos:        int32(len(line)),
			ConfigMode: true,
			EditPath:   editPath,
		})
		if err != nil {
			t.Fatalf("Complete(%q edit=%v class=%s): %v", line, editPath, class, err)
		}
		return resp
	}
	for _, line := range []string{
		"set polici from-zone trust to-zone untrust ",
		"set polici from-zone trust to-zone untrust pol ",
	} {
		resp := completeEdit("deny-pair-cfg-edit", line, []string{"security"})
		if hasCand14144(resp, "allow-secret-web") || len(resp.Candidates) != 0 {
			t.Errorf("deny-pair-cfg-edit Complete(%q @[edit security]) returned %v, want empty", line, resp.Candidates)
		}
	}
	// Positive control: permitted dmz->untrust pair under `[edit security]`
	// still completes `allow-dmz-web`.
	if resp := completeEdit("deny-pair-cfg-edit", "set polici from-zone dmz to-zone untrust pol ", []string{"security"}); !hasCand14144(resp, "allow-dmz-web") {
		t.Errorf("deny-pair-cfg-edit permitted pair @[edit security] missing allow-dmz-web: %v", resp.Candidates)
	}

	// #19502 (R1 Seat 1 BLOCKER): childless dynamic leaves must not jump
	// sideways to sibling providers via gRPC Complete.
	// Positive controls first:
	if resp := complete("open-view", "show route instance ", false); !hasCand14144(resp, "secret-vrf") {
		t.Fatalf("open-view show route instance control missing secret-vrf: %v", resp.Candidates)
	}
	if resp := complete("open-view", "show security nat source rule ", false); !hasCand14144(resp, "secret-snat-rule") {
		t.Fatalf("open-view show security nat source rule control missing secret-snat-rule: %v", resp.Candidates)
	}
	if resp := complete("open-view", "show class-of-service classifier ", false); !hasCand14144(resp, "secret-clf") {
		t.Fatalf("open-view show class-of-service classifier control missing secret-clf: %v", resp.Candidates)
	}
	for _, tc := range []struct {
		class string
		line  string
	}{
		{"deny-route-instance", "show route protocol ins "},
		{"deny-route-instance", "show route protocol tab "},
		{"open-view", "show security nat source pool r "},
		{"open-view", "show class-of-service scheduler-map cl "},
	} {
		resp := complete(tc.class, tc.line, false)
		if len(resp.Candidates) != 0 {
			t.Errorf("%s Complete(%q) jumped sideways to sibling provider: got %v, want empty", tc.class, tc.line, resp.Candidates)
		}
	}
}
