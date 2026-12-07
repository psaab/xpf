package eventengine

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/psaab/xpf/internal/testlog"
	"github.com/psaab/xpf/pkg/config"
)

// TestMaxThenCommandsMatchesConfigSSOT19459 pins that eventengine's
// maxThenCommands aliases pkg/config.MaxEventThenCommands so the limit cannot
// drift between commit-time validation and runtime planning.
func TestMaxThenCommandsMatchesConfigSSOT19459(t *testing.T) {
	if maxThenCommands != config.MaxEventThenCommands {
		t.Fatalf("maxThenCommands = %d, want config.MaxEventThenCommands = %d",
			maxThenCommands, config.MaxEventThenCommands)
	}
	if config.MaxEventThenCommands != 8 {
		t.Fatalf("config.MaxEventThenCommands = %d, want 8", config.MaxEventThenCommands)
	}
}

// TestEventChangeConfigDriftGuard19459 enforces full bidirectional parity
// between strict commit-time validation (config.CompileConfig) and runtime
// planning (Engine.classifyPlan):
//   - Every payload accepted by strict commit passes classifyPlan.
//   - Every payload rejected by classifyPlan is rejected by strict commit.
//   - Every rejected payload still compiles cleanly on tolerant load
//     (config.CompileConfigLenient) with a warning (#1960 no-brick).
func TestEventChangeConfigDriftGuard19459(t *testing.T) {
	eightValid := []string{
		"set system host-name h1",
		"set system host-name h2",
		"set system host-name h3",
		"set system host-name h4",
		"set system host-name h5",
		"set system host-name h6",
		"set system host-name h7",
		"delete system domain-name",
	}
	nineValid := append(append([]string(nil), eightValid...), "set system host-name h9")
	eightPlusEmpty := append(append([]string(nil), eightValid...), "")
	sevenPlusEmpty := append(append([]string(nil), eightValid[:7]...), "   ")

	corpus := []struct {
		name     string
		cmds     []string
		wantPass bool
	}{
		{"single set", []string{"set system host-name ok"}, true},
		{"single delete", []string{"delete system domain-name"}, true},
		{"mixed set and delete", []string{"set system host-name ok", "delete system domain-name"}, true},
		{"bracketed delete", []string{"delete security zones security-zone trust interfaces [ ge-0/0/0 ge-0/0/1 ]"}, true},
		{"set with quoted arg", []string{`set system login user ops full-name "Ops Team"`}, true},
		{"leading and trailing whitespace", []string{"  set system host-name ok  "}, true},
		{"trailing semicolon", []string{"set system host-name ok;"}, true},
		{"empty command skipped", []string{"", "set system host-name ok"}, true},
		{"whitespace-only entry only", []string{"   "}, true},
		{"boundary 8 commands", eightValid, true},
		{"boundary 7 valid + 1 empty (8 raw)", sevenPlusEmpty, true},

		{"boundary 9 commands", nineValid, false},
		{"boundary 8 valid + 1 empty (9 raw)", eightPlusEmpty, false},
		{"deactivate verb", []string{"deactivate interfaces ge-0/0/0"}, false},
		{"activate verb", []string{"activate interfaces ge-0/0/0"}, false},
		{"rename verb", []string{"rename interfaces ge-0/0/0 to ge-0/0/1"}, false},
		{"insert verb", []string{"insert security policies from-zone trust to-zone untrust policy p2 before policy p1"}, false},
		{"copy verb", []string{"copy system host-name to system domain-name"}, false},
		{"annotate verb", []string{`annotate system host-name "note"`}, false},
		{"unknown verb", []string{"reboot now"}, false},
		{"mis-cased Set", []string{"Set system host-name bad"}, false},
		{"mis-cased DELETE", []string{"DELETE system domain-name"}, false},
		{"escaped backslash-t after set", []string{"set\tsystem host-name bad"}, false},
		{"escaped backslash-t after delete", []string{"delete\tsystem domain-name"}, false},
		{"bare set", []string{"set"}, false},
		{"bare delete", []string{"delete"}, false},
		{"bare set with trailing space", []string{"set   "}, false},
		{"comment-only command", []string{"# set system host-name bad"}, false},
		{"set empty path semicolon", []string{"set ;"}, false},
		{"delete empty path semicolon", []string{"delete ;"}, false},
		{"set comment-only body", []string{"set /* nothing */"}, false},
		{"set unterminated string", []string{`set system host-name "unterminated`}, false},
		{"delete unterminated string", []string{`delete system host-name "unterminated`}, false},
		{"set unexpected brace", []string{"set system { host-name bad; }"}, false},
		{"delete unexpected brace", []string{"delete system { host-name bad; }"}, false},
		{"set two statements", []string{"set system host-name a; set system domain-name b"}, false},
		{"delete two statements", []string{"delete system host-name; delete system domain-name"}, false},
		{"set pipe token", []string{"set system host-name a | display set"}, false},
		{"set unterminated block comment", []string{"set system host-name a /* oops"}, false},
		{"mixed valid plus invalid", []string{"set system host-name ok", "deactivate interfaces ge-0/0/0"}, false},
	}

	e := &Engine{}
	for _, tc := range corpus {
		t.Run(tc.name, func(t *testing.T) {
			var b strings.Builder
			b.WriteString("event-options {\n    policy p1 {\n        events ping_test_failed;\n        then {\n            change-configuration {\n                commands {\n")
			for _, cmd := range tc.cmds {
				fmt.Fprintf(&b, "                    %q;\n", cmd)
			}
			b.WriteString("                }\n            }\n        }\n    }\n}\n")

			tree, perrs := config.NewParser(b.String()).Parse()
			if len(perrs) != 0 {
				t.Fatalf("parse failed: %v", perrs)
			}

			strictCfg, strictErr := config.CompileConfig(tree)
			strictOK := strictErr == nil

			lenientCfg, lenientErr := config.CompileConfigLenient(tree)
			if lenientErr != nil {
				t.Fatalf("CompileConfigLenient failed (#1960 no-brick): %v", lenientErr)
			}
			if len(lenientCfg.EventOptions) != 1 {
				t.Fatalf("lenient compiled %d policies, want 1", len(lenientCfg.EventOptions))
			}

			_, classifyOK := e.classifyPlan(lenientCfg.EventOptions[0])

			if strictOK != classifyOK {
				t.Fatalf("DRIFT between strict commit (ok=%v, err=%v) and classifyPlan (ok=%v) for %q",
					strictOK, strictErr, classifyOK, tc.cmds)
			}
			if strictOK != tc.wantPass {
				t.Fatalf("verdict = %v (strictErr=%v), want %v for %q",
					strictOK, strictErr, tc.wantPass, tc.cmds)
			}
			if tc.wantPass {
				if len(strictCfg.Warnings) != 0 {
					t.Errorf("unexpected strict warnings: %v", strictCfg.Warnings)
				}
			} else {
				if len(lenientCfg.Warnings) == 0 {
					t.Errorf("CompileConfigLenient produced 0 warnings for rejected payload %q", tc.cmds)
				}
			}
		})
	}
}

func TestClassifyPlanDirectRawWhitespaceAndParity19459(t *testing.T) {
	cases := []struct {
		name     string
		cmd      string
		wantPass bool
		wantOps  int
	}{
		{"raw tab after set", "set\tsystem host-name bad", false, 0},
		{"raw tab after delete", "delete\tsystem domain-name", false, 0},
		{"raw CR after set", "set\rsystem host-name bad", false, 0},
		{"raw LF after set", "set\nsystem host-name bad", false, 0},
		{"NBSP after set", "set\u00a0system host-name bad", false, 0},
		{"leading and trailing raw tabs around valid set", "\tset system host-name ok\t", true, 1},
		{"raw tab-only entry skipped", "\t\t", true, 0},
		{"raw tab inside valid set path", "set system\thost-name ok", true, 1},
	}
	e := &Engine{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsedOps, parseErr := config.ParseEventChangeConfigCommands("p1", []string{tc.cmd})
			ops, ok := e.classifyPlan(&config.EventPolicy{Name: "p1", ThenCommands: []string{tc.cmd}})
			if ok != (parseErr == nil) {
				t.Fatalf("parity drift for %q: classifyPlan ok=%v, ParseEventChangeConfigCommands err=%v",
					tc.cmd, ok, parseErr)
			}
			if ok != tc.wantPass || len(ops) != tc.wantOps || len(parsedOps) != tc.wantOps {
				t.Fatalf("raw whitespace %q: classifyPlan=(%d ops, ok=%v), parse=(%d ops, err=%v), want (%d ops, %v)",
					tc.cmd, len(ops), ok, len(parsedOps), parseErr, tc.wantOps, tc.wantPass)
			}
		})
	}
}

func TestClassifyPlanRedactsVerbOmittedContextGatedSecrets19459(t *testing.T) {
	const secret = "LOGSECRET-19459-OMITTED"
	cases := []struct {
		name            string
		cmd             string
		wantPlaceholder string
	}{
		{"verb-omitted snmp community", "snmp community " + secret + " authorization read-only", config.SecretDataPlaceholder},
		{"verb-omitted snmp trap-group", "snmp trap-group " + secret + " targets 192.0.2.1", config.SecretDataPlaceholder},
		{"verb-omitted groups snmp trap-group", "groups g1 snmp trap-group " + secret, config.SecretDataPlaceholder},
		{"verb-omitted AD user-password", "services user-identification active-directory-access domain d1 user-password " + secret, config.SecretDataPlaceholder},
		{"verb-omitted rpm target URL", "rpm probe p1 test t1 target https://user:" + secret + "@probe.example/list", config.SecretDataPlaceholder},
		{"verb-omitted dynamic-dns update-server URL", "dynamic-dns provider cf update-server https://user:" + secret + "@ddns.example/update", config.SecretDataPlaceholder},
		{"verb-omitted feed-server path URL", "feed-server fs1 feed-name f1 path /list?token=" + secret, config.SecretDataPlaceholder},
		{"verb-omitted wireguard endpoint URL", "wireguard peer p1 endpoint https://user:" + secret + "@wg.example:51820", config.SecretDataPlaceholder},
		{"verb-omitted quoted rpm target URL", `rpm probe p1 test t1 target "https://user:` + secret + `@probe.example/list"`, config.SecretDataPlaceholder},
		{"split bare URL before @", "set security dynamic-address feed-server fs1 url https://user:HEAD " + secret + "@feeds.example/list", config.SecretDataPlaceholder},
		{"quoted control-char keyword", "deactivate security ike policy p1 \"pre-shared-key\n\" ascii-text " + secret, config.SecretDataPlaceholder},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := testlog.Capture(t, slog.LevelWarn)
			e := &Engine{}
			ops, ok := e.classifyPlan(&config.EventPolicy{Name: "p1", ThenCommands: []string{tc.cmd}})
			if ok || len(ops) != 0 {
				t.Fatalf("classifyPlan(%q) = (%d ops, ok=%v), want rejected", tc.cmd, len(ops), ok)
			}
			cmds := capturedCmds16726(rec)
			if len(cmds) != 1 {
				t.Fatalf("captured %d cmd log fields, want 1: %v", len(cmds), cmds)
			}
			if strings.Contains(cmds[0], secret) {
				t.Errorf("classifyPlan journal leaked raw secret: cmd=%q", cmds[0])
			}
			if !strings.Contains(cmds[0], tc.wantPlaceholder) {
				t.Errorf("classifyPlan journal cmd=%q, want %q", cmds[0], tc.wantPlaceholder)
			}
		})
	}
}
