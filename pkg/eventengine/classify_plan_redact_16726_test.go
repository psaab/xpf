package eventengine

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/psaab/xpf/internal/testlog"
	"github.com/psaab/xpf/pkg/config"
)

// #16726 (R3-A20-02): classifyPlan logged the raw embedded command into the
// xpfd journal (`show log` serves it at PermView). Every warning that carries
// a command must carry RedactEmbeddedChangeConfigCommand's output instead.

func capturedCmds16726(rec *testlog.Recorder) []string {
	var cmds []string
	for _, r := range rec.Records() {
		if cmd, ok := r.Attrs["cmd"]; ok {
			cmds = append(cmds, cmd)
		}
	}
	return cmds
}

func TestClassifyPlanLogsRedactedCmd16726(t *testing.T) {
	const secret = "LOGSECRET-16726"
	cases := []struct {
		name string
		cmd  string
	}{
		// ParseSetCommand rejects a path containing a structural token? Use
		// an unbalanced quote: TrimSpace keeps it, HasPrefix "set " holds,
		// and ParseSetCommand fails on the unterminated string.
		{"set parse failure", `set security ike policy p1 pre-shared-key ascii-text "` + secret},
		{"delete parse failure", `delete security ike policy p1 pre-shared-key ascii-text "` + secret},
		{"unsupported verb", "frobnicate security ike policy p1 pre-shared-key ascii-text " + secret},
		{"mis-cased Set", "Set security ike policy p1 pre-shared-key ascii-text " + secret},
		{"delete-shaped secret via unsupported case", "DELETE security ike policy p1 pre-shared-key ascii-text " + secret},
		{"comment-only command", "# set security ike policy p1 pre-shared-key ascii-text " + secret},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := testlog.Capture(t, slog.LevelWarn)

			e := &Engine{}
			ops, ok := e.classifyPlan(&config.EventPolicy{Name: "p1", ThenCommands: []string{tc.cmd}})
			if ok || len(ops) != 0 {
				t.Fatalf("classifyPlan(%q) = (%d ops, ok=%v), want batch rejected", tc.cmd, len(ops), ok)
			}
			cmds := capturedCmds16726(rec)
			if len(cmds) != 1 {
				t.Fatalf("captured %d cmd log fields, want 1: %v", len(cmds), cmds)
			}
			if strings.Contains(cmds[0], secret) {
				t.Errorf("classifyPlan logged raw secret: cmd=%q", cmds[0])
			}
			if !strings.Contains(cmds[0], config.SecretDataPlaceholder) {
				t.Errorf("classifyPlan logged cmd=%q, want redacted placeholder", cmds[0])
			}
		})
	}
}
