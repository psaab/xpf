package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestShowPolicyOptionsDisplaysStatementLevelDefaultThen19331(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	src := `policy-options {
    community C-DEL members 65001:1;
    community C-SET members 65001:2;
    community C-ADD members 65001:3;
    policy-statement P-MODS {
        then {
            next-hop self;
            load-balance per-packet;
            local-preference 200;
            metric 50;
            metric-type 1;
            origin igp;
            as-path-prepend "65001 65001";
            community delete C-DEL;
            community set C-SET;
            community add C-ADD;
            accept;
        }
    }
    policy-statement P-NONE {
        then {
            community none;
            next policy;
        }
    }
}`
	if _, err := store.SyncApply(src, nil); err != nil {
		t.Fatalf("SyncApply: %v", err)
	}
	c := &CLI{store: store}
	var showErr error
	out := captureStdout(t, func() {
		showErr = c.handleShow([]string{"policy-options"})
	})
	if showErr != nil {
		t.Fatalf("show policy-options: %v", showErr)
	}
	for _, want := range []string{
		"    then next-hop self",
		"    then load-balance per-packet",
		"    then local-preference 200",
		"    then metric 50",
		"    then metric-type 1",
		"    then origin igp",
		"    then as-path-prepend 65001 65001",
		"    then community delete C-DEL",
		"    then community set 65001:2",
		"    then community add 65001:3",
		"    then community none",
		"    then next policy",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("show policy-options output missing %q:\n%s", want, out)
		}
	}
}
