package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	xnft "github.com/psaab/xpf/pkg/nftables"
)

// #18729: local CLI `show firewall` and `show firewall filter <name>` must
// render the lo0 internal-traffic exemption BEFORE the first term for lo0
// filters (including cluster control/fabric links) and omit it for non-lo0
// filters.
func TestCLIShowFirewallLo0InternalExemption18729(t *testing.T) {
	orig := readLo0CountersCLI
	defer func() { readLo0CountersCLI = orig }()
	readLo0CountersCLI = func() ([]xnft.Lo0Count, error) { return nil, nil }

	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"chassis cluster cluster-id 1 node 0",
		"chassis cluster authentication-key test-cluster-secret-key-18729",
		"chassis cluster control-interface em0",
		"interfaces em0 unit 0 family inet address 10.99.0.1/24",
		"interfaces fab0 fabric-options member-interfaces ge-0/0/0",
		"interfaces fxp0 unit 0 family inet address 10.136.0.1/24",
		"firewall family inet filter protect-re term deny-all then discard",
		"firewall family inet filter edge term t1 then accept",
		"interfaces lo0 unit 0 family inet filter input protect-re",
	} {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	c := &CLI{store: store, dp: dataplane.New()}

	capture := func(fn func() error) string {
		t.Helper()
		old := os.Stdout
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("pipe: %v", err)
		}
		os.Stdout = w
		runErr := fn()
		_ = w.Close()
		os.Stdout = old
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		_ = r.Close()
		if runErr != nil {
			t.Fatalf("command failed: %v", runErr)
		}
		return buf.String()
	}

	wantLine := "  Internal exemption (lo0 input, evaluated before all terms): accept iif lo, em0, fab0, ge-0-0-0 (loopback and cluster control/fabric links; VRF-aware)"

	allOut := capture(c.showFirewallFilters)
	if !strings.Contains(allOut, wantLine) {
		t.Fatalf("CLI show firewall missing internal exemption %q:\n%s", wantLine, allOut)
	}
	if strings.Index(allOut, wantLine) > strings.Index(allOut, "  Term: deny-all") {
		t.Fatalf("CLI show firewall must render internal exemption BEFORE Term: deny-all:\n%s", allOut)
	}

	singleOut := capture(func() error { return c.showFirewallFilter("protect-re", "") })
	if !strings.Contains(singleOut, wantLine) {
		t.Fatalf("CLI show firewall filter protect-re missing internal exemption:\n%s", singleOut)
	}
	if strings.Index(singleOut, wantLine) > strings.Index(singleOut, "  Term: deny-all") {
		t.Fatalf("CLI show firewall filter must render internal exemption BEFORE Term: deny-all:\n%s", singleOut)
	}

	edgeOut := capture(func() error { return c.showFirewallFilter("edge", "") })
	if strings.Contains(edgeOut, "Internal exemption") {
		t.Fatalf("CLI non-lo0 filter must not render lo0 internal exemption:\n%s", edgeOut)
	}
}
