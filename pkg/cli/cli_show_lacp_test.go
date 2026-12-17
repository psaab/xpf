package cli

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
)

func captureStdoutLACP20932(t *testing.T, fn func() error) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	runErr := fn()
	_ = w.Close()
	os.Stdout = orig
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	if runErr != nil {
		t.Fatalf("command failed: %v (output=%q)", runErr, buf.String())
	}
	return buf.String()
}

func TestCLIShowLACPAndInterfacesAE_20932(t *testing.T) {
	store, err := configstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, line := range []string{
		"interfaces ae0 aggregated-ether-options lacp active",
		"interfaces ae0 aggregated-ether-options lacp periodic fast",
		"interfaces ae0 aggregated-ether-options lacp system-priority 4096",
		"interfaces ae0 aggregated-ether-options minimum-links 2",
		"interfaces ge-0/0/1 gigether-options 802.3ad ae0",
		"interfaces ge-0/0/2 gigether-options 802.3ad ae0",
	} {
		if err := store.SetFromInput(line); err != nil {
			t.Fatalf("SetFromInput(%q): %v", line, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	c := &CLI{store: store}
	outIf := captureStdoutLACP20932(t, func() error {
		return c.handleShow([]string{"lacp", "interfaces", "ae0"})
	})
	for _, want := range []string{"Aggregated interface: ae0", "lacp: active", "system-priority: 4096", "ge-0/0/1", "ge-0/0/2"} {
		if !strings.Contains(outIf, want) {
			t.Errorf("show lacp interfaces ae0 missing %q:\n%s", want, outIf)
		}
	}

	outStats := captureStdoutLACP20932(t, func() error {
		return c.handleShow([]string{"lacp", "statistics", "ae0"})
	})
	for _, want := range []string{"Aggregated interface: ae0", "RX-PDU", "TX-PDU", "ge-0/0/1"} {
		if !strings.Contains(outStats, want) {
			t.Errorf("show lacp statistics ae0 missing %q:\n%s", want, outStats)
		}
	}
}
