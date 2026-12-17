package cli

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/frr"
)

type ripExec20859 struct {
	output string
}

func (e ripExec20859) Vtysh(_ context.Context, cmd string) (string, error) {
	if cmd == "show ip rip" {
		return e.output, nil
	}
	return "", nil
}
func (ripExec20859) FrrReloadPy(context.Context, string) error     { return nil }
func (ripExec20859) FrrReloadPyTest(context.Context, string) error { return errors.New("unused") }
func (ripExec20859) VtyshLoad(context.Context, string) ([]byte, error) {
	return nil, nil
}
func (ripExec20859) VtyshStream(context.Context, string) (io.ReadCloser, func() error, error) {
	return io.NopCloser(strings.NewReader("")), func() error { return nil }, nil
}
func (ripExec20859) VtyshDaemon(context.Context, string, string) ([]byte, error)     { return nil, nil }
func (ripExec20859) VtyshLoadDaemon(context.Context, string, string) ([]byte, error) { return nil, nil }

func TestShowRIPLabelsFromNotInterfaceAndHandlesInterfaceControl20859(t *testing.T) {
	learnedTable := `Codes: R - RIP, C - connected, S - Static, O - OSPF, B - BGP
Network            Next Hop         Metric From            Tag Time
10.0.0.0/24        10.0.0.1         1      192.168.1.1     0   00:01:23
`
	c := &CLI{frr: frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), ripExec20859{output: learnedTable})}
	out := captureStdout(t, func() {
		if err := c.showRIP(); err != nil {
			t.Fatalf("showRIP(learned): %v", err)
		}
	})
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines (header + 1 route), got %d:\n%s", len(lines), out)
	}
	if !strings.Contains(lines[0], "From") || strings.Contains(lines[0], "Interface") {
		t.Fatalf("learned RIP header = %q, want From label and no Interface label", lines[0])
	}
	if !strings.Contains(lines[1], "10.0.0.0/24") || !strings.Contains(lines[1], "10.0.0.1") || !strings.Contains(lines[1], "192.168.1.1") {
		t.Fatalf("learned RIP row missing expected values: %q", lines[1])
	}
	// Preserve Network/NextHop/Metric column start offsets (2, 23, 42).
	if got := strings.Index(lines[1], "10.0.0.1"); got != 23 {
		t.Fatalf("Next Hop column start = %d, want 23 in %q", got, lines[1])
	}

	// Control row with an observed Interface column renders both From and Interface separately.
	ifaceTable := `Codes: R - RIP, C - connected
Network            Next Hop         Metric From            Interface
10.0.0.0/24        10.0.0.1         1      192.168.1.1     ge-0-0-0
`
	c2 := &CLI{frr: frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), ripExec20859{output: ifaceTable})}
	out2 := captureStdout(t, func() {
		if err := c2.showRIP(); err != nil {
			t.Fatalf("showRIP(iface): %v", err)
		}
	})
	lines2 := strings.Split(strings.TrimRight(out2, "\n"), "\n")
	if len(lines2) != 2 {
		t.Fatalf("expected 2 lines for interface control, got %d:\n%s", len(lines2), out2)
	}
	if !strings.Contains(lines2[0], "From") || !strings.Contains(lines2[0], "Interface") {
		t.Fatalf("interface-bearing RIP header = %q, want both From and Interface", lines2[0])
	}
	if !strings.Contains(lines2[1], "192.168.1.1") || !strings.Contains(lines2[1], "ge-0-0-0") {
		t.Fatalf("interface-bearing RIP row = %q, want From=192.168.1.1 and Interface=ge-0-0-0", lines2[1])
	}

	// #6579: 5-column (hasInterface == true) branch must sanitize raw control bytes per cell.
	evilIfaceTable := "Codes: R - RIP, C - connected\n" +
		"Network            Next Hop         Metric From            Interface\n" +
		"10.0.0.0/24        10.0.0.1         1      192.168.1.1\x1b[2Kforged     ge-0-0-0\x1b[31mred\n"
	c3 := &CLI{frr: frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), ripExec20859{output: evilIfaceTable})}
	out3 := captureStdout(t, func() {
		if err := c3.showRIP(); err != nil {
			t.Fatalf("showRIP(evil iface): %v", err)
		}
	})
	if strings.ContainsRune(out3, '\x1b') {
		t.Fatalf("raw ESC survived 5-column showRIP output: %q", out3)
	}
	if !strings.Contains(out3, `\x1b[2Kforged`) || !strings.Contains(out3, `\x1b[31mred`) {
		t.Fatalf("5-column showRIP did not escape hostile From/Interface cells: %q", out3)
	}
}
