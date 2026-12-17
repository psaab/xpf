package grpcapi

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/frr"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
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

func TestGetRIPStatusLabelsFromNotInterfaceAndHandlesInterfaceControl20859(t *testing.T) {
	t.Parallel()

	learnedTable := `Codes: R - RIP, C - connected, S - Static, O - OSPF, B - BGP
Network            Next Hop         Metric From            Tag Time
10.0.0.0/24        10.0.0.1         1      192.168.1.1     0   00:01:23
`
	s := &Server{frr: frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), ripExec20859{output: learnedTable})}
	resp, err := s.GetRIPStatus(context.Background(), &pb.GetRIPStatusRequest{})
	if err != nil {
		t.Fatalf("GetRIPStatus(learned): %v", err)
	}
	lines := strings.Split(strings.TrimRight(resp.Output, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d:\n%s", len(lines), resp.Output)
	}
	if !strings.Contains(lines[0], "From") || strings.Contains(lines[0], "Interface") {
		t.Fatalf("learned gRPC RIP header = %q, want From and no Interface", lines[0])
	}
	if !strings.Contains(lines[1], "10.0.0.1") || !strings.Contains(lines[1], "192.168.1.1") {
		t.Fatalf("learned gRPC RIP row = %q, want NextHop=10.0.0.1 and From=192.168.1.1", lines[1])
	}
	if got := strings.Index(lines[1], "10.0.0.1"); got != 23 {
		t.Fatalf("Next Hop column start = %d, want 23 in %q", got, lines[1])
	}

	ifaceTable := `Codes: R - RIP, C - connected
Network            Next Hop         Metric From            Interface
10.0.0.0/24        10.0.0.1         1      192.168.1.1     ge-0-0-0
`
	s2 := &Server{frr: frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), ripExec20859{output: ifaceTable})}
	resp2, err := s2.GetRIPStatus(context.Background(), &pb.GetRIPStatusRequest{})
	if err != nil {
		t.Fatalf("GetRIPStatus(iface): %v", err)
	}
	lines2 := strings.Split(strings.TrimRight(resp2.Output, "\n"), "\n")
	if len(lines2) != 2 {
		t.Fatalf("expected 2 lines for interface control, got %d:\n%s", len(lines2), resp2.Output)
	}
	if !strings.Contains(lines2[0], "From") || !strings.Contains(lines2[0], "Interface") {
		t.Fatalf("interface-bearing gRPC RIP header = %q, want both From and Interface", lines2[0])
	}
	if !strings.Contains(lines2[1], "192.168.1.1") || !strings.Contains(lines2[1], "ge-0-0-0") {
		t.Fatalf("interface-bearing gRPC RIP row = %q, want From=192.168.1.1 and Interface=ge-0-0-0", lines2[1])
	}

	// #6579: 5-column (hasInterface == true) branch must sanitize raw control bytes per cell.
	evilIfaceTable := "Codes: R - RIP, C - connected\n" +
		"Network            Next Hop         Metric From            Interface\n" +
		"10.0.0.0/24        10.0.0.1         1      192.168.1.1\x1b[2Kforged     ge-0-0-0\x1b[31mred\n"
	s3 := &Server{frr: frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), ripExec20859{output: evilIfaceTable})}
	resp3, err := s3.GetRIPStatus(context.Background(), &pb.GetRIPStatusRequest{})
	if err != nil {
		t.Fatalf("GetRIPStatus(evil iface): %v", err)
	}
	if strings.ContainsRune(resp3.Output, '\x1b') {
		t.Fatalf("raw ESC survived 5-column GetRIPStatus output: %q", resp3.Output)
	}
	if !strings.Contains(resp3.Output, `\x1b[2Kforged`) || !strings.Contains(resp3.Output, `\x1b[31mred`) {
		t.Fatalf("5-column GetRIPStatus did not escape hostile From/Interface cells: %q", resp3.Output)
	}
}
