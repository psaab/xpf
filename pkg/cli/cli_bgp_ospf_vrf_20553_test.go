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

type vrfRoutingExec20553 struct {
	resp map[string]string
	cmds []string
}

func (e *vrfRoutingExec20553) Vtysh(_ context.Context, cmd string) (string, error) {
	e.cmds = append(e.cmds, cmd)
	if out, ok := e.resp[cmd]; ok {
		return out, nil
	}
	return "", nil
}

func (e *vrfRoutingExec20553) FrrReloadPy(context.Context, string) error { return nil }
func (e *vrfRoutingExec20553) FrrReloadPyTest(context.Context, string) error {
	return errors.New("not used")
}
func (e *vrfRoutingExec20553) VtyshLoad(context.Context, string) ([]byte, error) { return nil, nil }
func (e *vrfRoutingExec20553) VtyshStream(ctx context.Context, cmd string) (io.ReadCloser, func() error, error) {
	out, err := e.Vtysh(ctx, cmd)
	if err != nil {
		return nil, nil, err
	}
	return io.NopCloser(strings.NewReader(out)), func() error { return nil }, nil
}
func (e *vrfRoutingExec20553) VtyshDaemon(context.Context, string, string) ([]byte, error) {
	return nil, nil
}
func (e *vrfRoutingExec20553) VtyshLoadDaemon(context.Context, string, string) ([]byte, error) {
	return nil, nil
}

// TestCLIBGPAndOSPFVRFScope20553 verifies #20553 on the console CLI:
//   - `request protocols bgp clear` clears tenant routing-instance BGP VRFs,
//     propagates vtysh `%` warnings as errors, and does not print a false
//     success message on refusal;
//   - `show protocols bgp routes` and `show protocols ospf neighbor` include
//     configured routing-instance data alongside default-VRF output.
func TestCLIBGPAndOSPFVRFScope20553(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(`
interfaces {
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 10.10.0.1/24;
            }
        }
    }
}
routing-options {
    autonomous-system 65000;
}
routing-instances {
    tenant {
        instance-type virtual-router;
        interface ge-0/0/1.0;
        protocols {
            bgp {
                group ext {
                    peer-as 65100;
                    neighbor 10.10.0.2;
                }
            }
            ospf {
                area 0.0.0.0 {
                    interface ge-0/0/1.0;
                }
            }
        }
    }
}
`); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	t.Run("vrf_only_bgp_clear_targets_tenant_vrf", func(t *testing.T) {
		exec := &vrfRoutingExec20553{resp: map[string]string{
			"clear bgp vrf vrf-tenant * soft": "",
		}}
		c := &CLI{store: store, frr: frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), exec)}
		out := captureStdout(t, func() {
			if err := c.handleRequestProtocols([]string{"bgp", "clear"}); err != nil {
				t.Fatalf("handleRequestProtocols(bgp clear): %v", err)
			}
		})
		if len(exec.cmds) != 1 || exec.cmds[0] != "clear bgp vrf vrf-tenant * soft" {
			t.Fatalf("vtysh cmds = %v, want [clear bgp vrf vrf-tenant * soft]", exec.cmds)
		}
		if !strings.Contains(out, "tenant") {
			t.Fatalf("clear output did not scope cleared instance tenant:\n%s", out)
		}
	})

	t.Run("vtysh_warning_suppresses_success_line", func(t *testing.T) {
		exec := &vrfRoutingExec20553{resp: map[string]string{
			"clear bgp vrf vrf-tenant * soft": "% BGP instance not found\n",
		}}
		c := &CLI{store: store, frr: frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), exec)}
		var callErr error
		out := captureStdout(t, func() {
			callErr = c.handleRequestProtocols([]string{"bgp", "clear"})
		})
		if callErr == nil {
			t.Fatal("expected error when vtysh returned warning")
		}
		if strings.Contains(out, "BGP sessions cleared") {
			t.Fatalf("refused clear printed false success line:\n%s", out)
		}
	})

	t.Run("show_bgp_routes_and_ospf_neighbor_include_tenant_vrf", func(t *testing.T) {
		exec := &vrfRoutingExec20553{resp: map[string]string{
			"show bgp vrf vrf-tenant ipv4 unicast": "   Network          Next Hop            Metric LocPrf Weight Path\n" +
				"*> 198.51.100.0/24  10.10.0.2                0    100      0 65100 i\n",
			"show ip ospf vrf vrf-tenant neighbor": "Neighbor ID     Pri State           Address         Interface\n" +
				"2.2.2.2         1   Full/DR         10.10.0.2       ge-0-0-1\n",
		}}
		c := &CLI{store: store, frr: frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), exec)}

		bgpOut := captureStdout(t, func() {
			if err := c.showBGP([]string{"routes"}); err != nil {
				t.Fatalf("showBGP(routes): %v", err)
			}
		})
		if !strings.Contains(bgpOut, "198.51.100.0/24") || !strings.Contains(bgpOut, "tenant") {
			t.Fatalf("showBGP(routes) missing tenant VRF route:\n%s", bgpOut)
		}

		ospfOut := captureStdout(t, func() {
			if err := c.showOSPF([]string{"neighbor"}); err != nil {
				t.Fatalf("showOSPF(neighbor): %v", err)
			}
		})
		if !strings.Contains(ospfOut, "2.2.2.2") || !strings.Contains(ospfOut, "tenant") {
			t.Fatalf("showOSPF(neighbor) missing tenant VRF neighbor:\n%s", ospfOut)
		}
	})
}
