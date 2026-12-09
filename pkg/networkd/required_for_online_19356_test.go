package networkd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// #19356: all non-management xpf-managed 10-xpf-*.network files must emit
// RequiredForOnline=no inside a single [Link] section, while active, enabled,
// non-VLAN-parent out-of-band management interfaces (fxp0 / fxp0.* or an
// explicit RequiredForOnline opt-in) remain at systemd's default
// RequiredForOnline=yes.
//
// Keeping the active management interface eligible for wait-online ensures
// dedicated non-baked .deb (xpf-appliance) hosts where xpf manages every NIC
// still have at least one non-ignored link so systemd-networkd-wait-online
// (pulled in by strongswan-starter, chrony, etc.) completes promptly instead
// of timing out at 120s with zero eligible links (systemd#31186). Meanwhile
// data/transit links, VLAN parents, bond/bridge members, HA control/fabric
// links (em*, fab*), and disabled/unmanaged links emit RequiredForOnline=no so
// carrier-less ports or powered-off HA peers never stall wait-online.
//
// FAIL-ON-REVERT: reverting non-management RequiredForOnline=no emission OR
// blanketing active fxp0 with RequiredForOnline=no fails both this unit test
// and the live all-xpf-managed netns probe below.
func TestGenerateNetwork_RequiredForOnlineNo_19356(t *testing.T) {
	m := New()

	nonMgmtCases := []struct {
		name    string
		ifc     InterfaceConfig
		wantMTU string
	}{
		{
			name: "static physical",
			ifc: InterfaceConfig{
				Name:       "ge-0-0-0",
				MACAddress: "52:54:00:aa:bb:01",
				Addresses:  []string{"10.0.1.10/24", "2001:db8::1/64"},
			},
		},
		{
			name: "daemon DHCPv4",
			ifc: InterfaceConfig{
				Name:   "ge-0-0-1",
				DHCPv4: true,
			},
		},
		{
			name: "daemon DHCPv6",
			ifc: InterfaceConfig{
				Name:   "ge-0-0-2",
				DHCPv6: true,
			},
		},
		{
			name: "dual-stack DHCPv4 plus static IPv6",
			ifc: InterfaceConfig{
				Name:      "ge-0-0-3",
				DHCPv4:    true,
				Addresses: []string{"192.0.2.1/24", "2001:db8:1::1/64"},
			},
		},
		{
			name: "VLAN child without MTU",
			ifc: InterfaceConfig{
				Name:      "ge-0-0-1.50",
				Addresses: []string{"10.0.50.2/24"},
			},
		},
		{
			name: "VLAN child with MTU",
			ifc: InterfaceConfig{
				Name:      "ge-0-0-1.60",
				Addresses: []string{"10.0.60.2/24"},
				MTU:       9000,
			},
			wantMTU: "MTUBytes=9000\n",
		},
		{
			name: "VLAN parent",
			ifc: InterfaceConfig{
				Name:         "ge-0-0-1",
				MACAddress:   "52:54:00:aa:bb:02",
				IsVLANParent: true,
			},
		},
		{
			name: "VLAN parent with own addresses",
			ifc: InterfaceConfig{
				Name:                "ge-0-0-2",
				IsVLANParent:        true,
				VLANParentAddresses: []string{"169.254.1.1/32"},
				KeepAddresses:       true,
			},
		},
		{
			name: "bond",
			ifc: InterfaceConfig{
				Name:      "ae0",
				IsBond:    true,
				Addresses: []string{"10.0.2.1/24"},
				MTU:       9000,
			},
		},
		{
			name: "bond member",
			ifc: InterfaceConfig{
				Name:       "ge-0-0-4",
				MACAddress: "52:54:00:aa:bb:04",
				BondMaster: "ae0",
			},
		},
		{
			name: "bridge",
			ifc: InterfaceConfig{
				Name:      "br-bd0",
				IsBridge:  true,
				Addresses: []string{"10.0.3.1/24"},
			},
		},
		{
			name: "bridge member",
			ifc: InterfaceConfig{
				Name:         "ge-0-0-5",
				MACAddress:   "52:54:00:aa:bb:05",
				BridgeMaster: "br-bd0",
			},
		},
		{
			name: "HA control link em0",
			ifc: InterfaceConfig{
				Name:      "em0",
				Addresses: []string{"10.99.0.1/24"},
				VRFName:   "vrf-mgmt",
			},
		},
		{
			name: "HA fabric link fab0",
			ifc: InterfaceConfig{
				Name:      "fab0",
				Addresses: []string{"10.99.1.1/24"},
				VRFName:   "vrf-mgmt",
			},
		},
		{
			name: "non-lifeline fxp1",
			ifc: InterfaceConfig{
				Name:      "fxp1",
				Addresses: []string{"10.99.2.1/24"},
			},
		},
		{
			name: "disabled fxp0",
			ifc: InterfaceConfig{
				Name:    "fxp0",
				Disable: true,
				VRFName: "vrf-mgmt",
			},
		},
		{
			name: "unmanaged fxp0",
			ifc: InterfaceConfig{
				Name:      "fxp0",
				Unmanaged: true,
			},
		},
		{
			name: "VLAN-parent fxp0",
			ifc: InterfaceConfig{
				Name:         "fxp0",
				IsVLANParent: true,
				VRFName:      "vrf-mgmt",
			},
		},
		{
			name: "bond-member fxp0",
			ifc: InterfaceConfig{
				Name:       "fxp0",
				BondMaster: "ae0",
			},
		},
		{
			name: "unmanaged",
			ifc: InterfaceConfig{
				Name:      "ge-0-0-8",
				Unmanaged: true,
			},
		},
		{
			name: "disabled",
			ifc: InterfaceConfig{
				Name:    "ge-0-0-9",
				Disable: true,
			},
		},
	}

	for _, tc := range nonMgmtCases {
		t.Run("non-mgmt/"+tc.name, func(t *testing.T) {
			got := m.generateNetwork(tc.ifc)

			if count := strings.Count(got, "[Link]\n"); count != 1 {
				t.Errorf("got %d [Link] sections, want exactly 1:\n%s", count, got)
			}
			if count := strings.Count(got, "RequiredForOnline="); count != 1 {
				t.Errorf("got %d RequiredForOnline= lines, want exactly 1:\n%s", count, got)
			}
			if strings.Contains(got, "RequiredForOnline=yes") {
				t.Errorf("non-management .network must not set RequiredForOnline=yes:\n%s", got)
			}

			linkIdx := strings.Index(got, "[Link]\n")
			reqIdx := strings.Index(got, "RequiredForOnline=no\n")
			netIdx := strings.Index(got, "[Network]\n")
			if linkIdx < 0 || reqIdx < 0 || netIdx < 0 || !(linkIdx < reqIdx && reqIdx < netIdx) {
				t.Errorf("RequiredForOnline=no is not inside [Link] before [Network]:\n%s", got)
			}
			if tc.wantMTU != "" {
				mtuIdx := strings.Index(got, tc.wantMTU)
				if mtuIdx < 0 || !(linkIdx < mtuIdx && mtuIdx < netIdx) {
					t.Errorf("%q is not inside the same [Link] section:\n%s", strings.TrimSpace(tc.wantMTU), got)
				}
			}
		})
	}

	mgmtCases := []struct {
		name    string
		ifc     InterfaceConfig
		wantMTU string
	}{
		{
			name: "active static fxp0",
			ifc: InterfaceConfig{
				Name:      "fxp0",
				Addresses: []string{"192.0.2.10/24"},
				VRFName:   "vrf-mgmt",
			},
		},
		{
			name: "active DHCPv4 fxp0",
			ifc: InterfaceConfig{
				Name:    "fxp0",
				DHCPv4:  true,
				VRFName: "vrf-mgmt",
			},
		},
		{
			name: "active management VLAN child fxp0.100 without MTU",
			ifc: InterfaceConfig{
				Name:      "fxp0.100",
				Addresses: []string{"192.0.2.20/24"},
				VRFName:   "vrf-mgmt",
			},
		},
		{
			name: "active management VLAN child fxp0.100 with MTU",
			ifc: InterfaceConfig{
				Name:      "fxp0.100",
				Addresses: []string{"192.0.2.20/24"},
				VRFName:   "vrf-mgmt",
				MTU:       9000,
			},
			wantMTU: "MTUBytes=9000\n",
		},
		{
			name: "explicit RequiredForOnline management interface",
			ifc: InterfaceConfig{
				Name:              "mgmt0",
				Addresses:         []string{"192.0.2.30/24"},
				RequiredForOnline: true,
			},
		},
	}

	for _, tc := range mgmtCases {
		t.Run("mgmt/"+tc.name, func(t *testing.T) {
			got := m.generateNetwork(tc.ifc)
			if strings.Contains(got, "RequiredForOnline=no") {
				t.Errorf("active management .network must not emit RequiredForOnline=no:\n%s", got)
			}
			if tc.wantMTU != "" {
				if count := strings.Count(got, "[Link]\n"); count != 1 {
					t.Errorf("got %d [Link] sections, want exactly 1 for MTU-bearing mgmt VLAN child:\n%s", count, got)
				}
				linkIdx := strings.Index(got, "[Link]\n")
				mtuIdx := strings.Index(got, tc.wantMTU)
				netIdx := strings.Index(got, "[Network]\n")
				if linkIdx < 0 || mtuIdx < 0 || netIdx < 0 || !(linkIdx < mtuIdx && mtuIdx < netIdx) {
					t.Errorf("%q is not inside [Link] before [Network]:\n%s", strings.TrimSpace(tc.wantMTU), got)
				}
			} else if strings.Contains(got, "[Link]") {
				t.Errorf("active management .network without .network MTU must not emit an empty [Link] section:\n%s", got)
			}
		})
	}
}

// TestWaitOnlineIgnoresXPFLinksNetns19356 exercises real systemd-networkd and
// real systemd-networkd-wait-online inside an isolated PID+mount+net namespace
// (#17857 scaffolding) modeling a dedicated all-xpf-managed host with NO
// external non-xpf .network files:
//  1. Phase 1 (static fxp0): production-rendered 10-xpf-fxp0.network reports
//     `Required For Online: yes` while carrier-less ge-0-0-0, daemon-DHCP
//     ge-0-0-1, and carrier-less HA em0 all report `Required For Online: no`,
//     and systemd-networkd-wait-online succeeds immediately.
//  2. Phase 1b (DHCP fxp0): swapping 10-xpf-fxp0.network to production-rendered
//     daemon-DHCP fxp0 still reports `Required For Online: yes` and satisfies
//     systemd-networkd-wait-online.
//  3. Phase 2 (non-vacuous positive control): adding a carrier-less link with
//     default RequiredForOnline=yes (`Required For Online: yes` asserted)
//     causes systemd-networkd-wait-online to time out.
//
// Skips (not fails) when prerequisites are absent unless XPF_REQUIRE_NETNS is
// set, matching pkg/networkd/networkd_parity_16797_test.go.
//
// FAIL-ON-REVERT: reverting non-management RequiredForOnline=no OR setting
// RequiredForOnline=no on active fxp0 causes Phase 1 to fail/time out.
func TestWaitOnlineIgnoresXPFLinksNetns19356(t *testing.T) {
	require := os.Getenv("XPF_REQUIRE_NETNS") != ""
	if os.Geteuid() != 0 {
		if require {
			t.Fatal("requires root for unshare netns probe (XPF_REQUIRE_NETNS is set)")
		}
		t.Skip("requires root for unshare netns probe")
	}
	for _, bin := range []string{"unshare", "ip", "networkctl"} {
		if _, err := exec.LookPath(bin); err != nil {
			if require {
				t.Fatalf("missing %s (XPF_REQUIRE_NETNS is set)", bin)
			}
			t.Skipf("missing %s", bin)
		}
	}
	for _, p := range []string{
		"/lib/systemd/systemd-networkd",
		"/lib/systemd/systemd-udevd",
		"/lib/systemd/systemd-networkd-wait-online",
	} {
		if _, err := os.Stat(p); err != nil {
			if require {
				t.Fatalf("missing %s (XPF_REQUIRE_NETNS is set)", p)
			}
			t.Skipf("missing %s", p)
		}
	}

	m := New()
	dir := t.TempDir()

	// Phase 1: all-xpf-managed host (ZERO synthetic non-xpf .network files).
	xpfRows := []InterfaceConfig{
		{Name: "fxp0", Addresses: []string{"192.0.2.10/24"}, VRFName: "vrf-mgmt"},
		{Name: "ge-0-0-0", Addresses: []string{"198.51.100.1/24"}},
		{Name: "ge-0-0-1", DHCPv4: true},
		{Name: "em0", Addresses: []string{"10.99.0.1/24"}, VRFName: "vrf-mgmt"},
	}
	for _, ifc := range xpfRows {
		content := m.generateNetwork(ifc)
		t.Logf("rendered 10-xpf-%s.network:\n%s", ifc.Name, content)
		if err := os.WriteFile(filepath.Join(dir, "10-xpf-"+ifc.Name+".network"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Phase 1b: production-rendered daemon-DHCP fxp0.
	fxp0DHCP := m.generateNetwork(InterfaceConfig{Name: "fxp0", DHCPv4: true, VRFName: "vrf-mgmt"})
	t.Logf("rendered fxp0-dhcp.network:\n%s", fxp0DHCP)
	if err := os.WriteFile(filepath.Join(dir, "fxp0-dhcp.network"), []byte(fxp0DHCP), 0o644); err != nil {
		t.Fatal(err)
	}

	// Phase 2 non-vacuous control: carrier-less link with default RequiredForOnline=yes.
	ctlNet := "[Match]\nName=veth-ctl\n\n[Network]\nAddress=203.0.113.10/24\n"
	if err := os.WriteFile(filepath.Join(dir, "50-ctl-nocarrier.network"), []byte(ctlNet), 0o644); err != nil {
		t.Fatal(err)
	}

	script := waitOnlineProbeScript19356()
	scriptPath := filepath.Join(dir, "probe.sh")
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	inner := "mkdir -p /probe-nets; mount --bind " + dir + " /probe-nets; exec /probe-nets/probe.sh"
	cmd := netnsProbeCommand17857(inner)
	out, err := cmd.CombinedOutput()
	outStr := string(out)
	t.Logf("wait-online netns probe output:\n%s", outStr)
	if err != nil {
		t.Fatalf("wait-online netns probe failed: %v", err)
	}
	for _, sentinel := range []string{"PASS phase1:", "PASS phase1b:", "PASS phase2 control:"} {
		if !strings.Contains(outStr, sentinel) {
			t.Errorf("wait-online netns probe missing sentinel %q", sentinel)
		}
	}
}
