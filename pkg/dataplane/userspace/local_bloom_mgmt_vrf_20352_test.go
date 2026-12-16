package userspace

import (
	"os"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestSnapshotNoPassToKernelUsesManagementVRFSSOT20352 pins #20352:
// snapshotNoPassToKernel must use the #19308 management-VRF SSOT
// (isManagementVRFInterface: config.IsManagementIfName + reserved "mgmt"),
// matching Rust's forwarding_build/interfaces.rs. An operator VRF named
// "mgmt_junos" is an ordinary routing domain and MUST enable
// NO_PASS_TO_KERNEL, while fxp*/em*/fab* and reserved "mgmt" MUST NOT.
func TestSnapshotNoPassToKernelUsesManagementVRFSSOT20352(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		iface InterfaceSnapshot
		want  bool
	}{
		{
			name: "operator VRF named mgmt_junos counts as routing domain",
			iface: InterfaceSnapshot{
				Name:            "ge-0/0/1.0",
				LinuxName:       "ge-0-0-1",
				Ifindex:         7,
				RoutingInstance: "mgmt_junos",
				RoutingDomain:   100001,
			},
			want: true,
		},
		{
			name: "reserved mgmt VRF does not enable routing-domain mode",
			iface: InterfaceSnapshot{
				Name:            "ge-0/0/1.0",
				LinuxName:       "ge-0-0-1",
				Ifindex:         7,
				RoutingInstance: config.ManagementVRFInstanceName,
				RoutingDomain:   uint32(config.ManagementVRFTableID),
			},
			want: false,
		},
		{
			name: "fxp0 management interface is exempt",
			iface: InterfaceSnapshot{
				Name:          "fxp0.0",
				LinuxName:     "fxp0",
				Ifindex:       2,
				RoutingDomain: uint32(config.ManagementVRFTableID),
			},
			want: false,
		},
		{
			name: "em0 HA control interface is exempt",
			iface: InterfaceSnapshot{
				Name:          "em0.0",
				LinuxName:     "em0",
				Ifindex:       3,
				RoutingDomain: uint32(config.ManagementVRFTableID),
			},
			want: false,
		},
		{
			name: "fab0 fabric overlay interface is exempt",
			iface: InterfaceSnapshot{
				Name:          "fab0.0",
				LinuxName:     "fab0",
				Ifindex:       4,
				RoutingDomain: uint32(config.ManagementVRFTableID),
			},
			want: false,
		},
		{
			name: "linux management name on non-management logical name is exempt",
			iface: InterfaceSnapshot{
				Name:          "oob0.0",
				LinuxName:     "fxp0.10",
				Ifindex:       5,
				RoutingDomain: uint32(config.ManagementVRFTableID),
			},
			want: false,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			snap := &ConfigSnapshot{
				Zones:      []ZoneSnapshot{{Name: "trust", ID: 1}},
				Interfaces: []InterfaceSnapshot{tc.iface},
			}
			if got := snapshotNoPassToKernel(snap); got != tc.want {
				t.Fatalf("snapshotNoPassToKernel(%+v) = %v, want %v", tc.iface, got, tc.want)
			}
		})
	}

	// Guard against reintroducing a private management-VRF copy in local_bloom.go.
	src, err := os.ReadFile("local_bloom.go")
	if err != nil {
		t.Fatalf("read local_bloom.go: %v", err)
	}
	text := string(src)
	if strings.Contains(text, "isManagementVRFInterfaceSnapshot") || strings.Contains(text, "isManagementVRFInterfaceName") {
		t.Fatalf("local_bloom.go must delegate to isManagementVRFInterface SSOT instead of keeping a private copy")
	}
}
