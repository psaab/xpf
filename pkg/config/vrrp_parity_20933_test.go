package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestVRRPParity20933_Version2AndOptions(t *testing.T) {
	cfg, err := CompileConfig(parseHierText(t, `interfaces {
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.61.2/24 {
                    vrrp-group 10 {
                        virtual-address 10.0.61.1/24;
                        version 2;
                        priority 150;
                        no-accept-data;
                        track {
                            interface ge-0/0/1 { priority-cost 30; }
                            interface ge-0/0/2 { decrement 0; }
                        }
                    }
                }
            }
        }
    }
}`))
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	vg := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0].VRRPGroups["10.0.61.2/24_grp10"]
	if vg == nil {
		t.Fatal("vrrp-group 10 not compiled")
	}
	if vg.Version != 2 {
		t.Errorf("Version = %d, want 2", vg.Version)
	}
	if !vg.AcceptDataSet || vg.AcceptData {
		t.Errorf("AcceptData=%v AcceptDataSet=%v, want false/true", vg.AcceptData, vg.AcceptDataSet)
	}
	if !VRRPGroupAcceptDataOff(vg) {
		t.Errorf("VRRPGroupAcceptDataOff = false, want true for non-owner no-accept-data")
	}
	if len(vg.TrackInterfaces) != 2 {
		t.Fatalf("len(TrackInterfaces) = %d, want 2", len(vg.TrackInterfaces))
	}
	if vg.TrackInterfaces[0].Interface != "ge-0/0/1" || vg.TrackInterfaces[0].PriorityCost != 30 || vg.TrackInterfaces[0].WithdrawOnDown {
		t.Errorf("TrackInterfaces[0] = %+v, want ge-0/0/1 cost 30 withdraw=false", vg.TrackInterfaces[0])
	}
	if vg.TrackInterfaces[1].Interface != "ge-0/0/2" || vg.TrackInterfaces[1].PriorityCost != 0 || !vg.TrackInterfaces[1].WithdrawOnDown {
		t.Errorf("TrackInterfaces[1] = %+v, want ge-0/0/2 cost 0 withdraw=true", vg.TrackInterfaces[1])
	}
	if hasWarningContaining(cfg.Warnings, "without priority-cost has no effect") {
		t.Errorf("decrement 0 must not trigger missing-cost warning: %v", cfg.Warnings)
	}
}

func TestVRRPParity20933_FastIntervalAndChecksumMode(t *testing.T) {
	tree := parseSetCommands(t,
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.61.2/24 vrrp-group 7 virtual-address 10.0.61.1/24",
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.61.2/24 vrrp-group 7 fast-interval 250",
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.61.2/24 vrrp-group 7 checksum-mode rfc9568",
	)
	if err := SchemaValidate(tree); err != nil {
		t.Fatalf("SchemaValidate: %v", err)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	vg := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0].VRRPGroups["10.0.61.2/24_grp7"]
	if vg == nil {
		t.Fatal("vrrp-group 7 not compiled")
	}
	if vg.FastIntervalMS != 250 {
		t.Errorf("FastIntervalMS = %d, want 250", vg.FastIntervalMS)
	}
	if vg.ChecksumMode != VRRPChecksumModeRFC9568 {
		t.Errorf("ChecksumMode = %q, want %q", vg.ChecksumMode, VRRPChecksumModeRFC9568)
	}
}

func TestVRRPParity20933_StrictRejections(t *testing.T) {
	cases := []struct {
		name    string
		text    string
		wantErr string
	}{
		{
			name:    "v2 on ipv6 rejected",
			text:    `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::2/64 { vrrp-group 1 { virtual-address 2001:db8::1/64; version 2; } } } } } }`,
			wantErr: "IPv4-only",
		},
		{
			name:    "v2 with fast-interval rejected",
			text:    `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 { virtual-address 10.0.61.1/24; version 2; fast-interval 100; } } } } } }`,
			wantErr: "fast-interval",
		},
		{
			name:    "v2 with checksum-mode rejected",
			text:    `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 { virtual-address 10.0.61.1/24; version 2; checksum-mode rfc9568; } } } } } }`,
			wantErr: "checksum-mode",
		},
		{
			name: "unresolved second track interface rejected",
			text: `interfaces {
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 { virtual-address 10.0.61.1/24; track-interface ge-0/0/1 { priority-cost 10; } track-interface ge-0/0/9 { priority-cost 20; } } } } } }
}`,
			wantErr: "ge-0/0/9",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompileConfig(parseHierText(t, tc.text))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestVRRPParity20933_VirtualMACHelper(t *testing.T) {
	if got := VRRPGroupVirtualMAC(false, 10); got != "00:00:5e:00:01:0a" {
		t.Fatalf("v4 vMAC = %q, want 00:00:5e:00:01:0a", got)
	}
	if got := VRRPGroupVirtualMAC(true, 10); got != "00:00:5e:00:02:0a" {
		t.Fatalf("v6 vMAC = %q, want 00:00:5e:00:02:0a", got)
	}
	if !IsVRRPVirtualMAC("00:00:5e:00:01:0a") || !IsVRRPVirtualMAC("00:00:5e:00:02:ff") {
		t.Fatal("IsVRRPVirtualMAC must match v4 and v6 VRRP virtual MACs")
	}
	if IsVRRPVirtualMAC("02:bf:bd:00:00:01") {
		t.Fatal("IsVRRPVirtualMAC must reject non-VRRP MAC")
	}
}

func TestVRRPMultiTrackExceeds16RejectedSingleAndRepeated20933(t *testing.T) {
	var bSingle strings.Builder
	bSingle.WriteString("interfaces {\n")
	for i := 1; i <= 17; i++ {
		fmt.Fprintf(&bSingle, "    ge-0/0/%d { unit 0 { family inet { address 10.1.%d.1/24; } } }\n", i, i)
	}
	bSingle.WriteString("    ge-0/0/0 { unit 0 { family inet { address 10.0.0.2/24 { vrrp-group 10 {\n        virtual-address 10.0.0.1;\n        track {\n")
	for i := 1; i <= 17; i++ {
		fmt.Fprintf(&bSingle, "            interface ge-0/0/%d { decrement 1; }\n", i)
	}
	bSingle.WriteString("        }\n    } } } } }\n}\n")
	if _, err := CompileConfig(parseHierText(t, bSingle.String())); err == nil || !strings.Contains(err.Error(), "exceeds maximum 16") {
		t.Fatalf("expected >16 tracked interfaces error (single stanza), got %v", err)
	}

	var bSplit strings.Builder
	bSplit.WriteString("interfaces {\n")
	for i := 1; i <= 17; i++ {
		fmt.Fprintf(&bSplit, "    ge-0/0/%d { unit 0 { family inet { address 10.1.%d.1/24; } } }\n", i, i)
	}
	bSplit.WriteString("    ge-0/0/0 { unit 0 { family inet { address 10.0.0.2/24 {\n")
	bSplit.WriteString("        vrrp-group 10 { virtual-address 10.0.0.1; track {\n")
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&bSplit, "            interface ge-0/0/%d { decrement 1; }\n", i)
	}
	bSplit.WriteString("        } }\n        vrrp-group 10 { track {\n")
	for i := 11; i <= 17; i++ {
		fmt.Fprintf(&bSplit, "            interface ge-0/0/%d { decrement 1; }\n", i)
	}
	bSplit.WriteString("        } }\n    } } } }\n}\n")
	if _, err := CompileConfig(parseHierText(t, bSplit.String())); err == nil || !strings.Contains(err.Error(), "exceeds maximum 16") {
		t.Fatalf("expected >16 tracked interfaces error (repeated stanzas), got %v", err)
	}
}
