package config

import (
	"strings"
	"testing"
)

func TestBridgeDomainVRRPValidation20934(t *testing.T) {
	// 1. Reject bvi-mac inside RFC VRRP virtual MAC range (v4 & v6).
	for _, mac := range []string{"00:00:5e:00:01:0a", "00:00:5e:00:02:ff"} {
		text := `bridge-domains {
    bd100 {
        vlan-id 100;
        bvi-mac ` + mac + `;
    }
}`
		if _, err := CompileConfig(parseHierText(t, text)); err == nil {
			t.Fatalf("expected commit error for VRRP-range bvi-mac %s", mac)
		} else if !strings.Contains(err.Error(), "VRRP virtual MAC range") {
			t.Fatalf("unexpected error for %s: %v", mac, err)
		}
	}

	// 2. Reject VRRP on VXLAN bridge-domain IRB gateway.
	vxlanVRRP := `interfaces {
    lo0 { unit 0 { family inet { address 10.255.0.1/32; } } }
    irb {
        unit 100 {
            family inet {
                address 10.100.0.2/24 {
                    vrrp-group 10 {
                        virtual-address 10.100.0.1/24;
                    }
                }
            }
        }
    }
}
bridge-domains {
    bd-vxlan {
        vlan-id 100;
        routing-interface irb.100;
        vxlan {
            vni 10100;
            source-interface lo0.0;
        }
    }
}`
	if _, err := CompileConfig(parseHierText(t, vxlanVRRP)); err == nil {
		t.Fatal("expected commit error for VRRP on VXLAN bridge-domain IRB")
	} else if !strings.Contains(err.Error(), "VXLAN bridge-domain") {
		t.Fatalf("unexpected error: %v", err)
	}

	// 3. Plain non-VXLAN IRB bridge domain with VRRP commits cleanly.
	plainIRB := `interfaces {
    ge-0/0/1 { unit 0 { family bridge { interface-mode access; vlan-id-list 100; } } }
    irb {
        unit 100 {
            family inet {
                address 10.100.0.2/24 {
                    vrrp-group 10 {
                        virtual-address 10.100.0.1/24;
                    }
                }
            }
        }
    }
}
bridge-domains {
    bd100 {
        vlan-id 100;
        routing-interface irb.100;
    }
}`
	if _, err := CompileConfig(parseHierText(t, plainIRB)); err != nil {
		t.Fatalf("non-VXLAN IRB VRRP must commit: %v", err)
	}
}

func TestDeriveBridgeDomainBVIMACWithSeedNonColliding20934(t *testing.T) {
	macRouterA := DeriveBridgeDomainBVIMACWithSeed("bd-lan", "02:aa:bb:cc:dd:01")
	macRouterB := DeriveBridgeDomainBVIMACWithSeed("bd-lan", "02:aa:bb:cc:dd:02")
	if macRouterA == macRouterB {
		t.Fatalf("two routers with distinct port MACs collided on BVI MAC %q", macRouterA)
	}
	if !strings.HasPrefix(macRouterA, "02:bf:bd:") || !strings.HasPrefix(macRouterB, "02:bf:bd:") {
		t.Fatalf("unexpected BVI MAC prefix: A=%s B=%s", macRouterA, macRouterB)
	}
	if IsVRRPVirtualMAC(macRouterA) || IsVRRPVirtualMAC(macRouterB) {
		t.Fatalf("derived BVI MAC must never fall in VRRP range: A=%s B=%s", macRouterA, macRouterB)
	}
	// Empty seed preserves existing memberless formula.
	if got, want := DeriveBridgeDomainBVIMACWithSeed("bd-lan", ""), DeriveBridgeDomainBVIMAC("bd-lan", 0); got != want {
		t.Fatalf("empty seed = %q, want %q", got, want)
	}
}
