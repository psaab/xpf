package config

import "testing"

// #19564: ValidatePCIAddr must accept canonical Linux sysfs PCI addresses
// across the full 32-bit domain range (4-8 lowercase hex domain digits,
// matching Linux "%04x:%02x:%02x.%d") and reject non-canonical, overflowing,
// or malformed spellings.
//
// FAIL-ON-REVERT: restoring the fixed 12-char check in pciAddrCanonical
// makes every domain >= 0x10000 case below fail validation and blocks
// device-map commits (including R-6 RETH members) for wide-domain NICs.
func TestValidatePCIAddrWideDomain19564(t *testing.T) {
	valid := []string{
		"0000:09:00.0",
		"0001:03:00.1",
		"ffff:ff:1f.7",
		"10000:01:00.0",
		"10000:e1:00.0",
		"fffff:00:00.0",
		"abcdef:12:1f.7",
		"1234567:0a:00.1",
		"ffffffff:ff:1f.7",
	}
	for _, addr := range valid {
		t.Run("valid/"+addr, func(t *testing.T) {
			if err := ValidatePCIAddr(addr); err != nil {
				t.Fatalf("ValidatePCIAddr(%q) unexpected error: %v", addr, err)
			}
		})
	}

	invalid := []struct {
		name string
		addr string
	}{
		{"empty", ""},
		{"short no domain", "09:00.0"},
		{"3-digit domain", "000:09:00.0"},
		{"4-digit slot out of range", "0000:01:20.0"},
		{"4-digit func out of range 8", "0000:01:00.8"},
		{"4-digit uppercase bus", "0000:E1:00.0"},
		{"5-digit leading zero", "00000:01:00.0"},
		{"5-digit leading zero nonzero", "01000:01:00.0"},
		{"5-digit leading zero 0ffff", "0ffff:01:00.0"},
		{"6-digit leading zero 010000", "010000:01:00.0"},
		{"8-digit leading zeros zero", "00000000:01:00.0"},
		{"8-digit leading zeros wide", "00010000:01:00.0"},
		{"9-digit overflow", "100000000:01:00.0"},
		{"uppercase domain", "1000A:01:00.0"},
		{"uppercase bus", "10000:E1:00.0"},
		{"non-hex domain", "1000g:01:00.0"},
		{"non-hex bus", "10000:zz:00.0"},
		{"slot out of range", "10000:01:20.0"},
		{"func out of range 8", "10000:01:00.8"},
		{"func out of range a", "10000:01:00.a"},
		{"two-digit func", "10000:01:00.00"},
		{"missing func", "10000:01:00."},
		{"garbage", "not-a-pci-addr"},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if err := ValidatePCIAddr(tc.addr); err == nil {
				t.Fatalf("ValidatePCIAddr(%q) succeeded, want error", tc.addr)
			}
		})
	}
}

func TestDeviceMapCompileWideDomainRETH19564(t *testing.T) {
	tree := buildTree(t, []string{
		"set interfaces reth0 redundant-ether-options redundancy-group 1",
		"set interfaces ge-0/0/3 gigether-options redundant-parent reth0",
		"set chassis device-map interface ge-0/0/3 pci 10000:e1:00.0",
		"set chassis device-map interface ge-0/0/4 pci ffffffff:ff:1f.7",
		"set chassis device-map unmapped-interface-policy leave-alone",
	})
	if err := SchemaValidate(tree); err != nil {
		t.Fatalf("SchemaValidate rejected wide-domain device-map: %v", err)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig rejected wide-domain RETH device-map: %v", err)
	}
	dm := cfg.Chassis.DeviceMap
	if len(dm.Entries) != 2 {
		t.Fatalf("want 2 device-map entries, got %d", len(dm.Entries))
	}
	if dm.Entries[0].PCIAddr != "10000:e1:00.0" {
		t.Fatalf("entry 0 PCIAddr = %q, want 10000:e1:00.0", dm.Entries[0].PCIAddr)
	}
	if dm.Entries[1].PCIAddr != "ffffffff:ff:1f.7" {
		t.Fatalf("entry 1 PCIAddr = %q, want ffffffff:ff:1f.7", dm.Entries[1].PCIAddr)
	}
}
