package daemon

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestXPFDAndPromoteUnitsAvoidNetworkOnline19356 is the fail-on-revert proof
// for #19356. Ordering any shipped xpf unit on network-online.target or
// systemd-networkd-wait-online.service (After=/Wants=/Requires=/BindsTo=/
// Requisite=) pulls systemd-networkd-wait-online into non-baked .deb boots
// (where wait-online is not disabled), stalling boot for up to 120s while both
// early boot barriers (xpf-transit-closed and xpf-input-closed) keep transit
// and host-input DROP-closed.
//
// xpfd.service must instead order After=network.target systemd-networkd.service
// frr.service (preserving the #9852/#10751 networkd-to-xpfd boot-barrier window
// and FRR ordering without pulling in wait-online), and
// xpf-kernel-promote.service must order After=local-fs.target network.target
// xpfd.service.
func TestXPFDAndPromoteUnitsAvoidNetworkOnline19356(t *testing.T) {
	root := transitBarrierRepoRoot9852(t)

	shippedUnits := []string{
		filepath.Join("test", "incus", "xpfd.service"),
		filepath.Join("scripts", "image", "xpf-kernel-promote.service"),
		filepath.Join("scripts", "image", "xpf-kernel-promote-failed.service"),
		filepath.Join("scripts", "image", "xpf-day0-config.service"),
		filepath.Join("scripts", "image", "xpf-transit-closed.service"),
		filepath.Join("scripts", "image", "xpf-input-closed.service"),
		filepath.Join("scripts", "image", "xpf-uefi-slots.service"),
		filepath.Join("scripts", "image", "xpf-ssh-hostkeys.service"),
		filepath.Join("scripts", "image", "xpf-grow-root.service"),
		filepath.Join("scripts", "image", "incus-agent.service"),
	}
	forbiddenTargets := []string{
		"network-online.target",
		"systemd-networkd-wait-online.service",
	}
	checkedKeys := map[string]bool{
		"After":     true,
		"Wants":     true,
		"Requires":  true,
		"BindsTo":   true,
		"Requisite": true,
	}

	for _, rel := range shippedUnits {
		raw := transitBarrierReadFile9852(t, filepath.Join(root, rel))
		unitSec := transitBarrierSection9852(transitBarrierUnitCodeOnly9852(raw), "Unit")
		for _, line := range strings.Split(unitSec, "\n") {
			key, val, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok || !checkedKeys[strings.TrimSpace(key)] {
				continue
			}
			for _, tok := range strings.Fields(val) {
				for _, bad := range forbiddenTargets {
					if tok == bad {
						t.Errorf("%s [Unit] %s= must not reference %s:\n%s", rel, strings.TrimSpace(key), bad, unitSec)
					}
				}
			}
		}
	}

	xpfdRaw := transitBarrierReadFile9852(t, filepath.Join(root, "test", "incus", "xpfd.service"))
	xpfdUnit := transitBarrierSection9852(transitBarrierUnitCodeOnly9852(xpfdRaw), "Unit")
	if !strings.Contains(xpfdUnit, "After=network.target systemd-networkd.service frr.service") {
		t.Errorf("test/incus/xpfd.service [Unit] missing expected After=network.target systemd-networkd.service frr.service:\n%s", xpfdUnit)
	}

	promoteRaw := transitBarrierReadFile9852(t, filepath.Join(root, "scripts", "image", "xpf-kernel-promote.service"))
	promoteUnit := transitBarrierSection9852(transitBarrierUnitCodeOnly9852(promoteRaw), "Unit")
	if !strings.Contains(promoteUnit, "After=local-fs.target network.target xpfd.service") {
		t.Errorf("scripts/image/xpf-kernel-promote.service [Unit] missing expected After=local-fs.target network.target xpfd.service:\n%s", promoteUnit)
	}

	// Control: both pre-networkd boot barriers remain ordered before networkd,
	// FRR, and xpfd and retain their RequiredBy= edges.
	for _, tc := range []struct {
		file       string
		requiredBy []string
	}{
		{
			file:       "xpf-transit-closed.service",
			requiredBy: []string{"RequiredBy=systemd-networkd.service"},
		},
		{
			file:       "xpf-input-closed.service",
			requiredBy: []string{"RequiredBy=systemd-networkd.service", "RequiredBy=xpfd.service"},
		},
	} {
		raw := transitBarrierReadFile9852(t, filepath.Join(root, "scripts", "image", tc.file))
		code := transitBarrierUnitCodeOnly9852(raw)
		unitSec := transitBarrierSection9852(code, "Unit")
		installSec := transitBarrierSection9852(code, "Install")
		if !strings.Contains(unitSec, "Before=network-pre.target systemd-networkd.service frr.service xpfd.service") {
			t.Errorf("%s lost Before=network-pre.target systemd-networkd.service frr.service xpfd.service:\n%s", tc.file, unitSec)
		}
		for _, req := range tc.requiredBy {
			if !strings.Contains(installSec, req) {
				t.Errorf("%s lost %q:\n%s", tc.file, req, installSec)
			}
		}
	}
}
