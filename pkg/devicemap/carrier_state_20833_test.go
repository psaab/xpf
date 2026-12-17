package devicemap

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestEnumeratePresentNICsUsesCarrierState20833(t *testing.T) {
	dir := t.TempDir()
	pciDir := filepath.Join(dir, "pci")
	for _, dev := range []struct {
		name string
		pci  string
	}{
		{name: "eth-down", pci: "0000:01:00.0"},
		{name: "eth-unknown", pci: "0000:01:00.1"},
		{name: "eth-unread", pci: "0000:01:00.2"},
	} {
		target := filepath.Join(pciDir, dev.pci)
		if err := os.MkdirAll(target, 0o755); err != nil {
			t.Fatalf("mkdir pci target: %v", err)
		}
		nicDir := filepath.Join(dir, dev.name)
		if err := os.MkdirAll(nicDir, 0o755); err != nil {
			t.Fatalf("mkdir nic dir: %v", err)
		}
		if err := os.Symlink(target, filepath.Join(nicDir, "device")); err != nil {
			t.Fatalf("symlink device: %v", err)
		}
	}

	origSys, origLink := sysClassNetDir, linkByName
	sysClassNetDir = dir
	linkByName = func(name string) (netlink.Link, error) {
		switch name {
		case "eth-down":
			return &netlink.Dummy{
				LinkAttrs: netlink.LinkAttrs{
					Name:      name,
					Flags:     net.FlagUp,
					OperState: netlink.OperDown,
				},
			}, nil
		case "eth-unknown":
			return &netlink.Dummy{
				LinkAttrs: netlink.LinkAttrs{
					Name:      name,
					Flags:     net.FlagUp,
					OperState: netlink.OperUnknown,
				},
			}, nil
		default:
			return nil, errors.New("netlink read failed")
		}
	}
	t.Cleanup(func() {
		sysClassNetDir = origSys
		linkByName = origLink
	})

	nics, err := EnumeratePresentNICs()
	if err != nil {
		t.Fatalf("EnumeratePresentNICs: %v", err)
	}
	byName := make(map[string]PresentNIC, len(nics))
	for _, n := range nics {
		byName[n.Name] = n
	}

	if got := byName["eth-down"]; got.LinkUp || got.LinkDisplay() != "down" {
		t.Fatalf("OperDown+FlagUp NIC = %+v (display=%q), want LinkUp=false display=down", got, got.LinkDisplay())
	}
	if got := byName["eth-unknown"]; !got.LinkUp || got.LinkDisplay() != "up" {
		t.Fatalf("OperUnknown+FlagUp NIC = %+v (display=%q), want LinkUp=true display=up", got, got.LinkDisplay())
	}
	if got := byName["eth-unread"]; !got.IdentityUnread || got.LinkDisplay() != "unknown" {
		t.Fatalf("failed-read NIC = %+v (display=%q), want IdentityUnread=true display=unknown", got, got.LinkDisplay())
	}
}
