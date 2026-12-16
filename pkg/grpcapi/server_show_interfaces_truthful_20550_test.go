package grpcapi

import (
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/nicstats"
	"github.com/vishvananda/netlink"
)

type fakeIfaceCounterErrDP20550 struct {
	dataplane.DataPlane
	counterErr error
}

func (f *fakeIfaceCounterErrDP20550) IsLoaded() bool { return true }

func (f *fakeIfaceCounterErrDP20550) ReadInterfaceCounters(int) (dataplane.InterfaceCounterValue, error) {
	return dataplane.InterfaceCounterValue{}, f.counterErr
}

// TestShowInterfacesSpeedDuplexErrorsAndNotFound20550 verifies that gRPC
// interfaces extensive/detail/basic render 2500 Mbps as "2.5Gbps", report
// unknown duplex as "Unknown" instead of fabricating "Full-duplex", surface
// BPF counter and netlink AddrList errors, and report "Interface <name> not
// found" for unmatched filters (#20550).
func TestShowInterfacesSpeedDuplexErrorsAndNotFound20550(t *testing.T) {
	if got := formatLinkSpeedGRPC(2500); got != "2.5Gbps" {
		t.Fatalf("formatLinkSpeedGRPC(2500) = %q, want 2.5Gbps", got)
	}
	if got := formatLinkSpeedGRPC(10000); got != "10Gbps" {
		t.Fatalf("formatLinkSpeedGRPC(10000) = %q, want 10Gbps", got)
	}
	if got := formatLinkSpeedGRPC(100); got != "100Mbps" {
		t.Fatalf("formatLinkSpeedGRPC(100) = %q, want 100Mbps", got)
	}
	if got := formatLinkDuplexGRPC(""); got != "Unknown" {
		t.Fatalf("formatLinkDuplexGRPC(\"\") = %q, want Unknown", got)
	}

	origLinkList := netlinkLinkListGRPC
	origAddrList := netlinkAddrListGRPC
	origNICStats := readNICStatsGRPC
	origSpeed := readLinkSpeedGRPC
	origDuplex := readLinkDuplexGRPC
	t.Cleanup(func() {
		netlinkLinkListGRPC = origLinkList
		netlinkAddrListGRPC = origAddrList
		readNICStatsGRPC = origNICStats
		readLinkSpeedGRPC = origSpeed
		readLinkDuplexGRPC = origDuplex
	})

	fakeLink := &netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{
			Index:     9,
			Name:      "ge-0-0-2",
			Flags:     net.FlagUp,
			OperState: netlink.OperUp,
			MTU:       1500,
			EncapType: "ether",
		},
	}
	netlinkLinkListGRPC = func() ([]netlink.Link, error) {
		return []netlink.Link{fakeLink}, nil
	}
	netlinkAddrListGRPC = func(netlink.Link, int) ([]netlink.Addr, error) {
		return nil, errors.New("netlink addr dump failed")
	}
	readNICStatsGRPC = func(string) nicstats.HWDrops { return nicstats.HWDrops{} }
	readLinkSpeedGRPC = func(string) int { return 2500 }
	readLinkDuplexGRPC = func(string) string { return "" }

	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/2": {Name: "ge-0/0/2"},
			},
		},
	}

	s := &Server{dp: &fakeIfaceCounterErrDP20550{counterErr: errors.New("bpf map read error")}}

	var extBuf strings.Builder
	if err := s.showInterfacesExtensive(cfg, "ge-0/0/2", &extBuf); err != nil {
		t.Fatalf("showInterfacesExtensive: %v", err)
	}
	extOut := extBuf.String()
	for _, want := range []string{
		"Speed: 2.5Gbps",
		"Link-mode: Unknown",
		"warning: BPF interface counter read failed for ge-0/0/2: bpf map read error",
		"Addresses unavailable: netlink addr dump failed",
	} {
		if !strings.Contains(extOut, want) {
			t.Errorf("extensive output missing %q:\n%s", want, extOut)
		}
	}
	if strings.Contains(extOut, "Full-duplex") {
		t.Errorf("extensive fabricated Full-duplex on unreadable sysfs duplex:\n%s", extOut)
	}

	// Zero-valued successful BPF counters must still render (matching local CLI
	// #10843), rather than being silently omitted.
	sZero := &Server{dp: &fakeIfaceCounterErrDP20550{counterErr: nil}}
	var zeroBuf strings.Builder
	if err := sZero.showInterfacesExtensive(cfg, "ge-0/0/2", &zeroBuf); err != nil {
		t.Fatalf("showInterfacesExtensive(zero): %v", err)
	}
	zeroOut := zeroBuf.String()
	for _, want := range []string{
		"BPF statistics:",
		"Input:  0 packets, 0 bytes",
		"Output: 0 packets, 0 bytes",
	} {
		if !strings.Contains(zeroOut, want) {
			t.Errorf("zero-valued BPF counter success missing %q:\n%s", want, zeroOut)
		}
	}

	// ErrInterfaceCountersNotApplicable must emit neither a warning nor a BPF
	// statistics section.
	sNA := &Server{dp: &fakeIfaceCounterErrDP20550{counterErr: dataplane.ErrInterfaceCountersNotApplicable}}
	var naBuf strings.Builder
	if err := sNA.showInterfacesExtensive(cfg, "ge-0/0/2", &naBuf); err != nil {
		t.Fatalf("showInterfacesExtensive(not-applicable): %v", err)
	}
	if strings.Contains(naBuf.String(), "warning: BPF interface counter") ||
		strings.Contains(naBuf.String(), "BPF statistics:") {
		t.Errorf("ErrInterfaceCountersNotApplicable emitted unexpected BPF output:\n%s", naBuf.String())
	}

	var detailBuf strings.Builder
	if err := s.showInterfacesDetail(cfg, "ge-0/0/2", &detailBuf); err != nil {
		t.Fatalf("showInterfacesDetail: %v", err)
	}
	detailOut := detailBuf.String()
	for _, want := range []string{
		"Speed: 2.5Gbps",
		"Addresses unavailable: netlink addr dump failed",
	} {
		if !strings.Contains(detailOut, want) {
			t.Errorf("detail output missing %q:\n%s", want, detailOut)
		}
	}

	// Unmatched filter reports "Interface <name> not found" on both views.
	for _, mode := range []string{"extensive", "detail"} {
		var missBuf strings.Builder
		var err error
		if mode == "extensive" {
			err = s.showInterfacesExtensive(cfg, "ge-0/0/99", &missBuf)
		} else {
			err = s.showInterfacesDetail(cfg, "ge-0/0/99", &missBuf)
		}
		if err != nil {
			t.Fatalf("%s unmatched filter error = %v", mode, err)
		}
		if !strings.Contains(missBuf.String(), "Interface ge-0/0/99 not found") {
			t.Errorf("%s unmatched filter output = %q, want Interface ge-0/0/99 not found", mode, missBuf.String())
		}
	}
}
