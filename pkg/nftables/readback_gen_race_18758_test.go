package nftables

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/sys/unix"
)

// #18758 item 1: VerifyHostInboundOverlay must surface ErrGenerationChanged
// through errors.Is across wrapping layers with an operator-actionable hint,
// while content mismatches and stable-generation read errors must NEVER match
// ErrGenerationChanged or carry the generation-race hint.
func TestOverlayReadbackSentinelAndOperatorHint18758(t *testing.T) {
	const wantHint = "a concurrent nftables commit raced the readback; re-run commit"
	getGen := netlink.HeaderType((unix.NFNL_SUBSYS_NFTABLES << 8) | unix.NFT_MSG_GETGEN)

	t.Run("generation race matches ErrGenerationChanged across wrapping and carries operator hint", func(t *testing.T) {
		gens := 0
		fake := func(req []netlink.Message) ([]netlink.Message, error) {
			if len(req) == 1 && req[0].Header.Type == getGen {
				gens++
				reply := genReply18721(t, unix.NFT_MSG_NEWGEN,
					netlink.Attribute{Type: unix.NFTA_GEN_ID, Data: []byte{0, 0, 0, byte(gens)}})
				reply.Header.Sequence, reply.Header.PID = req[0].Header.Sequence, req[0].Header.PID
				return []netlink.Message{reply}, nil
			}
			return nltest.Error(int(unix.ENOENT), req)
		}
		in := newNetlinkInstallerConn(func() (*nftables.Conn, error) {
			return nftables.New(nftables.WithTestDial(fake))
		})
		err := in.VerifyHostInboundOverlay(overlay18721())
		if err == nil {
			t.Fatal("VerifyHostInboundOverlay over a moving generation succeeded, want fail-closed error")
		}
		wrapped := fmt.Errorf("verify host-input fence overlay: %w", err)
		if !errors.Is(wrapped, ErrGenerationChanged) {
			t.Fatalf("errors.Is(%v, ErrGenerationChanged) = false, want true", wrapped)
		}
		var moved *GenerationChangedError
		if !errors.As(wrapped, &moved) || moved.CommitsObserved != 1 || moved.Before != 1 || moved.After != 2 {
			t.Fatalf("errors.As(*GenerationChangedError) = %#v, want {1, 1, 2}", moved)
		}
		if !strings.Contains(wrapped.Error(), wantHint) {
			t.Fatalf("error %q missing operator hint %q", wrapped.Error(), wantHint)
		}
		if gens != 2 {
			t.Fatalf("GETGEN reads = %d, want 2 (single pass, no retry)", gens)
		}
	})

	t.Run("stable-generation error never matches ErrGenerationChanged or carries hint", func(t *testing.T) {
		fake := func(req []netlink.Message) ([]netlink.Message, error) {
			if len(req) == 1 && req[0].Header.Type == getGen {
				reply := genReply18721(t, unix.NFT_MSG_NEWGEN,
					netlink.Attribute{Type: unix.NFTA_GEN_ID, Data: []byte{0, 0, 0, 7}})
				reply.Header.Sequence, reply.Header.PID = req[0].Header.Sequence, req[0].Header.PID
				return []netlink.Message{reply}, nil
			}
			return nltest.Error(int(unix.ENOENT), req)
		}
		in := newNetlinkInstallerConn(func() (*nftables.Conn, error) {
			return nftables.New(nftables.WithTestDial(fake))
		})
		err := in.VerifyHostInboundOverlay(overlay18721())
		if err == nil {
			t.Fatal("VerifyHostInboundOverlay with ENOENT succeeded, want error")
		}
		if errors.Is(err, ErrGenerationChanged) {
			t.Fatalf("stable-generation error falsely matched ErrGenerationChanged: %v", err)
		}
		if strings.Contains(err.Error(), wantHint) {
			t.Fatalf("stable-generation error falsely carried generation-race hint: %v", err)
		}
	})
}

// #18758 items 2 & 4 (live kernel netns): proves that a commit's own transit-
// fence spec change (executed by the 1 s / wake-driven transit tick outside
// applySem via InstallArmedTransitFence on xpf_transit_barrier) bumps the
// namespace-wide nf_tables generation (NFT_MSG_GETGEN) and fails a concurrent
// VerifyHostInboundOverlay on xpf_hostinbound closed with ErrGenerationChanged
// plus the operator hint — whereas an unchanged witness-carrying transit fence
// skips the kernel replace and does not collide. Also records wall-clock
// measurements for InstallHostInbound vs VerifyHostInboundOverlay on a
// 24-zone fenced table for item 4's headroom accounting.
func TestTransitFenceSpecChangeSelfCollisionAndLatency18758(t *testing.T) {
	requirePrivateNetns18721(t)
	in := NewNetlinkInstaller().(*netlinkInstaller)
	o := CanonicalHostInputFenceOverlay(HostInputFenceOverlay{
		MasterSet: []string{"st0", "st1", "st2"}, Generation: 11, PermitEpoch: 4, CloseRequestSeq: 2,
		CloseRequestKey: "11/[xfrmi:st0,st1,st2]", WatchGeneration: 11, State: "CLOSING",
	})
	spec := largeHostInboundSpec12128(24)
	spec.Overlay = &o

	t.Cleanup(func() {
		in.overlayReadbackBetweenReadsFn = nil
		_ = in.DeleteTable(HostInboundTableName)
		_ = in.RemoveTransitBarrier()
	})

	const samples = 5
	var maxInstall, maxVerify time.Duration
	for i := 0; i < samples; i++ {
		t0 := time.Now()
		if err := in.InstallHostInbound(spec); err != nil {
			t.Fatalf("sample %d InstallHostInbound: %v", i, err)
		}
		if d := time.Since(t0); d > maxInstall {
			maxInstall = d
		}
		t1 := time.Now()
		if err := in.VerifyHostInboundOverlay(o); err != nil {
			t.Fatalf("sample %d VerifyHostInboundOverlay: %v", i, err)
		}
		if d := time.Since(t1); d > maxVerify {
			maxVerify = d
		}
	}
	t.Logf("#18758 latency measurement (24-zone fenced table, %d passes): maxInstall=%v maxVerify=%v",
		samples, maxInstall, maxVerify)

	// Content mismatch on a stable generation must NEVER match ErrGenerationChanged.
	mismatch := o
	mismatch.MasterSet = []string{"st0", "st1"}
	mismatchErr := in.VerifyHostInboundOverlay(CanonicalHostInputFenceOverlay(mismatch))
	if mismatchErr == nil {
		t.Fatal("VerifyHostInboundOverlay accepted a mismatched master set")
	}
	if errors.Is(mismatchErr, ErrGenerationChanged) {
		t.Fatalf("content mismatch falsely matched ErrGenerationChanged: %v", mismatchErr)
	}
	if strings.Contains(mismatchErr.Error(), "raced the readback") {
		t.Fatalf("content mismatch falsely carried generation-race hint: %v", mismatchErr)
	}

	// Establish an armed witness-carrying forward fence (spec1).
	spec1 := ForwardFenceSpec{
		AllowedIfnames: []string{"ge-0-0-0"},
		AllowedMarks: []ForwardFenceMark{
			{Ifname: "xpf-usp1", Mark: AdjudicatedTransitMark, Mask: AdjudicatedTransitMarkMask},
		},
	}
	if err := in.InstallArmedTransitFence(spec1); err != nil && !IsTransitBarrierBridgeUnsupportedOnly(err) {
		t.Fatalf("install initial armed transit fence: %v", err)
	}

	// Control: unchanged transit fence skips the kernel replace and does NOT bump
	// the nf_tables generation mid-readback. Stay on the same locked OS thread
	// that entered the private netns (t.Run spawns a new goroutine outside it).
	in.overlayReadbackBetweenReadsFn = func() {
		if err := in.InstallArmedTransitFence(spec1); err != nil && !IsTransitBarrierBridgeUnsupportedOnly(err) {
			t.Errorf("unchanged InstallArmedTransitFence: %v", err)
		}
	}
	if err := in.VerifyHostInboundOverlay(o); err != nil {
		t.Fatalf("VerifyHostInboundOverlay collided with unchanged transit fence: %v", err)
	}
	in.overlayReadbackBetweenReadsFn = nil

	// Self-collision: a commit that changes the transit spec triggers a kernel
	// replace on xpf_transit_barrier outside applySem, bumping the namespace-wide
	// generation counter and failing VerifyHostInboundOverlay closed with
	// ErrGenerationChanged + operator hint.
	spec2 := ForwardFenceSpec{
		AllowedIfnames: []string{"ge-0-0-0", "ge-0-0-1"},
		AllowedMarks: []ForwardFenceMark{
			{Ifname: "xpf-usp1", Mark: AdjudicatedTransitMark, Mask: AdjudicatedTransitMarkMask},
		},
	}
	in.overlayReadbackBetweenReadsFn = func() {
		if err := in.InstallArmedTransitFence(spec2); err != nil && !IsTransitBarrierBridgeUnsupportedOnly(err) {
			t.Errorf("changed InstallArmedTransitFence: %v", err)
		}
	}
	err := in.VerifyHostInboundOverlay(o)
	in.overlayReadbackBetweenReadsFn = nil
	if err == nil {
		t.Fatal("VerifyHostInboundOverlay passed despite concurrent transit fence replace")
	}
	if !errors.Is(err, ErrGenerationChanged) {
		t.Fatalf("self-collision error = %v, want errors.Is ErrGenerationChanged", err)
	}
	var moved *GenerationChangedError
	if !errors.As(err, &moved) || moved.CommitsObserved == 0 {
		t.Fatalf("self-collision error = %v, want *GenerationChangedError with CommitsObserved >= 1", err)
	}
	if !strings.Contains(err.Error(), "a concurrent nftables commit raced the readback; re-run commit") {
		t.Fatalf("self-collision error %q missing operator hint", err.Error())
	}
	t.Logf("#18758 self-collision confirmed: commits_observed=%d gen=%d->%d err=%v",
		moved.CommitsObserved, moved.Before, moved.After, err)
}
