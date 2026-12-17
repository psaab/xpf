package cluster

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// TestCapabilitiesFlags2FixedIdentityMatrix20544 pins #20544/#20645:
// sendCapabilities must always emit the fixed-width capabilities payload
// (zeroing any unwired/unavailable identity fields) so a config-only or
// partially-wired sender's flags2 lands at offset 37 and flags3 lands at
// offset 38 and are never lost on decode.
//
// Fail-on-revert: omitting zero epoch/token in sendCapabilities places flags2
// at offset 21 (22-byte frame) or 29 (30-byte frame); with the pre-#20544
// receiver reading only offset 37, ConfigApplyAckCapable and all flags2
// capabilities decode as 0 and PeerConfigStale falls back to legacy NACK-only.
func TestCapabilitiesFlags2FixedIdentityMatrix20544(t *testing.T) {
	const flags2Offset = 5 + bootIncarnationLen + 8 + 8
	const flags3Offset = flags2Offset + 1
	const wantFrameLen = flags3Offset + 1

	cases := []struct {
		name  string
		boot  bootIncarnation
		epoch uint64
		token uint64
	}{
		{name: "config_only_no_epoch_no_token", boot: incA9818, epoch: 0, token: 0},
		{name: "no_identity_at_all", boot: bootIncarnation{}, epoch: 0, token: 0},
		{name: "boot_and_epoch_only", boot: incA9818, epoch: 42, token: 0},
		{name: "epoch_only_no_boot", boot: bootIncarnation{}, epoch: 42, token: 0},
		{name: "token_only_no_boot_no_epoch", boot: bootIncarnation{}, epoch: 0, token: 99},
		{name: "full_identity", boot: incA9818, epoch: 42, token: 99},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
			sender.SetLocalSnapshotProtocolVersion(8)
			sender.localIdentityOnce.Do(func() {
				sender.localIdentity = peerProcessIdentity{boot: tc.boot, epoch: tc.epoch, token: tc.token}
			})

			local, peer := net.Pipe()
			defer local.Close()
			defer peer.Close()

			frames := make(chan syncFrame, 2)
			readFramesInto(peer, frames)
			go sender.sendCapabilities(local)

			var got syncFrame
			select {
			case got = <-frames:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out reading capabilities frame")
			}
			if got.typ != syncMsgPeerCapabilities {
				t.Fatalf("frame type = %d, want %d", got.typ, syncMsgPeerCapabilities)
			}
			if len(got.payload) != wantFrameLen {
				t.Fatalf("payload len = %d, want fixed %d", len(got.payload), wantFrameLen)
			}
			if got.payload[flags2Offset] != localCapabilityFlags2 {
				t.Fatalf("payload[%d] = %#x, want localCapabilityFlags2 %#x",
					flags2Offset, got.payload[flags2Offset], localCapabilityFlags2)
			}
			if got.payload[flags3Offset] != localCapabilityFlags3 {
				t.Fatalf("payload[%d] = %#x, want localCapabilityFlags3 %#x",
					flags3Offset, got.payload[flags3Offset], localCapabilityFlags3)
			}

			// Feed directly into a fresh receiver's handlePeerCapabilities.
			recv := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
			rLocal, rPeer := net.Pipe()
			defer rLocal.Close()
			defer rPeer.Close()
			ac := &authConn{Conn: rLocal}
			recv.installConn(0, ac)

			if !recv.handlePeerCapabilities(ac, got.payload) {
				t.Fatal("handlePeerCapabilities returned false")
			}
			if gotFlags2 := recv.peerIncarnationState().peerCapabilityFlags2.Load(); gotFlags2 != uint32(localCapabilityFlags2) {
				t.Fatalf("decoded peerCapabilityFlags2 = %#x, want %#x", gotFlags2, localCapabilityFlags2)
			}
			if !recv.ConfigApplyAckCapable() {
				t.Fatal("ConfigApplyAckCapable = false, want true")
			}
			if !recv.PrimaryLivenessCapable() {
				t.Fatal("PrimaryLivenessCapable = false, want true")
			}
			if !recv.PCPLeaseSnapshotChunkMetaCapable() {
				t.Fatal("PCPLeaseSnapshotChunkMetaCapable = false, want true")
			}
			if !recv.PCPLeaseSnapshotRequestCapable() {
				t.Fatal("PCPLeaseSnapshotRequestCapable = false, want true")
			}
			wantID := peerProcessIdentity{boot: tc.boot, epoch: tc.epoch, token: tc.token}
			if ac.peerIdentity != wantID {
				t.Fatalf("decoded peerIdentity = %+v, want %+v", ac.peerIdentity, wantID)
			}
			if ac.peerIdentity.known() != wantID.known() {
				t.Fatalf("decoded known() = %v, want %v", ac.peerIdentity.known(), wantID.known())
			}

			// Verify PeerConfigStale treats this peer as ACK-capable (not
			// legacy NACK-only): an unacked sent config must report stale.
			recv.recordLastSentConfigGen(7)
			if stale, _ := recv.PeerConfigStale(); !stale {
				t.Fatal("PeerConfigStale = false for unacked config on ACK-capable peer, want true")
			}
		})
	}
}

// TestCapabilitiesFlags2LegacyAndExtensionCompatibility20544 pins receiver
// handling of trailing extension bytes (#18116), rolling-upgrade pre-#20544
// shortened frames (6/22/30 bytes), and pre-#16756 legacy frames (5/21/29/37).
func TestCapabilitiesFlags2LegacyAndExtensionCompatibility20544(t *testing.T) {
	makeBase := func(size int) []byte {
		p := make([]byte, size)
		binary.LittleEndian.PutUint16(p[:2], 8)
		p[2] = localCapabilityFlags
		binary.LittleEndian.PutUint16(p[3:5], SessionSyncWireVersion)
		return p
	}

	// Trailing extension bytes after fixed offset 37 must not corrupt flags2 (#18116).
	ext := makeBase(5 + bootIncarnationLen + 8 + 8 + 1 + 4)
	ext[5+bootIncarnationLen+8+8] = localCapabilityFlags2
	ext[len(ext)-1] = 0 // trailing extension byte is zero
	recvExt := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	if !recvExt.handlePeerCapabilities(nil, ext) {
		t.Fatal("extended frame rejected")
	}
	if !recvExt.ConfigApplyAckCapable() {
		t.Fatal("extended frame lost flags2 at fixed offset 37")
	}

	// Rolling-upgrade pre-#20544 shortened frames (6, 22, 30 bytes) preserve flags2.
	for _, length := range []int{6, 22, 30} {
		p := makeBase(length)
		p[length-1] = localCapabilityFlags2
		recv := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
		if !recv.handlePeerCapabilities(nil, p) {
			t.Fatalf("shortened len=%d frame rejected", length)
		}
		if !recv.ConfigApplyAckCapable() {
			t.Fatalf("shortened len=%d rolling-upgrade frame lost flags2", length)
		}
	}

	// Pre-#16756 legacy lengths (5, 21, 29, 37 bytes) must still decode flags2 == 0.
	for _, length := range []int{5, 21, 29, 37} {
		p := makeBase(length)
		if length > 5 {
			p[length-1] = 0xff // identity byte, NOT flags2
		}
		recv := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
		if !recv.handlePeerCapabilities(nil, p) {
			t.Fatalf("legacy len=%d frame rejected", length)
		}
		if recv.ConfigApplyAckCapable() {
			t.Fatalf("legacy len=%d frame falsely decoded flags2", length)
		}
	}
}
