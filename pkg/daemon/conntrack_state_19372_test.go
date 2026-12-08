package daemon

import (
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestUserspaceSessionFromDeltaPropagatesTrueState19372(t *testing.T) {
	zoneIDs := map[string]uint32{"trust": 1, "untrust": 2}

	cases := []struct {
		name      string
		proto     uint8
		closeCls  uint8
		handshake uint8
		fwdPkts   uint64
		revPkts   uint64
		wantState uint8
	}{
		{
			name:      "tcp opening maps to SYN_SENT",
			proto:     6,
			handshake: dataplane.TCPHandshakeStateOpening,
			wantState: dataplane.SessStateSynSent,
		},
		{
			name:      "tcp handshake pending maps to SYN_RECV",
			proto:     6,
			handshake: dataplane.TCPHandshakeStateHandshakePending,
			wantState: dataplane.SessStateSynRecv,
		},
		{
			name:      "tcp syn-ack-first pending maps to SYN_RECV",
			proto:     6,
			handshake: dataplane.TCPHandshakeStateSynAckFirstPending,
			wantState: dataplane.SessStateSynRecv,
		},
		{
			name:      "tcp established maps to Established",
			proto:     6,
			handshake: dataplane.TCPHandshakeStateEstablished,
			wantState: dataplane.SessStateEstablished,
		},
		{
			name:      "tcp legacy absent handshake keeps Established",
			proto:     6,
			handshake: dataplane.TCPHandshakeStateAbsent,
			wantState: dataplane.SessStateEstablished,
		},
		{
			name:      "tcp closing maps to FIN_WAIT over handshake",
			proto:     6,
			closeCls:  1,
			handshake: dataplane.TCPHandshakeStateOpening,
			wantState: dataplane.SessStateFINWait,
		},
		{
			name:      "tcp time_wait maps to TIME_WAIT",
			proto:     6,
			closeCls:  2,
			handshake: dataplane.TCPHandshakeStateEstablished,
			wantState: dataplane.SessStateTimeWait,
		},
		{
			name:      "tcp reset maps to Closed over handshake",
			proto:     6,
			closeCls:  3,
			handshake: dataplane.TCPHandshakeStateHandshakePending,
			wantState: dataplane.SessStateClosed,
		},
		{
			name:      "udp unreplied maps to New",
			proto:     17,
			fwdPkts:   1,
			revPkts:   0,
			wantState: dataplane.SessStateNew,
		},
		{
			name:      "udp replied maps to Established",
			proto:     17,
			fwdPkts:   1,
			revPkts:   1,
			wantState: dataplane.SessStateEstablished,
		},
		{
			name:      "icmp unreplied maps to New",
			proto:     1,
			fwdPkts:   1,
			revPkts:   0,
			wantState: dataplane.SessStateNew,
		},
		{
			name:      "icmp replied maps to Established",
			proto:     1,
			fwdPkts:   1,
			revPkts:   2,
			wantState: dataplane.SessStateEstablished,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d4 := dpuserspace.SessionDeltaInfo{
				AddrFamily:        dataplane.AFInet,
				Protocol:          tc.proto,
				SrcIP:             "10.0.61.102",
				DstIP:             "172.16.80.200",
				SrcPort:           41937,
				DstPort:           443,
				IngressZone:       "trust",
				EgressZone:        "untrust",
				IngressZoneID:     1,
				EgressZoneID:      2,
				TCPCloseClass:     tc.closeCls,
				TCPHandshakeState: tc.handshake,
				FwdPackets:        tc.fwdPkts,
				RevPackets:        tc.revPkts,
			}
			_, v4, ok := userspaceSessionFromDeltaV4(d4, zoneIDs)
			if !ok {
				t.Fatalf("userspaceSessionFromDeltaV4 returned !ok")
			}
			if v4.State != tc.wantState {
				t.Fatalf("v4 State = %d, want %d", v4.State, tc.wantState)
			}

			d6 := d4
			d6.AddrFamily = dataplane.AFInet6
			d6.SrcIP = "2001:db8:1::102"
			d6.DstIP = "2001:db8:80::200"
			if tc.proto == 1 {
				d6.Protocol = 58
			}
			_, v6, ok := userspaceSessionFromDeltaV6(d6, zoneIDs)
			if !ok {
				t.Fatalf("userspaceSessionFromDeltaV6 returned !ok")
			}
			if v6.State != tc.wantState {
				t.Fatalf("v6 State = %d, want %d", v6.State, tc.wantState)
			}
		})
	}
}
