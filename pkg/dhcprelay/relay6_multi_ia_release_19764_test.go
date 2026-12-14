package dhcprelay

import (
	"testing"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
)

func buildMultiIARequest19764(t *testing.T, msgType dhcpv6.MessageType, xid dhcpv6.TransactionID, ias ...dhcpv6.Option) *dhcpv6.Message {
	t.Helper()
	msg, err := dhcpv6.NewMessage()
	if err != nil {
		t.Fatalf("dhcpv6.NewMessage: %v", err)
	}
	msg.MessageType = msgType
	msg.TransactionID = xid
	msg.AddOption(dhcpv6.OptClientID(&dhcpv6.DUIDLL{
		HWType:        iana.HWTypeEthernet,
		LinkLayerAddr: []byte{0x02, 0x19, 0x76, 0x04, 0x00, 0x01},
	}))
	for _, ia := range ias {
		msg.AddOption(ia)
	}
	return msg
}

func buildReplyWithIAs19764(t *testing.T, req *dhcpv6.Message, innerType dhcpv6.MessageType, ias ...dhcpv6.Option) *dhcpv6.Message {
	t.Helper()
	rep, err := dhcpv6.NewMessage()
	if err != nil {
		t.Fatalf("dhcpv6.NewMessage: %v", err)
	}
	rep.MessageType = innerType
	rep.TransactionID = req.TransactionID
	rep.AddOption(dhcpv6.OptClientID(req.Options.ClientID()))
	rep.AddOption(dhcpv6.OptServerID(&dhcpv6.DUIDLL{
		HWType:        iana.HWTypeEthernet,
		LinkLayerAddr: []byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}))
	rep.AddOption(&dhcpv6.OptStatusCode{StatusCode: iana.StatusSuccess})
	for _, ia := range ias {
		rep.AddOption(ia)
	}
	return rep
}

func TestRelay6MultiIAReleaseAndDeclineSubsetReplies19764(t *testing.T) {
	iaNA1 := &dhcpv6.OptIANA{IaId: [4]byte{0, 0, 0, 1}}
	iaNA2 := &dhcpv6.OptIANA{IaId: [4]byte{0, 0, 0, 2}}
	iaNA2NoBinding := &dhcpv6.OptIANA{
		IaId:    [4]byte{0, 0, 0, 2},
		Options: dhcpv6.IdentityOptions{Options: dhcpv6.Options{&dhcpv6.OptStatusCode{StatusCode: iana.StatusNoBinding}}},
	}
	iaPD5 := &dhcpv6.OptIAPD{IaId: [4]byte{0, 0, 0, 5}}
	iaPD5NoBinding := &dhcpv6.OptIAPD{
		IaId:    [4]byte{0, 0, 0, 5},
		Options: dhcpv6.PDOptions{Options: dhcpv6.Options{&dhcpv6.OptStatusCode{StatusCode: iana.StatusNoBinding}}},
	}
	iaNA99 := &dhcpv6.OptIANA{IaId: [4]byte{0, 0, 0, 99}}
	iaPD2 := &dhcpv6.OptIAPD{IaId: [4]byte{0, 0, 0, 2}}
	seventeenIAs := make([]dhcpv6.Option, 17)
	for idx := range seventeenIAs {
		seventeenIAs[idx] = &dhcpv6.OptIANA{IaId: [4]byte{0, 0, 0, byte(idx + 1)}}
	}
	iaNA17NoBinding := &dhcpv6.OptIANA{
		IaId:    [4]byte{0, 0, 0, 17},
		Options: dhcpv6.IdentityOptions{Options: dhcpv6.Options{&dhcpv6.OptStatusCode{StatusCode: iana.StatusNoBinding}}},
	}

	cases := []struct {
		name         string
		reqType      dhcpv6.MessageType
		reqIAs       []dhcpv6.Option
		replyType    dhcpv6.MessageType
		replyIAs     []dhcpv6.Option
		replyPeer    []byte
		wantForward  bool
		wantDropNoRq uint64
		wantDropInv  uint64
	}{
		{
			name:        "Release_OnlyHigherFailedIANA2_Forwarded",
			reqType:     dhcpv6.MessageTypeRelease,
			reqIAs:      []dhcpv6.Option{iaNA1, iaNA2, iaPD5},
			replyType:   dhcpv6.MessageTypeReply,
			replyIAs:    []dhcpv6.Option{iaNA2NoBinding},
			wantForward: true,
		},
		{
			name:        "Release_OnlyHigherIAPD5_Forwarded",
			reqType:     dhcpv6.MessageTypeRelease,
			reqIAs:      []dhcpv6.Option{iaNA1, iaNA2, iaPD5},
			replyType:   dhcpv6.MessageTypeReply,
			replyIAs:    []dhcpv6.Option{iaPD5NoBinding},
			wantForward: true,
		},
		{
			name:        "Release_NonLowestSubset_IANA2AndIAPD5_Forwarded",
			reqType:     dhcpv6.MessageTypeRelease,
			reqIAs:      []dhcpv6.Option{iaNA1, iaNA2, iaPD5},
			replyType:   dhcpv6.MessageTypeReply,
			replyIAs:    []dhcpv6.Option{iaNA2NoBinding, iaPD5NoBinding},
			wantForward: true,
		},
		{
			name:        "Release_IALessControl_Forwarded",
			reqType:     dhcpv6.MessageTypeRelease,
			reqIAs:      []dhcpv6.Option{iaNA1, iaNA2, iaPD5},
			replyType:   dhcpv6.MessageTypeReply,
			replyIAs:    nil,
			wantForward: true,
		},
		{
			name:        "Release_CompleteEchoControl_Forwarded",
			reqType:     dhcpv6.MessageTypeRelease,
			reqIAs:      []dhcpv6.Option{iaNA1, iaNA2, iaPD5},
			replyType:   dhcpv6.MessageTypeReply,
			replyIAs:    []dhcpv6.Option{iaNA1, iaNA2, iaPD5},
			wantForward: true,
		},
		{
			name:         "Release_UnrequestedIA99Only_Dropped",
			reqType:      dhcpv6.MessageTypeRelease,
			reqIAs:       []dhcpv6.Option{iaNA1, iaNA2},
			replyType:    dhcpv6.MessageTypeReply,
			replyIAs:     []dhcpv6.Option{iaNA99},
			wantForward:  false,
			wantDropNoRq: 1,
		},
		{
			name:         "Release_LowestRequestedPlusUnrequestedIA99_Dropped",
			reqType:      dhcpv6.MessageTypeRelease,
			reqIAs:       []dhcpv6.Option{iaNA1, iaNA2},
			replyType:    dhcpv6.MessageTypeReply,
			replyIAs:     []dhcpv6.Option{iaNA1, iaNA99},
			wantForward:  false,
			wantDropNoRq: 1,
		},
		{
			name:         "Release_WrongIATypeSameIAID_Dropped",
			reqType:      dhcpv6.MessageTypeRelease,
			reqIAs:       []dhcpv6.Option{iaNA1, iaNA2},
			replyType:    dhcpv6.MessageTypeReply,
			replyIAs:     []dhcpv6.Option{iaPD2},
			wantForward:  false,
			wantDropNoRq: 1,
		},
		{
			name:         "Release_SubsetPeerMismatch_Dropped",
			reqType:      dhcpv6.MessageTypeRelease,
			reqIAs:       []dhcpv6.Option{iaNA1, iaNA2},
			replyType:    dhcpv6.MessageTypeReply,
			replyIAs:     []dhcpv6.Option{iaNA2NoBinding},
			replyPeer:    relay14599Peer,
			wantForward:  false,
			wantDropNoRq: 1,
		},
		{
			name:        "Release_SubsetWrongInnerTypeAdvertise_Dropped",
			reqType:     dhcpv6.MessageTypeRelease,
			reqIAs:      []dhcpv6.Option{iaNA1, iaNA2},
			replyType:   dhcpv6.MessageTypeAdvertise,
			replyIAs:    []dhcpv6.Option{iaNA2NoBinding},
			wantForward: false,
			wantDropInv: 1,
		},
		{
			name:        "Decline_OnlyHigherFailedIANA2_Forwarded",
			reqType:     dhcpv6.MessageTypeDecline,
			reqIAs:      []dhcpv6.Option{iaNA1, iaNA2},
			replyType:   dhcpv6.MessageTypeReply,
			replyIAs:    []dhcpv6.Option{iaNA2NoBinding},
			wantForward: true,
		},
		{
			name:         "Decline_UnrequestedIA99_Dropped",
			reqType:      dhcpv6.MessageTypeDecline,
			reqIAs:       []dhcpv6.Option{iaNA1, iaNA2},
			replyType:    dhcpv6.MessageTypeReply,
			replyIAs:     []dhcpv6.Option{iaNA99},
			wantForward:  false,
			wantDropNoRq: 1,
		},
		{
			name:         "Request_NonLowestSubset_StillDropped",
			reqType:      dhcpv6.MessageTypeRequest,
			reqIAs:       []dhcpv6.Option{iaNA1, iaNA2},
			replyType:    dhcpv6.MessageTypeReply,
			replyIAs:     []dhcpv6.Option{iaNA2},
			wantForward:  false,
			wantDropNoRq: 1,
		},
		{
			name:        "Release_17IAs_FullEcho_Forwarded",
			reqType:     dhcpv6.MessageTypeRelease,
			reqIAs:      seventeenIAs,
			replyType:   dhcpv6.MessageTypeReply,
			replyIAs:    seventeenIAs,
			wantForward: true,
		},
		{
			name:        "Decline_17IAs_FullEcho_Forwarded",
			reqType:     dhcpv6.MessageTypeDecline,
			reqIAs:      seventeenIAs,
			replyType:   dhcpv6.MessageTypeReply,
			replyIAs:    seventeenIAs,
			wantForward: true,
		},
		{
			name:        "Release_17IAs_SubsetWithinFirst16_Forwarded",
			reqType:     dhcpv6.MessageTypeRelease,
			reqIAs:      seventeenIAs,
			replyType:   dhcpv6.MessageTypeReply,
			replyIAs:    []dhcpv6.Option{iaNA2NoBinding},
			wantForward: true,
		},
		{
			name:        "Release_17IAs_IALessSuccess_Forwarded",
			reqType:     dhcpv6.MessageTypeRelease,
			reqIAs:      seventeenIAs,
			replyType:   dhcpv6.MessageTypeReply,
			replyIAs:    nil,
			wantForward: true,
		},
		{
			name:         "Release_17IAs_SubsetBeyond16Bound_FailClosed",
			reqType:      dhcpv6.MessageTypeRelease,
			reqIAs:       seventeenIAs,
			replyType:    dhcpv6.MessageTypeReply,
			replyIAs:     []dhcpv6.Option{iaNA17NoBinding},
			wantForward:  false,
			wantDropNoRq: 1,
		},
		{
			name:         "Release_2IAs_17IAReplyOverflow_Dropped",
			reqType:      dhcpv6.MessageTypeRelease,
			reqIAs:       []dhcpv6.Option{iaNA1, iaNA2},
			replyType:    dhcpv6.MessageTypeReply,
			replyIAs:     seventeenIAs,
			wantForward:  false,
			wantDropNoRq: 1,
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			relay := relay14599Relay()
			client := newFakeConn()
			defer client.Close()

			req := buildMultiIARequest19764(t, tc.reqType, dhcpv6.TransactionID{0x19, 0x76, byte(i + 1)}, tc.reqIAs...)
			armDHCPV6ReplyFrom(t, relay, req, relay14599Client)

			reply := buildReplyWithIAs19764(t, req, tc.replyType, tc.replyIAs...)
			peer := relay14599Client
			if tc.replyPeer != nil {
				peer = tc.replyPeer
			}
			relay14599Deliver(relay, client, reply, peer)

			wantWrites := 0
			if tc.wantForward {
				wantWrites = 1
			}
			if got := client.writeCount(); got != wantWrites {
				t.Errorf("client writes = %d, want %d (forwarded=%d dropNoReq=%d dropInv=%d)",
					got, wantWrites, relay.repliesForwarded.Load(),
					relay.repliesDroppedNoRequest.Load(), relay.repliesDroppedInvalid.Load())
			}
			if got := relay.repliesDroppedNoRequest.Load(); got != tc.wantDropNoRq {
				t.Errorf("repliesDroppedNoRequest = %d, want %d", got, tc.wantDropNoRq)
			}
			if got := relay.repliesDroppedInvalid.Load(); got != tc.wantDropInv {
				t.Errorf("repliesDroppedInvalid = %d, want %d", got, tc.wantDropInv)
			}
		})
	}
}
