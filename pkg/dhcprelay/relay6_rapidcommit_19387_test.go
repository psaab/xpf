package dhcprelay

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/psaab/xpf/pkg/config"
)

// #19387 regression: RFC 8415 §18.2.1/§18.2.10.1/§18.3.1 Rapid Commit lets a
// client include Option 14 (OPTION_RAPID_COMMIT) in Solicit and accept either
// an Advertise (non-rapid-commit server) or a committed Reply carrying Option
// 14. Before this fix, serverReplyTypeAllowed admitted only Advertise for
// Solicit, dropping every Rapid-Commit Reply as RepliesDroppedInvalid while
// the upstream server committed leases the client never received.

var (
	relay19387Server  = &net.UDPAddr{IP: net.ParseIP("2001:db8::5"), Port: dhcpv6RelayPort}
	relay19387Server2 = &net.UDPAddr{IP: net.ParseIP("2001:db8::6"), Port: dhcpv6RelayPort}
	relay19387Client  = net.ParseIP("fe80::10")
	relay19387Link    = net.ParseIP("2001:db8:1::1")
)

type notifyWriteConn19387 struct {
	*fakeConn
	written chan struct{}
}

func newNotifyWriteConn19387() *notifyWriteConn19387 {
	return &notifyWriteConn19387{
		fakeConn: newFakeConn(),
		written:  make(chan struct{}, 16),
	}
}

func (c *notifyWriteConn19387) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.fakeConn.WriteTo(p, addr)
	if err == nil {
		select {
		case c.written <- struct{}{}:
		default:
		}
	}
	return n, err
}

func relay19387Relay() *dhcpV6Relay {
	return &dhcpV6Relay{
		ifaceName:  "wan0",
		kernelName: "wan0",
		pending:    newPendingTableOf[pending6Key, pending6Entry](8, pendingTTL, time.Now),
	}
}

func relay19387CloneMsg(t *testing.T, base *dhcpv6.Message, msgType dhcpv6.MessageType, withRapidCommit bool) *dhcpv6.Message {
	t.Helper()
	cp := &dhcpv6.Message{
		MessageType:   msgType,
		TransactionID: base.TransactionID,
	}
	for _, opt := range base.Options.Options {
		if opt.Code() == dhcpv6.OptionRapidCommit {
			continue
		}
		cp.AddOption(opt)
	}
	if withRapidCommit {
		dhcpv6.WithRapidCommit(cp)
	}
	return cp
}

func relay19387Deliver(t *testing.T, relay *dhcpV6Relay, client net.PacketConn, inner dhcpv6.DHCPv6, srv *net.UDPAddr, allowed []*net.UDPAddr) {
	t.Helper()
	outer := relay14181Reply(t, inner, relay19387Client, "wan0")
	processDHCPV6ServerPacket(relay, client, outer, srv, allowed, []byte("wan0"), false)
}

func TestRelayRapidCommitSolicitReplyForwarded19387(t *testing.T) {
	t.Run("ArmedHelper", func(t *testing.T) {
		relay := relay19387Relay()
		client := newFakeConn()
		defer client.Close()

		solicit := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, 0x01})
		dhcpv6.WithRapidCommit(solicit)
		armDHCPV6ReplyFrom(t, relay, solicit, relay19387Client)

		replyInner := relay19387CloneMsg(t, solicit, dhcpv6.MessageTypeReply, true)
		relay19387Deliver(t, relay, client, replyInner, relay19387Server, []*net.UDPAddr{relay19387Server})

		if got := client.writeCount(); got != 1 {
			t.Fatalf("Rapid-Commit Reply client writes=%d want 1", got)
		}
		if got := relay.repliesForwarded.Load(); got != 1 {
			t.Fatalf("RepliesForwarded=%d want 1", got)
		}
		if got := relay.repliesDroppedInvalid.Load(); got != 0 {
			t.Fatalf("RepliesDroppedInvalid=%d want 0", got)
		}
		if got := relay.repliesDroppedNoRequest.Load(); got != 0 {
			t.Fatalf("RepliesDroppedNoRequest=%d want 0", got)
		}
		decoded, err := dhcpv6.FromBytes(client.firstWrite(t))
		if err != nil {
			t.Fatalf("decode forwarded Reply: %v", err)
		}
		opt := decoded.GetOneOption(dhcpv6.OptionRapidCommit)
		if decoded.Type() != dhcpv6.MessageTypeReply || opt == nil || len(opt.ToBytes()) != 0 {
			t.Fatalf("forwarded inner type=%v rapidCommitOpt=%v, want Reply with zero-length OptionRapidCommit",
				decoded.Type(), opt)
		}
	})

	t.Run("LiveClientLoop", func(t *testing.T) {
		relay := relay19387Relay()
		client := newFakeDHCPV6Conn()
		client.srcAddr = &net.UDPAddr{IP: relay19387Client, Port: dhcpv6ClientPort}
		serverConn := newNotifyWriteConn19387()
		manager := newDHCPV6Manager()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			manager.runDHCPV6ClientLoop(ctx, relay, client, serverConn, relay19387Link, []*net.UDPAddr{relay19387Server}, nil)
			close(done)
		}()
		defer func() {
			cancel()
			_ = client.Close()
			_ = serverConn.Close()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("DHCPv6 client loop did not stop")
			}
		}()

		solicit := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, 0x02})
		dhcpv6.WithRapidCommit(solicit)
		client.push(solicit.ToBytes())
		select {
		case <-serverConn.written:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for Relay-Forw upstream write")
		}

		key, ok := pending6KeyFor(solicit)
		if !ok {
			t.Fatal("pending6KeyFor failed")
		}
		if _, bound := relay.pending.lookup(key); !bound {
			t.Fatal("forwarded Rapid-Commit Solicit has no pending entry")
		}

		replyInner := relay19387CloneMsg(t, solicit, dhcpv6.MessageTypeReply, true)
		relay19387Deliver(t, relay, client, replyInner, relay19387Server, []*net.UDPAddr{relay19387Server})
		if got := client.writeCount(); got != 1 {
			t.Fatalf("live-loop Rapid-Commit Reply writes=%d want 1", got)
		}
		if got := relay.repliesForwarded.Load(); got != 1 {
			t.Fatalf("RepliesForwarded=%d want 1", got)
		}
		if got := relay.repliesDroppedInvalid.Load(); got != 0 {
			t.Fatalf("RepliesDroppedInvalid=%d want 0", got)
		}
	})
}

func TestRelayRapidCommitSolicitAdvertiseFallback19387(t *testing.T) {
	t.Run("SingleServerAdvertise", func(t *testing.T) {
		relay := relay19387Relay()
		client := newFakeConn()
		defer client.Close()

		solicit := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, 0x10})
		dhcpv6.WithRapidCommit(solicit)
		armDHCPV6ReplyFrom(t, relay, solicit, relay19387Client)

		adv := relay19387CloneMsg(t, solicit, dhcpv6.MessageTypeAdvertise, false)
		relay19387Deliver(t, relay, client, adv, relay19387Server, []*net.UDPAddr{relay19387Server})

		if got := client.writeCount(); got != 1 {
			t.Fatalf("Advertise fallback writes=%d want 1", got)
		}
		if got := relay.repliesForwarded.Load(); got != 1 {
			t.Fatalf("RepliesForwarded=%d want 1", got)
		}
		if got := relay.repliesDroppedInvalid.Load(); got != 0 {
			t.Fatalf("RepliesDroppedInvalid=%d want 0", got)
		}
	})

	t.Run("MultiServerReplyAndAdvertiseBothForwarded", func(t *testing.T) {
		allowed := []*net.UDPAddr{relay19387Server, relay19387Server2}
		for _, order := range []string{"ReplyThenAdvertise", "AdvertiseThenReply"} {
			t.Run(order, func(t *testing.T) {
				relay := relay19387Relay()
				client := newFakeConn()
				defer client.Close()

				solicit := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, 0x11})
				dhcpv6.WithRapidCommit(solicit)
				armDHCPV6ReplyFrom(t, relay, solicit, relay19387Client)

				rapidReply := relay19387CloneMsg(t, solicit, dhcpv6.MessageTypeReply, true)
				adv := relay19387CloneMsg(t, solicit, dhcpv6.MessageTypeAdvertise, false)
				if order == "ReplyThenAdvertise" {
					relay19387Deliver(t, relay, client, rapidReply, relay19387Server, allowed)
					relay19387Deliver(t, relay, client, adv, relay19387Server2, allowed)
				} else {
					relay19387Deliver(t, relay, client, adv, relay19387Server2, allowed)
					relay19387Deliver(t, relay, client, rapidReply, relay19387Server, allowed)
				}
				if got := client.writeCount(); got != 2 {
					t.Fatalf("%s client writes=%d want 2 (pending entry stays non-consuming for multi-server fallback)", order, got)
				}
				if got := relay.repliesForwarded.Load(); got != 2 {
					t.Fatalf("%s RepliesForwarded=%d want 2", order, got)
				}
				if got := relay.repliesDroppedInvalid.Load(); got != 0 {
					t.Fatalf("%s RepliesDroppedInvalid=%d want 0", order, got)
				}
			})
		}
	})
}

func TestRelayRapidCommitSolicitReplyWithoutOption14Rejected19387(t *testing.T) {
	t.Run("ReplyMissingOption14", func(t *testing.T) {
		relay := relay19387Relay()
		client := newFakeConn()
		defer client.Close()

		solicit := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, 0x20})
		dhcpv6.WithRapidCommit(solicit)
		armDHCPV6ReplyFrom(t, relay, solicit, relay19387Client)

		replyNoRC := relay19387CloneMsg(t, solicit, dhcpv6.MessageTypeReply, false)
		relay19387Deliver(t, relay, client, replyNoRC, relay19387Server, []*net.UDPAddr{relay19387Server})

		if got := client.writeCount(); got != 0 {
			t.Fatalf("Reply without OptionRapidCommit was forwarded: writes=%d want 0", got)
		}
		if got := relay.repliesForwarded.Load(); got != 0 {
			t.Fatalf("RepliesForwarded=%d want 0", got)
		}
		if got := relay.repliesDroppedInvalid.Load(); got != 1 {
			t.Fatalf("RepliesDroppedInvalid=%d want 1", got)
		}
	})

	t.Run("ReplyMalformedNonEmptyOption14", func(t *testing.T) {
		relay := relay19387Relay()
		client := newFakeConn()
		defer client.Close()

		solicit := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, 0x21})
		dhcpv6.WithRapidCommit(solicit)
		armDHCPV6ReplyFrom(t, relay, solicit, relay19387Client)

		replyBadRC := relay19387CloneMsg(t, solicit, dhcpv6.MessageTypeReply, false)
		replyBadRC.AddOption(&dhcpv6.OptionGeneric{OptionCode: dhcpv6.OptionRapidCommit, OptionData: []byte{0x01}})
		relay19387Deliver(t, relay, client, replyBadRC, relay19387Server, []*net.UDPAddr{relay19387Server})

		if got := client.writeCount(); got != 0 || relay.repliesForwarded.Load() != 0 {
			t.Fatalf("Reply with malformed non-empty Option 14 was forwarded: writes=%d forwarded=%d",
				client.writeCount(), relay.repliesForwarded.Load())
		}
		if got := relay.repliesDroppedInvalid.Load(); got != 1 {
			t.Fatalf("RepliesDroppedInvalid=%d want 1", got)
		}
	})

	t.Run("SolicitMalformedNonEmptyOption14", func(t *testing.T) {
		relay := relay19387Relay()
		client := newFakeConn()
		defer client.Close()

		solicit := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, 0x22})
		solicit.AddOption(&dhcpv6.OptionGeneric{OptionCode: dhcpv6.OptionRapidCommit, OptionData: []byte{0xff}})
		armDHCPV6ReplyFrom(t, relay, solicit, relay19387Client)

		replyRC := relay19387CloneMsg(t, solicit, dhcpv6.MessageTypeReply, true)
		relay19387Deliver(t, relay, client, replyRC, relay19387Server, []*net.UDPAddr{relay19387Server})

		if got := client.writeCount(); got != 0 || relay.repliesForwarded.Load() != 0 {
			t.Fatalf("Reply to malformed non-empty Option 14 Solicit was forwarded: writes=%d forwarded=%d",
				client.writeCount(), relay.repliesForwarded.Load())
		}
		if got := relay.repliesDroppedInvalid.Load(); got != 1 {
			t.Fatalf("RepliesDroppedInvalid=%d want 1", got)
		}
	})

	t.Run("DuplicateOrSmuggledOption14WireRoundTrip", func(t *testing.T) {
		wireRoundTrip := func(t *testing.T, msg *dhcpv6.Message) dhcpv6.DHCPv6 {
			t.Helper()
			decoded, err := dhcpv6.FromBytes(msg.ToBytes())
			if err != nil {
				t.Fatalf("dhcpv6.FromBytes: %v", err)
			}
			return decoded
		}
		patterns := []struct {
			name    string
			optLens [][]byte
		}{
			{"ZeroThenNonEmpty", [][]byte{nil, {0x01}}},
			{"NonEmptyThenZero", [][]byte{{0x01}, nil}},
			{"DuplicateZero", [][]byte{nil, nil}},
		}
		for i, pat := range patterns {
			t.Run("Reply/"+pat.name, func(t *testing.T) {
				relay := relay19387Relay()
				client := newFakeConn()
				defer client.Close()

				solicit := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, byte(0x24 + i)})
				dhcpv6.WithRapidCommit(solicit)
				armDHCPV6ReplyFrom(t, relay, wireRoundTrip(t, solicit), relay19387Client)

				replyDup := relay19387CloneMsg(t, solicit, dhcpv6.MessageTypeReply, false)
				for _, data := range pat.optLens {
					replyDup.AddOption(&dhcpv6.OptionGeneric{OptionCode: dhcpv6.OptionRapidCommit, OptionData: data})
				}
				relay19387Deliver(t, relay, client, wireRoundTrip(t, replyDup), relay19387Server, []*net.UDPAddr{relay19387Server})

				if got := client.writeCount(); got != 0 || relay.repliesForwarded.Load() != 0 {
					t.Fatalf("Reply with %s Option 14 was forwarded: writes=%d forwarded=%d",
						pat.name, client.writeCount(), relay.repliesForwarded.Load())
				}
				if got := relay.repliesDroppedInvalid.Load(); got != 1 {
					t.Fatalf("Reply with %s Option 14 RepliesDroppedInvalid=%d want 1", pat.name, got)
				}
			})

			t.Run("Solicit/"+pat.name, func(t *testing.T) {
				relay := relay19387Relay()
				client := newFakeConn()
				defer client.Close()

				solicit := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, byte(0x28 + i)})
				for _, data := range pat.optLens {
					solicit.AddOption(&dhcpv6.OptionGeneric{OptionCode: dhcpv6.OptionRapidCommit, OptionData: data})
				}
				armDHCPV6ReplyFrom(t, relay, wireRoundTrip(t, solicit), relay19387Client)

				replyRC := relay19387CloneMsg(t, solicit, dhcpv6.MessageTypeReply, true)
				relay19387Deliver(t, relay, client, wireRoundTrip(t, replyRC), relay19387Server, []*net.UDPAddr{relay19387Server})

				if got := client.writeCount(); got != 0 || relay.repliesForwarded.Load() != 0 {
					t.Fatalf("Reply to Solicit with %s Option 14 was forwarded: writes=%d forwarded=%d",
						pat.name, client.writeCount(), relay.repliesForwarded.Load())
				}
				if got := relay.repliesDroppedInvalid.Load(); got != 1 {
					t.Fatalf("Solicit with %s Option 14 RepliesDroppedInvalid=%d want 1", pat.name, got)
				}
			})
		}
	})
}

func TestRelayNonRapidCommitSolicitReplyRejected19387(t *testing.T) {
	cases := []struct {
		name           string
		replyWithOpt14 bool
		xidLastByte    byte
	}{
		{"ReplyWithoutOption14", false, 0x30},
		{"ReplyWithOption14", true, 0x31},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			relay := relay19387Relay()
			client := newFakeConn()
			defer client.Close()

			solicit := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, tc.xidLastByte})
			armDHCPV6ReplyFrom(t, relay, solicit, relay19387Client)

			reply := relay19387CloneMsg(t, solicit, dhcpv6.MessageTypeReply, tc.replyWithOpt14)
			relay19387Deliver(t, relay, client, reply, relay19387Server, []*net.UDPAddr{relay19387Server})

			if got := client.writeCount(); got != 0 || relay.repliesForwarded.Load() != 0 {
				t.Fatalf("%s forwarded Reply to non-Rapid-Commit Solicit: writes=%d forwarded=%d",
					tc.name, client.writeCount(), relay.repliesForwarded.Load())
			}
			if got := relay.repliesDroppedInvalid.Load(); got != 1 {
				t.Fatalf("%s RepliesDroppedInvalid=%d want 1", tc.name, got)
			}

			// Control: Advertise answering the same non-Rapid-Commit Solicit still forwards.
			adv := relay19387CloneMsg(t, solicit, dhcpv6.MessageTypeAdvertise, false)
			relay19387Deliver(t, relay, client, adv, relay19387Server, []*net.UDPAddr{relay19387Server})
			if got := client.writeCount(); got != 1 || relay.repliesForwarded.Load() != 1 {
				t.Fatalf("%s control Advertise writes=%d forwarded=%d, want 1/1",
					tc.name, client.writeCount(), relay.repliesForwarded.Load())
			}
		})
	}
}

func TestRelayRapidCommitRejectsReconfigureAndMismatchedTypes19387(t *testing.T) {
	t.Run("RapidCommitSolicitRejectsNonAdvertiseNonReplyTypes", func(t *testing.T) {
		relay := relay19387Relay()
		client := newFakeConn()
		defer client.Close()

		solicit := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, 0x40})
		dhcpv6.WithRapidCommit(solicit)
		armDHCPV6ReplyFrom(t, relay, solicit, relay19387Client)

		badInners := []struct {
			name    string
			msgType dhcpv6.MessageType
			withRC  bool
		}{
			{"ReconfigureWithoutRC", dhcpv6.MessageTypeReconfigure, false},
			{"ReconfigureWithRC", dhcpv6.MessageTypeReconfigure, true},
			{"SolicitWithRC", dhcpv6.MessageTypeSolicit, true},
			{"RequestWithRC", dhcpv6.MessageTypeRequest, true},
			{"RenewWithRC", dhcpv6.MessageTypeRenew, true},
			{"ReleaseWithRC", dhcpv6.MessageTypeRelease, true},
		}
		for i, tc := range badInners {
			inner := relay19387CloneMsg(t, solicit, tc.msgType, tc.withRC)
			relay19387Deliver(t, relay, client, inner, relay19387Server, []*net.UDPAddr{relay19387Server})
			if got := client.writeCount(); got != 0 || relay.repliesForwarded.Load() != 0 {
				t.Fatalf("%s was forwarded: writes=%d forwarded=%d", tc.name, got, relay.repliesForwarded.Load())
			}
			wantInvalid := uint64(i + 1)
			if got := relay.repliesDroppedInvalid.Load(); got != wantInvalid {
				t.Fatalf("%s RepliesDroppedInvalid=%d want %d", tc.name, got, wantInvalid)
			}
		}
	})

	t.Run("NonSolicitWithOption14StillRejectsAdvertise", func(t *testing.T) {
		relay := relay19387Relay()
		client := newFakeConn()
		defer client.Close()

		req := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, 0x42})
		req.MessageType = dhcpv6.MessageTypeRequest
		dhcpv6.WithRapidCommit(req)
		armDHCPV6ReplyFrom(t, relay, req, relay19387Client)

		adv := relay19387CloneMsg(t, req, dhcpv6.MessageTypeAdvertise, true)
		relay19387Deliver(t, relay, client, adv, relay19387Server, []*net.UDPAddr{relay19387Server})
		if got := client.writeCount(); got != 0 || relay.repliesDroppedInvalid.Load() != 1 {
			t.Fatalf("Advertise to Request(+Option14) writes=%d invalid=%d, want 0/1",
				client.writeCount(), relay.repliesDroppedInvalid.Load())
		}

		reply := relay19387CloneMsg(t, req, dhcpv6.MessageTypeReply, false)
		relay19387Deliver(t, relay, client, reply, relay19387Server, []*net.UDPAddr{relay19387Server})
		if got := client.writeCount(); got != 1 || relay.repliesForwarded.Load() != 1 {
			t.Fatalf("Reply to Request(+Option14) writes=%d forwarded=%d, want 1/1",
				client.writeCount(), relay.repliesForwarded.Load())
		}
	})

	t.Run("RetransmitWithoutOption14ClearsRapidCommit", func(t *testing.T) {
		relay := relay19387Relay()
		client := newFakeConn()
		defer client.Close()

		solicitRC := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, 0x41})
		dhcpv6.WithRapidCommit(solicitRC)
		armDHCPV6ReplyFrom(t, relay, solicitRC, relay19387Client)

		// Client retransmits the same transaction without Option 14.
		solicitPlain := relay19387CloneMsg(t, solicitRC, dhcpv6.MessageTypeSolicit, false)
		armDHCPV6ReplyFrom(t, relay, solicitPlain, relay19387Client)

		replyRC := relay19387CloneMsg(t, solicitRC, dhcpv6.MessageTypeReply, true)
		relay19387Deliver(t, relay, client, replyRC, relay19387Server, []*net.UDPAddr{relay19387Server})
		if got := client.writeCount(); got != 0 || relay.repliesForwarded.Load() != 0 {
			t.Fatalf("Rapid-Commit Reply forwarded after plain Solicit overwrite: writes=%d forwarded=%d",
				client.writeCount(), relay.repliesForwarded.Load())
		}
		if got := relay.repliesDroppedInvalid.Load(); got != 1 {
			t.Fatalf("RepliesDroppedInvalid=%d want 1", got)
		}
	})

	t.Run("RetransmitWithOption14EnablesRapidCommit", func(t *testing.T) {
		relay := relay19387Relay()
		client := newFakeConn()
		defer client.Close()

		solicitPlain := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, 0x43})
		armDHCPV6ReplyFrom(t, relay, solicitPlain, relay19387Client)

		// Client retransmits the same transaction with Option 14 enabled.
		solicitRC := relay19387CloneMsg(t, solicitPlain, dhcpv6.MessageTypeSolicit, true)
		armDHCPV6ReplyFrom(t, relay, solicitRC, relay19387Client)

		replyRC := relay19387CloneMsg(t, solicitRC, dhcpv6.MessageTypeReply, true)
		relay19387Deliver(t, relay, client, replyRC, relay19387Server, []*net.UDPAddr{relay19387Server})
		if got := client.writeCount(); got != 1 || relay.repliesForwarded.Load() != 1 {
			t.Fatalf("Rapid-Commit Reply after Plain->RapidCommit overwrite writes=%d forwarded=%d, want 1/1",
				client.writeCount(), relay.repliesForwarded.Load())
		}
		if got := relay.repliesDroppedInvalid.Load(); got != 0 {
			t.Fatalf("RepliesDroppedInvalid=%d want 0", got)
		}
	})
}

func TestRelayRapidCommitSurvivesAdoptReload19387(t *testing.T) {
	t.Run("SnapshotAdoptDirect", func(t *testing.T) {
		now := time.Unix(500, 0)
		clock := func() time.Time { return now }
		src := newPendingTableOf[pending6Key, pending6Entry](8, time.Minute, clock)
		srcRelay := &dhcpV6Relay{ifaceName: "wan0", kernelName: "wan0", pending: src}

		solicitRC := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, 0x50})
		dhcpv6.WithRapidCommit(solicitRC)
		armDHCPV6ReplyFrom(t, srcRelay, solicitRC, relay19387Client)

		solicitPlain := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, 0x51})
		armDHCPV6ReplyFrom(t, srcRelay, solicitPlain, relay19387Client)

		dst := newPendingTableOf[pending6Key, pending6Entry](8, time.Minute, clock)
		dst.adopt(src.snapshot())

		keyRC, ok := pending6KeyFor(solicitRC)
		if !ok {
			t.Fatal("pending6KeyFor(solicitRC) failed")
		}
		gotRC, ok := dst.lookup(keyRC)
		if !ok || gotRC.requestType != dhcpv6.MessageTypeSolicit || !gotRC.clientIP().Equal(relay19387Client) {
			t.Fatalf("adopted Rapid-Commit entry = %+v ok=%v, want Solicit client=%v",
				gotRC, ok, relay19387Client)
		}
		keyPlain, ok := pending6KeyFor(solicitPlain)
		if !ok {
			t.Fatal("pending6KeyFor(solicitPlain) failed")
		}
		gotPlain, ok := dst.lookup(keyPlain)
		if !ok || gotPlain.requestType != dhcpv6.MessageTypeSolicit {
			t.Fatalf("adopted plain Solicit entry = %+v ok=%v, want Solicit", gotPlain, ok)
		}

		// Deliver against a relay backed by the adopted table.
		relay := &dhcpV6Relay{ifaceName: "wan0", kernelName: "wan0", pending: dst}
		client := newFakeConn()
		defer client.Close()

		replyRC := relay19387CloneMsg(t, solicitRC, dhcpv6.MessageTypeReply, true)
		relay19387Deliver(t, relay, client, replyRC, relay19387Server, []*net.UDPAddr{relay19387Server})
		if got := client.writeCount(); got != 1 || relay.repliesForwarded.Load() != 1 || relay.repliesDroppedInvalid.Load() != 0 {
			t.Fatalf("adopted Rapid-Commit Reply writes=%d forwarded=%d invalid=%d, want 1/1/0",
				client.writeCount(), relay.repliesForwarded.Load(), relay.repliesDroppedInvalid.Load())
		}

		// Reply without Option 14 against adopted Rapid-Commit entry still drops.
		replyNoOpt := relay19387CloneMsg(t, solicitRC, dhcpv6.MessageTypeReply, false)
		relay19387Deliver(t, relay, client, replyNoOpt, relay19387Server, []*net.UDPAddr{relay19387Server})
		if got := relay.repliesDroppedInvalid.Load(); got != 1 {
			t.Fatalf("adopted Reply-without-Option14 RepliesDroppedInvalid=%d want 1", got)
		}

		// Rapid-Commit Reply against adopted plain Solicit still drops.
		replyToPlain := relay19387CloneMsg(t, solicitPlain, dhcpv6.MessageTypeReply, true)
		relay19387Deliver(t, relay, client, replyToPlain, relay19387Server, []*net.UDPAddr{relay19387Server})
		if got := relay.repliesDroppedInvalid.Load(); got != 2 {
			t.Fatalf("adopted Reply-to-plain-Solicit RepliesDroppedInvalid=%d want 2", got)
		}
	})

	t.Run("ManagerApplyReloadPreservesRapidCommit", func(t *testing.T) {
		now := time.Unix(600, 0)
		m := newDHCPV6Manager()
		m.now = func() time.Time { return now }
		m.resolveLink = func(string) (net.IP, error) { return relay19387Link, nil }
		m.resolveIfindex = nil
		m.ifindexCheck = 0

		var mu sync.Mutex
		var clients []*fakeDHCPV6Conn
		var servers []*notifyWriteConn19387
		opened := make(chan int, 4)

		m.newConn = func(_ context.Context, _ string, _ net.IP) (dhcpV6Sockets, error) {
			c := newFakeDHCPV6Conn()
			c.srcAddr = &net.UDPAddr{IP: relay19387Client, Port: dhcpv6ClientPort}
			s := newNotifyWriteConn19387()
			mu.Lock()
			clients = append(clients, c)
			servers = append(servers, s)
			idx := len(clients)
			mu.Unlock()
			opened <- idx
			return dhcpV6Sockets{client: c, server: s}, nil
		}

		cfgWith := func(srvIP string) *config.DHCPRelayV6Config {
			return &config.DHCPRelayV6Config{
				ActiveServerGroup: "sg",
				ServerGroups: map[string]*config.DHCPRelayV6ServerGroup{
					"sg": {Name: "sg", Servers: []string{srvIP}},
				},
				Groups: map[string]*config.DHCPRelayV6Group{
					"g": {Name: "g", ActiveServerGroup: "sg", Interfaces: []string{"wan0"}},
				},
			}
		}

		ctx := context.Background()
		if err := m.apply(ctx, cfgWith(relay19387Server.IP.String()), nil, nil, time.Now().Add(time.Second)); err != nil {
			t.Fatalf("initial apply: %v", err)
		}
		defer m.stop()

		select {
		case <-opened:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for initial relay sockets")
		}

		mu.Lock()
		c1 := clients[0]
		s1 := servers[0]
		mu.Unlock()

		solicit := newDHCPV6BindingMessage(t, dhcpv6.TransactionID{0x19, 0x38, 0x60})
		dhcpv6.WithRapidCommit(solicit)
		c1.push(solicit.ToBytes())
		select {
		case <-s1.written:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for initial Rapid-Commit Solicit forward")
		}

		// Trigger spec change (server list change) so apply() stops the old
		// relay and adopts its pending table into the replacement relay.
		if err := m.apply(ctx, cfgWith(relay19387Server2.IP.String()), nil, nil, time.Now().Add(time.Second)); err != nil {
			t.Fatalf("reload apply: %v", err)
		}
		select {
		case <-opened:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for reloaded relay sockets")
		}

		m.mu.Lock()
		reloaded := m.relays["wan0"]
		m.mu.Unlock()
		if reloaded == nil {
			t.Fatal("reloaded relay missing from manager")
		}
		key, ok := pending6KeyFor(solicit)
		if !ok {
			t.Fatal("pending6KeyFor failed")
		}
		if _, bound := reloaded.pending.lookup(key); !bound {
			t.Fatal("reloaded pending entry missing after apply reload")
		}

		mu.Lock()
		c2 := clients[1]
		mu.Unlock()

		replyRC := relay19387CloneMsg(t, solicit, dhcpv6.MessageTypeReply, true)
		relay19387Deliver(t, reloaded, c2, replyRC, relay19387Server2, []*net.UDPAddr{relay19387Server2})
		if got := c2.writeCount(); got != 1 {
			t.Fatalf("post-reload Rapid-Commit Reply writes=%d want 1", got)
		}
		if got := reloaded.repliesForwarded.Load(); got != 1 {
			t.Fatalf("post-reload RepliesForwarded=%d want 1", got)
		}
		if got := reloaded.repliesDroppedInvalid.Load(); got != 0 {
			t.Fatalf("post-reload RepliesDroppedInvalid=%d want 0", got)
		}

		// Non-Option-14 Reply after reload must still be rejected.
		replyNoOpt := relay19387CloneMsg(t, solicit, dhcpv6.MessageTypeReply, false)
		relay19387Deliver(t, reloaded, c2, replyNoOpt, relay19387Server2, []*net.UDPAddr{relay19387Server2})
		if got := reloaded.repliesDroppedInvalid.Load(); got != 1 {
			t.Fatalf("post-reload Reply-without-Option14 RepliesDroppedInvalid=%d want 1", got)
		}
	})
}
