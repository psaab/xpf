package grpcapi

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// TestPrimaryKeepaliveDoesNotSeverSuspendedConfigureSession20362 verifies
// #20362:
//  1. primaryKeepaliveTime is >= 2h (not 2m), so a Ctrl-Z / SIGSTOP suspended
//     CLI in [edit] is not killed by an unacknowledged HTTP/2 PING at ~2m20s;
//  2. an idle/suspended [edit] session (both shared and exclusive) survives
//     past primaryMaxConnectionIdle with its staged candidate and lock intact;
//  3. a genuinely dead loopback peer (TCP close) still triggers ConnEnd
//     immediately and releases its lock and staged candidate.
func TestPrimaryKeepaliveDoesNotSeverSuspendedConfigureSession20362(t *testing.T) {
	if primaryKeepaliveTime < 2*time.Hour {
		t.Fatalf("primaryKeepaliveTime = %v, want >= 2h so suspended [edit] CLIs survive past 5m (#20362)", primaryKeepaliveTime)
	}

	origIdle := primaryMaxConnectionIdle
	primaryMaxConnectionIdle = 120 * time.Millisecond
	t.Cleanup(func() { primaryMaxConnectionIdle = origIdle })

	for _, exclusive := range []bool{false, true} {
		mode := "shared"
		if exclusive {
			mode = "exclusive"
		}
		t.Run(mode, func(t *testing.T) {
			store := authzStore5278(t, authzConfig5278)
			s, addr := startPrimaryRawTestServer19374(t, Config{
				Store:        store,
				PeerLookupFn: fixedPeerUID5278(0),
			})

			var rawConn net.Conn
			conn, err := grpc.NewClient(addr,
				grpc.WithTransportCredentials(insecure.NewCredentials()),
				grpc.WithContextDialer(func(ctx context.Context, target string) (net.Conn, error) {
					c, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
					if err == nil {
						rawConn = c
					}
					return c, err
				}),
			)
			if err != nil {
				t.Fatalf("grpc.NewClient: %v", err)
			}
			defer conn.Close()
			cli := pb.NewBpfrxServiceClient(conn)

			if _, err := cli.EnterConfigure(callCtx(t), &pb.EnterConfigureRequest{Exclusive: exclusive}); err != nil {
				t.Fatalf("EnterConfigure(exclusive=%v): %v", exclusive, err)
			}
			if _, err := cli.Set(callCtx(t), &pb.SetRequest{Input: "system host-name suspended-edit-host"}); err != nil {
				t.Fatalf("Set: %v", err)
			}

			// Wait past 2x primaryMaxConnectionIdle (driven by an idle non-lock
			// peer reaping to prove the idle reaper actually ticked).
			idleCC, idleRaw := holdPrefaceOnly16478(t, addr, "")
			reaped := waitUntil19374(3*time.Second, func() bool {
				return idleCC.State().Closed && s.PrimaryConnActive() == 1
			})
			_ = idleRaw.Close()
			if !reaped {
				t.Fatalf("idle non-lock connection was not reaped within 3s")
			}

			// The [edit] session must still hold its lock and staged candidate.
			cfgResp, err := cli.ShowConfig(callCtx(t), &pb.ShowConfigRequest{Target: pb.ConfigTarget_CANDIDATE})
			if err != nil {
				t.Fatalf("ShowConfig(CANDIDATE) after idle reap window: %v", err)
			}
			if !strings.Contains(cfgResp.GetOutput(), "suspended-edit-host") {
				t.Fatalf("staged candidate lost after idle window:\n%s", cfgResp.GetOutput())
			}

			// Genuine dead-peer control: abrupt TCP close triggers ConnEnd and
			// releases the lock and staged candidate promptly.
			if rawConn != nil {
				_ = rawConn.Close()
			}
			_ = conn.Close()
			if !waitUntil19374(3*time.Second, func() bool {
				return !store.InConfigMode() && s.PrimaryConnActive() == 0
			}) {
				t.Fatalf("dead peer TCP close did not release config lock / conn slot (InConfigMode=%v, Active=%d)",
					store.InConfigMode(), s.PrimaryConnActive())
			}
		})
	}
}
