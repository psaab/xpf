package dhcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// #20703: post-start Kea seeding must not blindly overwrite a newer local
// renewal on lease-add conflict; it adds missing leases, leaves newer/equal/
// mismatched incumbents unchanged, and only updates when identity, declined
// state, and recency prove the peer grant is strictly newer.
func TestSeedSyncLeases4ConservativeConflictResolution_20703(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	sock := tmpSocket(t, "k20703.sock")

	var mu sync.Mutex
	store := map[string]keaLeaseJSON{
		// Newer local renewal: valid-lft 3600, cltt = now - 10 => remaining 3590s.
		"10.0.61.10": {
			IPAddress: "10.0.61.10",
			HWAddress: "aa:bb:cc:dd:ee:10",
			SubnetID:  1,
			ValidLft:  3600,
			CLTT:      now.Unix() - 10,
			State:     keaStateDefault,
		},
		// Equal incumbent: remaining 600s.
		"10.0.61.11": {
			IPAddress: "10.0.61.11",
			HWAddress: "aa:bb:cc:dd:ee:11",
			SubnetID:  1,
			ValidLft:  3600,
			CLTT:      now.Unix() - 3000,
			State:     keaStateDefault,
		},
		// Older local grant for same client: remaining 300s (peer has 2400s).
		"10.0.61.12": {
			IPAddress: "10.0.61.12",
			HWAddress: "aa:bb:cc:dd:ee:12",
			SubnetID:  1,
			ValidLft:  3600,
			CLTT:      now.Unix() - 3300,
			State:     keaStateDefault,
		},
	}
	var updates []string

	stub := &stubKea{handler: func(cmd keaCommand) keaResponse {
		mu.Lock()
		defer mu.Unlock()
		raw, _ := json.Marshal(cmd.Arguments)
		switch cmd.Command {
		case "lease4-add":
			var kl keaLeaseJSON
			_ = json.Unmarshal(raw, &kl)
			if _, exists := store[kl.IPAddress]; exists {
				return keaResponse{Result: keaResultConflict4, Text: "IPv4 lease already exists."}
			}
			store[kl.IPAddress] = kl
			return keaResponse{Result: keaResultSuccess}
		case "lease4-get":
			var req struct {
				IP string `json:"ip-address"`
			}
			_ = json.Unmarshal(raw, &req)
			inc, ok := store[req.IP]
			if !ok {
				return keaResponse{Result: keaResultEmpty}
			}
			b, _ := json.Marshal(inc)
			return keaResponse{Result: keaResultSuccess, Arguments: b}
		case "lease4-update":
			var kl keaLeaseJSON
			_ = json.Unmarshal(raw, &kl)
			updates = append(updates, kl.IPAddress)
			store[kl.IPAddress] = kl
			return keaResponse{Result: keaResultSuccess}
		}
		return keaResponse{Result: keaResultError}
	}}
	dial, stop := startStubKea(t, sock, stub)
	defer stop()

	m := New()
	m.SetLeaseSyncSeamsForTesting(dial, sock, "", "", "")
	leases := []SyncLease{
		// Older peer snapshot for .10 (remaining 1200s vs local 3590s) -> must NOT overwrite.
		{Family: 4, Address: "10.0.61.10", HWAddress: "aa:bb:cc:dd:ee:10", SubnetID: 1, ValidLife: 3600, Remaining: 1200},
		// Equal peer snapshot for .11 (remaining 600s) -> idempotent, must NOT overwrite.
		{Family: 4, Address: "10.0.61.11", HWAddress: "aa:bb:cc:dd:ee:11", SubnetID: 1, ValidLife: 3600, Remaining: 600},
		// Strictly newer peer snapshot for .12 (remaining 2400s vs local 300s, same client) -> MAY update.
		{Family: 4, Address: "10.0.61.12", HWAddress: "aa:bb:cc:dd:ee:12", SubnetID: 1, ValidLife: 3600, Remaining: 2400},
		// Missing lease .13 -> MUST add.
		{Family: 4, Address: "10.0.61.13", HWAddress: "aa:bb:cc:dd:ee:13", SubnetID: 1, ValidLife: 3600, Remaining: 1800},
	}
	n, err := m.SeedSyncLeases4(context.Background(), leases, now)
	if err != nil {
		t.Fatalf("SeedSyncLeases4: %v", err)
	}
	if n != 4 {
		t.Fatalf("seeded = %d, want 4", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if store["10.0.61.10"].ValidLft != 3600 || store["10.0.61.10"].CLTT != now.Unix()-10 {
		t.Fatalf("newer local renewal .10 was overwritten: %+v (#20703)", store["10.0.61.10"])
	}
	if _, added := store["10.0.61.13"]; !added {
		t.Fatal("missing lease .13 was not added")
	}
	if len(updates) != 1 || updates[0] != "10.0.61.12" {
		t.Fatalf("lease4-update calls = %v, want only [10.0.61.12] (#20703)", updates)
	}

	// Non-conflict result 4 with non-"exist" text and missing incumbent in
	// lease4-get must surface an error rather than falsely counting seeded++.
	sockErr := tmpSocket(t, "k20703err.sock")
	stubErr := &stubKea{handler: func(cmd keaCommand) keaResponse {
		switch cmd.Command {
		case "lease4-add":
			return keaResponse{Result: keaResultConflict4, Text: "subnet mismatch"}
		case "lease4-get":
			return keaResponse{Result: keaResultEmpty}
		}
		return keaResponse{Result: keaResultError}
	}}
	dialErr, stopErr := startStubKea(t, sockErr, stubErr)
	defer stopErr()
	mErr := New()
	mErr.SetLeaseSyncSeamsForTesting(dialErr, sockErr, "", "", "")
	seededErr, err := mErr.SeedSyncLeases4(context.Background(), []SyncLease{
		{Family: 4, Address: "10.0.61.99", HWAddress: "aa:bb:cc:dd:ee:99", SubnetID: 1, ValidLife: 3600, Remaining: 1800},
	}, now)
	if err == nil || seededErr != 0 {
		t.Fatalf("non-exist result=4 with empty lease4-get got (seeded=%d, err=%v), want (0, error) (#20703)",
			seededErr, err)
	}
}

// #20781: canceling ctx during SeedSyncLeases must stop immediately without
// dialing remaining rows, while an uncanceled failing batch visits all rows
// and bounds retained error samples while reporting the full failure count.
func TestSeedSyncLeasesStopsOnCancelAndBoundsErrors_20781(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	batch := make([]SyncLease, 25)
	for i := range batch {
		batch[i] = SyncLease{
			Family:    4,
			Address:   fmt.Sprintf("10.0.62.%d", i+1),
			HWAddress: fmt.Sprintf("aa:bb:cc:dd:00:%02x", i+1),
			SubnetID:  1,
			ValidLife: 3600,
			Remaining: 1800,
		}
	}

	t.Run("canceling during first add stops remaining dials", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var dials atomic.Int32
		m := New()
		m.SetLeaseSyncSeamsForTesting(func(context.Context, string) (net.Conn, error) {
			dials.Add(1)
			cancel()
			return nil, context.Canceled
		}, "/nonexistent.sock", "", "", "")

		n, err := m.SeedSyncLeases4(ctx, batch, now)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled seed err = %v, want context.Canceled", err)
		}
		if n != 0 {
			t.Fatalf("seeded = %d, want 0", n)
		}
		if got := dials.Load(); got != 1 {
			t.Fatalf("dial attempts after first-row cancel = %d, want 1 (#20781)", got)
		}
	})

	t.Run("uncanceled failures visit all rows with bounded diagnostics", func(t *testing.T) {
		var dials atomic.Int32
		m := New()
		m.SetLeaseSyncSeamsForTesting(func(context.Context, string) (net.Conn, error) {
			n := dials.Add(1)
			return nil, fmt.Errorf("injected dial error #%d", n)
		}, "/nonexistent.sock", "", "", "")

		n, err := m.SeedSyncLeases4(context.Background(), batch, now)
		if err == nil {
			t.Fatal("expected error for failing dialer")
		}
		if n != 0 || dials.Load() != int32(len(batch)) {
			t.Fatalf("got seeded=%d dials=%d, want 0/%d", n, dials.Load(), len(batch))
		}
		msg := err.Error()
		if !strings.Contains(msg, "25/25 failed") {
			t.Fatalf("error missing total failure count 25/25: %q", msg)
		}
		if strings.Count(msg, "injected dial error") != maxSeedErrSamples {
			t.Fatalf("expected %d bounded error samples, got %q (#20781)", maxSeedErrSamples, msg)
		}
	})

	t.Run("single-row child timeout does not abort remaining batch", func(t *testing.T) {
		sock := tmpSocket(t, "k20781to.sock")
		stub := &stubKea{handler: func(cmd keaCommand) keaResponse {
			return keaResponse{Result: keaResultSuccess}
		}}
		realDial, stop := startStubKea(t, sock, stub)
		defer stop()

		var dials atomic.Int32
		m := New()
		m.SetLeaseSyncSeamsForTesting(func(ctx context.Context, path string) (net.Conn, error) {
			if dials.Add(1) == 1 {
				// Simulate a single-row child timeout while parent ctx is still live.
				return nil, context.DeadlineExceeded
			}
			return realDial(ctx, path)
		}, sock, "", "", "")

		n, err := m.SeedSyncLeases4(context.Background(), batch, now)
		if err == nil {
			t.Fatal("expected single-row failure error")
		}
		if dials.Load() != int32(len(batch)) {
			t.Fatalf("dials = %d, want all %d rows attempted despite row-1 child timeout (#20781)",
				dials.Load(), len(batch))
		}
		if n != len(batch)-1 {
			t.Fatalf("seeded = %d, want %d", n, len(batch)-1)
		}
		if !strings.Contains(err.Error(), "1/25 failed") {
			t.Fatalf("expected 1/25 failed in error, got %q", err.Error())
		}
	})
}
