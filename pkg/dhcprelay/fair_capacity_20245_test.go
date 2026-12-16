package dhcprelay

import (
	"testing"
	"time"
)

func TestFairLimiterCapacityScalesWithMaxPacketRate20245(t *testing.T) {
	// Default/low rates keep the 256-slot floor; raising maximum-packet-rate
	// scales sender capacity up to fairSendersMax (16384) so boot storms beyond
	// 256 concurrent clients are admitted immediately without a 30s stall.
	if got := fairSenderCapacityFor(100); got != 256 {
		t.Fatalf("fairSenderCapacityFor(100) = %d, want 256", got)
	}
	if got := fairSenderCapacityFor(500); got != 1000 {
		t.Fatalf("fairSenderCapacityFor(500) = %d, want 1000", got)
	}
	if got := fairSenderCapacityFor(100000); got != fairSendersMax {
		t.Fatalf("fairSenderCapacityFor(100000) = %d, want bounded ceiling %d", got, fairSendersMax)
	}

	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// Boot storm of 500 distinct DHCPv4 clients at maximum-packet-rate=500 pps.
	// Pre-fix: client #257..#500 were all refused for >= 30s.
	const rate = 500
	agg := newTokenBucket(rate, relayBurstFor(rate), clock)
	fair := newFairLimiter[fairSenderKeyV4](rate, clock)
	if fair.capacity < 500 {
		t.Fatalf("fair.capacity at %d pps = %d, want >= 500", rate, fair.capacity)
	}

	admitted := 0
	for i := range 500 {
		key := fairSenderKeyV4{
			hlen:   6,
			chaddr: [16]byte{0x02, 0x00, 0x00, 0x00, byte(i >> 8), byte(i)},
		}
		if fair.admitWithAggregate(key, agg) {
			admitted++
		}
	}
	if admitted != 500 {
		t.Fatalf("boot storm admitted %d / 500 distinct clients at %d pps, want all 500", admitted, rate)
	}
	if fair.tableFullDrops != 0 {
		t.Fatalf("tableFullDrops = %d during 500-client boot storm within capacity %d, want 0", fair.tableFullDrops, fair.capacity)
	}

	// Beyond the derived capacity (1000), rotation resistance still bounds
	// memory, protects active incumbents, and records tableFullDrops.
	for i := 500; i < fair.capacity+50; i++ {
		key := fairSenderKeyV4{
			hlen:   6,
			chaddr: [16]byte{0x02, 0x00, 0x00, 0x01, byte(i >> 8), byte(i)},
		}
		fair.allowSender(key)
	}
	if len(fair.table) != fair.capacity {
		t.Fatalf("table size = %d, want bounded %d", len(fair.table), fair.capacity)
	}
	if fair.tableFullDrops != 50 {
		t.Fatalf("tableFullDrops = %d, want 50 excess identities rejected", fair.tableFullDrops)
	}

	// After fairIdleEvict (30s), O(1) LRU tail eviction reclaims the oldest idle
	// entry cleanly and admits a newcomer.
	now = now.Add(fairIdleEvict + time.Second)
	newcomer := fairSenderKeyV4{hlen: 6, chaddr: [16]byte{0x02, 0xff, 0xff, 0xff, 0xff, 0x01}}
	if !fair.allowSender(newcomer) {
		t.Fatal("newcomer refused after fairIdleEvict despite idle tail")
	}
	if len(fair.table) != fair.capacity {
		t.Fatalf("table size after idle eviction = %d, want %d", len(fair.table), fair.capacity)
	}
}
