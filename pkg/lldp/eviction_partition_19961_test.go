package lldp

import (
	"fmt"
	"testing"
	"time"
)

// #19961: Per-interface neighbor partitioning must bound admission/eviction
// scan work strictly to the receiving interface's bucket (0 entries examined
// when not full or on refresh, and at most maxNeighborsPerInterface == 64 when
// evicting) regardless of how many unrelated interfaces are populated.
func TestPerInterfaceEvictionPartitionedScanBound19961(t *testing.T) {
	base := time.Unix(1_800_000_000, 0)

	for _, unrelatedCount := range []int{0, 1, 10, 50} {
		t.Run(fmt.Sprintf("unrelated=%d", unrelatedCount), func(t *testing.T) {
			m := New()

			// Fully populate unrelated interfaces eth1..ethN (64 entries each).
			for u := 1; u <= unrelatedCount; u++ {
				ifName := fmt.Sprintf("eth%02d", u)
				for i := range maxNeighborsPerInterface {
					chassis := fmt.Sprintf("02:00:%02x:00:00:%02x", u, i)
					n := mkNeighbor(ifName, chassis, "p0")
					n.LastSeen = base.Add(time.Duration(i) * time.Second)
					n.ExpiresAt = n.LastSeen.Add(120 * time.Second)
					k := mkNeighborKey(ifName, chassis, "p0")
					if !m.learnNeighbor(k, n) {
						t.Fatalf("failed to populate %s entry %d", ifName, i)
					}
				}
			}

			// 1. First admission on quiet eth00 must examine 0 entries.
			first := mkNeighbor("eth00", "02:aa:00:00:00:00", "p0")
			first.LastSeen = base
			first.ExpiresAt = base.Add(120 * time.Second)
			firstKey := mkNeighborKey("eth00", "02:aa:00:00:00:00", "p0")
			examined := 0
			m.mu.Lock()
			m.learnNeighborLocked(firstKey, first, &examined)
			m.mu.Unlock()
			if examined != 0 {
				t.Fatalf("quiet-interface first admission examined %d entries, want 0", examined)
			}

			// 2. Fill eth00 up to cap: non-full admissions examine 0 entries.
			for i := 1; i < maxNeighborsPerInterface; i++ {
				chassis := fmt.Sprintf("02:aa:00:00:00:%02x", i)
				n := mkNeighbor("eth00", chassis, "p0")
				n.LastSeen = base.Add(time.Duration(i) * time.Second)
				n.ExpiresAt = n.LastSeen.Add(120 * time.Second)
				examined = 0
				m.mu.Lock()
				m.learnNeighborLocked(mkNeighborKey("eth00", chassis, "p0"), n, &examined)
				m.mu.Unlock()
				if examined != 0 {
					t.Fatalf("non-full admission %d examined %d entries, want 0", i, examined)
				}
			}

			// 3. Known-key refresh on full eth00 examines 0 entries and updates in place.
			refreshKey := mkNeighborKey("eth00", "02:aa:00:00:00:3f", "p0")
			refreshed := mkNeighbor("eth00", "02:aa:00:00:00:3f", "p0")
			refreshed.TTL = 777
			refreshed.LastSeen = base.Add(999 * time.Second)
			refreshed.ExpiresAt = refreshed.LastSeen.Add(777 * time.Second)
			examined = 0
			m.mu.Lock()
			m.learnNeighborLocked(refreshKey, refreshed, &examined)
			m.mu.Unlock()
			if examined != 0 {
				t.Fatalf("known-key refresh examined %d entries, want 0", examined)
			}

			// 4. Admission at cap on eth00 evicts oldest (firstKey) and examines
			// at most maxNeighborsPerInterface (64) entries regardless of unrelatedCount.
			evictor := mkNeighbor("eth00", "02:ff:00:00:00:01", "p0")
			evictor.LastSeen = base.Add(1000 * time.Second)
			evictor.ExpiresAt = evictor.LastSeen.Add(120 * time.Second)
			evictorKey := mkNeighborKey("eth00", "02:ff:00:00:00:01", "p0")
			examined = 0
			m.mu.Lock()
			m.learnNeighborLocked(evictorKey, evictor, &examined)
			_, oldestPresent := m.neighbors["eth00"][firstKey]
			_, evictorPresent := m.neighbors["eth00"][evictorKey]
			eth00Len := len(m.neighbors["eth00"])
			m.mu.Unlock()

			if examined > maxNeighborsPerInterface {
				t.Fatalf("eviction examined %d entries (unrelated=%d), exceeds per-interface cap %d",
					examined, unrelatedCount, maxNeighborsPerInterface)
			}
			if examined != maxNeighborsPerInterface {
				t.Fatalf("full-bucket eviction examined %d entries, want %d", examined, maxNeighborsPerInterface)
			}
			if oldestPresent || !evictorPresent || eth00Len != maxNeighborsPerInterface {
				t.Fatalf("eviction state mismatch: oldestPresent=%v evictorPresent=%v eth00Len=%d",
					oldestPresent, evictorPresent, eth00Len)
			}

			// 5. Total neighbors == (unrelatedCount+1)*64 and deterministic cross-interface order.
			snap := m.Neighbors()
			wantTotal := (unrelatedCount + 1) * maxNeighborsPerInterface
			if len(snap) != wantTotal {
				t.Fatalf("len(Neighbors()) = %d, want %d", len(snap), wantTotal)
			}
			for i := 1; i < len(snap); i++ {
				if snap[i-1].Interface > snap[i].Interface {
					t.Fatalf("Neighbors() not sorted by interface at %d: %s > %s",
						i, snap[i-1].Interface, snap[i].Interface)
				}
			}

			// 6. Immediate TTL=0 withdrawal removes only the target key and cleans empty buckets.
			m.withdrawNeighbor(evictorKey)
			if got := len(m.Neighbors()); got != wantTotal-1 {
				t.Fatalf("after withdrawal len=%d, want %d", got, wantTotal-1)
			}

			// 7. Expiry removes expired entries and cleans up emptied interface buckets.
			m.expireNeighbors(base.Add(500 * time.Second))
			m.mu.RLock()
			remainingEth00 := len(m.neighbors["eth00"])
			remainingBuckets := len(m.neighbors)
			m.mu.RUnlock()
			if remainingEth00 != 1 || remainingBuckets != 1 {
				t.Fatalf("after expiry remainingEth00=%d remainingBuckets=%d, want 1 and 1 (only refreshed TTL=777)",
					remainingEth00, remainingBuckets)
			}
		})
	}
}
