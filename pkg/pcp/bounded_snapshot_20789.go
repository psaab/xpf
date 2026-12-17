package pcp

import (
	"net/netip"
	"sort"
	"time"
)

func compareLeasePtr(a, b *lease) int {
	if a.key.vrf != b.key.vrf {
		if a.key.vrf < b.key.vrf {
			return -1
		}
		return 1
	}
	if c := a.key.inAddr.Compare(b.key.inAddr); c != 0 {
		return c
	}
	if a.key.inPort != b.key.inPort {
		if a.key.inPort < b.key.inPort {
			return -1
		}
		return 1
	}
	if a.key.proto != b.key.proto {
		if a.key.proto < b.key.proto {
			return -1
		}
		return 1
	}
	if c := a.grant.ExtAddr.Compare(b.grant.ExtAddr); c != 0 {
		return c
	}
	if a.grant.ExtPort != b.grant.ExtPort {
		if a.grant.ExtPort < b.grant.ExtPort {
			return -1
		}
		return 1
	}
	if c := a.remote.Addr().Compare(b.remote.Addr()); c != 0 {
		return c
	}
	if a.remote.Port() != b.remote.Port() {
		if a.remote.Port() < b.remote.Port() {
			return -1
		}
		return 1
	}
	if a.opcode != b.opcode {
		if a.opcode < b.opcode {
			return -1
		}
		return 1
	}
	return a.client.Compare(b.client)
}

func (l *lease) display() LeaseDisplay {
	return LeaseDisplay{
		Opcode:      l.opcode,
		Proto:       l.key.proto,
		VRF:         l.key.vrf,
		Internal:    netip.AddrPortFrom(l.key.inAddr, l.key.inPort),
		External:    netip.AddrPortFrom(l.grant.ExtAddr, l.grant.ExtPort),
		Remote:      l.remote,
		FilterCount: len(l.filters),
		Client:      l.client,
		Expires:     l.expires,
	}
}

// LeasesDisplay selects at most `limit` smallest active PCP leases under s.mu
// using lightweight pointer selection, materializing compact LeaseDisplay rows
// only for the selected entries (zero filter-slice clones, zero full-table
// LeaseInfo copies), and sorts the bounded result after releasing s.mu (#20789).
func (s *Server) LeasesDisplay(limit int) LeaseDisplaySnapshot {
	s.mu.Lock()
	total := len(s.leases)
	if total == 0 || limit <= 0 {
		s.mu.Unlock()
		return LeaseDisplaySnapshot{Total: total}
	}

	var rows []LeaseDisplay
	if total <= limit {
		rows = make([]LeaseDisplay, 0, total)
		for _, l := range s.leases {
			rows = append(rows, l.display())
		}
		s.displayConverts.Add(uint64(len(rows)))
		s.mu.Unlock()
		sort.Slice(rows, func(i, j int) bool {
			return CompareLeaseDisplay(rows[i], rows[j]) < 0
		})
		return LeaseDisplaySnapshot{Total: total, Rows: rows}
	}

	// Bounded max-heap of size `limit` over live *lease pointers keeps selection
	// O(N log limit) with zero per-row allocations or filter clones while s.mu
	// is held, then materializes only the selected <= limit entries before unlock.
	h := make([]*lease, 0, limit)
	for _, l := range s.leases {
		if len(h) < limit {
			h = append(h, l)
			for i := len(h) - 1; i > 0; {
				p := (i - 1) / 2
				if compareLeasePtr(h[i], h[p]) <= 0 {
					break
				}
				h[i], h[p] = h[p], h[i]
				i = p
			}
			continue
		}
		if compareLeasePtr(l, h[0]) >= 0 {
			continue
		}
		h[0] = l
		for i := 0; ; {
			left := 2*i + 1
			if left >= len(h) {
				break
			}
			largest := left
			if right := left + 1; right < len(h) && compareLeasePtr(h[right], h[left]) > 0 {
				largest = right
			}
			if compareLeasePtr(h[largest], h[i]) <= 0 {
				break
			}
			h[i], h[largest] = h[largest], h[i]
			i = largest
		}
	}

	rows = make([]LeaseDisplay, len(h))
	for i, l := range h {
		rows[i] = l.display()
	}
	s.displayConverts.Add(uint64(len(rows)))
	s.mu.Unlock()

	sort.Slice(rows, func(i, j int) bool {
		return CompareLeaseDisplay(rows[i], rows[j]) < 0
	})
	return LeaseDisplaySnapshot{Total: total, Rows: rows}
}

// LeasesDisplayAt expires any leases due at `now` and returns a bounded
// LeaseDisplaySnapshot of at most `limit` active PCP mappings (#20789).
func (s *Server) LeasesDisplayAt(now time.Time, limit int) LeaseDisplaySnapshot {
	s.runPreCheck(now)
	if s.hasExpiredDue(now) {
		s.Expire(now)
	}
	return s.LeasesDisplay(limit)
}

// DisplaySnapshotCounts returns cumulative (displayRowsConverted,
// fullInfosConverted) performed by LeasesDisplay and Leases respectively
// (#20789).
func (s *Server) DisplaySnapshotCounts() (displayConverted, fullConverted uint64) {
	return s.displayConverts.Load(), s.fullConverts.Load()
}
