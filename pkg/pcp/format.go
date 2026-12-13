package pcp

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// FormatStats writes human-readable PCP runtime counters for `show security nat pcp`.
func FormatStats(w io.Writer, st *Stats) {
	if st == nil {
		fmt.Fprintln(w, "PCP server not running")
		return
	}
	fmt.Fprintf(w, "PCP Statistics (Epoch: %ds, Active mappings: %d):\n", st.Epoch, st.Active)
	fmt.Fprintf(w, "  Requests: total=%d announce=%d map=%d peer=%d\n",
		st.Requests, st.Announce, st.Map, st.Peer)
	fmt.Fprintf(w, "  Leases: created=%d adopted=%d refreshed=%d deleted=%d expired=%d cleared=%d synced=%d\n",
		st.Created, st.Adopted, st.Refreshed, st.Deleted, st.Expired, st.Cleared, st.Synced)
	fmt.Fprintf(w, "  Drops: not-inside=%d not-subscriber=%d rate-limited=%d queue-full=%d short=%d\n",
		st.DropNotInside, st.DropNotSubscriber, st.DropRateLimited, st.DropQueueFull, st.DropShort)
	fmt.Fprintf(w, "  Refusals: filter-denied=%d third-party=%d local-target=%d nonce-mismatch=%d addr-mismatch=%d busy=%d\n",
		st.FilterDenied, st.ThirdPartyRefused, st.LocalTarget, st.NonceMismatch, st.AddressMismatch, st.BackendBusy)
	var codes []string
	for code, count := range st.Responses {
		if count > 0 {
			codes = append(codes, fmt.Sprintf("%s=%d", ResultName(uint8(code)), count))
		}
	}
	if len(codes) > 0 {
		fmt.Fprintf(w, "  Responses: %s\n", strings.Join(codes, " "))
	}
}

// FormatLeases writes a sorted table of active PCP mappings for `show security nat pcp mappings`.
func FormatLeases(w io.Writer, leases []LeaseInfo, now time.Time) {
	if len(leases) == 0 {
		fmt.Fprintln(w, "No active PCP mappings")
		return
	}
	sorted := append([]LeaseInfo(nil), leases...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].VRF != sorted[j].VRF {
			return sorted[i].VRF < sorted[j].VRF
		}
		if sorted[i].Internal.String() != sorted[j].Internal.String() {
			return sorted[i].Internal.String() < sorted[j].Internal.String()
		}
		return sorted[i].Proto < sorted[j].Proto
	})
	fmt.Fprintf(w, "Active PCP Mappings (%d):\n", len(sorted))
	fmt.Fprintf(w, "  %-6s %-5s %-4s %-22s %-22s %-22s %-8s %s\n",
		"OPCODE", "PROTO", "VRF", "INTERNAL", "EXTERNAL", "REMOTE/FILTERS", "TTL", "CLIENT")
	for _, l := range sorted {
		rem := l.Expires.Sub(now).Truncate(time.Second)
		if rem < 0 {
			rem = 0
		}
		scope := "*"
		if l.Remote.IsValid() {
			scope = l.Remote.String()
		} else if len(l.Filters) > 0 {
			scope = fmt.Sprintf("%d filter(s)", len(l.Filters))
		}
		fmt.Fprintf(w, "  %-6s %-5d %-4d %-22s %-22s %-22s %-8s %s\n",
			OpcodeName(l.Opcode), l.Proto, l.VRF,
			l.Internal.String(), l.External.String(), scope,
			rem.String(), l.Client.String())
	}
}
