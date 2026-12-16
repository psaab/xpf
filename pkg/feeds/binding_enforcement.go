package feeds

import (
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// BindingEnforcement says what the dataplane enforces for a binding, as the
// operator-facing `Enforced:` sentence of the `show security
// dynamic-address` surfaces. It mirrors Manager.SnapshotForBindings (#5645,
// #9689, #14392, #20560) — the local CLI, gRPC, and REST renderers all call it
// (#12903) so show surfaces cannot drift from each other or from snapshot
// semantics: current or stale prefixes; an empty or partial set under
// `fail-mode drop`; or unresolved (missing snapshot, hold-dropped under retain,
// or merged union covering a whole address space), in which case policies
// referencing the name are rejected and the previous-good policy set stays
// enforced.
func BindingEnforcement(b *config.AddressBinding, runtimeFeeds map[string]FeedInfo) string {
	if runtimeFeeds == nil {
		return "unknown (no runtime feed status)"
	}
	ready, dropped, stale := 0, 0, 0
	var publicationDebt []string
	for _, feedName := range b.FeedNames {
		fi, ok := runtimeFeeds[feedName]
		switch {
		case ok && fi.PublicationDebt:
			publicationDebt = append(publicationDebt, feedName)
			if fi.Prefixes > 0 {
				ready++
			} else if fi.HoldDropped {
				dropped++
			}
		case ok && fi.Prefixes > 0:
			ready++
			if !fi.StaleSince.IsZero() {
				stale++
			}
		case ok && fi.HoldDropped:
			dropped++
		default:
			return "unresolved: a feed has no snapshot yet, so policies referencing this name are rejected and the previous-good policy set stays enforced"
		}
	}
	if dropped > 0 && b.FailMode != "drop" {
		if len(publicationDebt) > 0 {
			return fmt.Sprintf("indeterminate: feed publication debt for %s; dataplane may still enforce the previous-good snapshot",
				strings.Join(publicationDebt, ", "))
		}
		return "unresolved: a feed was dropped by its hold-interval under fail-mode retain, so policies referencing this name are rejected and the previous-good policy set stays enforced"
	}
	if bindingUnionCoversWholeAddressSpace(b.FeedNames, runtimeFeeds) {
		return "unresolved: merged feed union covers a whole address space (IPv4 or IPv6), so this binding is omitted (#14392) and policies referencing this name are rejected while the previous-good policy set stays enforced"
	}
	if len(publicationDebt) > 0 {
		return fmt.Sprintf("indeterminate: feed publication debt for %s; dataplane may still enforce the previous-good snapshot",
			strings.Join(publicationDebt, ", "))
	}
	if dropped > 0 {
		return fmt.Sprintf("%d feed(s) dropped by hold-interval, publishing the other %d feed(s)' prefixes (fail-mode drop)", dropped, ready)
	}
	if stale > 0 {
		return fmt.Sprintf("last-good prefixes, %d feed(s) stale", stale)
	}
	return "current prefixes"
}

// bindingUnionCoversWholeAddressSpace mirrors SnapshotForBindings' #14392
// whole-address-space union check across the binding's active constituent feeds
// (#20560).
func bindingUnionCoversWholeAddressSpace(feedNames []string, runtimeFeeds map[string]FeedInfo) bool {
	total := 0
	for _, feedName := range feedNames {
		fi, ok := runtimeFeeds[feedName]
		if !ok || len(fi.prefixes) == 0 {
			continue
		}
		total += len(fi.prefixes)
	}
	if total == 0 {
		return false
	}
	merged := make([]string, 0, total)
	for _, feedName := range feedNames {
		fi, ok := runtimeFeeds[feedName]
		if !ok || len(fi.prefixes) == 0 {
			continue
		}
		merged = append(merged, fi.prefixes...)
	}
	return coversWholeAddressSpace(merged)
}
