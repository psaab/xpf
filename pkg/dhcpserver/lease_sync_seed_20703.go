package dhcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	// keaResultConflict4 is Kea 2.6+'s numeric conflict code alongside
	// legacy keaResultConflict (2) (#20703).
	keaResultConflict4 = 4
	maxSeedErrSamples  = 5
)

func isKeaConflictResponse(resp *keaResponse) bool {
	if resp == nil {
		return false
	}
	if resp.Result == keaResultConflict || resp.Result == keaResultConflict4 {
		return true
	}
	return strings.Contains(strings.ToLower(resp.Text), "exist")
}

// seedSyncLeases backstop-seeds peer leases into a running Kea server over its
// control socket. It stops promptly on context cancellation between rows and
// before any conflict follow-up (#20781), bounds retained non-cancellation
// error samples while preserving total failure counts, and treats post-start
// conflicts conservatively so a newer local renewal is never overwritten by a
// stale peer snapshot (#20703).
func (m *Manager) seedSyncLeases(ctx context.Context, family int, leases []SyncLease, now time.Time) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	socket := m.controlSocket(family)
	var (
		seeded     int
		failCount  int
		errSamples []string
	)
	for _, l := range leases {
		if err := ctx.Err(); err != nil {
			return seeded, fmt.Errorf("seed v%d leases canceled after %d/%d seeded (%d failed): %w",
				family, seeded, len(leases), failCount, err)
		}
		// #10893: reject rows no honest peer serves before reaching Kea.
		sanitized, ok := SanitizeSyncLeaseForFamily(family, l)
		if !ok {
			continue
		}
		l = sanitized
		if l.Remaining <= 0 {
			continue
		}
		if err := m.seedOneLease(ctx, socket, family, l, now); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return seeded, fmt.Errorf("seed v%d leases canceled after %d/%d seeded (%d failed): %w",
					family, seeded, len(leases), failCount, ctxErr)
			}
			failCount++
			if len(errSamples) < maxSeedErrSamples {
				errSamples = append(errSamples, err.Error())
			}
			continue
		}
		seeded++
	}
	if failCount > 0 {
		return seeded, fmt.Errorf("seed v%d leases: %d/%d failed (showing %d): %s",
			family, failCount, len(leases), len(errSamples), strings.Join(errSamples, "; "))
	}
	return seeded, nil
}

// seedOneLease issues lease{4,6}-add for one lease. On a conflict (lease
// already exists), it treats the incumbent conservatively (#20703): it leaves
// the existing grant untouched unless lease{4,6}-get confirms matching client
// identity, matching declined state, and strictly newer peer grant recency.
func (m *Manager) seedOneLease(ctx context.Context, socket string, family int, l SyncLease, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	kl := syncLeaseToKea(l, now)
	var arguments any = kl
	if family == 4 && l.IsDeclined() && kl.HWAddress == "" {
		arguments = keaLease4AddArguments{keaLeaseJSON: kl}
	}
	addCmd := keaCommand{Command: fmt.Sprintf("lease%d-add", family), Arguments: arguments}
	resp, err := keaControl(ctx, m.keaDial, socket, addCmd)
	if err != nil {
		return err
	}
	if resp.Result == keaResultSuccess {
		return nil
	}
	if !isKeaConflictResponse(resp) {
		return fmt.Errorf("lease%d-add %s: result=%d text=%q", family, l.Address, resp.Result, resp.Text)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	incumbent, ok, err := m.getExistingKeaLease(ctx, socket, family, l, now)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		// Conservative fallback when incumbent cannot be inspected: preserve
		// local grant rather than blindly overwriting (#20703).
		return nil
	}
	if !ok {
		if !strings.Contains(strings.ToLower(resp.Text), "exist") {
			return fmt.Errorf("lease%d-add %s: result=%d text=%q", family, l.Address, resp.Result, resp.Text)
		}
		return nil
	}
	if !shouldUpdateIncumbentOnPostStartSeed(family, l, incumbent) {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	updCmd := keaCommand{Command: fmt.Sprintf("lease%d-update", family), Arguments: arguments}
	uresp, uerr := keaControl(ctx, m.keaDial, socket, updCmd)
	if uerr != nil {
		return uerr
	}
	if uresp.Result == keaResultSuccess {
		return nil
	}
	return fmt.Errorf("lease%d-update %s: result=%d text=%q", family, l.Address, uresp.Result, uresp.Text)
}

func (m *Manager) getExistingKeaLease(ctx context.Context, socket string, family int, l SyncLease, now time.Time) (SyncLease, bool, error) {
	args := map[string]any{"ip-address": l.Address}
	if family == 6 && l.LeaseType != "" {
		args["type"] = l.LeaseType
	}
	getCmd := keaCommand{Command: fmt.Sprintf("lease%d-get", family), Arguments: args}
	resp, err := keaControl(ctx, m.keaDial, socket, getCmd)
	if err != nil {
		return SyncLease{}, false, err
	}
	if resp.Result != keaResultSuccess || len(resp.Arguments) == 0 {
		return SyncLease{}, false, nil
	}
	var inc keaLeaseJSON
	if err := json.Unmarshal(resp.Arguments, &inc); err != nil || inc.IPAddress == "" {
		return SyncLease{}, false, nil
	}
	return keaLeaseRowFromSocket(inc, family).toSync(now), true, nil
}

// shouldUpdateIncumbentOnPostStartSeed returns true only when incumbent and
// incoming represent the same client identity and declined state AND incoming
// is strictly more recent with a longer remaining lifetime (#20703).
func shouldUpdateIncumbentOnPostStartSeed(family int, incoming, incumbent SyncLease) bool {
	if incoming.IsDeclined() != incumbent.IsDeclined() {
		return false
	}
	if family == 6 {
		if !strings.EqualFold(incoming.DUID, incumbent.DUID) ||
			incoming.IAID != incumbent.IAID ||
			!strings.EqualFold(incoming.LeaseType, incumbent.LeaseType) {
			return false
		}
	} else {
		if !strings.EqualFold(incoming.HWAddress, incumbent.HWAddress) ||
			!strings.EqualFold(incoming.ClientID, incumbent.ClientID) {
			return false
		}
	}
	if incoming.Remaining <= incumbent.Remaining {
		return false
	}
	return moreRecentGrant9791(incoming, incumbent)
}
