package ddns

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// ZeroizeAbandonCommand is the canonical operator command for local-only
// factory reset that abandons locally tracked DDNS ownership without wire
// withdrawal (#19369). Shared by refusal errors so every surface names the
// exact in-band remedy.
const ZeroizeAbandonCommand = "request system zeroize abandon-published-records"

// AbandonedRecord is the credential-free audit summary of one locally tracked
// DDNS ownership entry abandoned during a local-only factory reset (#19369).
// Provider credentials, URLs, ClientIDs, and BackendFingerprints are omitted
// by construction so abandoning records cannot leak secrets into logs.
type AbandonedRecord struct {
	Surface            string
	FQDN               string
	ForwardType        string
	Address            string
	PublishPending     bool
	ConfirmedAddress   string
	DesiredAddress     string
	AmbiguousAddresses []string
	Provider           string
	Interface          string
	Unit               int
}

// AbandonedStateReport summarizes what EraseStateAbandon found and discarded
// for one durable DDNS ownership store (#19369).
type AbandonedStateReport struct {
	Path              string
	Records           []AbandonedRecord
	Corrupt           bool
	HadDegradedMarker bool
	QuarantinedFiles  []string
}

func abandonedRecordFromOwned(surface string, owned ownedRecord) AbandonedRecord {
	sc := owned.scopeOf()
	rec := AbandonedRecord{
		Surface:        surface,
		FQDN:           owned.FQDN,
		ForwardType:    owned.ForwardType,
		PublishPending: owned.PublishPending,
		Provider:       sc.PolicyID,
		Interface:      sc.Interface,
		Unit:           sc.Unit,
	}
	if owned.PublishPending {
		// #20386: for a pending Surface A row, AddrText is the UNCONFIRMED
		// desired address while PriorAddrText holds the last-confirmed live
		// value and ambiguousCandidates holds any other plausible wire values.
		// Record every bounded cleanup candidate explicitly and prefer the
		// last-confirmed address as the primary Address when known so the audit
		// never hides the live record behind a phantom desired address.
		rec.ConfirmedAddress = owned.PriorAddrText
		rec.DesiredAddress = owned.AddrText
		rec.AmbiguousAddresses = owned.ambiguousCandidates()
		if rec.ConfirmedAddress != "" {
			rec.Address = rec.ConfirmedAddress
		} else if owned.Address != "" {
			rec.Address = owned.Address
		} else {
			rec.Address = rec.DesiredAddress
		}
		return rec
	}
	addr := owned.Address
	if addr == "" {
		addr = owned.AddrText
	}
	if addr == "" {
		addr = owned.PriorAddrText
	}
	rec.Address = addr
	return rec
}

func logAbandonedRecord(rec AbandonedRecord) {
	if rec.PublishPending {
		slog.Warn("ddns: abandoning locally tracked pending published record for factory reset without remote withdrawal",
			"surface", rec.Surface,
			"fqdn", rec.FQDN,
			"type", rec.ForwardType,
			"publish_pending", true,
			"address", rec.Address,
			"confirmed_address", rec.ConfirmedAddress,
			"desired_unconfirmed_address", rec.DesiredAddress,
			"ambiguous_addresses", strings.Join(rec.AmbiguousAddresses, ","),
			"provider", rec.Provider,
			"interface", rec.Interface,
			"unit", rec.Unit,
		)
		return
	}
	slog.Warn("ddns: abandoning locally tracked published record for factory reset without remote withdrawal",
		"surface", rec.Surface,
		"fqdn", rec.FQDN,
		"type", rec.ForwardType,
		"address", rec.Address,
		"provider", rec.Provider,
		"interface", rec.Interface,
		"unit", rec.Unit,
	)
}

// DefaultSurfaceAStatePath returns the production interface-address (Surface
// A) DDNS ownership-store path. Exported so factory reset can erase the same
// file its manager owns rather than a duplicated literal.
func DefaultSurfaceAStatePath() string { return defaultSurfaceAStatePath }

// CheckStateEmpty proves a DDNS ownership store has no outstanding DNS cleanup
// authority before factory reset erases it. Corrupt/degraded state, unknown
// ownership, symlinks, and quarantined records all fail closed.
func CheckStateEmpty(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return checkNoStateResidue(path)
		}
		return fmt.Errorf("ddns: inspect ownership state %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("ddns: ownership state %s is not a regular file", path)
	}
	if err := checkNoStateResidue(path); err != nil {
		return err
	}
	state, err := loadDDNSState(path)
	if err != nil {
		return fmt.Errorf("ddns: cannot prove ownership state %s is empty: %w", path, err)
	}
	if records := state.all(); len(records) != 0 {
		return fmt.Errorf("ddns: ownership state %s still has %d record(s); published DNS records must be withdrawn before factory reset", path, len(records))
	}
	return nil
}

// EraseStateIfEmpty removes an empty, trusted DDNS ownership store and durably
// syncs its parent. It never erases delete authority for a published DNS RR.
// Crash-leaked fsatomic write temps for the store are removed with it: every
// durable save stages full state JSON in an fsatomic temp file first, so a
// temp orphaned by a crash during reconcile holds tenant FQDNs/addresses a
// canonical-only erase would hand to the next tenant. Hardlinked canonicals
// and temps are refused before unlinking (FactoryResetHardlinkError with
// the inode scan), so a retry cannot succeed over bytes a sibling holds.
func EraseStateIfEmpty(path string) error {
	if err := CheckStateEmpty(path); err != nil {
		return err
	}
	if err := configstore.EraseFileForReset(path); err != nil {
		// Historic ddns spellings preserved verbatim (#17171 fold),
		// mapped from the primitive's typed/sentinel classes. The
		// CheckStateEmpty gate above already rejects non-regular
		// canonicals, so no inspect/remove of a non-regular reaches
		// here; the remaining classes fall through with the prefix.
		var linkErr *configstore.FactoryResetHardlinkError
		switch {
		case errors.As(err, &linkErr):
			return fmt.Errorf("ddns: refusing to erase hard-linked %s: %w", path, linkErr)
		case errors.Is(err, configstore.ErrEraseInspectLinks):
			return fmt.Errorf("ddns: inspect hard links for %s: %w", path, err)
		case errors.Is(err, configstore.ErrEraseInspect):
			return fmt.Errorf("ddns: inspect %s: %w", path, err)
		case errors.Is(err, configstore.ErrEraseRemove):
			return fmt.Errorf("ddns: remove empty ownership state %s: %w", path, err)
		default:
			return fmt.Errorf("ddns: %w", err)
		}
	}
	if err := sweepCrashTemps(path); err != nil {
		return err
	}
	if temps, err := ListCrashTemps(path); err != nil {
		return err
	} else if len(temps) != 0 {
		return fmt.Errorf("ddns: crash temps reappeared for %s after sweep: %v", path, temps)
	}
	if err := fsatomic.SyncDir(filepath.Dir(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("ddns: sync ownership-state directory for %s: %w", path, err)
	}
	return nil
}

// ListCrashTemps returns the crash-leaked fsatomic write temps staged for
// path but never renamed over it by a crashed save, without removing
// anything. Backs both the erase sweep and post-sweep verification so the
// match rule has one definition.
func ListCrashTemps(path string) ([]string, error) {
	dir := filepath.Dir(path)
	prefix := fsatomic.TempPrefix(path)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("ddns: inspect ownership-state directory for %s: %w", path, err)
	}
	var out []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) {
			out = append(out, filepath.Join(dir, entry.Name()))
		}
	}
	return out, nil
}

// sweepCrashTemps removes crash-leaked fsatomic write temps (fsatomic.TempPrefix)
// staged for path but never renamed over it by a crashed save. Scoped to
// this store's base name so another writer's temps in the shared directory
// are untouched. A symlinked temp fails closed for operator inspection.
// Per-temp failures keep their historic ddns spellings (#17171 fold),
// mapped from the primitive's typed/sentinel classes; a list failure is
// returned unwrapped because ListCrashTemps already embeds "ddns: ".
func sweepCrashTemps(path string) error {
	listErr, err := configstore.SweepCrashTempsWithListError(func() ([]string, error) { return ListCrashTemps(path) })
	if listErr != nil {
		return listErr
	}
	if err == nil {
		return nil
	}
	// The joined error loses per-temp paths/classes, so re-derive the
	// historic wording per surviving temp.
	temps, lerr := ListCrashTemps(path)
	if lerr != nil {
		return lerr
	}
	var errs []error
	for _, full := range temps {
		errs = append(errs, ddnsTempEraseError(full))
	}
	if len(errs) == 0 {
		return fmt.Errorf("ddns: %w", err)
	}
	return errors.Join(errs...)
}

// ddnsTempEraseError re-derives the historic per-temp ddns wording for
// a temp that survived the shared sweep (#17171 fold).
func ddnsTempEraseError(full string) error {
	err := configstore.EraseFileForReset(full)
	if err == nil {
		return fmt.Errorf("ddns: crash temp %s reappeared after sweep", full)
	}
	var symErr *configstore.FactoryResetSymlinkError
	var linkErr *configstore.FactoryResetHardlinkError
	switch {
	case errors.As(err, &symErr):
		// Historic wording AND the typed refusal (the parity cells
		// assert errors.As): wrap the type inside the sentence.
		return fmt.Errorf("ddns: crash temp %s is a symlink; NOT erasing it: %w", full, symErr)
	case errors.As(err, &linkErr):
		return fmt.Errorf("ddns: refusing to erase hard-linked crash temp %s: %w", full, linkErr)
	case errors.Is(err, configstore.ErrEraseInspectLinks):
		return fmt.Errorf("ddns: inspect hard links for crash temp %s: %w", full, err)
	case errors.Is(err, configstore.ErrEraseInspect):
		return fmt.Errorf("ddns: inspect crash temp %s: %w", full, err)
	case errors.Is(err, configstore.ErrEraseRemove):
		return fmt.Errorf("ddns: remove crash temp %s: %w", full, err)
	default:
		return fmt.Errorf("ddns: %w", err)
	}
}

func checkNoStateResidue(path string) error {
	if _, err := os.Lstat(degradedMarkerPath(path)); err == nil {
		return fmt.Errorf("ddns: ownership state %s has a degraded marker; published records cannot be proven withdrawn", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("ddns: inspect degraded marker for %s: %w", path, err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("ddns: inspect ownership-state directory for %s: %w", path, err)
	}
	prefix := filepath.Base(path) + ".corrupt-"
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) {
			return fmt.Errorf("ddns: ownership state %s has quarantined records in %s", path, entry.Name())
		}
	}
	return nil
}

// ListQuarantinedStates returns the full paths of quarantined corrupt state
// files (<path>.corrupt-*) beside path, sorted deterministically.
func ListQuarantinedStates(path string) ([]string, error) {
	dir := filepath.Dir(path)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("ddns: inspect ownership-state directory for %s: %w", path, err)
	}
	prefix := filepath.Base(path) + ".corrupt-"
	var out []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) {
			out = append(out, filepath.Join(dir, entry.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}

// ListStateResidue returns any durable degraded marker (<path>.degraded) and
// quarantined corrupt state files (<path>.corrupt-*) beside path (#19369).
func ListStateResidue(path string) ([]string, error) {
	var out []string
	marker := degradedMarkerPath(path)
	if _, err := os.Lstat(marker); err == nil {
		out = append(out, marker)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("ddns: inspect degraded marker for %s: %w", path, err)
	}
	quarantined, err := ListQuarantinedStates(path)
	if err != nil {
		return nil, err
	}
	out = append(out, quarantined...)
	return out, nil
}

// checkFileErasableForReset validates without unlinking that full, if present,
// is an ordinary unshared regular file safe for factory-reset erasure.
func checkFileErasableForReset(label, full string) error {
	info, err := os.Lstat(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("ddns: inspect %s %s: %w", label, full, err)
	}
	if sk, isLink := configstore.SymlinkTarget(full); isLink {
		symErr := &configstore.FactoryResetSymlinkError{Skipped: []configstore.SymlinkedTarget{sk}}
		return fmt.Errorf("ddns: %s %s is a symlink; NOT erasing it: %w", label, full, symErr)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("ddns: refusing to erase non-regular %s %s", label, full)
	}
	hardlinks, herr := configstore.CollectHardlinkedFiles(full, "")
	if herr != nil {
		return fmt.Errorf("ddns: inspect hard links for %s %s: %w", label, full, herr)
	}
	if len(hardlinks) != 0 {
		return fmt.Errorf("ddns: refusing to erase hard-linked %s %s: %w", label, full, &configstore.FactoryResetHardlinkError{Paths: hardlinks})
	}
	return nil
}

// CheckStateErasableForAbandon is the non-destructive preflight for local-only
// factory reset (#19369). Unlike CheckStateEmpty, it admits non-empty, corrupt,
// or degraded DDNS ownership stores, while still failing closed before any
// wipe leg if the canonical file, degraded marker, quarantined copy, or crash
// temp is a symlink, non-regular file, or hard-linked file.
func CheckStateErasableForAbandon(path string) error {
	var errs []error
	if err := checkFileErasableForReset("ownership state", path); err != nil {
		errs = append(errs, err)
	}
	if err := checkFileErasableForReset("degraded marker", degradedMarkerPath(path)); err != nil {
		errs = append(errs, err)
	}
	quarantined, err := ListQuarantinedStates(path)
	if err != nil {
		errs = append(errs, err)
	} else {
		for _, q := range quarantined {
			if err := checkFileErasableForReset("quarantined ownership state", q); err != nil {
				errs = append(errs, err)
			}
		}
	}
	temps, err := ListCrashTemps(path)
	if err != nil {
		errs = append(errs, err)
	} else {
		for _, tmp := range temps {
			if err := checkFileErasableForReset("crash temp", tmp); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func eraseDDNSOwnedFile(label, full string) error {
	err := configstore.EraseFileForReset(full)
	if err == nil {
		return nil
	}
	var symErr *configstore.FactoryResetSymlinkError
	var linkErr *configstore.FactoryResetHardlinkError
	switch {
	case errors.As(err, &symErr):
		return fmt.Errorf("ddns: %s %s is a symlink; NOT erasing it: %w", label, full, symErr)
	case errors.As(err, &linkErr):
		return fmt.Errorf("ddns: refusing to erase hard-linked %s %s: %w", label, full, linkErr)
	case errors.Is(err, configstore.ErrEraseInspectLinks):
		return fmt.Errorf("ddns: inspect hard links for %s %s: %w", label, full, err)
	case errors.Is(err, configstore.ErrEraseInspect):
		return fmt.Errorf("ddns: inspect %s %s: %w", label, full, err)
	case errors.Is(err, configstore.ErrEraseRemove):
		return fmt.Errorf("ddns: remove %s %s: %w", label, full, err)
	default:
		return fmt.Errorf("ddns: %s %s: %w", label, full, err)
	}
}

// EraseStateAbandon discards a DDNS ownership store and all of its local
// degraded/quarantined/crash-temp residue for an explicit local-only factory
// reset (#19369) without issuing remote DNS withdrawals. Before unlinking, it
// inspects any readable regular state file and logs every abandoned record
// (credential-free) at Warn. Symlinks, non-regular files, and hard-linked
// siblings still fail closed.
func EraseStateAbandon(path, surface string) (AbandonedStateReport, error) {
	report := AbandonedStateReport{Path: path}
	if err := CheckStateErasableForAbandon(path); err != nil {
		return report, err
	}

	if _, err := os.Lstat(degradedMarkerPath(path)); err == nil {
		report.HadDegradedMarker = true
	}
	if qfiles, err := ListQuarantinedStates(path); err == nil {
		report.QuarantinedFiles = qfiles
	}
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
		state, lerr := loadDDNSState(path)
		if lerr != nil {
			var notReg *fsatomic.NotRegularFileError
			if !errors.Is(lerr, os.ErrNotExist) && !errors.Is(lerr, syscall.ELOOP) && !errors.As(lerr, &notReg) {
				report.Corrupt = true
			}
		} else {
			for _, owned := range state.all() {
				rec := abandonedRecordFromOwned(surface, owned)
				report.Records = append(report.Records, rec)
				logAbandonedRecord(rec)
			}
		}
	}
	if report.Corrupt || report.HadDegradedMarker || len(report.QuarantinedFiles) > 0 {
		slog.Warn("ddns: abandoning degraded or corrupt ownership state locally for factory reset",
			"surface", surface,
			"path", path,
			"corrupt", report.Corrupt,
			"degraded_marker", report.HadDegradedMarker,
			"quarantined_count", len(report.QuarantinedFiles),
		)
	}

	var errs []error
	if err := eraseDDNSOwnedFile("ownership state", path); err != nil {
		errs = append(errs, err)
	}
	if err := eraseDDNSOwnedFile("degraded marker", degradedMarkerPath(path)); err != nil {
		errs = append(errs, err)
	}
	if qfiles, err := ListQuarantinedStates(path); err != nil {
		errs = append(errs, err)
	} else {
		for _, q := range qfiles {
			if err := eraseDDNSOwnedFile("quarantined ownership state", q); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if err := sweepCrashTemps(path); err != nil {
		errs = append(errs, err)
	}

	if _, err := os.Lstat(path); err == nil {
		errs = append(errs, fmt.Errorf("ddns: ownership state %s reappeared after abandon erase", path))
	} else if !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("ddns: inspect ownership state %s after abandon erase: %w", path, err))
	}
	if residue, err := ListStateResidue(path); err != nil {
		errs = append(errs, err)
	} else if len(residue) != 0 {
		errs = append(errs, fmt.Errorf("ddns: ownership state residue reappeared for %s after abandon erase: %v", path, residue))
	}
	if temps, err := ListCrashTemps(path); err != nil {
		errs = append(errs, err)
	} else if len(temps) != 0 {
		errs = append(errs, fmt.Errorf("ddns: crash temps reappeared for %s after sweep: %v", path, temps))
	}
	if err := fsatomic.SyncDir(filepath.Dir(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("ddns: sync ownership-state directory for %s: %w", path, err))
	}
	return report, errors.Join(errs...)
}
