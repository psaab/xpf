package ipsec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// CheckConnStateEmpty proves the durable connection/deletion-debt store has no
// remaining teardown, staged-candidate, or deferred-start work before factory
// reset erases the credentials it may need.
func CheckConnStateEmpty(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("ipsec: inspect connection state %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("ipsec: connection state %s is not a regular file", path)
	}
	st, err := loadConnState(path)
	if err != nil {
		return fmt.Errorf("ipsec: cannot prove connection state %s is empty: %w", path, err)
	}
	if !st.isEmpty() {
		return fmt.Errorf("ipsec: connection state %s still contains loaded connections or pending IPsec work", path)
	}
	return nil
}

// isEmpty reports whether every durable field in connState is empty/zero so a
// newly added debt field cannot silently bypass CheckConnStateEmpty (#20452).
func (st connState) isEmpty() bool {
	v := reflect.ValueOf(st)
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		switch f.Kind() {
		case reflect.Slice, reflect.Map:
			if f.Len() != 0 {
				return false
			}
		default:
			if !f.IsZero() {
				return false
			}
		}
	}
	return true
}

// EraseConnStateIfEmpty removes only a trusted-empty state file after its
// manager has successfully cleared loaded connections and termination or
// deferred-initiation debt.
// Crash-leaked fsatomic write temps for the store are removed with it: every
// durable save stages full state JSON in an fsatomic temp file first, so a
// temp orphaned by a crash holds tenant connection names a canonical-only
// erase would hand to the next tenant. Hardlinked canonicals and temps are
// refused before unlinking (FactoryResetHardlinkError with the inode
// scan), so a retry cannot succeed over bytes a sibling holds.
func EraseConnStateIfEmpty(path string) error {
	if err := CheckConnStateEmpty(path); err != nil {
		return err
	}
	if err := configstore.EraseFileForReset(path); err != nil {
		// Historic ipsec spellings preserved verbatim (#17171 fold),
		// mapped from the primitive's typed/sentinel classes. The
		// CheckConnStateEmpty gate above already rejects non-regular
		// canonicals, so the remaining classes fall through.
		var linkErr *configstore.FactoryResetHardlinkError
		switch {
		case errors.As(err, &linkErr):
			return fmt.Errorf("ipsec: refusing to erase hard-linked %s: %w", path, linkErr)
		case errors.Is(err, configstore.ErrEraseInspectLinks):
			return fmt.Errorf("ipsec: inspect hard links for %s: %w", path, err)
		case errors.Is(err, configstore.ErrEraseInspect):
			return fmt.Errorf("ipsec: inspect %s: %w", path, err)
		case errors.Is(err, configstore.ErrEraseRemove):
			return fmt.Errorf("ipsec: remove empty connection state %s: %w", path, err)
		default:
			return fmt.Errorf("ipsec: %w", err)
		}
	}
	if err := sweepCrashTemps(path); err != nil {
		return err
	}
	if temps, err := ListCrashTemps(path); err != nil {
		return err
	} else if len(temps) != 0 {
		return fmt.Errorf("ipsec: crash temps reappeared for %s after sweep: %v", path, temps)
	}
	if err := fsatomic.SyncDir(filepath.Dir(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("ipsec: sync connection-state directory for %s: %w", path, err)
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
		return nil, fmt.Errorf("ipsec: inspect connection-state directory for %s: %w", path, err)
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
// Per-temp failures keep their historic ipsec spellings (#17171 fold),
// mapped from the primitive's typed/sentinel classes; a list failure is
// returned unwrapped because ListCrashTemps already embeds "ipsec: ".
func sweepCrashTemps(path string) error {
	listErr, err := configstore.SweepCrashTempsWithListError(func() ([]string, error) { return ListCrashTemps(path) })
	if listErr != nil {
		return listErr
	}
	if err == nil {
		return nil
	}
	temps, lerr := ListCrashTemps(path)
	if lerr != nil {
		return lerr
	}
	var errs []error
	for _, full := range temps {
		errs = append(errs, ipsecTempEraseError(full))
	}
	if len(errs) == 0 {
		return fmt.Errorf("ipsec: %w", err)
	}
	return errors.Join(errs...)
}

// ipsecTempEraseError re-derives the historic per-temp ipsec wording
// for a temp that survived the shared sweep (#17171 fold).
func ipsecTempEraseError(full string) error {
	err := configstore.EraseFileForReset(full)
	if err == nil {
		return fmt.Errorf("ipsec: crash temp %s reappeared after sweep", full)
	}
	var symErr *configstore.FactoryResetSymlinkError
	var linkErr *configstore.FactoryResetHardlinkError
	switch {
	case errors.As(err, &symErr):
		// Historic wording AND the typed refusal (the parity cells
		// assert errors.As): wrap the type inside the sentence.
		return fmt.Errorf("ipsec: crash temp %s is a symlink; NOT erasing it: %w", full, symErr)
	case errors.As(err, &linkErr):
		return fmt.Errorf("ipsec: refusing to erase hard-linked crash temp %s: %w", full, linkErr)
	case errors.Is(err, configstore.ErrEraseInspectLinks):
		return fmt.Errorf("ipsec: inspect hard links for crash temp %s: %w", full, err)
	case errors.Is(err, configstore.ErrEraseInspect):
		return fmt.Errorf("ipsec: inspect crash temp %s: %w", full, err)
	case errors.Is(err, configstore.ErrEraseRemove):
		return fmt.Errorf("ipsec: remove crash temp %s: %w", full, err)
	default:
		return fmt.Errorf("ipsec: %w", err)
	}
}
