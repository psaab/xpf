package upgrade

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/psaab/xpf/pkg/fsatomic"
)

// DefaultUEFIBootOrderFrontPath is the durable recorded BootOrder front shared
// between scripts/image/xpf-uefi-slots (#16449, #19409) and kernel promotion.
// Promotion commits SetBootOrderFront in-place without a reboot after
// xpf-uefi-slots.service has already run for the candidate boot (when
// BootOrder still led with the old slot), so kernel promotion MUST update this
// file atomically or a full NVRAM loss before an extra intact-NVRAM reboot
// would read the stale pre-promotion slot and demote the host below
// /var/lib/xpf/kernel-floor.
const DefaultUEFIBootOrderFrontPath = "/var/lib/xpf/uefi-bootorder-front"

var uefiBootID4HexRE = regexp.MustCompile(`^[0-9A-Fa-f]{4}$`)

// formatUEFIBootOrderFront renders the exact line format consumed by
// scripts/image/xpf-uefi-slots:read_recorded_front:
//
//	front=<4-hex-upper>
//	slot=<xpf-A|xpf-B|>
//	order=<comma-separated 4-hex-upper BootOrder>
func formatUEFIBootOrderFront(frontID, slot string, order []string) (string, error) {
	if !uefiBootID4HexRE.MatchString(frontID) {
		return "", fmt.Errorf("invalid UEFI boot front id %q (want 4 hex digits)", frontID)
	}
	switch slot {
	case SlotA, SlotB, "":
	default:
		return "", fmt.Errorf("invalid UEFI slot label %q (want %q, %q, or empty)", slot, SlotA, SlotB)
	}
	front := strings.ToUpper(frontID)
	seen := map[string]struct{}{front: {}}
	cleanOrder := []string{front}
	for _, raw := range order {
		if !uefiBootID4HexRE.MatchString(raw) {
			continue
		}
		id := strings.ToUpper(raw)
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		cleanOrder = append(cleanOrder, id)
	}
	return fmt.Sprintf("front=%s\nslot=%s\norder=%s\n", front, slot, strings.Join(cleanOrder, ",")), nil
}

// WriteBootOrderFront durably writes /var/lib/xpf/uefi-bootorder-front
// (temp + fsync + rename + dir sync, mode 0644) matching
// scripts/image/xpf-uefi-slots:record_front byte-for-byte.
func (s *realKernelSystem) WriteBootOrderFront(frontID, slot string, order []string) error {
	payload, err := formatUEFIBootOrderFront(frontID, slot, order)
	if err != nil {
		return err
	}
	path := s.rooted(DefaultUEFIBootOrderFrontPath)
	if err := fsatomic.MkdirAllDurable(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("create uefi-bootorder-front dir: %w", err)
	}
	return fsatomic.WriteFileDurable(path, []byte(payload), 0644)
}

// recordBootOrderFront best-effort persists the newly committed BootOrder
// front for scripts/image/xpf-uefi-slots (#19409). Called only after
// SetBootOrderFront has succeeded (and on promotion, after advanceKernelFloor
// has succeeded so a failed floor advance never stamps the un-promoted slot).
func (r *KernelRunner) recordBootOrderFront(frontID, slot string) {
	sys := r.cfg.Sys
	order, err := sys.BootOrder()
	if err != nil || len(order) == 0 {
		if err != nil {
			r.logf("kernel-upgrade: WARNING read BootOrder after setting front %s (%s): %v", frontID, slot, err)
		}
		order = []string{frontID}
	}
	if err := sys.WriteBootOrderFront(frontID, slot, order); err != nil {
		r.logf("kernel-upgrade: WARNING write uefi-bootorder-front (%s, %s): %v", frontID, slot, err)
	}
}
