package upgrade

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestVerifyAndPromoteWritesUEFIBootOrderFront19409(t *testing.T) {
	f := newFakeKernelSystem()
	root := t.TempDir()
	realSys := &realKernelSystem{fsRoot: root}
	f.bootOrderFrontWriteFn = realSys.WriteBootOrderFront

	r := newKernelRunner(t, f)
	const cand = "6.18.5-12-generic"
	if err := r.Arm(cand); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	f.running = cand
	f.verifyPass = true
	f.beaconPass = true

	if _, err := r.Promote(); err != nil {
		t.Fatalf("Promote: %v", err)
	}
	if f.bootOrderFrontWrites != 1 {
		t.Fatalf("WriteBootOrderFront calls = %d, want 1", f.bootOrderFrontWrites)
	}
	if f.bootOrderFrontID != "0004" || f.bootOrderFrontSlot != SlotB {
		t.Fatalf("recorded front=(%q,%q), want (\"0004\",%q)", f.bootOrderFrontID, f.bootOrderFrontSlot, SlotB)
	}
	wantOrder := []string{"0004", "0003", "0001"}
	if !slices.Equal(f.bootOrderFrontOrder, wantOrder) {
		t.Fatalf("recorded order=%v, want %v", f.bootOrderFrontOrder, wantOrder)
	}

	statePath := filepath.Join(root, DefaultUEFIBootOrderFrontPath)
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("stat %s: %v", statePath, err)
	}
	if got := info.Mode().Perm(); got != 0o644 {
		t.Fatalf("state file mode = %04o, want 0644", got)
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read %s: %v", statePath, err)
	}
	wantBody := "front=0004\nslot=xpf-B\norder=0004,0003,0001\n"
	if string(raw) != wantBody {
		t.Fatalf("state file body =\n%q\nwant:\n%q", string(raw), wantBody)
	}
}

func TestVerifyAndPromoteBootOrderFrontWriteErrorIsNonFatal19409(t *testing.T) {
	f := newFakeKernelSystem()
	f.bootOrderFrontWriteErr = errors.New("simulated read-only /var/lib/xpf")

	var logs []string
	journal := filepath.Join(t.TempDir(), "kernel-upgrade.state")
	withBootGateJournal(t, journal)
	r, err := NewKernelRunner(KernelConfig{
		JournalPath:     journal,
		KernelFloorPath: filepath.Join(t.TempDir(), "kernel-floor"),
		Sys:             f,
		Logf: func(format string, args ...any) {
			logs = append(logs, fmt.Sprintf(format, args...))
		},
	})
	if err != nil {
		t.Fatalf("NewKernelRunner: %v", err)
	}

	const cand = "6.18.5-12-generic"
	if err := r.Arm(cand); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	f.running = cand
	f.verifyPass = true
	f.beaconPass = true
	f.rebooted = false

	outcome, err := r.Promote()
	if err != nil {
		t.Fatalf("Promote must not revert after floor advance on uefi-bootorder-front write error: %v", err)
	}
	if outcome.Outcome != RollOutcomePromoted {
		t.Fatalf("outcome = %q, want %q", outcome.Outcome, RollOutcomePromoted)
	}
	if f.rebooted {
		t.Fatal("unexpected revert reboot on non-fatal uefi-bootorder-front write error")
	}
	if f.bootOrderFrontWrites != 1 {
		t.Fatalf("WriteBootOrderFront calls = %d, want 1", f.bootOrderFrontWrites)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "WARNING write uefi-bootorder-front") {
		t.Fatalf("expected WARNING log for uefi-bootorder-front write failure, got:\n%s", joined)
	}
}

func TestRestoreKnownGoodWritesUEFIBootOrderFront19409(t *testing.T) {
	t.Run("advanceKernelFloor_failure_restores_active_slot_front", func(t *testing.T) {
		f := newFakeKernelSystem()
		root := t.TempDir()
		realSys := &realKernelSystem{fsRoot: root}
		f.bootOrderFrontWriteFn = realSys.WriteBootOrderFront

		// Make kernel-floor path a directory so advanceKernelFloor fails
		// AFTER SetBootOrderFront(candID) has moved xpf-B to front.
		badFloor := filepath.Join(t.TempDir(), "floor-is-dir")
		if err := os.MkdirAll(badFloor, 0o755); err != nil {
			t.Fatalf("mkdir badFloor: %v", err)
		}
		journal := filepath.Join(t.TempDir(), "kernel-upgrade.state")
		withBootGateJournal(t, journal)
		r, err := NewKernelRunner(KernelConfig{
			JournalPath:     journal,
			KernelFloorPath: badFloor,
			Sys:             f,
			Logf:            func(string, ...any) {},
		})
		if err != nil {
			t.Fatalf("NewKernelRunner: %v", err)
		}

		// Arm with a valid floor first so Arm succeeds, then break the floor
		// file right before candidate-boot Promote.
		r.cfg.KernelFloorPath = filepath.Join(t.TempDir(), "valid-floor")
		const cand = "6.18.5-12-generic"
		if err := r.Arm(cand); err != nil {
			t.Fatalf("Arm: %v", err)
		}
		r.cfg.KernelFloorPath = badFloor
		f.running = cand
		f.verifyPass = true
		f.beaconPass = true

		// Pre-seed stale xpf-B in state file to prove restoreKnownGood
		// overwrites it back to xpf-A.
		if err := realSys.WriteBootOrderFront("0004", SlotB, []string{"0004", "0003", "0001"}); err != nil {
			t.Fatalf("seed state: %v", err)
		}

		_, err = r.Promote()
		if !errorsIsReverted(err) {
			t.Fatalf("expected revert on advanceKernelFloor failure, got %v", err)
		}
		if f.bootOrderFrontSlot != SlotA || f.bootOrderFrontID != "0003" {
			t.Fatalf("restored front=(%q,%q), want (\"0003\",%q)", f.bootOrderFrontID, f.bootOrderFrontSlot, SlotA)
		}
		raw, err := os.ReadFile(filepath.Join(root, DefaultUEFIBootOrderFrontPath))
		if err != nil {
			t.Fatalf("read restored state: %v", err)
		}
		want := "front=0003\nslot=xpf-A\norder=0003,0004,0001\n"
		if string(raw) != want {
			t.Fatalf("restored state =\n%q\nwant:\n%q", string(raw), want)
		}
	})

	t.Run("verify_reject_restores_active_slot_front", func(t *testing.T) {
		f := newFakeKernelSystem()
		root := t.TempDir()
		realSys := &realKernelSystem{fsRoot: root}
		f.bootOrderFrontWriteFn = realSys.WriteBootOrderFront

		r := newKernelRunner(t, f)
		const cand = "6.18.5-12-generic"
		if err := r.Arm(cand); err != nil {
			t.Fatalf("Arm: %v", err)
		}
		f.running = cand
		f.verifyPass = false
		f.beaconPass = true

		_, err := r.Promote()
		if !errorsIsReverted(err) {
			t.Fatalf("expected revert on verify reject, got %v", err)
		}
		raw, err := os.ReadFile(filepath.Join(root, DefaultUEFIBootOrderFrontPath))
		if err != nil {
			t.Fatalf("read restored state: %v", err)
		}
		want := "front=0003\nslot=xpf-A\norder=0003,0004,0001\n"
		if string(raw) != want {
			t.Fatalf("restored state =\n%q\nwant:\n%q", string(raw), want)
		}
	})
}

func TestRealKernelSystemWriteBootOrderFrontValidation19409(t *testing.T) {
	root := t.TempDir()
	s := &realKernelSystem{fsRoot: root}

	if err := s.WriteBootOrderFront("bad", SlotB, []string{"0004"}); err == nil {
		t.Fatal("expected error for non-4-hex frontID")
	}
	if err := s.WriteBootOrderFront("0004", "xpf-C", []string{"0004"}); err == nil {
		t.Fatal("expected error for invalid slot label")
	}
	if _, err := os.Stat(filepath.Join(root, DefaultUEFIBootOrderFrontPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid writes must not create state file, got err=%v", err)
	}

	if err := s.WriteBootOrderFront("000a", SlotB, []string{"000a", "", "000b", "000B", "junk", "0001"}); err != nil {
		t.Fatalf("WriteBootOrderFront: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(root, DefaultUEFIBootOrderFrontPath))
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	want := "front=000A\nslot=xpf-B\norder=000A,000B,0001\n"
	if string(raw) != want {
		t.Fatalf("formatted state =\n%q\nwant:\n%q", string(raw), want)
	}
}

func findHostBlockDevice19409(t *testing.T) (string, string) {
	t.Helper()
	ents, err := os.ReadDir("/dev")
	if err != nil {
		t.Fatalf("readdir /dev: %v", err)
	}
	for _, e := range ents {
		p := filepath.Join("/dev", e.Name())
		var st syscall.Stat_t
		if err := syscall.Stat(p, &st); err != nil {
			continue
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFBLK {
			continue
		}
		name := e.Name()
		part := p + "1"
		if last := name[len(name)-1]; last >= '0' && last <= '9' {
			part = p + "p1"
		}
		return part, p
	}
	t.Fatal("no host block device found under /dev for xpf-uefi-slots parity test")
	return "", ""
}

// TestKernelPromoteToUEFISlotsFullNVRAMLossParity19409 proves the cross-language
// producer/consumer contract end-to-end: Go KernelRunner.Promote() writes
// /var/lib/xpf/uefi-bootorder-front for promoted xpf-B (without needing an
// extra intact-NVRAM reboot), and the real scripts/image/xpf-uefi-slots reads
// that exact file after a full UEFI NVRAM wipe and recovers xpf-B first.
func TestKernelPromoteToUEFISlotsFullNVRAMLossParity19409(t *testing.T) {
	scriptPath, err := filepath.Abs(filepath.Join("..", "..", "scripts", "image", "xpf-uefi-slots"))
	if err != nil {
		t.Fatalf("resolve script path: %v", err)
	}
	if _, err := os.Stat(scriptPath); err != nil {
		t.Fatalf("xpf-uefi-slots missing at %s: %v", scriptPath, err)
	}

	// Step 1: Go promotion writes the real uefi-bootorder-front file.
	root := t.TempDir()
	realSys := &realKernelSystem{fsRoot: root}
	f := newFakeKernelSystem()
	f.bootOrderFrontWriteFn = realSys.WriteBootOrderFront
	r := newKernelRunner(t, f)

	const cand = "6.18.5-12-generic"
	if err := r.Arm(cand); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	f.running = cand
	f.verifyPass = true
	f.beaconPass = true
	if _, err := r.Promote(); err != nil {
		t.Fatalf("Promote: %v", err)
	}
	stateFile := filepath.Join(root, DefaultUEFIBootOrderFrontPath)

	// Step 2: Simulate full NVRAM wipe (empty entries, empty BootOrder) with
	// intact ESP and run the real scripts/image/xpf-uefi-slots against the
	// exact state file Go just produced.
	espSrc, espDisk := findHostBlockDevice19409(t)
	work := t.TempDir()
	devRoot := filepath.Join(work, "dev")
	if err := os.MkdirAll(devRoot, 0o755); err != nil {
		t.Fatalf("mkdir dev: %v", err)
	}
	if err := os.Symlink(espDisk, filepath.Join(devRoot, filepath.Base(espDisk))); err != nil {
		t.Fatalf("symlink block device: %v", err)
	}
	efivars := filepath.Join(work, "efivars")
	if err := os.MkdirAll(efivars, 0o755); err != nil {
		t.Fatalf("mkdir efivars: %v", err)
	}
	esp := filepath.Join(work, "esp")
	for _, slot := range []string{SlotA, SlotB} {
		dir := filepath.Join(esp, "EFI", slot)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "shimx64.efi"), []byte("shim"), 0o644); err != nil {
			t.Fatalf("write shim: %v", err)
		}
	}
	nvram := filepath.Join(work, "nvram")
	if err := os.MkdirAll(nvram, 0o755); err != nil {
		t.Fatalf("mkdir nvram: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nvram, "entries"), nil, 0o644); err != nil {
		t.Fatalf("init entries: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nvram, "order"), nil, 0o644); err != nil {
		t.Fatalf("init order: %v", err)
	}

	binDir := filepath.Join(work, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	mockEf := `#!/bin/sh
NV="$MOCK_NVRAM"
mode=render; label=""; loader=""; neworder=""
while [ $# -gt 0 ]; do
    case "$1" in
    --quiet) ;;
    --create) mode=create ;;
    --disk|--part) shift ;;
    --label) label="$2"; shift ;;
    --loader) loader="$2"; shift ;;
    --bootorder) mode=order; neworder="$2"; shift ;;
    esac
    shift
done
case "$mode" in
create)
    n=$(cat "$NV/nextid" 2>/dev/null || echo 16)
    id=$(printf '%04X' "$n")
    echo "$((n + 1))" > "$NV/nextid"
    printf '%s|%s|%s\n' "$id" "$label" "$loader" >> "$NV/entries"
    # Append rather than prepend so recovery MUST actively call --bootorder.
    o=$(cat "$NV/order" 2>/dev/null)
    if [ -n "$o" ]; then printf '%s,%s' "$o" "$id" > "$NV/order"
    else printf '%s' "$id" > "$NV/order"; fi
    ;;
order)
    printf '%s' "$neworder" > "$NV/order"
    ;;
render)
    echo "BootCurrent: 0000"
    echo "Timeout: 0 seconds"
    o=$(cat "$NV/order" 2>/dev/null)
    [ -n "$o" ] && printf 'BootOrder: %s\n' "$o"
    while IFS='|' read -r id lbl ldr; do
        [ -n "$id" ] || continue
        printf 'Boot%s* %s\t HD(1,GPT,1234)/File(%s)\n' "$id" "$lbl" "$ldr"
    done < "$NV/entries"
    ;;
esac
exit 0
`
	mockFindmnt := "#!/bin/sh\nprintf '%s\\n' \"$MOCK_ESP_SRC\"\n"
	mockLsblk := "#!/bin/sh\ncase \"$2\" in PKNAME) printf '%s\\n' \"$MOCK_PKNAME\" ;; PARTN) printf '%s\\n' \"$MOCK_PARTN\" ;; *) exit 1 ;; esac\n"
	for name, body := range map[string]string{
		"efibootmgr": mockEf,
		"findmnt":    mockFindmnt,
		"lsblk":      mockLsblk,
	} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(body), 0o755); err != nil {
			t.Fatalf("write mock %s: %v", name, err)
		}
	}

	cmd := exec.Command("/bin/sh", scriptPath)
	cmd.Env = append(os.Environ(),
		"PATH="+binDir+":"+os.Getenv("PATH"),
		"MOCK_NVRAM="+nvram,
		"MOCK_ESP_SRC="+espSrc,
		"MOCK_PKNAME="+filepath.Base(espDisk),
		"MOCK_PARTN=1",
		"XPF_UEFI_SLOTS_DEV_ROOT="+devRoot,
		"XPF_UEFI_SLOTS_EFIVARS="+efivars,
		"XPF_UEFI_SLOTS_ESP="+esp,
		"XPF_UEFI_SLOTS_STATE_DIR="+filepath.Dir(stateFile),
		"XPF_UEFI_SLOTS_STATE="+stateFile,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("xpf-uefi-slots failed: %v\n%s", err, string(out))
	}

	orderBytes, err := os.ReadFile(filepath.Join(nvram, "order"))
	if err != nil {
		t.Fatalf("read order: %v", err)
	}
	// A was created as 0010, B as 0011; mock appended so raw order was 0010,0011.
	// xpf-uefi-slots MUST read Go's state file and reorder to 0011,0010 (xpf-B first).
	if got := strings.TrimSpace(string(orderBytes)); got != "0011,0010" {
		t.Fatalf("post-recovery BootOrder = %q, want \"0011,0010\" (xpf-B first)\nstderr:\n%s", got, string(out))
	}
	updatedState, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read updated state: %v", err)
	}
	wantUpdated := "front=0011\nslot=xpf-B\norder=0011,0010\n"
	if string(updatedState) != wantUpdated {
		t.Fatalf("updated state file =\n%q\nwant:\n%q", string(updatedState), wantUpdated)
	}
}
