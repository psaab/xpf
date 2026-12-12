package dataplane

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

// TestUserspaceCtrlGenIsRebuiltAndAlwaysReset18603 verifies the #18603 Option A1
// pin/upgrade contract:
//  1. `userspace_ctrl_gen` exists in the embedded shim as a 1-entry 16-byte
//     zero-flags BPF Array map.
//  2. `userspace_ctrl` stays byte-identical at 56 bytes (`flags=0`) so N-1 <-> N
//     upgrades and rollbacks remain 100% hitless.
//  3. `userspace_ctrl_gen` is registered in `userspacePinnedShimMaps()`,
//     `userspaceRebuiltCollectionPinMapNames`, and `userspaceAlwaysResetPinMapNames`.
//  4. `N-1 -> N` (absent pin) and incompatible pre-existing pins pass
//     `validateUserspaceShimSpecWith`.
//  5. `N -> N-1 -> N` stale same-ABI `userspace_ctrl_gen` pins are unlinked by
//     `resetUserspaceAlwaysResetPins` so the new collection starts zeroed
//     `(0, 0)` while an already-open old map fd (modeling a live attached XDP
//     program) keeps its values intact.
func TestUserspaceCtrlGenIsRebuiltAndAlwaysReset18603(t *testing.T) {
	spec, err := loadRustUserspaceXDP()
	if err != nil {
		t.Fatalf("loadRustUserspaceXDP: %v", err)
	}

	ctrlSpec, ok := spec.Maps["userspace_ctrl"]
	if !ok {
		t.Fatal("embedded shim spec missing userspace_ctrl")
	}
	if ctrlSpec.Type != ebpf.Array || ctrlSpec.KeySize != 4 || ctrlSpec.ValueSize != 56 || ctrlSpec.MaxEntries != 1 || ctrlSpec.Flags != 0 {
		t.Fatalf("userspace_ctrl spec = (%s key=%d val=%d max=%d flags=%#x), want (Array key=4 val=56 max=1 flags=0) for hitless N-1 <-> N ABI",
			ctrlSpec.Type, ctrlSpec.KeySize, ctrlSpec.ValueSize, ctrlSpec.MaxEntries, ctrlSpec.Flags)
	}

	genSpec, ok := spec.Maps[userspaceCtrlGenMapName]
	if !ok {
		t.Fatalf("embedded shim spec missing %q", userspaceCtrlGenMapName)
	}
	if genSpec.Type != ebpf.Array || genSpec.KeySize != 4 || genSpec.ValueSize != 16 || genSpec.MaxEntries != 1 || genSpec.Flags != 0 {
		t.Fatalf("%s spec = (%s key=%d val=%d max=%d flags=%#x), want (Array key=4 val=16 max=1 flags=0)",
			userspaceCtrlGenMapName, genSpec.Type, genSpec.KeySize, genSpec.ValueSize, genSpec.MaxEntries, genSpec.Flags)
	}

	if !slices.Contains(userspacePinnedShimMaps(), userspaceCtrlGenMapName) {
		t.Fatalf("%q must be in userspacePinnedShimMaps()", userspaceCtrlGenMapName)
	}
	if !isUserspaceRebuiltCollectionPinMap(userspaceCtrlGenMapName) {
		t.Fatalf("%q must be in userspaceRebuiltCollectionPinMapNames for hitless upgrades", userspaceCtrlGenMapName)
	}
	if !slices.Contains(userspaceAlwaysResetPinMapNames[:], userspaceCtrlGenMapName) {
		t.Fatalf("%q must be in userspaceAlwaysResetPinMapNames so stale same-ABI pins start zeroed", userspaceCtrlGenMapName)
	}
	if got, want := UserspaceCtrlGenPinPath(), filepath.Join(bpfPinPath, userspaceCtrlGenMapName); got != want {
		t.Fatalf("UserspaceCtrlGenPinPath() = %q, want %q", got, want)
	}

	t.Run("N-1 to N absent pin and incompatible pin pass preflight", func(t *testing.T) {
		baseReader := pinReaderWithOverride(spec, map[string]userspaceMapABI{
			"userspace_cpumap": livePinRefABI(spec.Maps["userspace_cpumap"]),
		})
		absentGenReader := func(path string) (userspaceMapABI, bool, error) {
			if filepath.Base(path) == userspaceCtrlGenMapName {
				return userspaceMapABI{}, false, nil
			}
			return baseReader(path)
		}
		if err := validateUserspaceShimSpecWith(spec, absentGenReader); err != nil {
			t.Fatalf("N-1 -> N (absent %s pin) rejected by validateUserspaceShimSpecWith: %v", userspaceCtrlGenMapName, err)
		}

		incompatReader := pinReaderWithOverride(spec, map[string]userspaceMapABI{
			"userspace_cpumap":      livePinRefABI(spec.Maps["userspace_cpumap"]),
			userspaceCtrlGenMapName: {Type: ebpf.Array, KeySize: 4, ValueSize: 32, MaxEntries: 1},
		})
		if err := validateUserspaceShimSpecWith(spec, incompatReader); err != nil {
			t.Fatalf("incompatible rebuilt %s pin rejected by validateUserspaceShimSpecWith: %v", userspaceCtrlGenMapName, err)
		}
	})

	t.Run("unprivileged temp dir unlinks stale userspace_ctrl_gen and preserves userspace_ctrl", func(t *testing.T) {
		dir := t.TempDir()
		genPin := filepath.Join(dir, userspaceCtrlGenMapName)
		ctrlPin := filepath.Join(dir, "userspace_ctrl")
		for _, p := range []string{genPin, ctrlPin} {
			if err := os.WriteFile(p, []byte("stale-pin"), 0600); err != nil {
				t.Fatalf("seed %s: %v", p, err)
			}
		}
		if err := resetUserspaceAlwaysResetPins(dir, spec); err != nil {
			t.Fatalf("resetUserspaceAlwaysResetPins: %v", err)
		}
		if _, statErr := os.Stat(genPin); !os.IsNotExist(statErr) {
			t.Fatalf("expected %s to be unlinked, statErr=%v", genPin, statErr)
		}
		if _, statErr := os.Stat(ctrlPin); statErr != nil {
			t.Fatalf("userspace_ctrl pin %s was unexpectedly removed: %v", ctrlPin, statErr)
		}
	})

	t.Run("real bpffs N->N-1->N stale pin resets to zero while old fd keeps live data", func(t *testing.T) {
		if err := rlimit.RemoveMemlock(); err != nil {
			t.Skipf("RemoveMemlock (needs root): %v", err)
		}
		dir := filepath.Join("/sys/fs/bpf", fmt.Sprintf("xpf-test-18603-reset-%d", os.Getpid()))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Skipf("create bpffs test dir %s (needs root+bpffs): %v", dir, err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })

		pinSpec := genSpec.Copy()
		pinSpec.Pinning = ebpf.PinByName
		oldGen, err := ebpf.NewMapWithOptions(pinSpec, ebpf.MapOptions{PinPath: dir})
		if err != nil {
			t.Skipf("create+pin %s (needs root): %v", userspaceCtrlGenMapName, err)
		}
		defer oldGen.Close()

		stale := make([]byte, 16)
		binary.LittleEndian.PutUint64(stale[0:8], 0x1122334455667788)
		binary.LittleEndian.PutUint32(stale[8:12], 0x99aabbcc)
		if err := oldGen.Update(uint32(0), stale, ebpf.UpdateAny); err != nil {
			t.Fatalf("seed old %s: %v", userspaceCtrlGenMapName, err)
		}

		if err := resetUserspaceAlwaysResetPins(dir, spec); err != nil {
			t.Fatalf("resetUserspaceAlwaysResetPins: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(dir, userspaceCtrlGenMapName)); !os.IsNotExist(statErr) {
			t.Fatalf("stale %s pin still exists after reset: statErr=%v", userspaceCtrlGenMapName, statErr)
		}

		newGen, err := ebpf.NewMapWithOptions(pinSpec, ebpf.MapOptions{PinPath: dir})
		if err != nil {
			t.Fatalf("recreate %s: %v", userspaceCtrlGenMapName, err)
		}
		defer func() {
			_ = newGen.Unpin()
			_ = newGen.Close()
		}()

		gotNew := make([]byte, 16)
		if err := newGen.Lookup(uint32(0), &gotNew); err != nil {
			t.Fatalf("lookup new %s: %v", userspaceCtrlGenMapName, err)
		}
		if binary.LittleEndian.Uint64(gotNew[0:8]) != 0 || binary.LittleEndian.Uint32(gotNew[8:12]) != 0 {
			t.Fatalf("new %s started non-zero: %x, want all zero", userspaceCtrlGenMapName, gotNew)
		}

		// Old map fd (live attached XDP prog) retains its values untouched.
		gotOld := make([]byte, 16)
		if err := oldGen.Lookup(uint32(0), &gotOld); err != nil {
			t.Fatalf("lookup old %s: %v", userspaceCtrlGenMapName, err)
		}
		if binary.LittleEndian.Uint64(gotOld[0:8]) != 0x1122334455667788 || binary.LittleEndian.Uint32(gotOld[8:12]) != 0x99aabbcc {
			t.Fatalf("old %s corrupted after reset: %x", userspaceCtrlGenMapName, gotOld)
		}
	})
}
