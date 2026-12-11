package dataplane

import (
	"testing"

	"github.com/cilium/ebpf"
)

func TestUserspaceShimFastPathMapsAreRebuiltHitlessPins4B(t *testing.T) {
	t.Parallel()

	spec, err := loadRustUserspaceXDP()
	if err != nil {
		t.Fatalf("loadRustUserspaceXDP: %v", err)
	}

	wantMaps := map[string]struct {
		typ        ebpf.MapType
		keySize    uint32
		valueSize  uint32
		maxEntries uint32
	}{
		userspaceLocalBloomMapName: {
			typ:        ebpf.Array,
			keySize:    4,
			valueSize:  40,
			maxEntries: 1,
		},
		userspaceIngressIfacesFastMapName: {
			typ:        ebpf.Array,
			keySize:    4,
			valueSize:  1,
			maxEntries: 4096,
		},
	}

	for name, want := range wantMaps {
		ms, ok := spec.Maps[name]
		if !ok {
			t.Fatalf("embedded shim spec missing map %q", name)
		}
		if ms.Type != want.typ || ms.KeySize != want.keySize || ms.ValueSize != want.valueSize || ms.MaxEntries != want.maxEntries {
			t.Fatalf("map %q spec = (%s key=%d val=%d max=%d), want (%s key=%d val=%d max=%d)",
				name, ms.Type, ms.KeySize, ms.ValueSize, ms.MaxEntries,
				want.typ, want.keySize, want.valueSize, want.maxEntries)
		}
		if !isUserspaceRebuiltCollectionPinMap(name) {
			t.Fatalf("map %q must be in userspaceRebuiltCollectionPinMapNames for hitless upgrades", name)
		}
	}

	// Simulate an incompatible pre-existing live pin for both rebuilt maps;
	// validateUserspaceShimSpecWith must accept the upgrade because rebuilt
	// collection pins are reconciled prior to NewCollectionWithOptions.
	overrides := map[string]userspaceMapABI{
		"userspace_cpumap":                livePinRefABI(spec.Maps["userspace_cpumap"]),
		userspaceLocalBloomMapName:        {Type: ebpf.Array, KeySize: 4, ValueSize: 32, MaxEntries: 1},
		userspaceIngressIfacesFastMapName: {Type: ebpf.Array, KeySize: 4, ValueSize: 1, MaxEntries: 1024},
	}
	if err := validateUserspaceShimSpecWith(spec, pinReaderWithOverride(spec, overrides)); err != nil {
		t.Fatalf("validateUserspaceShimSpecWith rejected rebuilt fast-path maps: %v", err)
	}
}
