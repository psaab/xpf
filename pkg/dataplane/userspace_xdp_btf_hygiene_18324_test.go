package dataplane

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
)

// #18324: pin the embedded AF_XDP shim object's BTF / DWARF / determinism
// hygiene invariants directly against the shipped userspaceXDPBytes artifact:
//   - .BTF and .BTF.ext are present so BTF_FUNC_GLOBAL subprograms verify
//     independently;
//   - unused .debug_* / .rel.debug_* DWARF sections are stripped (no dead
//     ~360 KB bloat in the embedded binary);
//   - no spurious .rodata/.data/.bss sections exist;
//   - no host or random mktemp paths leak into .BTF / .strtab / ELF bytes
//     (preserving byte-identical deterministic rebuilds across hosts/runs);
//   - every reachable BTF_FUNC_GLOBAL subprogram returns an integer scalar
//     (never void, which Linux 6.8/6.12 LTS < 7.1 verifiers reject);
//   - zero redundant static trampoline stubs (LOCAL FUNC <= 24 B) remain.

func TestUserspaceXDPObjectHasBTFAndZeroDeadDWARF18324(t *testing.T) {
	f, err := elf.NewFile(bytes.NewReader(userspaceXDPBytes))
	if err != nil {
		t.Fatalf("parse embedded shim object: %v", err)
	}
	defer f.Close()

	var hasBTF, hasBTFExt bool
	for _, sec := range f.Sections {
		switch {
		case sec.Name == ".BTF":
			if sec.Size == 0 {
				t.Error(".BTF section is empty")
			}
			hasBTF = true
		case sec.Name == ".BTF.ext":
			if sec.Size == 0 {
				t.Error(".BTF.ext section is empty")
			}
			hasBTFExt = true
		case strings.HasPrefix(sec.Name, ".debug_"), strings.HasPrefix(sec.Name, ".rel.debug_"):
			t.Errorf("#18324: dead DWARF section %q (%d bytes) was not stripped by build-userspace-xdp.sh", sec.Name, sec.Size)
		case strings.HasPrefix(sec.Name, ".rodata"), strings.HasPrefix(sec.Name, ".data"), strings.HasPrefix(sec.Name, ".bss"):
			t.Errorf("#18324: unexpected data/rodata/bss section %q (%d bytes) in embedded shim object", sec.Name, sec.Size)
		}
	}
	if !hasBTF {
		t.Error("#18324: embedded shim object is missing .BTF section")
	}
	if !hasBTFExt {
		t.Error("#18324: embedded shim object is missing .BTF.ext section")
	}
}

func TestUserspaceXDPObjectHasZeroHostPathLeakage18324(t *testing.T) {
	forbidden := []string{
		"/home/",
		"/var/",
		"/tmp/",
		"/wtgt/",
		"/work/",
		"xpf-cargo-home.",
	}
	for _, needle := range forbidden {
		if idx := bytes.Index(userspaceXDPBytes, []byte(needle)); idx >= 0 {
			lo := idx - 24
			if lo < 0 {
				lo = 0
			}
			hi := idx + len(needle) + 48
			if hi > len(userspaceXDPBytes) {
				hi = len(userspaceXDPBytes)
			}
			t.Errorf("#18324: embedded userspace_xdp_bpfel.o leaks host/temp path %q at offset 0x%x (context: %q); check -Z trim-paths in build-userspace-xdp.sh",
				needle, idx, string(userspaceXDPBytes[lo:hi]))
		}
	}
}

func TestUserspaceXDPGlobalSubprogramsAreNonVoidAndTrampolineFree18324(t *testing.T) {
	spec, err := btf.LoadSpecFromReader(bytes.NewReader(userspaceXDPBytes))
	if err != nil {
		t.Fatalf("load BTF from embedded shim object: %v", err)
	}

	deadBuiltins := map[string]bool{
		"memcpy":  true,
		"memmove": true,
		"memset":  true,
	}

	var globalCount int
	var hasEntry bool
	for typ, err := range spec.All() {
		if err != nil {
			t.Fatalf("iterate BTF types: %v", err)
		}
		fn, ok := typ.(*btf.Func)
		if !ok || fn.Linkage != btf.GlobalFunc {
			continue
		}
		if deadBuiltins[fn.Name] {
			continue
		}
		proto, ok := fn.Type.(*btf.FuncProto)
		if !ok {
			t.Errorf("#18324: global BTF func %q has non-FuncProto type %T", fn.Name, fn.Type)
			continue
		}
		if _, isVoid := proto.Return.(*btf.Void); isVoid {
			t.Errorf("#18324: global BTF func %q returns void (rejected by Linux 6.8/6.12 LTS < 7.1 verifiers); return u32 instead", fn.Name)
		}
		if _, isInt := proto.Return.(*btf.Int); !isInt {
			t.Errorf("#18324: global BTF func %q returns %T, want integer scalar (*btf.Int)", fn.Name, proto.Return)
		}
		if fn.Name == shimEntrySymbol {
			hasEntry = true
		} else if strings.HasPrefix(fn.Name, "xpf_global_") {
			globalCount++
		}
	}
	if !hasEntry {
		t.Errorf("#18324: entry program %q missing from BTF global funcs", shimEntrySymbol)
	}
	if globalCount < 15 {
		t.Errorf("#18324: found only %d xpf_global_* BTF_FUNC_GLOBAL subprograms, want >= 15", globalCount)
	}

	f, err := elf.NewFile(bytes.NewReader(userspaceXDPBytes))
	if err != nil {
		t.Fatalf("parse ELF: %v", err)
	}
	defer f.Close()

	syms, err := f.Symbols()
	if err != nil {
		t.Fatalf("read ELF symbols: %v", err)
	}
	for _, s := range syms {
		if elf.ST_TYPE(s.Info) == elf.STT_FUNC && elf.ST_BIND(s.Info) == elf.STB_LOCAL && s.Size > 0 && s.Size <= 24 {
			t.Errorf("#18324: redundant local trampoline subprogram %q (%d bytes) found in .symtab; wrappers around xpf_global_* must be #[inline(always)]", s.Name, s.Size)
		}
	}

	// Prove deadBuiltins (memcpy/memmove/memset) have zero relocations in
	// .rel.text and .relxdp so cilium/ebpf strips them before bpf_prog_load.
	for _, relSecName := range []string{".rel.text", ".relxdp"} {
		sec := f.Section(relSecName)
		if sec == nil {
			continue
		}
		data, err := sec.Data()
		if err != nil {
			t.Fatalf("read %s: %v", relSecName, err)
		}
		for off := 0; off+16 <= len(data); off += 16 {
			rInfo := binary.LittleEndian.Uint64(data[off+8 : off+16])
			symIdx := int(rInfo >> 32)
			if symIdx <= 0 || symIdx > len(syms) {
				continue
			}
			name := syms[symIdx-1].Name
			if deadBuiltins[name] {
				t.Errorf("#18324: %s references compiler_builtin %q; --disable-expand-memcpy-in-order must eliminate all memory builtin calls", relSecName, name)
			}
		}
	}
}
