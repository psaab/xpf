package userspace

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/psaab/xpf/pkg/dataplane"
)

// userspaceCtrlGenValue mirrors `struct UserspaceCtrlGen` in
// userspace-xdp/src/lib.rs and `UserspaceCtrlGenValue` in
// userspace-dp/src/afxdp/bpf_map/ctrl_row.rs. Go never writes this map in
// production; this test mirror exists solely to pin ABI parity and drive the
// live-kernel BPF_PROG_TEST_RUN verification below.
type userspaceCtrlGenValue struct {
	ConfigGeneration uint64
	FIBGeneration    uint32
	Reserved         uint32
}

// TestUserspaceCtrlGenLayoutMatchesShim18603 pins the 16-byte `UserspaceCtrlGen`
// ABI and pin-path wiring across Go and `userspace-xdp/src/lib.rs`.
func TestUserspaceCtrlGenLayoutMatchesShim18603(t *testing.T) {
	if got := unsafe.Sizeof(userspaceCtrlGenValue{}); got != 16 {
		t.Fatalf("Sizeof(userspaceCtrlGenValue) = %d, want 16", got)
	}
	var zero userspaceCtrlGenValue
	gotOffsets := map[string]uintptr{
		"ConfigGeneration": unsafe.Offsetof(zero.ConfigGeneration),
		"FIBGeneration":    unsafe.Offsetof(zero.FIBGeneration),
		"Reserved":         unsafe.Offsetof(zero.Reserved),
	}
	wantOffsets := map[string]uintptr{
		"ConfigGeneration": 0,
		"FIBGeneration":    8,
		"Reserved":         12,
	}
	if !reflect.DeepEqual(gotOffsets, wantOffsets) {
		t.Fatalf("userspaceCtrlGenValue offsets = %v, want %v", gotOffsets, wantOffsets)
	}

	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "userspace-xdp", "src", "lib.rs"))
	if err != nil {
		t.Fatalf("read shim lib.rs: %v", err)
	}
	src := string(raw)
	start := strings.Index(src, "struct UserspaceCtrlGen {")
	if start < 0 {
		t.Fatal("UserspaceCtrlGen struct not found in userspace-xdp/src/lib.rs")
	}
	block := src[start:]
	end := strings.Index(block, "\n}")
	if end < 0 {
		t.Fatal("unterminated UserspaceCtrlGen struct in userspace-xdp/src/lib.rs")
	}
	var fields []string
	for _, line := range strings.Split(block[:end], "\n")[1:] {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		colon := strings.Index(line, ":")
		if colon < 0 {
			t.Fatalf("unexpected non-field line in UserspaceCtrlGen: %q", line)
		}
		name := strings.TrimSpace(line[:colon])
		typ := strings.TrimSpace(strings.TrimSuffix(line[colon+1:], ","))
		fields = append(fields, name+" "+typ)
	}
	wantFields := []string{
		"config_generation u64",
		"fib_generation u32",
		"reserved u32",
	}
	if !reflect.DeepEqual(fields, wantFields) {
		t.Fatalf("shim UserspaceCtrlGen fields = %v, want %v", fields, wantFields)
	}

	pins := userspaceMapPins()
	if pins.CtrlGen != dataplane.UserspaceCtrlGenPinPath() {
		t.Fatalf("userspaceMapPins().CtrlGen = %q, want %q", pins.CtrlGen, dataplane.UserspaceCtrlGenPinPath())
	}
	if !strings.HasSuffix(pins.CtrlGen, "/"+mapNameUserspaceCtrlGen) {
		t.Fatalf("userspaceMapPins().CtrlGen = %q, want suffix /%s", pins.CtrlGen, mapNameUserspaceCtrlGen)
	}
}

// TestXDPShimStampsMetaFromUserspaceCtrlGenNotUserspaceCtrl18603 executes the
// REAL embedded `xdp_userspace_prog` via BPF_PROG_TEST_RUN, seeds
// `userspace_ctrl[0]` offsets 40..52 with poison sentinels and
// `userspace_ctrl_gen[0]` with distinct non-zero generations, and proves that
// `UserspaceDpMeta.{config_generation, fib_generation}` comes exclusively from
// `userspace_ctrl_gen[0]` and NEVER from `userspace_ctrl[0]`.
func TestXDPShimStampsMetaFromUserspaceCtrlGenNotUserspaceCtrl18603(t *testing.T) {
	coll := loadUserspaceXDPTestCollection(t)

	const (
		poisonCfg uint64 = 0xdeadbeefcafebabe
		poisonFIB uint32 = 0x55667788

		wantCfg1 uint64 = 0x1122334455667788
		wantFIB1 uint32 = 0x99aabbcc

		wantCfg2 uint64 = 42
		wantFIB2 uint32 = 7

		userspaceMetaMagic uint32 = 0x42505553
		userspaceMetaLen   uint16 = 96
	)

	// Seed userspace_ctrl with poison generations in the dormant offsets 40..52.
	updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
		Enabled:            1,
		MetadataVersion:    userspaceMetadataVersion,
		Workers:            1,
		QueueCount:         1,
		ConfigGeneration:   poisonCfg,
		FIBGeneration:      poisonFIB,
		HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
	})
	ifindex := userspaceXDPTestRunIfindex(t)
	updateUserspaceXDPTestIngress(t, coll, ifindex)
	updateUserspaceXDPTestBinding(t, coll, userspaceXDPTestRunBindingIndex(t, 0), userspaceBindingValue{
		Slot:  0,
		Flags: userspaceBindingReady,
	})
	updateUserspaceXDPTestHeartbeat(t, coll, 0)

	updateUserspaceXDPTestMap(t, coll, mapNameUserspaceCtrlGen, uint32(0), userspaceCtrlGenValue{
		ConfigGeneration: wantCfg1,
		FIBGeneration:    wantFIB1,
		Reserved:         0,
	})

	pkt := xdpDispatchIPv4TCPPacket10864([4]byte{198, 51, 100, 10}, [4]byte{203, 0, 113, 20}, 12345, 443)
	// Attach a BPF_PROG_TEST_RUN with ContextOut so we can inspect xdp_md's
	// data_meta -> data region written by `write_userspace_meta` immediately
	// before `USERSPACE_XSK_MAP.redirect`.
	runAndCheckMeta := func(wantCfg uint64, wantFIB uint32) {
		t.Helper()
		// Re-refresh heartbeat so monotonic age never goes stale across runs.
		updateUserspaceXDPTestHeartbeat(t, coll, 0)
		// Pass a properly initialized xdp_md Context (data=0, data_end=len(pkt),
		// data_meta=0, ingress_ifindex=ifindex, rx_queue_index=0) so the kernel
		// populates ContextOut and copies from xdp.data_meta into DataOut.
		ctxIn := make([]byte, 24)
		binary.LittleEndian.PutUint32(ctxIn[0:4], 0)
		binary.LittleEndian.PutUint32(ctxIn[4:8], uint32(len(pkt)))
		binary.LittleEndian.PutUint32(ctxIn[8:12], 0)
		binary.LittleEndian.PutUint32(ctxIn[12:16], ifindex)
		binary.LittleEndian.PutUint32(ctxIn[16:20], 0)
		out := make([]byte, 256+len(pkt))
		ctxOut := make([]byte, 24)
		_, err := coll.Programs[userspaceXDPEntryProg].Run(&ebpf.RunOptions{
			Data:       pkt,
			DataOut:    out,
			Context:    ctxIn,
			ContextOut: ctxOut,
		})
		if err != nil {
			t.Fatalf("xdp_userspace_prog BPF_PROG_TEST_RUN: %v", err)
		}
		dataOff := binary.LittleEndian.Uint32(ctxOut[0:4])
		dataEnd := binary.LittleEndian.Uint32(ctxOut[4:8])
		dataMeta := binary.LittleEndian.Uint32(ctxOut[8:12])
		if dataOff < dataMeta || dataOff-dataMeta != uint32(userspaceMetaLen) {
			t.Fatalf("xdp_md metadata span = %d (data=%d data_meta=%d data_end=%d), want %d bytes written by write_userspace_meta",
				dataOff-dataMeta, dataOff, dataMeta, dataEnd, userspaceMetaLen)
		}
		// In Linux bpf_prog_test_run_xdp, DataOut begins at xdp.data_meta (so
		// bytes [0..96) carry UserspaceDpMeta when bpf_xdp_adjust_meta(-96) ran).
		meta := out[:userspaceMetaLen]
		magic := binary.LittleEndian.Uint32(meta[0:4])
		version := binary.LittleEndian.Uint16(meta[4:6])
		length := binary.LittleEndian.Uint16(meta[6:8])
		gotCfg := binary.LittleEndian.Uint64(meta[80:88])
		gotFIB := binary.LittleEndian.Uint32(meta[88:92])
		if magic != userspaceMetaMagic || version != userspaceMetadataVersion || length != userspaceMetaLen {
			t.Fatalf("UserspaceDpMeta header = (magic=%#x version=%d len=%d), want (%#x %d %d)",
				magic, version, length, userspaceMetaMagic, userspaceMetadataVersion, userspaceMetaLen)
		}
		if gotCfg == poisonCfg || gotFIB == poisonFIB {
			t.Fatalf("UserspaceDpMeta carried poison from userspace_ctrl! got=(%#x, %#x)", gotCfg, gotFIB)
		}
		if gotCfg != wantCfg || gotFIB != wantFIB {
			t.Fatalf("UserspaceDpMeta generations = (%#x, %#x), want (%#x, %#x) from userspace_ctrl_gen",
				gotCfg, gotFIB, wantCfg, wantFIB)
		}
	}

	runAndCheckMeta(wantCfg1, wantFIB1)

	// Update ONLY userspace_ctrl_gen (leaving userspace_ctrl poisoned) and
	// verify the next redirected packet immediately carries the new stamp.
	updateUserspaceXDPTestMap(t, coll, mapNameUserspaceCtrlGen, uint32(0), userspaceCtrlGenValue{
		ConfigGeneration: wantCfg2,
		FIBGeneration:    wantFIB2,
		Reserved:         0,
	})
	runAndCheckMeta(wantCfg2, wantFIB2)
}
