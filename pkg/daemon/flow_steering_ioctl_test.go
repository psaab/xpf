package daemon

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// fakeEthtoolKernel emulates a Linux netdev's SIOCETHTOOL ioctl handler in
// memory so ioctlFlowSteerNIC can be tested end-to-end without root or real NICs.
type fakeEthtoolKernel struct {
	featureNames []string
	// feature state keyed by feature index
	avail        map[uint32]bool
	active       map[uint32]bool
	neverChanged map[uint32]bool

	ssetMaskZero bool
	sfeatRet     uintptr
	sfeatKeepOff bool

	specialLoc      bool
	strictMlx5Count bool
	nextKernelLoc   uint32
	tableSize       uint64
	rules           map[uint32][]byte // location -> 192-byte SRXCLSRLINS copy

	cmds      []uint32
	failNext  map[uint32][]error // cmd -> queued errors consumed FIFO
	onIoctl   func(cmd uint32, iface string, payload []byte) error
	lastIfreq string
}

func newMlx5FakeKernel(ntupleActive bool) *fakeEthtoolKernel {
	// Mirror live ConnectX-6 mlx5_core where feature[38] == "rx-ntuple-filter"
	// across 2 feature blocks (64 features) and table_size == 1024.
	names := make([]string, 48)
	names[0] = "rx-checksum"
	names[38] = ntupleFeatureName
	return &fakeEthtoolKernel{
		featureNames:    names,
		avail:           map[uint32]bool{38: true},
		active:          map[uint32]bool{38: ntupleActive},
		neverChanged:    map[uint32]bool{},
		strictMlx5Count: true,
		tableSize:       1024,
		nextKernelLoc:   42,
		rules:           make(map[uint32][]byte),
		failNext:        make(map[uint32][]error),
	}
}

func (k *fakeEthtoolKernel) handle(iface string, payload []byte) (uintptr, error) {
	k.lastIfreq = iface
	cmd := binary.NativeEndian.Uint32(payload[0:4])
	k.cmds = append(k.cmds, cmd)

	if k.onIoctl != nil {
		if err := k.onIoctl(cmd, iface, payload); err != nil {
			return 0, err
		}
	}
	if q := k.failNext[cmd]; len(q) > 0 {
		err := q[0]
		k.failNext[cmd] = q[1:]
		if err != nil {
			return 0, err
		}
	}

	switch cmd {
	case ethtoolGSSetInfo:
		if len(payload) < ethtoolSSetInfoSize {
			return 0, unix.EINVAL
		}
		if k.ssetMaskZero {
			binary.NativeEndian.PutUint64(payload[ethtoolSSetInfoMaskOff:ethtoolSSetInfoMaskOff+8], 0)
			return 0, nil
		}
		binary.NativeEndian.PutUint64(payload[ethtoolSSetInfoMaskOff:ethtoolSSetInfoMaskOff+8], uint64(1)<<ethSSFeatures)
		binary.NativeEndian.PutUint32(payload[ethtoolSSetInfoDataOff:ethtoolSSetInfoDataOff+4], uint32(len(k.featureNames)))
		return 0, nil

	case ethtoolGStrings:
		setID := binary.NativeEndian.Uint32(payload[ethtoolGStringsSetOff : ethtoolGStringsSetOff+4])
		reqLen := binary.NativeEndian.Uint32(payload[ethtoolGStringsLenOff : ethtoolGStringsLenOff+4])
		if setID != ethSSFeatures {
			return 0, unix.EINVAL
		}
		n := uint32(len(k.featureNames))
		if reqLen < n {
			n = reqLen
		}
		binary.NativeEndian.PutUint32(payload[ethtoolGStringsLenOff:ethtoolGStringsLenOff+4], n)
		for i := uint32(0); i < n; i++ {
			off := ethtoolGStringsDataOff + int(i)*ethGStringLen
			clear(payload[off : off+ethGStringLen])
			copy(payload[off:off+ethGStringLen], k.featureNames[i])
		}
		return 0, nil

	case ethtoolGFeatures:
		blocks := binary.NativeEndian.Uint32(payload[ethtoolGFeaturesSizeOff : ethtoolGFeaturesSizeOff+4])
		needBlocks := uint32((len(k.featureNames) + 31) / 32)
		if blocks > needBlocks {
			blocks = needBlocks
		}
		binary.NativeEndian.PutUint32(payload[ethtoolGFeaturesSizeOff:ethtoolGFeaturesSizeOff+4], blocks)
		for b := uint32(0); b < blocks; b++ {
			var av, ac, nc uint32
			for bit := uint32(0); bit < 32; bit++ {
				idx := b*32 + bit
				if k.avail[idx] {
					av |= 1 << bit
				}
				if k.active[idx] {
					ac |= 1 << bit
				}
				if k.neverChanged[idx] {
					nc |= 1 << bit
				}
			}
			base := ethtoolGFeaturesHdrSize + int(b)*ethtoolGFeaturesBlockSize
			binary.NativeEndian.PutUint32(payload[base+ethtoolGFeatAvailOff:base+ethtoolGFeatAvailOff+4], av)
			binary.NativeEndian.PutUint32(payload[base+ethtoolGFeatReqOff:base+ethtoolGFeatReqOff+4], ac)
			binary.NativeEndian.PutUint32(payload[base+ethtoolGFeatActiveOff:base+ethtoolGFeatActiveOff+4], ac)
			binary.NativeEndian.PutUint32(payload[base+ethtoolGFeatNeverChgOff:base+ethtoolGFeatNeverChgOff+4], nc)
		}
		return 0, nil

	case ethtoolSFeatures:
		blocks := binary.NativeEndian.Uint32(payload[ethtoolSFeaturesSizeOff : ethtoolSFeaturesSizeOff+4])
		if k.sfeatRet&ethtoolFUnsupported != 0 {
			return k.sfeatRet, nil
		}
		for b := uint32(0); b < blocks; b++ {
			base := ethtoolSFeaturesHdrSize + int(b)*ethtoolSFeaturesBlockSize
			valid := binary.NativeEndian.Uint32(payload[base+ethtoolSFeatValidOff : base+ethtoolSFeatValidOff+4])
			req := binary.NativeEndian.Uint32(payload[base+ethtoolSFeatReqOff : base+ethtoolSFeatReqOff+4])
			for bit := uint32(0); bit < 32; bit++ {
				if valid&(1<<bit) == 0 {
					continue
				}
				idx := b*32 + bit
				if !k.sfeatKeepOff && k.avail[idx] && !k.neverChanged[idx] {
					k.active[idx] = req&(1<<bit) != 0
				}
			}
		}
		return k.sfeatRet, nil

	case ethtoolGRxClsRlCnt:
		var data uint64
		if k.specialLoc {
			data = uint64(rxClsLocSpecial)
		}
		binary.NativeEndian.PutUint64(payload[ethtoolRxNFCDataOff:ethtoolRxNFCDataOff+8], data)
		binary.NativeEndian.PutUint32(payload[ethtoolRxNFCRuleCntOff:ethtoolRxNFCRuleCntOff+4], uint32(len(k.rules)))
		return 0, nil

	case ethtoolGRxClsRlAll:
		capSlots := binary.NativeEndian.Uint32(payload[ethtoolRxNFCRuleCntOff : ethtoolRxNFCRuleCntOff+4])
		// Mirror real ConnectX-6 mlx5_core: mlx5e_ethtool_get_all_flows scans
		// past MAX_NUM_OF_ETHTOOL_RULES and returns -EINVAL whenever the caller
		// requests more slots than currently installed rules.
		if k.strictMlx5Count && capSlots > uint32(len(k.rules)) {
			return 0, unix.EINVAL
		}
		locs := make([]uint32, 0, len(k.rules))
		for loc := range k.rules {
			locs = append(locs, loc)
		}
		slices.Sort(locs)
		binary.NativeEndian.PutUint64(payload[ethtoolRxNFCDataOff:ethtoolRxNFCDataOff+8], k.tableSize)
		binary.NativeEndian.PutUint32(payload[ethtoolRxNFCRuleCntOff:ethtoolRxNFCRuleCntOff+4], uint32(len(locs)))
		n := len(locs)
		if uint32(n) > capSlots {
			n = int(capSlots)
		}
		for i := 0; i < n; i++ {
			off := ethtoolRxNFCRuleLocsOff + i*4
			binary.NativeEndian.PutUint32(payload[off:off+4], locs[i])
		}
		return 0, nil

	case ethtoolSRxClsRlIns:
		if len(payload) < ethtoolRxNFCHdrSize {
			return 0, unix.EINVAL
		}
		loc := binary.NativeEndian.Uint32(payload[ethtoolFSLocationOff : ethtoolFSLocationOff+4])
		if loc == rxClsLocAny {
			if !k.specialLoc {
				return 0, unix.EINVAL
			}
			loc = k.nextKernelLoc
			k.nextKernelLoc++
			binary.NativeEndian.PutUint32(payload[ethtoolFSLocationOff:ethtoolFSLocationOff+4], loc)
		} else {
			if uint64(loc) >= k.tableSize {
				return 0, unix.EINVAL
			}
			if _, exists := k.rules[loc]; exists {
				return 0, unix.EEXIST
			}
		}
		k.rules[loc] = append([]byte(nil), payload[:ethtoolRxNFCHdrSize]...)
		return 0, nil

	case ethtoolSRxClsRlDel:
		loc := binary.NativeEndian.Uint32(payload[ethtoolFSLocationOff : ethtoolFSLocationOff+4])
		if _, exists := k.rules[loc]; !exists {
			return 0, unix.ENOENT
		}
		delete(k.rules, loc)
		return 0, nil

	default:
		return 0, unix.EOPNOTSUPP
	}
}

func TestIoctlFlowSteer_ABILayoutPins(t *testing.T) {
	// Pin struct ifreq layout (64-bit Linux: 40 bytes, ifr_data at offset 16).
	if got := unsafe.Sizeof(ifreqEthtool{}); got != ethtoolIfreqSize {
		t.Fatalf("sizeof(ifreqEthtool) = %d, want %d", got, ethtoolIfreqSize)
	}
	if got := unsafe.Offsetof(ifreqEthtool{}.data); got != ethtoolIfreqDataOff {
		t.Fatalf("offsetof(ifreqEthtool.data) = %d, want %d", got, ethtoolIfreqDataOff)
	}

	// Pin Linux UAPI command & constant numbers.
	checks := []struct {
		name string
		got  uint64
		want uint64
	}{
		{"SIOCETHTOOL", siocEthtoolIoctl, 0x8946},
		{"ETHTOOL_GSTRINGS", ethtoolGStrings, 0x1b},
		{"ETHTOOL_GRXCLSRLCNT", ethtoolGRxClsRlCnt, 0x2e},
		{"ETHTOOL_GRXCLSRLALL", ethtoolGRxClsRlAll, 0x30},
		{"ETHTOOL_SRXCLSRLDEL", ethtoolSRxClsRlDel, 0x31},
		{"ETHTOOL_SRXCLSRLINS", ethtoolSRxClsRlIns, 0x32},
		{"ETHTOOL_GSSET_INFO", ethtoolGSSetInfo, 0x37},
		{"ETHTOOL_GFEATURES", ethtoolGFeatures, 0x3a},
		{"ETHTOOL_SFEATURES", ethtoolSFeatures, 0x3b},
		{"ETH_SS_FEATURES", ethSSFeatures, 4},
		{"ETH_GSTRING_LEN", ethGStringLen, 32},
		{"TCP_V4_FLOW", ethtoolTCPV4Flow, 0x01},
		{"UDP_V4_FLOW", ethtoolUDPV4Flow, 0x02},
		{"TCP_V6_FLOW", ethtoolTCPV6Flow, 0x05},
		{"UDP_V6_FLOW", ethtoolUDPV6Flow, 0x06},
		{"RX_CLS_LOC_SPECIAL", uint64(rxClsLocSpecial), 0x80000000},
		{"RX_CLS_LOC_ANY", uint64(rxClsLocAny), 0xffffffff},
		{"ethtool_rxnfc_size", ethtoolRxNFCHdrSize, 192},
		{"ethtool_rx_flow_spec_size", ethtoolRxNFCFSSize, 168},
		{"rxnfc_fs_off", ethtoolRxNFCFSOff, 16},
		{"fs_flow_type_off", ethtoolFSFlowTypeOff, 16},
		{"fs_h_u_off", ethtoolFSHUOff, 20},
		{"fs_m_u_off", ethtoolFSMUOff, 92},
		{"fs_ring_cookie_off", ethtoolFSRingCookieOff, 168},
		{"fs_location_off", ethtoolFSLocationOff, 176},
		{"rxnfc_rule_cnt_off", ethtoolRxNFCRuleCntOff, 184},
		{"rxnfc_rule_locs_off", ethtoolRxNFCRuleLocsOff, 188},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("ABI pin %s = 0x%x (%d), want 0x%x (%d)", c.name, c.got, c.got, c.want, c.want)
		}
	}
}

func TestIoctlFlowSteer_WireEncodingAllFourFlowTypes(t *testing.T) {
	t.Run("tcp4_and_udp4", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			ftStr    string
			wantFlow uint32
		}{
			{"tcp4", "tcp4", ethtoolTCPV4Flow},
			{"udp4", "udp4", ethtoolUDPV4Flow},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tup := flowSteerTuple{
					flowType: tc.ftStr,
					srcIP:    "10.0.61.102",
					dstIP:    "172.16.80.200",
					srcPort:  45120, // 0xb040
					dstPort:  5201,  // 0x1451
				}
				buf, err := encodeRxNFCInsert(tup, 3, 1023)
				if err != nil {
					t.Fatalf("encodeRxNFCInsert error: %v", err)
				}
				if len(buf) != 192 {
					t.Fatalf("len = %d, want 192", len(buf))
				}
				if got := binary.NativeEndian.Uint32(buf[0:4]); got != ethtoolSRxClsRlIns {
					t.Fatalf("cmd = 0x%x, want 0x%x", got, ethtoolSRxClsRlIns)
				}
				if got := binary.NativeEndian.Uint32(buf[16:20]); got != tc.wantFlow {
					t.Fatalf("fs.flow_type = 0x%x, want 0x%x", got, tc.wantFlow)
				}
				wantSrc := []byte{10, 0, 61, 102}
				wantDst := []byte{172, 16, 80, 200}
				if !slices.Equal(buf[20:24], wantSrc) {
					t.Fatalf("h_u.ip4src = %v, want %v", buf[20:24], wantSrc)
				}
				if !slices.Equal(buf[24:28], wantDst) {
					t.Fatalf("h_u.ip4dst = %v, want %v", buf[24:28], wantDst)
				}
				if got := binary.BigEndian.Uint16(buf[28:30]); got != 45120 {
					t.Fatalf("h_u.psrc(be16) = %d, want 45120", got)
				}
				if got := binary.BigEndian.Uint16(buf[30:32]); got != 5201 {
					t.Fatalf("h_u.pdst(be16) = %d, want 5201", got)
				}
				if buf[32] != 0 {
					t.Fatalf("h_u.tos = 0x%x, want 0", buf[32])
				}
				// Kernel UAPI masks: 0xff for matched fields, 0x00 for tos wildcard.
				wantMask := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
				if !slices.Equal(buf[92:104], wantMask) {
					t.Fatalf("m_u ip4+ports = %x, want %x", buf[92:104], wantMask)
				}
				if buf[104] != 0x00 {
					t.Fatalf("m_u.tos = 0x%x, want 0x00 (wildcard)", buf[104])
				}
				// h_ext (@72..92) and m_ext (@144..168) must be all zero (no VLAN/ext).
				for i := 72; i < 92; i++ {
					if buf[i] != 0 {
						t.Fatalf("non-zero h_ext byte at offset %d: 0x%x", i, buf[i])
					}
				}
				for i := 144; i < 168; i++ {
					if buf[i] != 0 {
						t.Fatalf("non-zero m_ext byte at offset %d: 0x%x", i, buf[i])
					}
				}
				if got := binary.NativeEndian.Uint64(buf[168:176]); got != 3 {
					t.Fatalf("fs.ring_cookie = %d, want 3", got)
				}
				if got := binary.NativeEndian.Uint32(buf[176:180]); got != 1023 {
					t.Fatalf("fs.location = %d, want 1023", got)
				}
			})
		}
	})

	t.Run("tcp6_and_udp6", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			ftStr    string
			wantFlow uint32
		}{
			{"tcp6", "tcp6", ethtoolTCPV6Flow},
			{"udp6", "udp6", ethtoolUDPV6Flow},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tup := flowSteerTuple{
					flowType: tc.ftStr,
					srcIP:    "2001:db8::1",
					dstIP:    "2001:db8:1::2",
					srcPort:  55000,
					dstPort:  5201,
				}
				buf, err := encodeRxNFCInsert(tup, 5, 777)
				if err != nil {
					t.Fatalf("encodeRxNFCInsert error: %v", err)
				}
				if got := binary.NativeEndian.Uint32(buf[16:20]); got != tc.wantFlow {
					t.Fatalf("fs.flow_type = 0x%x, want 0x%x", got, tc.wantFlow)
				}
				wantSrc := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
				wantDst := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
				if !slices.Equal(buf[20:36], wantSrc) {
					t.Fatalf("h_u.ip6src = %x, want %x", buf[20:36], wantSrc)
				}
				if !slices.Equal(buf[36:52], wantDst) {
					t.Fatalf("h_u.ip6dst = %x, want %x", buf[36:52], wantDst)
				}
				if got := binary.BigEndian.Uint16(buf[52:54]); got != 55000 {
					t.Fatalf("h_u.psrc(be16) = %d, want 55000", got)
				}
				if got := binary.BigEndian.Uint16(buf[54:56]); got != 5201 {
					t.Fatalf("h_u.pdst(be16) = %d, want 5201", got)
				}
				if buf[56] != 0 {
					t.Fatalf("h_u.tclass = 0x%x, want 0", buf[56])
				}
				// Kernel UAPI masks: 36 bytes of 0xff at 92..128, tclass @128 == 0x00.
				for i := 92; i < 128; i++ {
					if buf[i] != 0xff {
						t.Fatalf("m_u byte at offset %d = 0x%x, want 0xff", i, buf[i])
					}
				}
				if buf[128] != 0x00 {
					t.Fatalf("m_u.tclass = 0x%x, want 0x00 (wildcard)", buf[128])
				}
				// h_ext (@72..92) and m_ext (@144..168) must be all zero (no VLAN/ext).
				for i := 72; i < 92; i++ {
					if buf[i] != 0 {
						t.Fatalf("non-zero h_ext byte at offset %d: 0x%x", i, buf[i])
					}
				}
				for i := 144; i < 168; i++ {
					if buf[i] != 0 {
						t.Fatalf("non-zero m_ext byte at offset %d: 0x%x", i, buf[i])
					}
				}
				if got := binary.NativeEndian.Uint64(buf[168:176]); got != 5 {
					t.Fatalf("fs.ring_cookie = %d, want 5", got)
				}
				if got := binary.NativeEndian.Uint32(buf[176:180]); got != 777 {
					t.Fatalf("fs.location = %d, want 777", got)
				}
			})
		}
	})

	t.Run("delete_payload_and_invalid_tuples", func(t *testing.T) {
		del := encodeRxNFCDelete(1022)
		if len(del) != 192 {
			t.Fatalf("delete len = %d, want 192", len(del))
		}
		if got := binary.NativeEndian.Uint32(del[0:4]); got != ethtoolSRxClsRlDel {
			t.Fatalf("del cmd = 0x%x, want 0x%x", got, ethtoolSRxClsRlDel)
		}
		if got := binary.NativeEndian.Uint32(del[176:180]); got != 1022 {
			t.Fatalf("del location = %d, want 1022", got)
		}

		badTuples := []flowSteerTuple{
			{flowType: "tcp4", srcIP: "10.0.0.1", dstIP: "10.0.0.2", srcPort: 0, dstPort: 5201},
			{flowType: "tcp4", srcIP: "0.0.0.0", dstIP: "10.0.0.2", srcPort: 1000, dstPort: 5201},
			{flowType: "tcp4", srcIP: "2001:db8::1", dstIP: "2001:db8::2", srcPort: 1000, dstPort: 5201},
			{flowType: "tcp6", srcIP: "10.0.0.1", dstIP: "10.0.0.2", srcPort: 1000, dstPort: 5201},
			{flowType: "icmp4", srcIP: "10.0.0.1", dstIP: "10.0.0.2", srcPort: 1000, dstPort: 5201},
		}
		for _, bad := range badTuples {
			if _, err := encodeRxNFCInsert(bad, 1, 0); !errors.Is(err, unix.EINVAL) {
				t.Fatalf("encodeRxNFCInsert(%+v) err = %v, want EINVAL", bad, err)
			}
		}
	})
}

func TestIoctlFlowSteer_Mlx5ProbeEnableAndTopDownSlotAllocation(t *testing.T) {
	k := newMlx5FakeKernel(false)
	// Pre-populate occupied operator rules at 1023 and 1021.
	k.rules[1023] = make([]byte, ethtoolRxNFCHdrSize)
	k.rules[1021] = make([]byte, ethtoolRxNFCHdrSize)

	nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}
	ctx := context.Background()

	status, err := nic.probeAndEnableNtuple(ctx, "ge-0-0-1", func() bool { return true })
	if err != nil || status != flowSteerProbeSupported {
		t.Fatalf("probeAndEnableNtuple = (%v, %v), want (Supported, nil)", status, err)
	}
	if !k.active[38] {
		t.Fatal("expected rx-ntuple-filter (feature[38]) to be activated")
	}

	// Verify exact mlx5 probe + enable ioctl sequence.
	wantSeq := []uint32{
		ethtoolGSSetInfo,
		ethtoolGStrings,
		ethtoolGFeatures,
		ethtoolSFeatures,
		ethtoolGFeatures,
		ethtoolGRxClsRlCnt,
		ethtoolGRxClsRlAll,
	}
	if !slices.Equal(k.cmds, wantSeq) {
		t.Fatalf("probe ioctl sequence = %#x, want %#x", k.cmds, wantSeq)
	}

	// First addRule must skip occupied 1023 -> select 1022.
	tup1 := flowSteerTuple{flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 40001, dstPort: 5201}
	id1, err := nic.addRule(ctx, "ge-0-0-1", tup1, 4)
	if err != nil {
		t.Fatalf("first addRule error: %v", err)
	}
	if id1 != 1022 {
		t.Fatalf("first addRule loc = %d, want 1022 (skipping occupied 1023)", id1)
	}

	// Second addRule must skip 1023, 1022, 1021 -> select 1020.
	tup2 := flowSteerTuple{flowType: "udp6", srcIP: "fd00::1", dstIP: "fd00::2", srcPort: 50001, dstPort: 5201}
	id2, err := nic.addRule(ctx, "ge-0-0-1", tup2, 2)
	if err != nil {
		t.Fatalf("second addRule error: %v", err)
	}
	if id2 != 1020 {
		t.Fatalf("second addRule loc = %d, want 1020 (skipping 1023,1022,1021)", id2)
	}

	// Delete 1022 and verify next addRule reuses freed top-down slot 1022.
	if err := nic.deleteRule(ctx, "ge-0-0-1", 1022); err != nil {
		t.Fatalf("deleteRule(1022) error: %v", err)
	}
	id3, err := nic.addRule(ctx, "ge-0-0-1", tup1, 5)
	if err != nil {
		t.Fatalf("third addRule error: %v", err)
	}
	if id3 != 1022 {
		t.Fatalf("third addRule loc = %d, want reused top-down slot 1022", id3)
	}
}

func TestIoctlFlowSteer_SpecialDriverRXClsLocAny(t *testing.T) {
	k := newMlx5FakeKernel(true)
	k.specialLoc = true
	k.nextKernelLoc = 77

	nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}
	ctx := context.Background()

	status, err := nic.probeAndEnableNtuple(ctx, "ge-0-0-2", nil)
	if err != nil || status != flowSteerProbeSupported {
		t.Fatalf("probeAndEnableNtuple = (%v, %v), want (Supported, nil)", status, err)
	}
	// Already active + special driver skips SFEATURES and GRXCLSRLALL.
	wantProbe := []uint32{
		ethtoolGSSetInfo,
		ethtoolGStrings,
		ethtoolGFeatures,
		ethtoolGRxClsRlCnt,
	}
	if !slices.Equal(k.cmds, wantProbe) {
		t.Fatalf("special driver probe cmds = %#x, want %#x", k.cmds, wantProbe)
	}

	var sentLoc uint32
	k.onIoctl = func(cmd uint32, _ string, payload []byte) error {
		if cmd == ethtoolSRxClsRlIns {
			sentLoc = binary.NativeEndian.Uint32(payload[ethtoolFSLocationOff : ethtoolFSLocationOff+4])
		}
		return nil
	}

	tup := flowSteerTuple{flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 41000, dstPort: 5201}
	gotID, err := nic.addRule(ctx, "ge-0-0-2", tup, 1)
	if err != nil {
		t.Fatalf("addRule special driver error: %v", err)
	}
	if sentLoc != rxClsLocAny {
		t.Fatalf("SRXCLSRLINS sent location = 0x%x, want RX_CLS_LOC_ANY (0x%x)", sentLoc, rxClsLocAny)
	}
	if gotID != 77 {
		t.Fatalf("addRule returned kernel-assigned loc = %d, want 77", gotID)
	}
}

func TestIoctlFlowSteer_ProbeFailureModesAndTOCTOU(t *testing.T) {
	t.Run("fixed_off_never_changed", func(t *testing.T) {
		k := newMlx5FakeKernel(false)
		k.neverChanged[38] = true
		nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}

		status, _ := nic.probeAndEnableNtuple(context.Background(), "virt0", nil)
		if status != flowSteerProbeUnsupportedPermanent {
			t.Fatalf("status = %v, want UnsupportedPermanent", status)
		}
		if slices.Contains(k.cmds, uint32(ethtoolSFeatures)) {
			t.Fatal("fixed-off feature must never issue ETHTOOL_SFEATURES")
		}
	})

	t.Run("unavailable_feature", func(t *testing.T) {
		k := newMlx5FakeKernel(false)
		k.avail[38] = false
		nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}

		status, _ := nic.probeAndEnableNtuple(context.Background(), "virt0", nil)
		if status != flowSteerProbeUnsupportedPermanent {
			t.Fatalf("status = %v, want UnsupportedPermanent", status)
		}
		if slices.Contains(k.cmds, uint32(ethtoolSFeatures)) {
			t.Fatal("unavailable feature must never issue ETHTOOL_SFEATURES")
		}
	})

	t.Run("missing_feature_string", func(t *testing.T) {
		k := newMlx5FakeKernel(false)
		k.featureNames[38] = "rx-lro"
		nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}

		status, _ := nic.probeAndEnableNtuple(context.Background(), "virt0", nil)
		if status != flowSteerProbeUnsupportedPermanent {
			t.Fatalf("status = %v, want UnsupportedPermanent", status)
		}
	})

	t.Run("sset_mask_cleared_returns_permanent_unsupported", func(t *testing.T) {
		k := newMlx5FakeKernel(true)
		k.ssetMaskZero = true
		nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}

		status, err := nic.probeAndEnableNtuple(context.Background(), "virt0", nil)
		if status != flowSteerProbeUnsupportedPermanent || !errors.Is(err, unix.EOPNOTSUPP) {
			t.Fatalf("got (%v, %v), want (UnsupportedPermanent, EOPNOTSUPP)", status, err)
		}
	})

	t.Run("eopnotsupp_on_grxclsrlcnt", func(t *testing.T) {
		k := newMlx5FakeKernel(true)
		k.failNext[ethtoolGRxClsRlCnt] = []error{unix.EOPNOTSUPP}
		nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}

		status, err := nic.probeAndEnableNtuple(context.Background(), "broken0", nil)
		if status != flowSteerProbeUnsupportedPermanent || !errors.Is(err, unix.EOPNOTSUPP) {
			t.Fatalf("got (%v, %v), want (UnsupportedPermanent, EOPNOTSUPP)", status, err)
		}
	})

	t.Run("zero_table_size_is_permanent_unsupported", func(t *testing.T) {
		k := newMlx5FakeKernel(true)
		k.tableSize = 0
		nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}

		status, _ := nic.probeAndEnableNtuple(context.Background(), "zero0", nil)
		if status != flowSteerProbeUnsupportedPermanent {
			t.Fatalf("status = %v, want UnsupportedPermanent", status)
		}
	})

	t.Run("sfeatures_wish_still_inactive_is_permanent_unsupported", func(t *testing.T) {
		k := newMlx5FakeKernel(false)
		k.sfeatRet = ethtoolFWish
		k.sfeatKeepOff = true
		nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}

		status, _ := nic.probeAndEnableNtuple(context.Background(), "stubborn0", nil)
		if status != flowSteerProbeUnsupportedPermanent {
			t.Fatalf("status = %v, want UnsupportedPermanent when feature stays inactive after SFEATURES", status)
		}
	})

	t.Run("sfeatures_unsupported_flag_returns_permanent_unsupported", func(t *testing.T) {
		k := newMlx5FakeKernel(false)
		k.sfeatRet = ethtoolFUnsupported
		nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}

		status, err := nic.probeAndEnableNtuple(context.Background(), "unsup0", nil)
		if status != flowSteerProbeUnsupportedPermanent || !errors.Is(err, unix.EOPNOTSUPP) {
			t.Fatalf("got (%v, %v), want (UnsupportedPermanent, EOPNOTSUPP)", status, err)
		}
	})

	t.Run("transient_ebusy_and_eintr_retry", func(t *testing.T) {
		k := newMlx5FakeKernel(true)
		k.failNext[ethtoolGSSetInfo] = []error{unix.EBUSY}
		nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}

		status, err := nic.probeAndEnableNtuple(context.Background(), "flaky0", nil)
		if status != flowSteerProbeTransientFail || !errors.Is(err, unix.EBUSY) {
			t.Fatalf("got (%v, %v), want (TransientFail, EBUSY)", status, err)
		}

		// EINTR must retry transparently inside doIoctl and succeed!
		k.failNext[ethtoolGRxClsRlCnt] = []error{unix.EINTR}
		status, err = nic.probeAndEnableNtuple(context.Background(), "flaky0", nil)
		if status != flowSteerProbeSupported || err != nil {
			t.Fatalf("EINTR retry got (%v, %v), want (Supported, nil)", status, err)
		}
	})

	t.Run("pre_enable_toctou_aborts_before_sfeatures", func(t *testing.T) {
		k := newMlx5FakeKernel(false)
		nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}

		status, err := nic.probeAndEnableNtuple(context.Background(), "ge-0-0-1", func() bool { return false })
		if status != flowSteerProbeTransientFail || !errors.Is(err, context.Canceled) {
			t.Fatalf("TOCTOU abort got (%v, %v), want (TransientFail, context.Canceled)", status, err)
		}
		if slices.Contains(k.cmds, uint32(ethtoolSFeatures)) {
			t.Fatalf("preEnableCheck()==false must abort BEFORE ETHTOOL_SFEATURES, cmds=%#x", k.cmds)
		}
	})
}

func TestIoctlFlowSteer_AddRuleEdgeCasesAndDeleteENOENT(t *testing.T) {
	tup := flowSteerTuple{flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 45000, dstPort: 5201}

	t.Run("table_full_returns_enospc", func(t *testing.T) {
		k := newMlx5FakeKernel(true)
		k.tableSize = 4
		for i := uint32(0); i < 4; i++ {
			k.rules[i] = make([]byte, ethtoolRxNFCHdrSize)
		}
		nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}

		_, err := nic.addRule(context.Background(), "ge-0-0-1", tup, 1)
		if !errors.Is(err, unix.ENOSPC) {
			t.Fatalf("table full err = %v, want ENOSPC", err)
		}
		if slices.Contains(k.cmds, uint32(ethtoolSRxClsRlIns)) {
			t.Fatal("table full must return ENOSPC without issuing SRXCLSRLINS")
		}
	})

	t.Run("eexist_slot_race_retries_and_picks_next_free_slot", func(t *testing.T) {
		k := newMlx5FakeKernel(true)
		k.tableSize = 1024
		raceInjected := false
		k.onIoctl = func(cmd uint32, _ string, _ []byte) error {
			// Right before the first SRXCLSRLINS targeting 1023, simulate an
			// external operator occupying slot 1023 so the kernel returns EEXIST!
			if cmd == ethtoolSRxClsRlIns && !raceInjected {
				raceInjected = true
				k.rules[1023] = make([]byte, ethtoolRxNFCHdrSize)
			}
			return nil
		}
		nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}

		loc, err := nic.addRule(context.Background(), "ge-0-0-1", tup, 2)
		if err != nil {
			t.Fatalf("addRule EEXIST retry error: %v", err)
		}
		if loc != 1022 {
			t.Fatalf("addRule after EEXIST race on 1023 picked loc = %d, want 1022", loc)
		}
	})

	t.Run("mlx5_exact_rule_cnt_zero_rules_and_concurrent_shrink_einval_retry", func(t *testing.T) {
		// FAIL-ON-REVERT (live ConnectX-6 mlx5_core): passing rule_cnt > installed
		// rules (e.g. padding capSlots to 16 when 0 rules exist) returns -EINVAL
		// on mlx5_core. Verify probe + addRule pass exact rule_cnt=0 when empty,
		// and verify concurrent delete shrink (-EINVAL) retries with fresh count.
		k := newMlx5FakeKernel(false)
		var seenRuleCnts []uint32
		k.onIoctl = func(cmd uint32, _ string, payload []byte) error {
			if cmd == ethtoolGRxClsRlAll {
				seenRuleCnts = append(seenRuleCnts, binary.NativeEndian.Uint32(payload[ethtoolRxNFCRuleCntOff:ethtoolRxNFCRuleCntOff+4]))
			}
			return nil
		}
		nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}

		status, err := nic.probeAndEnableNtuple(context.Background(), "ge-0-0-1", nil)
		if err != nil || status != flowSteerProbeSupported {
			t.Fatalf("empty-table mlx5 probe got (%v, %v), want (Supported, nil)", status, err)
		}
		loc, err := nic.addRule(context.Background(), "ge-0-0-1", tup, 3)
		if err != nil || loc != 1023 {
			t.Fatalf("empty-table mlx5 addRule got (%d, %v), want (1023, nil)", loc, err)
		}
		if !slices.Equal(seenRuleCnts, []uint32{0, 0}) {
			t.Fatalf("GRXCLSRLALL rule_cnts on empty mlx5 table = %v, want [0 0]", seenRuleCnts)
		}

		// Simulate concurrent delete shrinking installed rules from 3 -> 2
		// between GRXCLSRLCNT and GRXCLSRLALL: mlx5_core returns EINVAL on
		// rule_cnt=3, and getRxRuleAll must re-query count=2 and succeed.
		k2 := newMlx5FakeKernel(true)
		k2.rules[1023] = make([]byte, ethtoolRxNFCHdrSize)
		k2.rules[1022] = make([]byte, ethtoolRxNFCHdrSize)
		nic2 := &ioctlFlowSteerNIC{ioctlFn: k2.handle}
		tableSize, locs, err := nic2.getRxRuleAll(context.Background(), "ge-0-0-1", 3)
		if err != nil {
			t.Fatalf("concurrent shrink EINVAL retry failed: %v", err)
		}
		if tableSize != 1024 || !slices.Equal(locs, []uint32{1022, 1023}) {
			t.Fatalf("concurrent shrink got (tableSize=%d, locs=%v), want (1024, [1022 1023])", tableSize, locs)
		}

		// Genuine EINVAL when count did NOT change must return EINVAL without
		// falsely masking the error.
		k3 := newMlx5FakeKernel(true)
		k3.rules[1023] = make([]byte, ethtoolRxNFCHdrSize)
		k3.failNext[ethtoolGRxClsRlAll] = []error{unix.EINVAL}
		nic3 := &ioctlFlowSteerNIC{ioctlFn: k3.handle}
		if _, _, err := nic3.getRxRuleAll(context.Background(), "ge-0-0-1", 1); !errors.Is(err, unix.EINVAL) {
			t.Fatalf("unchanged-count EINVAL err = %v, want EINVAL", err)
		}
	})

	t.Run("grxclsrlall_grows_buffer_when_outcnt_exceeds_cap", func(t *testing.T) {
		k := newMlx5FakeKernel(true)
		k.tableSize = 64
		// Populate 20 rules at slots 44..63 so hintCnt==0 is smaller than outCnt.
		for i := uint32(44); i < 64; i++ {
			k.rules[i] = make([]byte, ethtoolRxNFCHdrSize)
		}
		nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}

		tableSize, locs, err := nic.getRxRuleAll(context.Background(), "ge-0-0-1", 0)
		if err != nil {
			t.Fatalf("getRxRuleAll grow error: %v", err)
		}
		if tableSize != 64 || len(locs) != 20 {
			t.Fatalf("getRxRuleAll = (tableSize=%d, len=%d), want (64, 20)", tableSize, len(locs))
		}
		freeLoc, ok := findFreeRxRuleLocation(tableSize, locs)
		if !ok || freeLoc != 43 {
			t.Fatalf("findFreeRxRuleLocation = (%d, %v), want (43, true)", freeLoc, ok)
		}
	})

	t.Run("grxclsrlall_retries_on_emsgsize_with_fresh_count", func(t *testing.T) {
		k := newMlx5FakeKernel(true)
		k.tableSize = 128
		for i := uint32(78); i < 128; i++ {
			k.rules[i] = make([]byte, ethtoolRxNFCHdrSize)
		}
		k.failNext[ethtoolGRxClsRlAll] = []error{unix.EMSGSIZE}
		nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}

		tableSize, locs, err := nic.getRxRuleAll(context.Background(), "ge-0-0-1", 0)
		if err != nil {
			t.Fatalf("getRxRuleAll EMSGSIZE retry error: %v", err)
		}
		if tableSize != 128 || len(locs) != 50 {
			t.Fatalf("getRxRuleAll = (tableSize=%d, len=%d), want (128, 50)", tableSize, len(locs))
		}
	})

	t.Run("grxclsrlall_fails_closed_on_persistent_truncation_without_installing_rule", func(t *testing.T) {
		// FAIL-ON-REVERT (Seats 1 & 2 HIGH): if GRXCLSRLALL keeps reporting
		// outCnt > capSlots after retry exhaustion (concurrent rule storm),
		// getRxRuleAll MUST fail closed with EMSGSIZE and addRule MUST NOT
		// issue SRXCLSRLINS (which could overwrite an omitted occupied slot!).
		k := newMlx5FakeKernel(true)
		k.tableSize = 1024
		calls := 0
		nic := &ioctlFlowSteerNIC{
			ioctlFn: func(iface string, payload []byte) (uintptr, error) {
				cmd := binary.NativeEndian.Uint32(payload[0:4])
				if cmd == ethtoolGRxClsRlAll {
					calls++
					capSlots := binary.NativeEndian.Uint32(payload[ethtoolRxNFCRuleCntOff : ethtoolRxNFCRuleCntOff+4])
					binary.NativeEndian.PutUint64(payload[ethtoolRxNFCDataOff:ethtoolRxNFCDataOff+8], k.tableSize)
					// Always report more occupied rules than fit in the caller's buffer.
					binary.NativeEndian.PutUint32(payload[ethtoolRxNFCRuleCntOff:ethtoolRxNFCRuleCntOff+4], capSlots+32)
					k.cmds = append(k.cmds, cmd)
					return 0, nil
				}
				return k.handle(iface, payload)
			},
		}

		_, err := nic.addRule(context.Background(), "ge-0-0-1", tup, 2)
		if !errors.Is(err, unix.EMSGSIZE) {
			t.Fatalf("persistent GRXCLSRLALL truncation err = %v, want EMSGSIZE", err)
		}
		if calls != 2 {
			t.Fatalf("expected 2 GRXCLSRLALL attempts before failing closed, got %d", calls)
		}
		if slices.Contains(k.cmds, uint32(ethtoolSRxClsRlIns)) {
			t.Fatal("truncated GRXCLSRLALL must fail closed without issuing SRXCLSRLINS")
		}
	})

	t.Run("grxclsrlall_fails_closed_when_outcnt_exceeds_max_rule_cap", func(t *testing.T) {
		k := newMlx5FakeKernel(true)
		k.tableSize = 100000
		calls := 0
		nic := &ioctlFlowSteerNIC{
			ioctlFn: func(iface string, payload []byte) (uintptr, error) {
				cmd := binary.NativeEndian.Uint32(payload[0:4])
				if cmd == ethtoolGRxClsRlAll {
					calls++
					binary.NativeEndian.PutUint64(payload[ethtoolRxNFCDataOff:ethtoolRxNFCDataOff+8], k.tableSize)
					binary.NativeEndian.PutUint32(payload[ethtoolRxNFCRuleCntOff:ethtoolRxNFCRuleCntOff+4], ethtoolMaxRuleCap+1)
					k.cmds = append(k.cmds, cmd)
					return 0, nil
				}
				return k.handle(iface, payload)
			},
		}

		_, err := nic.addRule(context.Background(), "ge-0-0-1", tup, 2)
		if !errors.Is(err, unix.EMSGSIZE) {
			t.Fatalf("outCnt > ethtoolMaxRuleCap err = %v, want EMSGSIZE", err)
		}
		if calls != 1 {
			t.Fatalf("expected immediate fail-closed on attempt 1 when outCnt > max cap, got %d calls", calls)
		}
		if slices.Contains(k.cmds, uint32(ethtoolSRxClsRlIns)) {
			t.Fatal("outCnt > ethtoolMaxRuleCap must never issue SRXCLSRLINS")
		}
	})

	t.Run("find_free_location_clamps_below_rx_cls_loc_special", func(t *testing.T) {
		loc, ok := findFreeRxRuleLocation(uint64(rxClsLocAny), nil)
		if !ok {
			t.Fatal("expected free location for oversized tableSize")
		}
		if loc&rxClsLocSpecial != 0 || loc != rxClsLocSpecial-1 {
			t.Fatalf("findFreeRxRuleLocation = 0x%x, want 0x%x (bit 31 clear)", loc, rxClsLocSpecial-1)
		}
	})

	t.Run("special_driver_unresolved_location_rejected", func(t *testing.T) {
		k := newMlx5FakeKernel(true)
		k.specialLoc = true
		nic := &ioctlFlowSteerNIC{
			ioctlFn: func(iface string, payload []byte) (uintptr, error) {
				cmd := binary.NativeEndian.Uint32(payload[0:4])
				if cmd == ethtoolSRxClsRlIns {
					// Simulate buggy driver returning 0 without rewriting RX_CLS_LOC_ANY.
					k.cmds = append(k.cmds, cmd)
					return 0, nil
				}
				return k.handle(iface, payload)
			},
		}

		if _, err := nic.addRule(context.Background(), "ge-0-0-1", tup, 1); err == nil {
			t.Fatal("expected error when RX_CLS_LOC_SPECIAL driver returns unresolved RX_CLS_LOC_ANY")
		}
	})

	t.Run("delete_enoent_invalid_ifname_and_oob_enable_feature", func(t *testing.T) {
		k := newMlx5FakeKernel(true)
		nic := &ioctlFlowSteerNIC{ioctlFn: k.handle}

		err := nic.deleteRule(context.Background(), "ge-0-0-1", 999)
		if !errors.Is(err, unix.ENOENT) || !isEthtoolRuleAbsentErr(err) {
			t.Fatalf("deleteRule missing rule err = %v, want ENOENT (absent)", err)
		}

		for _, bad := range []string{"", "interface-name-16", "ge-0\x00-1"} {
			if err := nic.deleteRule(context.Background(), bad, 1); !errors.Is(err, unix.EINVAL) {
				t.Fatalf("deleteRule(%q) err = %v, want EINVAL", bad, err)
			}
			if _, err := siocEthtool(bad, make([]byte, 4)); !errors.Is(err, unix.EINVAL) {
				t.Fatalf("siocEthtool(%q) err = %v, want EINVAL", bad, err)
			}
		}

		if _, err := nic.enableFeatureBit(context.Background(), "ge-0-0-1", 1, 32); !errors.Is(err, unix.EINVAL) {
			t.Fatalf("enableFeatureBit out-of-bounds err = %v, want EINVAL", err)
		}
	})
}
