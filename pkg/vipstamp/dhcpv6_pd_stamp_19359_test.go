package vipstamp

import (
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

func TestRequestDataWithProtoAndLifetimes19359(t *testing.T) {
	p := netip.MustParsePrefix("2600:1234:1000::1/64")
	raw := serialize(RequestDataWithProtoAndLifetimes(7, p, ProtoDHCPv6PD, 7200, 3600))

	row, ok, err := ParseRow(raw)
	if err != nil || !ok {
		t.Fatalf("ParseRow failed: ok=%v err=%v", ok, err)
	}
	if row.LinkIndex != 7 || row.Prefix != p || row.Proto != ProtoDHCPv6PD {
		t.Fatalf("round trip = %+v, want ifindex=7 prefix=%s proto=%#x", row, p, ProtoDHCPv6PD)
	}
	if !row.DHCPv6PDStamped() {
		t.Fatal("DHCPv6PDStamped() = false, want true")
	}
	if row.Stamped() {
		t.Fatal("Stamped() = true for ProtoDHCPv6PD; must stay distinct from direct-VIP Proto")
	}
	if Leftover(row, "ge-0-0-1", nil) {
		t.Fatal("Leftover() = true for ProtoDHCPv6PD; direct-VIP leftover filter must ignore PD addresses")
	}

	msg := nl.DeserializeIfAddrmsg(raw)
	if msg.Flags&unix.IFA_F_NODAD == 0 {
		t.Fatalf("IPv6 PD address flags=%#x must carry IFA_F_NODAD", msg.Flags)
	}

	attrs, err := nl.ParseRouteAttr(raw[unix.SizeofIfAddrmsg:])
	if err != nil {
		t.Fatalf("ParseRouteAttr: %v", err)
	}
	var gotCacheinfo []byte
	for _, a := range attrs {
		if a.Attr.Type == unix.IFA_CACHEINFO {
			gotCacheinfo = a.Value
		}
	}
	if len(gotCacheinfo) != 16 {
		t.Fatalf("IFA_CACHEINFO len=%d, want 16", len(gotCacheinfo))
	}
	native := nl.NativeEndian()
	if pref := native.Uint32(gotCacheinfo[0:4]); pref != 3600 {
		t.Errorf("IFA_CACHEINFO prefered = %d, want 3600", pref)
	}
	if valid := native.Uint32(gotCacheinfo[4:8]); valid != 7200 {
		t.Errorf("IFA_CACHEINFO valid = %d, want 7200", valid)
	}

	// Zero lifetimes must omit IFA_CACHEINFO (same as RequestData).
	rawNoLft := serialize(RequestDataWithProtoAndLifetimes(7, p, ProtoDHCPv6PD, 0, 0))
	attrsNoLft, err := nl.ParseRouteAttr(rawNoLft[unix.SizeofIfAddrmsg:])
	if err != nil {
		t.Fatalf("ParseRouteAttr(no-lft): %v", err)
	}
	for _, a := range attrsNoLft {
		if a.Attr.Type == unix.IFA_CACHEINFO {
			t.Fatalf("zero lifetimes unexpectedly emitted IFA_CACHEINFO: %x", a.Value)
		}
	}

	// Static takeover encoding: IFA_PROTO=0 and permanent (0xffffffff/0xffffffff) lifetimes.
	rawStatic := serialize(RequestDataWithProtoAndLifetimes(7, p, 0, ^uint32(0), ^uint32(0)))
	rowStatic, ok, err := ParseRow(rawStatic)
	if err != nil || !ok {
		t.Fatalf("ParseRow(static takeover) failed: ok=%v err=%v", ok, err)
	}
	if rowStatic.Proto != 0 || rowStatic.DHCPv6PDStamped() || rowStatic.Stamped() {
		t.Fatalf("static takeover row = %+v, want Proto=0 unstamped", rowStatic)
	}
	attrsStatic, err := nl.ParseRouteAttr(rawStatic[unix.SizeofIfAddrmsg:])
	if err != nil {
		t.Fatalf("ParseRouteAttr(static takeover): %v", err)
	}
	var staticCI []byte
	for _, a := range attrsStatic {
		if a.Attr.Type == unix.IFA_CACHEINFO {
			staticCI = a.Value
		}
	}
	if len(staticCI) != 16 || native.Uint32(staticCI[0:4]) != ^uint32(0) || native.Uint32(staticCI[4:8]) != ^uint32(0) {
		t.Fatalf("static takeover IFA_CACHEINFO = %x, want permanent 0xffffffff/0xffffffff", staticCI)
	}
}
