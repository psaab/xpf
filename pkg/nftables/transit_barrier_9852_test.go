package nftables

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	gnft "github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestTransitBarrierUnsupportedClassification9852(t *testing.T) {
	single := errors.Join(fmt.Errorf("%w: bridge family unavailable", ErrTransitBarrierBridgeUnsupported))
	if !IsTransitBarrierBridgeUnsupportedOnly(single) {
		t.Fatal("single-child production-shaped join must classify as bridge-only degradation")
	}
	mixed := errors.Join(single, errors.New("inet: permission denied"))
	if IsTransitBarrierBridgeUnsupportedOnly(mixed) {
		t.Fatal("mixed inet plus bridge errors must remain fatal")
	}
	if IsTransitBarrierBridgeUnsupportedOnly(nil) {
		t.Fatal("nil error must not classify as bridge-only degradation")
	}
	plain := errors.Join(errors.New("plain netlink failure"))
	if IsTransitBarrierBridgeUnsupportedOnly(plain) {
		t.Fatal("plain single-child join must not classify as bridge-only degradation")
	}
}

func TestTransitBarrierUnsupportedErrnoTagging9852(t *testing.T) {
	unsupported := []error{unix.ENOENT, unix.EOPNOTSUPP, unix.EAFNOSUPPORT}
	for _, errno := range unsupported {
		t.Run("bridge_"+errno.Error(), func(t *testing.T) {
			in := transitBarrierFakeInstaller9852(nil, errno)
			err := in.InstallTransitBarrier()
			if err == nil {
				t.Fatalf("bridge %v unexpectedly succeeded", errno)
			}
			if !IsTransitBarrierBridgeUnsupportedOnly(err) {
				t.Fatalf("bridge %v error was not tagged as sole unsupported degradation: %v", errno, err)
			}
			if !errors.Is(err, errno) {
				t.Fatalf("bridge %v was not preserved through wrapping: %v", errno, err)
			}
		})
	}

	for _, errno := range unsupported {
		t.Run("inet_"+errno.Error(), func(t *testing.T) {
			in := transitBarrierFakeInstaller9852(errno, nil)
			err := in.InstallTransitBarrier()
			if err == nil {
				t.Fatalf("inet %v unexpectedly succeeded", errno)
			}
			if IsTransitBarrierBridgeUnsupportedOnly(err) {
				t.Fatalf("inet %v was misclassified as bridge-only degradation: %v", errno, err)
			}
			if !errors.Is(err, errno) {
				t.Fatalf("inet %v was not preserved through wrapping: %v", errno, err)
			}
		})
	}

	t.Run("bridge_permission_denied", func(t *testing.T) {
		in := transitBarrierFakeInstaller9852(nil, unix.EPERM)
		err := in.InstallTransitBarrier()
		if err == nil {
			t.Fatal("bridge EPERM unexpectedly succeeded")
		}
		if IsTransitBarrierBridgeUnsupportedOnly(err) {
			t.Fatalf("bridge EPERM was misclassified as unsupported degradation: %v", err)
		}
		if !errors.Is(err, unix.EPERM) {
			t.Fatalf("bridge EPERM was not preserved through wrapping: %v", err)
		}
	})
}

func transitBarrierFakeInstaller9852(inetErr, bridgeErr error) *netlinkInstaller {
	family := 0
	return newNetlinkInstallerConn(func() (*gnft.Conn, error) {
		flushErr := inetErr
		if family == 1 {
			flushErr = bridgeErr
		}
		family++
		calls := 0
		return gnft.New(gnft.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
			calls++
			if calls == 3 && flushErr != nil {
				return nil, flushErr
			}
			return nil, nil
		}))
	})
}

func TestArmedTransitFencePlanShape10302(t *testing.T) {
	p := newBuildPlan(t, "xpf_transit_10302", *gnft.ChainPriorityFilter)
	chain := transitBarrierChain(p.table)
	if chain.Hooknum != gnft.ChainHookForward {
		t.Fatalf("transit fence hook = %v, want forward", chain.Hooknum)
	}
	if chain.Policy == nil || *chain.Policy != gnft.ChainPolicyDrop {
		t.Fatalf("transit fence policy = %v, want DROP", chain.Policy)
	}
	p.chain = chain
	emitTransitFencePinhole(p, ForwardFenceSpec{AllowedIfnames: []string{"xdp-owned0"}})
	if p.err != nil {
		t.Fatalf("armed pinhole plan failed: %v", p.err)
	}
	if len(p.rules) != 2 {
		t.Fatalf("armed fence emitted %d rules, want two explicit pinholes (iifname + sdifname)", len(p.rules))
	}
	for i, wantKey := range []expr.MetaKey{expr.MetaKeyIIFNAME, expr.MetaKey(metaKeySDIFNAME)} {
		rule := p.rules[i]
		if len(rule) < 3 {
			t.Fatalf("armed pinhole[%d] expression count = %d, want interface comparison plus verdict", i, len(rule))
		}
		if meta, ok := rule[0].(*expr.Meta); !ok || meta.Key != wantKey {
			t.Fatalf("armed pinhole[%d] first expression = %#v, want meta key %d", i, rule[0], wantKey)
		}
		if cmp, ok := rule[1].(*expr.Cmp); !ok || cmp.Op != expr.CmpOpEq {
			t.Fatalf("armed pinhole[%d] second expression = %#v, want interface equality", i, rule[1])
		}
		if verdict, ok := rule[len(rule)-1].(*expr.Verdict); !ok || verdict.Kind != expr.VerdictAccept {
			t.Fatalf("armed pinhole[%d] verdict = %#v, want ACCEPT", i, rule[len(rule)-1])
		}
	}

	empty := newBuildPlan(t, "xpf_transit_10302_empty", *gnft.ChainPriorityFilter)
	empty.chain = transitBarrierChain(empty.table)
	emitTransitFencePinhole(empty, ForwardFenceSpec{})
	if empty.err != nil {
		t.Fatalf("empty fence plan failed: %v", empty.err)
	}
	if len(empty.rules) != 0 {
		t.Fatalf("empty armed fence emitted %d ACCEPT rules, want none", len(empty.rules))
	}
}

// #11326: only adjudicated q0 carries this exact-mark ACCEPT; q1 is unmarked
// and must fall through to the same forward chain's DROP policy.
func TestArmedTransitFenceMarkPinhole10391(t *testing.T) {
	p := newBuildPlan(t, "xpf_transit_10391_mark", *gnft.ChainPriorityFilter)
	p.chain = transitBarrierChain(p.table)
	if p.chain.Policy == nil || *p.chain.Policy != gnft.ChainPolicyDrop {
		t.Fatalf("marked fence policy = %v, want DROP for unmarked delegated q1", p.chain.Policy)
	}
	emitTransitFencePinhole(p, ForwardFenceSpec{
		AllowedMarks: []ForwardFenceMark{{
			Ifname: HostInboundDelegatedIfname,
			Mark:   AdjudicatedTransitMark,
			Mask:   AdjudicatedTransitMarkMask,
		}},
	})
	if p.err != nil {
		t.Fatalf("marked pinhole plan failed: %v", p.err)
	}
	if len(p.rules) != 1 {
		t.Fatalf("marked fence emitted %d rules, want one", len(p.rules))
	}
	rule := p.rules[0]
	if len(rule) < 6 {
		t.Fatalf("marked pinhole expression count = %d, want iif+mark conjunction plus verdict", len(rule))
	}
	if meta, ok := rule[0].(*expr.Meta); !ok || meta.Key != expr.MetaKeyIIFNAME {
		t.Fatalf("marked pinhole first expression = %#v, want iifname meta", rule[0])
	}
	if meta, ok := rule[2].(*expr.Meta); !ok || meta.Key != expr.MetaKeyMARK {
		t.Fatalf("marked pinhole mark expression = %#v, want mark meta", rule[2])
	}
	if bitwise, ok := rule[3].(*expr.Bitwise); !ok {
		t.Fatalf("marked pinhole bitwise expression = %#v, want bitwise mask", rule[3])
	} else {
		if !bytes.Equal(bitwise.Mask, binaryutil.NativeEndian.PutUint32(AdjudicatedTransitMarkMask)) {
			t.Fatalf("marked pinhole mask bytes = %x, want %x", bitwise.Mask,
				binaryutil.NativeEndian.PutUint32(AdjudicatedTransitMarkMask))
		}
		if !bytes.Equal(bitwise.Xor, []byte{0, 0, 0, 0}) {
			t.Fatalf("marked pinhole xor bytes = %x, want zero", bitwise.Xor)
		}
	}
	if cmp, ok := rule[4].(*expr.Cmp); !ok {
		t.Fatalf("marked pinhole comparison = %#v, want mark comparison", rule[4])
	} else if cmp.Op != expr.CmpOpEq || cmp.Register != 1 {
		t.Fatalf("marked pinhole comparison op/register = %v/%d, want eq/1", cmp.Op, cmp.Register)
	} else if !bytes.Equal(cmp.Data, binaryutil.NativeEndian.PutUint32(
		AdjudicatedTransitMark&AdjudicatedTransitMarkMask,
	)) {
		t.Fatalf("marked pinhole comparison bytes = %x, want %x", cmp.Data,
			binaryutil.NativeEndian.PutUint32(AdjudicatedTransitMark&AdjudicatedTransitMarkMask))
	} else if !bytes.Equal(cmp.Data, []byte{0x01, 0x50, 0x46, 0x58}) {
		// Literal LE golden for 0x58465001 (BE would be 58 46 50 01):
		// guards against a joint impl+test endian flip (#10410 P0).
		t.Fatalf("marked pinhole comparison bytes = %x, want LE golden 01504658", cmp.Data)
	}
	if verdict, ok := rule[len(rule)-1].(*expr.Verdict); !ok || verdict.Kind != expr.VerdictAccept {
		t.Fatalf("marked pinhole verdict = %#v, want ACCEPT", rule[len(rule)-1])
	}
}

// TestAdjudicatedTransitMarkMatchesRust pins the Go adjudicated-transit mark
// to the Rust queue-mark classifier: the TC program in
// userspace-dp/src/slowpath.rs writes ADJUDICATED_TRANSIT_MARK in full, and
// the armed forward fence matches AdjudicatedTransitMark under
// AdjudicatedTransitMarkMask. A rename or value change on either side
// without the other stops every adjudicated IPsec transit packet at the
// fence (fail-closed outage), so this test reds first on drift.
func TestAdjudicatedTransitMarkMatchesRust(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "userspace-dp", "src", "slowpath.rs"))
	if err != nil {
		t.Fatalf("reading Rust slowpath mark: %v", err)
	}
	m := regexp.MustCompile(`const ADJUDICATED_TRANSIT_MARK:\s*u32\s*=\s*(0x[0-9a-fA-F_]+)`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("ADJUDICATED_TRANSIT_MARK declaration not found in userspace-dp/src/slowpath.rs")
	}
	rustMark, err := strconv.ParseUint(strings.ReplaceAll(string(m[1]), "_", ""), 0, 32)
	if err != nil {
		t.Fatalf("parsing Rust ADJUDICATED_TRANSIT_MARK %q: %v", m[1], err)
	}
	if got, want := uint64(AdjudicatedTransitMark), rustMark; got != want {
		t.Errorf("Go AdjudicatedTransitMark %#x != Rust ADJUDICATED_TRANSIT_MARK %#x", got, want)
	}
}
