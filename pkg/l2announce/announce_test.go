package l2announce

import (
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestAnnounceKindString(t *testing.T) {
	for _, tc := range []struct {
		kind AnnounceKind
		want string
	}{
		{AnnounceVIP, "vip"},
		{AnnounceRouterLL, "router-ll"},
		{AnnouncePoolV4, "pool-v4"},
		{AnnouncePoolV6, "pool-v6"},
		{AnnounceKind(99), "unknown"},
	} {
		if got := tc.kind.String(); got != tc.want {
			t.Errorf("AnnounceKind(%d).String() = %q, want %q", tc.kind, got, tc.want)
		}
	}
}

func TestEffectiveAnnounceBurstCount(t *testing.T) {
	clamp32 := func(n int) (int, bool) {
		if n > 32 {
			return 32, true
		}
		return n, false
	}
	for _, tc := range []struct {
		in          int
		wantCount   int
		wantClamped bool
	}{
		{0, DefaultAnnounceBurstCount, false},
		{-5, DefaultAnnounceBurstCount, false},
		{5, 5, false},
		{32, 32, false},
		{100, 32, true},
	} {
		got, clamped := EffectiveAnnounceBurstCount(tc.in, clamp32)
		if got != tc.wantCount || clamped != tc.wantClamped {
			t.Errorf("EffectiveAnnounceBurstCount(%d, clamp32) = (%d, %v), want (%d, %v)",
				tc.in, got, clamped, tc.wantCount, tc.wantClamped)
		}
	}

	// Nil clamp leaves positive values unclamped while preserving <=0 default.
	if got, clamped := EffectiveAnnounceBurstCount(0, nil); got != DefaultAnnounceBurstCount || clamped {
		t.Errorf("EffectiveAnnounceBurstCount(0, nil) = (%d, %v), want (%d, false)", got, clamped, DefaultAnnounceBurstCount)
	}
	if got, clamped := EffectiveAnnounceBurstCount(50, nil); got != 50 || clamped {
		t.Errorf("EffectiveAnnounceBurstCount(50, nil) = (%d, %v), want (50, false)", got, clamped)
	}
}

func TestAnnounceTargetsFromVIPMap(t *testing.T) {
	derive := func(ipNet *net.IPNet) (net.IP, bool) {
		ip4 := ipNet.IP.To4()
		if ip4 == nil {
			return nil, false
		}
		gw := append(net.IP(nil), ip4...)
		gw[3]++
		return gw, true
	}
	vipMap := map[string][]string{
		"reth1.0": {"10.0.2.10/24", "10.0.3.1/24", "not-a-cidr"},
		"reth0.0": {"10.0.1.5/24", "2001:db8::5/64"},
	}
	got := AnnounceTargetsFromVIPMap(vipMap, 4, derive)
	// Sorted interfaces: reth0.0 (2 valid) then reth1.0 (2 valid; invalid skipped).
	if len(got) != 4 {
		t.Fatalf("len(targets) = %d, want 4: %+v", len(got), got)
	}
	if got[0].Iface != "reth0.0" || !got[0].IP.Equal(net.ParseIP("10.0.1.5")) || got[0].Burst != 4 || got[0].Kind != AnnounceVIP {
		t.Errorf("target[0] = %+v, want reth0.0 10.0.1.5 burst=4 vip", got[0])
	}
	if !got[0].ProbeIP.Equal(net.ParseIP("10.0.1.1")) {
		t.Errorf("target[0].ProbeIP = %v, want 10.0.1.1", got[0].ProbeIP)
	}
	if got[1].Iface != "reth0.0" || !got[1].IP.Equal(net.ParseIP("2001:db8::5")) || got[1].ProbeIP != nil {
		t.Errorf("target[1] = %+v, want reth0.0 2001:db8::5 ProbeIP=nil", got[1])
	}
	if got[2].Iface != "reth1.0" || !got[2].IP.Equal(net.ParseIP("10.0.2.10")) || !got[2].ProbeIP.Equal(net.ParseIP("10.0.2.1")) {
		t.Errorf("target[2] = %+v, want reth1.0 10.0.2.10 ProbeIP=10.0.2.1", got[2])
	}
	// When derived gw equals the VIP itself (10.0.3.1), ProbeIP must be skipped (nil).
	if got[3].Iface != "reth1.0" || !got[3].IP.Equal(net.ParseIP("10.0.3.1")) || got[3].ProbeIP != nil {
		t.Errorf("target[3] = %+v, want reth1.0 10.0.3.1 ProbeIP=nil when gw==vip", got[3])
	}
}

func TestSendAnnounceTargets_SequenceProbeProxyNAAndPoolCap(t *testing.T) {
	var events []string
	sender := AnnounceSender{
		GARP: func(iface string, ip net.IP, count int, _ BurstStillValid) error {
			events = append(events, "garp:"+iface+":"+ip.String())
			if ip.Equal(net.ParseIP("10.0.0.10")) {
				return errors.New("garp fail")
			}
			return nil
		},
		NA: func(iface string, ip net.IP, count int, _ BurstStillValid) error {
			events = append(events, "na:"+iface+":"+ip.String())
			return nil
		},
		ProxyNA: func(iface string, ip net.IP, count int, _ BurstStillValid) error {
			events = append(events, "proxy-na:"+iface+":"+ip.String())
			return nil
		},
		Probe: func(iface string, senderIP, targetIP net.IP) error {
			events = append(events, "probe:"+iface+":"+senderIP.String()+"->"+targetIP.String())
			return nil
		},
	}

	targets := []AnnounceTarget{
		{Iface: "eth0", IP: net.ParseIP("10.0.0.10"), Kind: AnnounceVIP, Burst: 3, ProbeIP: net.ParseIP("10.0.0.1")},
		{Iface: "eth0", IP: net.ParseIP("2001:db8::10"), Kind: AnnounceVIP, Burst: 3},
		{Iface: "eth0", IP: net.ParseIP("fe80::1"), Kind: AnnounceRouterLL, Burst: 3},
		{Iface: "eth0", IP: net.ParseIP("2001:db8::7"), Kind: AnnouncePoolV6, Burst: 1},
	}
	for i := 0; i < PoolAnnounceMaxAddresses+5; i++ {
		targets = append(targets, AnnounceTarget{
			Iface: "eth0",
			IP:    net.IPv4(172, 16, byte(i/256), byte(i%256)),
			Kind:  AnnouncePoolV4,
			Burst: 1,
		})
	}

	res := SendAnnounceTargets(targets, func() bool { return true }, sender)
	if !res.ProbeSucceeded {
		t.Fatal("ProbeSucceeded = false when probe succeeded after GARP failure")
	}
	if res.FirstErr == nil {
		t.Fatal("FirstErr = nil, want GARP error")
	}
	if !res.PoolTruncated || res.PoolAttempted != PoolAnnounceMaxAddresses {
		t.Fatalf("pool truncation = (%v, %d), want (true, %d)",
			res.PoolTruncated, res.PoolAttempted, PoolAnnounceMaxAddresses)
	}
	// First 5 events: garp (failed) + probe (succeeded) + na (vip v6) + na (router-ll) + proxy-na (pool v6)
	wantPrefix := []string{
		"garp:eth0:10.0.0.10",
		"probe:eth0:10.0.0.10->10.0.0.1",
		"na:eth0:2001:db8::10",
		"na:eth0:fe80::1",
		"proxy-na:eth0:2001:db8::7",
	}
	if len(events) < len(wantPrefix) {
		t.Fatalf("events too short: %v", events)
	}
	for i, want := range wantPrefix {
		if events[i] != want {
			t.Errorf("events[%d] = %q, want %q", i, events[i], want)
		}
	}
}

func TestSendAnnounceTargets_PoolAbortsOnAbdication(t *testing.T) {
	calls := 0
	stillValid := func() bool { return calls < 2 }
	sender := AnnounceSender{
		GARP: func(string, net.IP, int, BurstStillValid) error {
			calls++
			return nil
		},
		ProxyNA: func(string, net.IP, int, BurstStillValid) error {
			calls++
			return nil
		},
	}
	targets := []AnnounceTarget{
		{Iface: "eth0", IP: net.ParseIP("172.16.0.1"), Kind: AnnouncePoolV4, Burst: 1},
		{Iface: "eth0", IP: net.ParseIP("2001:db8::1"), Kind: AnnouncePoolV6, Burst: 1},
		{Iface: "eth0", IP: net.ParseIP("172.16.0.2"), Kind: AnnouncePoolV4, Burst: 1},
		{Iface: "eth0", IP: net.ParseIP("2001:db8::2"), Kind: AnnouncePoolV6, Burst: 1},
	}
	res := SendAnnounceTargets(targets, stillValid, sender)
	if calls != 2 || res.Sent != 2 || res.PoolTruncated {
		t.Fatalf("pool mid-sweep abort = (calls=%d, Sent=%d, Truncated=%v), want (2, 2, false)",
			calls, res.Sent, res.PoolTruncated)
	}
}

func TestPoolFamilyBudgets19475(t *testing.T) {
	cases := []struct {
		name             string
		v4Total, v6Total int
		maxTotal         int
		wantV4, wantV6   int
	}{
		{"empty", 0, 0, 64, 0, 0},
		{"zero max", 10, 10, 0, 0, 0},
		{"negative max", 10, 10, -1, 0, 0},
		{"odd max 63 both over", 50, 50, 63, 31, 32},
		{"odd max 1 both over", 10, 10, 1, 0, 1},
		{"odd max 1 single v4", 1, 0, 1, 1, 0},
		{"under cap dual-stack", 10, 8, 64, 10, 8},
		{"exact cap dual-stack", 60, 4, 64, 60, 4},
		{"v4 only over cap", 192, 0, 64, 64, 0},
		{"v6 only over cap", 0, 192, 64, 0, 64},
		{"64 v4 + 1 v6", 64, 1, 64, 63, 1},
		{"128 v4 + 1 v6", 128, 1, 64, 63, 1},
		{"70 v4 + 4 v6", 70, 4, 64, 60, 4},
		{"4 v4 + 70 v6", 4, 70, 64, 4, 60},
		{"both over cap", 70, 70, 64, 32, 32},
		{"v4 at half v6 over", 32, 40, 64, 32, 32},
		{"v4 over v6 at half", 40, 32, 64, 32, 32},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotV4, gotV6 := poolFamilyBudgets(tc.v4Total, tc.v6Total, tc.maxTotal)
			if gotV4 != tc.wantV4 || gotV6 != tc.wantV6 {
				t.Fatalf("poolFamilyBudgets(%d, %d, %d) = (%d, %d), want (%d, %d)",
					tc.v4Total, tc.v6Total, tc.maxTotal, gotV4, gotV6, tc.wantV4, tc.wantV6)
			}
			if tc.maxTotal >= 0 && gotV4+gotV6 > tc.maxTotal {
				t.Fatalf("budget sum %d exceeds maxTotal %d", gotV4+gotV6, tc.maxTotal)
			}
		})
	}
}

func TestSendAnnounceTargets_PoolFamilyFairness19475(t *testing.T) {
	makeV4 := func(n int) []AnnounceTarget {
		out := make([]AnnounceTarget, 0, n)
		for i := 0; i < n; i++ {
			out = append(out, AnnounceTarget{
				Iface: "eth0",
				IP:    net.IPv4(172, 16, byte(i/256), byte(i%256)),
				Kind:  AnnouncePoolV4,
				Burst: 1,
			})
		}
		return out
	}
	makeV6 := func(n int) []AnnounceTarget {
		out := make([]AnnounceTarget, 0, n)
		for i := 0; i < n; i++ {
			out = append(out, AnnounceTarget{
				Iface: "eth0",
				IP:    net.ParseIP(fmt.Sprintf("2001:db8::%x", i+1)),
				Kind:  AnnouncePoolV6,
				Burst: 1,
			})
		}
		return out
	}

	t.Run("64 v4 before 1 v6 does not starve v6", func(t *testing.T) {
		var garpIPs, proxyNAIPs []string
		sender := AnnounceSender{
			GARP: func(_ string, ip net.IP, _ int, _ BurstStillValid) error {
				garpIPs = append(garpIPs, ip.String())
				return nil
			},
			ProxyNA: func(_ string, ip net.IP, _ int, _ BurstStillValid) error {
				proxyNAIPs = append(proxyNAIPs, ip.String())
				return nil
			},
		}
		targets := append(makeV4(PoolAnnounceMaxAddresses), makeV6(1)...)
		res := SendAnnounceTargets(targets, func() bool { return true }, sender)
		if len(proxyNAIPs) != 1 || proxyNAIPs[0] != "2001:db8::1" {
			t.Fatalf("ProxyNA calls = %v, want [2001:db8::1] (IPv6 starved behind 64 IPv4 entries)", proxyNAIPs)
		}
		if len(garpIPs) != PoolAnnounceMaxAddresses-1 {
			t.Fatalf("GARP calls = %d, want %d", len(garpIPs), PoolAnnounceMaxAddresses-1)
		}
		if res.PoolAttempted != PoolAnnounceMaxAddresses ||
			res.PoolV4Attempted != PoolAnnounceMaxAddresses-1 ||
			res.PoolV6Attempted != 1 ||
			!res.PoolTruncated || !res.PoolV4Truncated || res.PoolV6Truncated {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("100 v4 before 4 v6 announces all 4 v6", func(t *testing.T) {
		var garpCount, proxyNACount int
		sender := AnnounceSender{
			GARP:    func(string, net.IP, int, BurstStillValid) error { garpCount++; return nil },
			ProxyNA: func(string, net.IP, int, BurstStillValid) error { proxyNACount++; return nil },
		}
		targets := append(makeV4(100), makeV6(4)...)
		res := SendAnnounceTargets(targets, func() bool { return true }, sender)
		if proxyNACount != 4 || garpCount != PoolAnnounceMaxAddresses-4 {
			t.Fatalf("got (garp=%d, proxyNA=%d), want (%d, 4)", garpCount, proxyNACount, PoolAnnounceMaxAddresses-4)
		}
		if !res.PoolTruncated || !res.PoolV4Truncated || res.PoolV6Truncated ||
			res.PoolAttempted != PoolAnnounceMaxAddresses ||
			res.PoolV4Attempted != PoolAnnounceMaxAddresses-4 ||
			res.PoolV6Attempted != 4 {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("reverse 100 v6 before 4 v4 announces all 4 v4", func(t *testing.T) {
		var garpCount, proxyNACount int
		sender := AnnounceSender{
			GARP:    func(string, net.IP, int, BurstStillValid) error { garpCount++; return nil },
			ProxyNA: func(string, net.IP, int, BurstStillValid) error { proxyNACount++; return nil },
		}
		targets := append(makeV6(100), makeV4(4)...)
		res := SendAnnounceTargets(targets, func() bool { return true }, sender)
		if garpCount != 4 || proxyNACount != PoolAnnounceMaxAddresses-4 {
			t.Fatalf("got (garp=%d, proxyNA=%d), want (4, %d)", garpCount, proxyNACount, PoolAnnounceMaxAddresses-4)
		}
		if !res.PoolTruncated || res.PoolV4Truncated || !res.PoolV6Truncated ||
			res.PoolAttempted != PoolAnnounceMaxAddresses ||
			res.PoolV4Attempted != 4 ||
			res.PoolV6Attempted != PoolAnnounceMaxAddresses-4 {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("both families over cap split fairly and report both truncations", func(t *testing.T) {
		var garpCount, proxyNACount int
		sender := AnnounceSender{
			GARP:    func(string, net.IP, int, BurstStillValid) error { garpCount++; return nil },
			ProxyNA: func(string, net.IP, int, BurstStillValid) error { proxyNACount++; return nil },
		}
		targets := append(makeV4(70), makeV6(70)...)
		res := SendAnnounceTargets(targets, func() bool { return true }, sender)
		half := PoolAnnounceMaxAddresses / 2
		if garpCount != half || proxyNACount != PoolAnnounceMaxAddresses-half {
			t.Fatalf("got (garp=%d, proxyNA=%d), want (%d, %d)", garpCount, proxyNACount, half, PoolAnnounceMaxAddresses-half)
		}
		if !res.PoolTruncated || !res.PoolV4Truncated || !res.PoolV6Truncated ||
			res.PoolAttempted != PoolAnnounceMaxAddresses ||
			res.PoolV4Attempted != half ||
			res.PoolV6Attempted != PoolAnnounceMaxAddresses-half {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("small dual-stack pool and VIPs remain uncapped and in order", func(t *testing.T) {
		var events []string
		sender := AnnounceSender{
			GARP: func(_ string, ip net.IP, count int, _ BurstStillValid) error {
				events = append(events, fmt.Sprintf("garp:%s:%d", ip, count))
				return nil
			},
			NA: func(_ string, ip net.IP, count int, _ BurstStillValid) error {
				events = append(events, fmt.Sprintf("na:%s:%d", ip, count))
				return nil
			},
			ProxyNA: func(_ string, ip net.IP, count int, _ BurstStillValid) error {
				events = append(events, fmt.Sprintf("proxy-na:%s:%d", ip, count))
				return nil
			},
			Probe: func(string, net.IP, net.IP) error { return nil },
		}
		targets := []AnnounceTarget{
			{Iface: "eth0", IP: net.ParseIP("10.0.0.10"), Kind: AnnounceVIP, Burst: 3},
			{Iface: "eth0", IP: net.ParseIP("fe80::1"), Kind: AnnounceRouterLL, Burst: 3},
		}
		targets = append(targets, makeV4(3)...)
		targets = append(targets, makeV6(2)...)
		res := SendAnnounceTargets(targets, func() bool { return true }, sender)
		if res.PoolTruncated || res.PoolV4Truncated || res.PoolV6Truncated {
			t.Fatalf("small pool unexpectedly truncated: %+v", res)
		}
		if res.Sent != 7 || res.PoolAttempted != 5 || res.PoolV4Attempted != 3 || res.PoolV6Attempted != 2 {
			t.Fatalf("unexpected counts: %+v", res)
		}
		want := []string{
			"garp:10.0.0.10:3",
			"na:fe80::1:3",
			"garp:172.16.0.0:1",
			"garp:172.16.0.1:1",
			"garp:172.16.0.2:1",
			"proxy-na:2001:db8::1:1",
			"proxy-na:2001:db8::2:1",
		}
		if len(events) != len(want) {
			t.Fatalf("events = %v, want %v", events, want)
		}
		for i := range want {
			if events[i] != want[i] {
				t.Errorf("events[%d] = %q, want %q", i, events[i], want[i])
			}
		}
	})

	t.Run("v4 send errors count against v4 budget and never starve v6 or trailing VIP", func(t *testing.T) {
		var garpErrs, proxyNAOK, vipNAOK int
		sender := AnnounceSender{
			GARP: func(string, net.IP, int, BurstStillValid) error {
				garpErrs++
				return errors.New("synthetic garp failure")
			},
			ProxyNA: func(string, net.IP, int, BurstStillValid) error {
				proxyNAOK++
				return nil
			},
			NA: func(string, net.IP, int, BurstStillValid) error {
				vipNAOK++
				return nil
			},
		}
		targets := append(makeV4(70), makeV6(4)...)
		targets = append(targets, AnnounceTarget{Iface: "eth0", IP: net.ParseIP("2001:db8::99"), Kind: AnnounceVIP, Burst: 3})
		res := SendAnnounceTargets(targets, func() bool { return true }, sender)
		if garpErrs != PoolAnnounceMaxAddresses-4 || proxyNAOK != 4 || vipNAOK != 1 {
			t.Fatalf("got (garpErrs=%d, proxyNAOK=%d, vipNAOK=%d), want (%d, 4, 1)",
				garpErrs, proxyNAOK, vipNAOK, PoolAnnounceMaxAddresses-4)
		}
		if res.FirstErr == nil || res.Sent != 5 || !res.PoolV4Truncated || res.PoolV6Truncated {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("abdication before cap leaves PoolTruncated false", func(t *testing.T) {
		calls := 0
		stillValid := func() bool { return calls < 30 }
		sender := AnnounceSender{
			GARP:    func(string, net.IP, int, BurstStillValid) error { calls++; return nil },
			ProxyNA: func(string, net.IP, int, BurstStillValid) error { calls++; return nil },
		}
		targets := append(makeV4(70), makeV6(4)...)
		res := SendAnnounceTargets(targets, stillValid, sender)
		if res.PoolV4Attempted != 30 || res.PoolV6Attempted != 0 || res.PoolAttempted != 30 || res.Sent != 30 {
			t.Fatalf("abdication-before-cap counts = %+v, want v4=30 v6=0 total=30 sent=30", res)
		}
		if res.PoolTruncated || res.PoolV4Truncated || res.PoolV6Truncated {
			t.Fatalf("abdication before cap must not latch truncation: %+v", res)
		}
	})

	t.Run("abdication right at family cap beats truncation latch", func(t *testing.T) {
		calls := 0
		stillValid := func() bool { return calls < 60 }
		sender := AnnounceSender{
			GARP:    func(string, net.IP, int, BurstStillValid) error { calls++; return nil },
			ProxyNA: func(string, net.IP, int, BurstStillValid) error { calls++; return nil },
		}
		targets := append(makeV4(70), makeV6(4)...)
		res := SendAnnounceTargets(targets, stillValid, sender)
		if res.PoolV4Attempted != 60 || res.PoolV6Attempted != 0 || res.PoolAttempted != 60 || res.Sent != 60 {
			t.Fatalf("abdication-at-cap counts = %+v, want v4=60 v6=0 total=60 sent=60", res)
		}
		if res.PoolTruncated || res.PoolV4Truncated || res.PoolV6Truncated {
			t.Fatalf("abdication at family cap must take precedence over truncation: %+v", res)
		}
	})

	t.Run("mid-sweep abdication after v4 truncation preserves exact attempted counts", func(t *testing.T) {
		checks := 0
		// 60 v4 sends + 1 truncation-latch check stay valid; abdicate before first v6 send.
		stillValid := func() bool {
			checks++
			return checks <= 61
		}
		sender := AnnounceSender{
			GARP:    func(string, net.IP, int, BurstStillValid) error { return nil },
			ProxyNA: func(string, net.IP, int, BurstStillValid) error { return nil },
		}
		targets := append(makeV4(70), makeV6(4)...)
		res := SendAnnounceTargets(targets, stillValid, sender)
		if res.PoolV4Attempted != 60 || res.PoolV6Attempted != 0 || res.PoolAttempted != 60 || res.Sent != 60 {
			t.Fatalf("abdication counts = %+v, want v4=60 v6=0 total=60 sent=60", res)
		}
		if !res.PoolV4Truncated || res.PoolV6Truncated || !res.PoolTruncated {
			t.Fatalf("abdication truncation flags = %+v, want v4=true v6=false total=true", res)
		}
	})
}

// checkLeafPackageImports parses every .go file in dir (production and tests)
// and enforces the #17325 leaf-package allowlist:
//   - standard library packages (no dot in first path segment) are allowed;
//   - within github.com/psaab/xpf/, ONLY github.com/psaab/xpf/pkg/linuxsock is allowed;
//   - outside stdlib and this repo, ONLY golang.org/x/sys/unix is allowed.
func checkLeafPackageImports(dir string) ([]string, int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0, err
	}
	const (
		repoPrefix   = "github.com/psaab/xpf/"
		allowedLocal = "github.com/psaab/xpf/pkg/linuxsock"
		allowedExt   = "golang.org/x/sys/unix"
	)
	var violations []string
	scanned := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		scanned++
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, parser.ImportsOnly)
		if err != nil {
			return nil, scanned, fmt.Errorf("parse %s: %w", e.Name(), err)
		}
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return nil, scanned, fmt.Errorf("%s: unquote import %q: %w", e.Name(), imp.Path.Value, err)
			}
			firstSeg := path
			if idx := strings.IndexByte(path, '/'); idx >= 0 {
				firstSeg = path[:idx]
			}
			if !strings.ContainsRune(firstSeg, '.') {
				continue // standard library
			}
			if path == allowedLocal || path == allowedExt {
				continue
			}
			if strings.HasPrefix(path, repoPrefix) {
				violations = append(violations, fmt.Sprintf("%s imports disallowed repo package %q (only %s allowed, #17325)", e.Name(), path, allowedLocal))
			} else {
				violations = append(violations, fmt.Sprintf("%s imports disallowed external package %q (only %s allowed, #17325)", e.Name(), path, allowedExt))
			}
		}
	}
	return violations, scanned, nil
}

// TestLeafPackageHasNoClusterOrConfigImport17325 pins the #17325 leaf
// allowlist invariant for pkg/l2announce using go/parser (no git or go list).
func TestLeafPackageHasNoClusterOrConfigImport17325(t *testing.T) {
	violations, scanned, err := checkLeafPackageImports(".")
	if err != nil {
		t.Fatalf("checkLeafPackageImports: %v", err)
	}
	if scanned == 0 {
		t.Fatal("scanned 0 .go files in pkg/l2announce")
	}
	for _, v := range violations {
		t.Error(v)
	}
}

// TestLeafPackageImportGuardRejectsViolations17325 is a fail-on-revert
// self-test proving the allowlist guard catches normal, aliased, blank, dot,
// raw-backtick, subpackage, external, and *_test.go violations.
func TestLeafPackageImportGuardRejectsViolations17325(t *testing.T) {
	cases := []struct {
		name     string
		fileName string
		src      string
	}{
		{"normal cluster", "a.go", "package p\nimport \"github.com/psaab/xpf/pkg/cluster\"\n"},
		{"aliased config", "b.go", "package p\nimport cfg \"github.com/psaab/xpf/pkg/config\"\n"},
		{"blank import", "c.go", "package p\nimport _ \"github.com/psaab/xpf/pkg/cluster\"\n"},
		{"dot import", "d.go", "package p\nimport . \"github.com/psaab/xpf/pkg/cluster/sub\"\n"},
		{"raw backtick", "e.go", "package p\nimport `github.com/psaab/xpf/pkg/config`\n"},
		{"disallowed external", "f.go", "package p\nimport \"github.com/vishvananda/netlink\"\n"},
		{"test file violation", "g_test.go", "package p\nimport \"github.com/psaab/xpf/pkg/cluster\"\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, tc.fileName), []byte(tc.src), 0o600); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			violations, scanned, err := checkLeafPackageImports(dir)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if scanned != 1 || len(violations) != 1 {
				t.Fatalf("got (scanned=%d, violations=%v), want (1, 1 violation)", scanned, violations)
			}
		})
	}
}
