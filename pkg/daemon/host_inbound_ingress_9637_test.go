package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/psaab/xpf/internal/testguard"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	xnft "github.com/psaab/xpf/pkg/nftables"
)

// ingressViews9637 is two zones shaped like the loss cluster's lan and wan: lan
// admits ssh and ping, wan admits ping. withIngress selects the #9637 shape,
// where each view is scoped to its own netdev, or the destination-only shape
// that came before it.
func ingressViews9637(withIngress bool) []dpuserspace.ZoneHostInboundView {
	lan := dpuserspace.ZoneHostInboundView{Zone: "lan", SystemServices: []string{"ssh", "ping"}, V4Addrs: []string{"10.0.61.1"}}
	wan := dpuserspace.ZoneHostInboundView{Zone: "wan", SystemServices: []string{"ping"}, V4Addrs: []string{"172.16.80.8"}}
	if withIngress {
		lan.IngressNetdevs = []string{"fwlan"}
		wan.IngressNetdevs = []string{"fwwan"}
	}
	return []dpuserspace.ZoneHostInboundView{lan, wan}
}

// TestHostInboundIngressRulesShape9637 pins the payload shape:
//   - zone ingress rules are scoped to their netdevs AND to zone-owned
//     destinations, not addresses owned by unzoned interfaces;
//   - all of them come before the first destination-only rule;
//   - the counter pre-pass declares the counter a family's ingress drop
//     references, even where the view has no address of its own.
func TestHostInboundIngressRulesShape9637(t *testing.T) {
	views := ingressViews9637(true)
	views[1].V6Addrs = []string{"2001:db8:80::8"} // lan has no v6 address of its own
	payload := buildHostInboundFilterPayload(views, []string{"10.0.99.1"}, nil, nil, nil, true)

	allV4 := nftAddrSet([]string{"10.0.61.1", "172.16.80.8"})
	allV6 := nftAddrSet([]string{"2001:db8:80::8"})
	scope := func(netdev, family, set string) string {
		return "    iifname " + nftIifnameSet([]string{netdev}) + " " + family + " daddr " + set
	}
	var want []string
	for _, m := range hostInboundMatchSet(views[0], "ip") {
		want = append(want, scope("fwlan", "ip", allV4)+" "+m.match+" "+m.action)
	}
	want = append(want,
		scope("fwlan", "ip", allV4)+` counter name "`+xnft.HostInboundDenyCounterName("lan", "ip")+`" drop`,
		scope("fwwan", "ip", allV4)+` counter name "`+xnft.HostInboundDenyCounterName("wan", "ip")+`" drop`,
		scope("fwlan", "ip6", allV6)+` counter name "`+xnft.HostInboundDenyCounterName("lan", "ip6")+`" drop`,
	)
	lines := strings.Split(payload, "\n")
	index := map[string]int{}
	for i, l := range lines {
		if _, dup := index[l]; !dup {
			index[l] = i
		}
	}
	for _, w := range want {
		if _, ok := index[w]; !ok {
			t.Errorf("missing ingress-zone rule:\n%s\npayload:\n%s", w, payload)
		}
	}
	if strings.Contains(payload, scope("fwwan", "ip", allV4)+" tcp dport 22") {
		t.Error("wan's ingress rules must not admit ssh: wan does not list it")
	}
	lastIngress, firstDest := -1, -1
	inInputChain := false
	for i, l := range lines {
		if l == "  chain input {" {
			inInputChain = true
			continue
		}
		if inInputChain && l == "  }" {
			break
		}
		if !inInputChain {
			continue
		}
		s := strings.TrimSpace(l)
		if strings.HasPrefix(s, "iifname ") {
			lastIngress = i
		}
		// The link-scope MLD return preserves the old base-chain fall-through;
		// it is a non-unicast exception, not a destination-only local-address
		// rule that the ingress zone scopes ahead of.
		if firstDest < 0 && (strings.HasPrefix(s, "ip daddr ") || strings.HasPrefix(s, "ip6 daddr ")) &&
			!strings.Contains(s, "icmpv6 type { 130, 131, 132, 143 } return") {
			firstDest = i
		}
	}
	if lastIngress < 0 || firstDest < 0 || lastIngress > firstDest {
		t.Errorf("every ingress-zone rule must precede the first destination-only rule (last ingress line %d, first destination line %d)", lastIngress, firstDest)
	}
	if !strings.Contains(payload, "  counter "+xnft.HostInboundDenyCounterName("lan", "ip6")+" {") {
		t.Error("lan's ip6 ingress drop references a counter the table must declare, though lan has no v6 address")
	}
}

func TestHostInboundUnzonedIngressOrdering11409(t *testing.T) {
	views := ingressViews9637(true)
	unzoned := []string{"192.0.2.1"}
	unzonedIngress := []string{"fw-unzoned"}
	programs := []dpuserspace.JunosHostProgram{{
		Zone: "lan", IngressIfnames: []string{"fwlan"},
	}}
	unzonedVRFSlaves := []string{"ge-vrf-unzoned"}
	payload := buildHostInboundFilterPayloadWithUnzonedIngress(
		views, unzoned, nil, unzonedIngress, unzonedVRFSlaves,
		programs, nil, true, nil, nil, nil, dhcpBackstopLists{},
	)
	allDests := nftAddrSet([]string{"10.0.61.1", "172.16.80.8", "192.0.2.1"})
	guard := `    iifname "fw-unzoned" ip daddr ` + allDests +
		` counter name "` + xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, "ip") + `" drop`
	if !strings.Contains(payload, guard) {
		t.Fatalf("addressed unzoned ingress is not denied across all local destinations:\n%s", payload)
	}
	guardAt := strings.Index(payload, guard)
	residualAt := strings.Index(payload, "    ct state established,related accept")
	fallbackAt := strings.Index(payload, "    ip daddr ")
	if residualAt < 0 || fallbackAt < 0 || guardAt > residualAt || residualAt > fallbackAt {
		t.Fatalf("unzoned ingress drop must precede residual established and destination-only fallback (guard=%d residual=%d fallback=%d):\n%s",
			guardAt, residualAt, fallbackAt, payload)
	}
	zoneDestinations := nftAddrSet([]string{"10.0.61.1", "172.16.80.8"})
	zoneServiceRule := `iifname "fwlan" ip daddr ` + zoneDestinations + " tcp dport 22 accept"
	overbroadServiceRule := `iifname "fwlan" ip daddr ` + allDests + " tcp dport 22 accept"
	if strings.Contains(payload, overbroadServiceRule) || !strings.Contains(payload, zoneServiceRule) {
		t.Fatalf("zone-ingress permits must exclude the unzoned destination:\n%s", payload)
	}
	sdifGuard := `    meta sdifname "ge-vrf-unzoned" ip daddr ` + allDests + ` counter name "` +
		xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, "ip") + `" drop`
	if sdifAt := strings.Index(payload, sdifGuard); sdifAt < 0 || sdifAt > strings.Index(payload, zoneServiceRule) {
		t.Fatalf("VRF slave deny must precede shared-master zone service rules:\n%s", payload)
	}
	counterDecl := "  counter " + xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, "ip") + " {"
	if got := strings.Count(payload, counterDecl); got != 1 {
		t.Fatalf("unzoned ingress counter declarations = %d, want exactly one", got)
	}
	unzonedDeny := `    ip daddr 192.0.2.1 counter name "` +
		xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, "ip") + `" drop`
	if !strings.Contains(payload, unzonedDeny) {
		t.Fatalf("unzoned destination catch-all missing:\n%s", payload)
	}
}

// ambiguousParentViews11331 supplies v4 and v6 destination-owner rights plus
// an ambiguous shared ingress netdev; the configured IPv6 address is link-local.
func ambiguousParentViews11331() []dpuserspace.ZoneHostInboundView {
	return []dpuserspace.ZoneHostInboundView{
		{
			Zone:               "trusted",
			SystemServices:     []string{"ssh"},
			V4Addrs:            []string{"10.0.1.1"},
			V6Addrs:            []string{"fe80::1"},
			IngressDenyNetdevs: []string{"shared"},
		},
		{
			Zone:           "untrusted",
			SystemServices: []string{"ping"},
			V4Addrs:        []string{"10.0.2.1"},
			V6Addrs:        []string{"2001:db8:2::1"},
		},
	}
}

// TestHostInboundSharedParentOnlyDoesNotFallThrough10431 is the #10431
// shared-parent-only cell. A netdev claimed by two zones gets per-zone
// service admits before a counted fail-closed drop over every judged destination.
func TestHostInboundSharedParentOnlyDoesNotFallThrough10431(t *testing.T) {
	views := ambiguousParentViews11331()
	payload := buildHostInboundFilterPayload(views, nil, nil, nil, nil, true)
	for _, family := range []struct {
		token string
		addrs []string
		admit []string
	}{
		{
			token: "ip",
			addrs: []string{"10.0.1.1", "10.0.2.1"},
			admit: []string{
				`    iifname "shared" ip daddr 10.0.1.1 tcp dport 22 accept`,
				`    iifname "shared" ip daddr 10.0.2.1 icmp type echo-request accept`,
			},
		},
		{
			token: "ip6",
			addrs: []string{"fe80::1", "2001:db8:2::1"},
			admit: []string{
				`    iifname "shared" ip6 daddr fe80::1 tcp dport 22 accept`,
				`    iifname "shared" ip6 daddr 2001:db8:2::1 icmpv6 type echo-request accept`,
			},
		},
	} {
		cn := xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, family.token)
		deny := `    iifname "shared" ` + family.token + ` daddr ` + nftAddrSet(family.addrs) +
			` counter name "` + cn + `" drop`
		if !strings.Contains(payload, deny) {
			t.Fatalf("shared-parent guard missing or uncounted:\nwant %s\npayload:\n%s", deny, payload)
		}
		denyAt := strings.Index(payload, deny)
		for _, accept := range family.admit {
			if acceptAt := strings.Index(payload, accept); acceptAt < 0 || acceptAt > denyAt {
				t.Errorf("shared-parent guard must follow per-zone service admit %q:\n%s", accept, payload)
			}
		}
		decl := "  counter " + cn + " {"
		if count := strings.Count(payload, decl); count != 1 {
			t.Errorf("shared-parent guard counter declaration count = %d, want 1 for %s:\n%s", count, family.token, payload)
		}
		for _, zoneDeny := range []string{
			`counter name "` + xnft.HostInboundDenyCounterName("trusted", family.token) + `" drop`,
			`counter name "` + xnft.HostInboundDenyCounterName("untrusted", family.token) + `" drop`,
		} {
			if denyAt >= strings.Index(payload, zoneDeny) {
				t.Errorf("shared-parent guard must deny before destination-only fallback %q:\n%s", zoneDeny, payload)
			}
		}
	}
}

func TestHostInboundSharedParentPayloadParses11331(t *testing.T) {
	nftPath := findNft()
	if nftPath == "" {
		t.Skip("nft not found; rule shape is covered by TestHostInboundSharedParentOnlyDoesNotFallThrough10431")
	}
	payload := buildHostInboundFilterPayload(ambiguousParentViews11331(), nil, nil, nil, nil, true)
	cmd := exec.Command(nftPath, "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(payload)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return
	}
	if strings.Contains(string(out), "syntax error") {
		t.Fatalf("nft -c rejected the ambiguous-ingress host-inbound payload:\n%s\npayload:\n%s", out, payload)
	}
	t.Logf("nft -c parsed the payload; non-syntax error (expected without CAP_NET_ADMIN): %v\n%s", err, out)
}

// TestHostInboundEstablishedReevaluatesIngressBeforeResidualAccept10431 closes
// the established-flow half of the ingress residual. Original-direction
// established packets must encounter ingress-zone accept/drop rules before the
// chain's residual established accept; reply-direction traffic remains admitted
// by the early split.
func TestHostInboundEstablishedReevaluatesIngressBeforeResidualAccept10431(t *testing.T) {
	payload := buildHostInboundFilterPayload(ingressViews9637(true), nil, nil, nil, nil, true)
	residualAt := strings.Index(payload, "    ct state established,related accept")
	replyAt := strings.Index(payload, "    ct state established,related ct direction reply accept")
	if residualAt < 0 || replyAt < 0 {
		t.Fatalf("missing established rules:\n%s", payload)
	}
	// Ingress-zone rules start after the early reply accept (stale-reply
	// guards carry iifname before it, so search from the reply accept).
	ingressAt := strings.Index(payload[replyAt:], `iifname "fwlan"`)
	if ingressAt < 0 {
		t.Fatalf("missing ingress rules:\n%s", payload)
	}
	ingressAt += replyAt
	if replyAt > ingressAt || residualAt < ingressAt {
		t.Fatalf("reply established must precede ingress, residual established must follow ingress (reply=%d ingress=%d residual=%d):\n%s", replyAt, ingressAt, residualAt, payload)
	}
}

// netnsChild9637 marks the re-executed test binary running inside the private
// network namespace.
const netnsChild9637 = "XPF_9637_NETNS_CHILD"

// TestHostInboundIngressZoneVerdictsOnRealKernel9637 is the kernel half. It
// re-executes this test binary in a private user and network namespace, where
// three client namespaces reach a port-22 listener through the ruleset
// buildHostInboundFilterPayload renders:
//   - lan, on netdev fwlan, whose zone admits ssh;
//   - wan, on netdev fwwan, whose zone does not;
//   - x, on netdev fwx, which no view claims.
//
// The destination-only ruleset reproduces both directions of #9637 first. wan
// reaches ssh on lan's address, and lan is refused ssh on wan's address. The
// ingress-scoped ruleset must invert both, and must leave x judged by
// destination address exactly as before. That last property is what makes a
// netdev the scope leaves out safe.
func TestHostInboundIngressZoneVerdictsOnRealKernel9637(t *testing.T) {
	if os.Getenv(netnsChild9637) == "1" {
		hostInboundIngressNetnsChild9637(t)
		return
	}
	if findNft() == "" {
		if os.Getenv("XPF_REQUIRE_NETNS") != "" {
			t.Fatalf("nft not found (XPF_REQUIRE_NETNS is set)")
		}
		testguard.NetnsUnavailable(t, "nft not found")
	}
	for _, tool := range []string{"unshare", "ip", "nsenter", "timeout", "bash", "sleep"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("XPF_REQUIRE_NETNS") != "" {
				t.Fatalf("%s not available (XPF_REQUIRE_NETNS is set)", tool)
			}
			testguard.NetnsUnavailable(t, "%s not available", tool)
		}
	}
	cmd := testguard.ReexecCommand(t, "unshare", append(testguard.UnshareFlags("-rn"), os.Args[0],
		"-test.run", "^TestHostInboundIngressZoneVerdictsOnRealKernel9637$", "-test.count=1", "-test.v")...)
	cmd.Env = append(os.Environ(), netnsChild9637+"=1")
	out, err := cmd.CombinedOutput()
	if !strings.Contains(string(out), "NETNS-CHILD-STARTED-9637") {
		if os.Getenv("XPF_REQUIRE_NETNS") == "" {
			testguard.NetnsUnavailable(t, "netns unavailable (%v): %s", err, out)
		}
		t.Fatalf("netns child never started (%v): %s", err, out)
	}
	if err != nil || !strings.Contains(string(out), "NETNS-CHILD-PASSED-9637") {
		t.Fatalf("real-kernel cell failed inside the namespace (%v):\n%s", err, out)
	}
}

func hostInboundIngressNetnsChild9637(t *testing.T) {
	fmt.Println("NETNS-CHILD-STARTED-9637")
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
		}
	}
	selfNS, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatalf("read own netns: %v", err)
	}
	// A client namespace is held open by a sleeper. The veth peer must not be
	// moved until the sleeper has actually left this namespace, or it would
	// land here.
	client := func() string {
		t.Helper()
		c := exec.Command("unshare", "-n", "sleep", "120")
		if err := c.Start(); err != nil {
			t.Fatalf("start client namespace: %v", err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
		pid := strconv.Itoa(c.Process.Pid)
		for i := 0; i < 300; i++ {
			if ns, err := os.Readlink("/proc/" + pid + "/ns/net"); err == nil && ns != selfNS {
				return pid
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("client %s never entered its own network namespace", pid)
		return ""
	}
	wire := func(fwDev, clDev, fwAddr, clAddr, gw string) string {
		pid := client()
		run("ip", "link", "add", fwDev, "type", "veth", "peer", "name", clDev, "netns", pid)
		run("ip", "addr", "add", fwAddr, "dev", fwDev)
		run("ip", "link", "set", fwDev, "up")
		for _, args := range [][]string{
			{"link", "set", "lo", "up"},
			{"addr", "add", clAddr, "dev", clDev},
			{"link", "set", clDev, "up"},
			{"route", "add", "default", "via", gw},
		} {
			run("nsenter", append([]string{"-t", pid, "-n", "ip"}, args...)...)
		}
		return pid
	}
	run("ip", "link", "set", "lo", "up")
	lan := wire("fwlan", "cllan", "10.0.61.1/24", "10.0.61.100/24", "10.0.61.1")
	wan := wire("fwwan", "clwan", "172.16.80.8/24", "172.16.80.100/24", "172.16.80.8")
	x := wire("fwx", "clx", "192.0.2.1/24", "192.0.2.100/24", "192.0.2.1")

	ln, err := net.Listen("tcp4", "0.0.0.0:22")
	if err != nil {
		t.Fatalf("listen on :22: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	// connect reports what a TCP connect to dst:22 from a client sees. A dropped
	// SYN is a timeout; an admitted one completes against the listener.
	connect := func(pid, dst string) string {
		err := exec.Command("nsenter", "-t", pid, "-n", "timeout", "1", "bash", "-c", "exec 3<>/dev/tcp/"+dst+"/22").Run()
		var ee *exec.ExitError
		switch {
		case err == nil:
			return "connected"
		case errors.As(err, &ee) && ee.ExitCode() == 124:
			return "timeout"
		}
		return "error: " + err.Error()
	}
	load := func(views []dpuserspace.ZoneHostInboundView) {
		t.Helper()
		cmd := exec.Command(findNft(), "-f", "-")
		cmd.Stdin = strings.NewReader(buildHostInboundFilterPayload(views, nil, nil, nil, nil, true))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft -f: %v: %s", err, out)
		}
	}
	type row struct {
		label, pid, dst, want string
	}
	check := func(phase string, rows []row) {
		t.Helper()
		for _, r := range rows {
			if got := connect(r.pid, r.dst); got != r.want {
				t.Errorf("%s: %s: ssh to %s = %s, want %s", phase, r.label, r.dst, got, r.want)
			}
		}
	}

	load(ingressViews9637(false))
	check("destination-only (before #9637)", []row{
		{"lan client to lan's own address (control)", lan, "10.0.61.1", "connected"},
		{"wan client to wan's own address (control)", wan, "172.16.80.8", "timeout"},
		{"wan client to lan's address: the exposure", wan, "10.0.61.1", "connected"},
		{"lan client to wan's address: the over-refusal", lan, "172.16.80.8", "timeout"},
	})
	if t.Failed() {
		t.Fatal("the destination-only ruleset did not reproduce #9637, so the rows below would not measure the fix")
	}
	// Keep one WAN→LAN SSH flow established under destination-only policy, then
	// replace the table while the flow remains open. The second byte must hit
	// the WAN ingress drop instead of the residual established accept.
	var establishedOut bytes.Buffer
	established := exec.Command("nsenter", "-t", wan, "-n", "timeout", "4", "bash", "-c", `
set -e
exec 3<>/dev/tcp/10.0.61.1/22
printf x >&3
IFS= read -r -N 1 first <&3
printf '%s' "$first"
sleep 1
printf y >&3
if IFS= read -r -N 1 -t 1 second <&3; then
	printf '%s' "$second"
else
	printf timeout
fi
`)
	established.Stdout = &establishedOut
	established.Stderr = &establishedOut
	if err := established.Start(); err != nil {
		t.Fatalf("start established cross-zone flow: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	load(ingressViews9637(true))
	if err := established.Wait(); err != nil {
		t.Fatalf("established cross-zone flow: %v (output %q)", err, establishedOut.String())
	}
	if got := establishedOut.String(); got != "xtimeout" {
		t.Fatalf("established WAN→LAN flow bypassed ingress re-evaluation: output %q, want %q", got, "xtimeout")
	}

	load(ingressViews9637(true))
	check("ingress-scoped (#9637)", []row{
		{"lan client to lan's own address", lan, "10.0.61.1", "connected"},
		{"wan client to wan's own address", wan, "172.16.80.8", "timeout"},
		{"wan client to lan's address is judged by wan", wan, "10.0.61.1", "timeout"},
		{"lan client to wan's address is judged by lan", lan, "172.16.80.8", "connected"},
		{"a netdev no view claims is still judged by destination (lan admits)", x, "10.0.61.1", "connected"},
		{"a netdev no view claims is still judged by destination (wan drops)", x, "172.16.80.8", "timeout"},
	})
	if !t.Failed() {
		fmt.Println("NETNS-CHILD-PASSED-9637")
	}
}

const netnsChild11409 = "XPF_11409_NETNS_CHILD"

// TestHostInboundUnzonedIngressVerdictsOnRealKernel11409 measures both sides
// of the addressed-unzoned boundary: unzoned ingress must not use a zoned
// destination's service fallback, and zoned ingress must not open an unzoned
// destination before its catch-all deny.
func TestHostInboundUnzonedIngressVerdictsOnRealKernel11409(t *testing.T) {
	if os.Getenv(netnsChild11409) == "1" {
		hostInboundUnzonedIngressNetnsChild11409(t)
		return
	}
	if findNft() == "" {
		if os.Getenv("XPF_REQUIRE_NETNS") != "" {
			t.Fatalf("nft not found (XPF_REQUIRE_NETNS is set)")
		}
		testguard.NetnsUnavailable(t, "nft not found")
	}
	for _, tool := range []string{"unshare", "ip", "nsenter", "timeout", "bash", "sleep"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("XPF_REQUIRE_NETNS") != "" {
				t.Fatalf("%s not available (XPF_REQUIRE_NETNS is set)", tool)
			}
			testguard.NetnsUnavailable(t, "%s not available", tool)
		}
	}
	cmd := testguard.ReexecCommand(t, "unshare", append(testguard.UnshareFlags("-rn"), os.Args[0],
		"-test.run", "^TestHostInboundUnzonedIngressVerdictsOnRealKernel11409$", "-test.count=1", "-test.v")...)
	cmd.Env = append(os.Environ(), netnsChild11409+"=1")
	out, err := cmd.CombinedOutput()
	if !strings.Contains(string(out), "NETNS-CHILD-STARTED-11409") {
		if os.Getenv("XPF_REQUIRE_NETNS") == "" {
			testguard.NetnsUnavailable(t, "netns unavailable (%v): %s", err, out)
		}
		t.Fatalf("netns child never started (%v): %s", err, out)
	}
	if err != nil || !strings.Contains(string(out), "NETNS-CHILD-PASSED-11409") {
		t.Fatalf("real-kernel unzoned-ingress cell failed inside the namespace (%v):\n%s", err, out)
	}
}

func hostInboundUnzonedIngressNetnsChild11409(t *testing.T) {
	fmt.Println("NETNS-CHILD-STARTED-11409")
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
		}
	}
	selfNS, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatalf("read own netns: %v", err)
	}
	client := func() string {
		t.Helper()
		c := exec.Command("unshare", "-n", "sleep", "120")
		if err := c.Start(); err != nil {
			t.Fatalf("start client namespace: %v", err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
		pid := strconv.Itoa(c.Process.Pid)
		for range 300 {
			if ns, err := os.Readlink("/proc/" + pid + "/ns/net"); err == nil && ns != selfNS {
				return pid
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("client %s never entered its own network namespace", pid)
		return ""
	}
	wire := func(fwDev, clDev, fwAddr, clAddr, gw string) string {
		pid := client()
		run("ip", "link", "add", fwDev, "type", "veth", "peer", "name", clDev, "netns", pid)
		run("ip", "addr", "add", fwAddr, "dev", fwDev)
		run("ip", "link", "set", fwDev, "up")
		for _, args := range [][]string{
			{"link", "set", "lo", "up"},
			{"addr", "add", clAddr, "dev", clDev},
			{"link", "set", clDev, "up"},
			{"route", "add", "default", "via", gw},
		} {
			run("nsenter", append([]string{"-t", pid, "-n", "ip"}, args...)...)
		}
		return pid
	}
	run("ip", "link", "set", "lo", "up")
	zoned := wire("fwzone", "clzone", "10.0.61.1/24", "10.0.61.100/24", "10.0.61.1")
	unzoned := wire("fwunzone", "clunzone", "198.51.100.1/24", "198.51.100.100/24", "198.51.100.1")
	ln, err := net.Listen("tcp4", "0.0.0.0:22")
	if err != nil {
		t.Fatalf("listen on :22: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	payload := buildHostInboundFilterPayloadWithUnzonedIngress(
		[]dpuserspace.ZoneHostInboundView{{
			Zone: "lan", SystemServices: []string{"ssh"},
			V4Addrs: []string{"10.0.61.1"}, IngressNetdevs: []string{"fwzone"},
		}},
		[]string{"198.51.100.1"}, nil, []string{"fwunzone"}, nil,
		nil, nil, true, nil, nil, nil, dhcpBackstopLists{},
	)
	cmd := exec.Command(findNft(), "-f", "-")
	cmd.Stdin = strings.NewReader(payload)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft -f: %v: %s", err, out)
	}
	connect := func(pid, dst string) string {
		t.Helper()
		err := exec.Command("nsenter", "-t", pid, "-n", "timeout", "1", "bash", "-c", "exec 3<>/dev/tcp/"+dst+"/22").Run()
		var ee *exec.ExitError
		switch {
		case err == nil:
			return "connected"
		case errors.As(err, &ee) && ee.ExitCode() == 124:
			return "timeout"
		default:
			return "error: " + err.Error()
		}
	}
	for _, tc := range []struct {
		name, src, dst, want string
	}{
		{"zoned ingress to zone service control", zoned, "10.0.61.1", "connected"},
		{"unzoned ingress to zoned service", unzoned, "10.0.61.1", "timeout"},
		{"zoned ingress to unzoned address", zoned, "198.51.100.1", "timeout"},
		{"unzoned ingress to its own address", unzoned, "198.51.100.1", "timeout"},
	} {
		if got := connect(tc.src, tc.dst); got != tc.want {
			t.Errorf("%s: SSH to %s = %s, want %s", tc.name, tc.dst, got, tc.want)
		}
	}
	if !t.Failed() {
		fmt.Println("NETNS-CHILD-PASSED-11409")
	}
}
