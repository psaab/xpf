package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

type fakeCNIBackend struct {
	allocs       map[string]netip.Prefix
	wired        map[string]PodWireResult
	attached     map[string]netip.Prefix
	ipamBackend  *LinuxBackend
	failWireErr  error
	failAttach   bool
	failTeardown bool
	nextOctet    byte
	fixedPrefix  netip.Prefix
	tornDownCnt  int
}

func newFakeCNIBackend() *fakeCNIBackend {
	return &fakeCNIBackend{
		allocs:    map[string]netip.Prefix{},
		wired:     map[string]PodWireResult{},
		attached:  map[string]netip.Prefix{},
		nextOctet: 10,
	}
}

func (f *fakeCNIBackend) AllocateIP(conf *NetConf, args CmdArgs) (netip.Prefix, bool, error) {
	key := HostIfName(conf.Name, args.ContainerID, args.IfName)
	if f.ipamBackend != nil {
		pfx, preExisting, err := f.ipamBackend.AllocateIP(conf, args)
		if err == nil {
			f.allocs[key] = pfx
		}
		return pfx, preExisting, err
	}
	if f.fixedPrefix.IsValid() {
		_, preExisting := f.allocs[key]
		f.allocs[key] = f.fixedPrefix
		return f.fixedPrefix, preExisting, nil
	}
	if existing, ok := f.allocs[key]; ok {
		return existing, true, nil
	}
	ip := netip.AddrFrom4([4]byte{10, 42, 0, f.nextOctet})
	f.nextOctet++
	pfx := netip.PrefixFrom(ip, 24)
	f.allocs[key] = pfx
	return pfx, false, nil
}

func (f *fakeCNIBackend) ReleaseIP(conf *NetConf, args CmdArgs) error {
	if f.ipamBackend != nil {
		if err := f.ipamBackend.ReleaseIP(conf, args); err != nil {
			return err
		}
	}
	delete(f.allocs, HostIfName(conf.Name, args.ContainerID, args.IfName))
	return nil
}

func (f *fakeCNIBackend) WirePod(conf *NetConf, args CmdArgs, podIP netip.Prefix) (PodWireResult, error) {
	if f.failWireErr != nil {
		return PodWireResult{}, f.failWireErr
	}
	hostIf := HostIfName(conf.Name, args.ContainerID, args.IfName)
	w := PodWireResult{
		HostIfName: hostIf,
		HostMAC:    "02:00:00:00:00:01",
		PodMAC:     "02:00:00:00:00:02",
	}
	if conf.Mode == "memif" {
		w.MemifSock = conf.MemifDir + "/" + w.HostIfName + ".sock"
	}
	f.wired[hostIf] = w
	return w, nil
}

func (f *fakeCNIBackend) CheckPod(conf *NetConf, args CmdArgs) error {
	hostIf := HostIfName(conf.Name, args.ContainerID, args.IfName)
	if _, ok := f.wired[hostIf]; !ok {
		return errors.New("pod not wired")
	}
	return nil
}

func (f *fakeCNIBackend) TeardownPod(conf *NetConf, args CmdArgs) error {
	f.tornDownCnt++
	if f.failTeardown {
		return errors.New("simulated link deletion EBUSY")
	}
	delete(f.wired, HostIfName(conf.Name, args.ContainerID, args.IfName))
	return nil
}

func (f *fakeCNIBackend) AttachDataplane(conf *NetConf, hostIf string, podIP netip.Prefix, wire PodWireResult) error {
	if f.failAttach {
		return errors.New("xpfd unavailable")
	}
	f.attached[hostIf] = podIP
	return nil
}

func (f *fakeCNIBackend) DetachDataplane(conf *NetConf, hostIf string) error {
	delete(f.attached, hostIf)
	return nil
}

func TestCNIVersionAddCheckDelLegacy031AndRollback(t *testing.T) {
	fb := newFakeCNIBackend()

	// 1. VERSION
	var out bytes.Buffer
	if err := Dispatch(CmdArgs{Command: "VERSION"}, strings.NewReader(""), &out, fb); err != nil {
		t.Fatalf("VERSION: %v", err)
	}
	var vr VersionResult
	if err := json.Unmarshal(out.Bytes(), &vr); err != nil {
		t.Fatalf("decode VERSION: %v", err)
	}
	if vr.CNIVersion != "1.0.0" || len(vr.SupportedVersions) < 3 {
		t.Fatalf("unexpected version result: %+v", vr)
	}

	// HostIfName must be collision-resistant (hash-derived) and <= 15 chars.
	h1 := HostIfName("xpf-k8s", "sameprefix123456-a", "eth0")
	h2 := HostIfName("xpf-k8s", "sameprefix123456-b", "eth0")
	if len(h1) > 15 || h1 == h2 || !strings.HasPrefix(h1, "xpf") {
		t.Fatalf("HostIfName failed uniqueness/length: %q vs %q", h1, h2)
	}

	// 2. ADD (veth, CNI 1.0.0: version field omitted on IPs)
	confJSON := `{
		"cniVersion": "1.0.0",
		"name": "xpf-k8s",
		"type": "xpf-cni",
		"mode": "veth",
		"zone": "pods",
		"gateway": "169.254.1.1",
		"mtu": 1500,
		"ipam": {"type": "host-local", "subnet": "10.42.0.0/24"}
	}`
	addArgs := CmdArgs{
		Command:     "ADD",
		ContainerID: "abcdef1234567890deadbeef",
		Netns:       "/var/run/netns/pod1",
		IfName:      "eth0",
	}
	out.Reset()
	if err := Dispatch(addArgs, strings.NewReader(confJSON), &out, fb); err != nil {
		t.Fatalf("ADD 1.0.0: %v", err)
	}
	var res CNIResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("decode ADD: %v", err)
	}
	if res.IPs[0].Version != "" || res.IPs[0].Address != "10.42.0.10/32" {
		t.Fatalf("unexpected 1.0.0 IP config: %+v", res.IPs[0])
	}

	// 3. CNI 0.3.1 ADD must include version="4", and CHECK on 0.3.1 must be rejected.
	conf031 := strings.Replace(confJSON, `"1.0.0"`, `"0.3.1"`, 1)
	out.Reset()
	if err := Dispatch(addArgs, strings.NewReader(conf031), &out, fb); err != nil {
		t.Fatalf("ADD 0.3.1: %v", err)
	}
	var res031 CNIResult
	if err := json.Unmarshal(out.Bytes(), &res031); err != nil {
		t.Fatal(err)
	}
	if res031.IPs[0].Version != "4" {
		t.Fatalf("expected version=4 for CNI 0.3.1, got %+v", res031.IPs[0])
	}
	chk031 := addArgs
	chk031.Command = "CHECK"
	if err := Dispatch(chk031, strings.NewReader(conf031), &out, fb); err == nil {
		t.Fatalf("CHECK must fail on CNI 0.3.1")
	}

	// 4. CHECK (1.0.0) & idempotent DEL.
	if err := Dispatch(chk031, strings.NewReader(confJSON), &out, fb); err != nil {
		t.Fatalf("CHECK 1.0.0: %v", err)
	}
	delArgs := addArgs
	delArgs.Command = "DEL"
	if err := Dispatch(delArgs, strings.NewReader(confJSON), &out, fb); err != nil {
		t.Fatalf("DEL: %v", err)
	}
	if err := Dispatch(delArgs, strings.NewReader(confJSON), &out, fb); err != nil {
		t.Fatalf("repeat DEL must succeed: %v", err)
	}

	// 5. Path traversal in Netns / MemifDir must fail closed.
	badArgs := addArgs
	badArgs.Netns = "/var/run/netns/../escape"
	if err := Dispatch(badArgs, strings.NewReader(confJSON), &out, fb); err == nil {
		t.Fatalf("expected path traversal in CNI_NETNS rejected")
	}

	// 6. Rollback on attach failure releases IP & tears down pod.
	memifConf := `{
		"cniVersion": "1.0.0",
		"name": "xpf-memif",
		"type": "xpf-cni",
		"mode": "memif",
		"memifDir": "/run/xpf/memif",
		"ipam": {"type": "host-local", "subnet": "10.42.0.0/24"}
	}`
	fb.failAttach = true
	if err := Dispatch(addArgs, strings.NewReader(memifConf), &out, fb); err == nil {
		t.Fatalf("expected ADD error on attach failure")
	}
	if len(fb.allocs) != 0 || len(fb.wired) != 0 {
		t.Fatalf("expected IPAM & pod wire rolled back")
	}
}

func TestLinuxBackendFileIPAMBroadcastExclusionAndCorruptStateFailClosed(t *testing.T) {
	b := NewLinuxBackend()
	dir := t.TempDir()
	// /30 subnet (10.88.0.0/30): .0 network, .1 gw, .2 usable, .3 broadcast (must NOT be allocated!)
	conf := &NetConf{
		CNIVersion: "1.0.0",
		Name:       "tiny-net",
		Mode:       "memif",
		IPAM: IPAMConfig{
			Type:    "host-local",
			Subnet:  "10.88.0.0/30",
			DataDir: dir,
		},
	}
	p1, _, err := b.AllocateIP(conf, CmdArgs{ContainerID: "pod-1", IfName: "eth0"})
	if err != nil || p1 != netip.MustParsePrefix("10.88.0.2/30") {
		t.Fatalf("expected 10.88.0.2/30, got %v err=%v", p1, err)
	}
	// Second pod must exhaust rather than allocating broadcast 10.88.0.3!
	if p2, _, err := b.AllocateIP(conf, CmdArgs{ContainerID: "pod-2", IfName: "eth0"}); err == nil {
		t.Fatalf("expected subnet exhausted (broadcast .3 excluded), got %s", p2)
	}
	if err := b.ReleaseIP(conf, CmdArgs{ContainerID: "pod-1", IfName: "eth0"}); err != nil {
		t.Fatalf("ReleaseIP: %v", err)
	}
	// Corrupt IPAM state file must fail closed rather than wiping state.
	if err := os.WriteFile(filepath.Join(dir, ipamStateFilename("tiny-net")), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.AllocateIP(conf, CmdArgs{ContainerID: "pod-3", IfName: "eth0"}); err == nil {
		t.Fatalf("expected corrupt IPAM state to fail closed")
	}
}

func TestCNIAddResultMatchesInstalledPodPrefixAndRoutes19670(t *testing.T) {
	cases := []struct {
		name        string
		cniVersion  string
		allocPrefix string
		gateway     string
		wantAddr    string
		wantVersion string
		wantOnLink  string
		wantDefault string
	}{
		{
			name:        "ipv4_slash24_reports_installed_slash32",
			cniVersion:  "1.0.0",
			allocPrefix: "10.42.0.10/24",
			gateway:     "169.254.1.1",
			wantAddr:    "10.42.0.10/32",
			wantVersion: "",
			wantOnLink:  "169.254.1.1/32",
			wantDefault: "0.0.0.0/0",
		},
		{
			name:        "ipv6_slash64_reports_installed_slash128",
			cniVersion:  "0.4.0",
			allocPrefix: "fd00:42::10/64",
			gateway:     "fe80::1",
			wantAddr:    "fd00:42::10/128",
			wantVersion: "6",
			wantOnLink:  "fe80::1/128",
			wantDefault: "::/0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fb := newFakeCNIBackend()
			alloc := netip.MustParsePrefix(tc.allocPrefix)
			fb.fixedPrefix = alloc
			confJSON := `{
				"cniVersion": "` + tc.cniVersion + `",
				"name": "xpf-k8s",
				"type": "xpf-cni",
				"mode": "veth",
				"gateway": "` + tc.gateway + `",
				"ipam": {"type": "host-local", "subnet": "` + alloc.Masked().String() + `"}
			}`
			args := CmdArgs{
				Command:     "ADD",
				ContainerID: "pod-prefix-parity-" + tc.name,
				Netns:       "/var/run/netns/pod-parity",
				IfName:      "eth0",
			}
			var out bytes.Buffer
			if err := Dispatch(args, strings.NewReader(confJSON), &out, fb); err != nil {
				t.Fatalf("ADD failed: %v", err)
			}
			var res CNIResult
			if err := json.Unmarshal(out.Bytes(), &res); err != nil {
				t.Fatalf("decode ADD result: %v", err)
			}
			if len(res.IPs) != 1 {
				t.Fatalf("expected 1 IP, got %+v", res.IPs)
			}
			if res.IPs[0].Address != tc.wantAddr || res.IPs[0].Version != tc.wantVersion || res.IPs[0].Gateway != tc.gateway {
				t.Fatalf("ADD result IP mismatch: got %+v, want addr=%s version=%q gw=%s", res.IPs[0], tc.wantAddr, tc.wantVersion, tc.gateway)
			}
			// Verify parity with the exact netlink.Addr configured by configurePodLink.
			nlAddr := podLinkNetlinkAddr(alloc)
			if nlAddr.IPNet.String() != res.IPs[0].Address {
				t.Fatalf("installed netlink addr %q disagrees with ADD result %q", nlAddr.IPNet.String(), res.IPs[0].Address)
			}
			// Verify installed on-link gateway host route and default route parity.
			if len(res.Routes) != 2 {
				t.Fatalf("expected 2 routes (on-link gw + default), got %+v", res.Routes)
			}
			if res.Routes[0].Dst != tc.wantOnLink || res.Routes[0].GW != "" {
				t.Fatalf("unexpected on-link route: %+v (want dst=%s gw=\"\")", res.Routes[0], tc.wantOnLink)
			}
			if res.Routes[1].Dst != tc.wantDefault || res.Routes[1].GW != tc.gateway {
				t.Fatalf("unexpected default route: %+v (want dst=%s gw=%s)", res.Routes[1], tc.wantDefault, tc.gateway)
			}
			gwRoute, defRoute := podLinkNetlinkRoutes(7, netip.MustParseAddr(tc.gateway))
			if gwRoute.Dst.String() != res.Routes[0].Dst {
				t.Fatalf("installed on-link route dst %q != reported %q", gwRoute.Dst.String(), res.Routes[0].Dst)
			}
			if defRoute.Dst.String() != res.Routes[1].Dst || defRoute.Gw.String() != res.Routes[1].GW {
				t.Fatalf("installed default route (%s via %s) != reported (%+v)", defRoute.Dst.String(), defRoute.Gw.String(), res.Routes[1])
			}
		})
	}
}

func TestCNIFailedTeardownRetainsIPUntilRetrySucceeds19671(t *testing.T) {
	t.Run("del_teardown_failure_retains_ip_until_retry", func(t *testing.T) {
		dir := t.TempDir()
		fb := newFakeCNIBackend()
		fb.ipamBackend = NewLinuxBackend()
		confJSON := `{
			"cniVersion": "1.0.0",
			"name": "teardown-net",
			"type": "xpf-cni",
			"mode": "veth",
			"gateway": "169.254.1.1",
			"ipam": {"type": "host-local", "subnet": "10.90.0.0/29", "dataDir": "` + dir + `"}
		}`
		addPod := func(cid string) string {
			t.Helper()
			var out bytes.Buffer
			err := Dispatch(CmdArgs{
				Command:     "ADD",
				ContainerID: cid,
				Netns:       "/var/run/netns/" + cid,
				IfName:      "eth0",
			}, strings.NewReader(confJSON), &out, fb)
			if err != nil {
				t.Fatalf("ADD %s: %v", cid, err)
			}
			var res CNIResult
			if err := json.Unmarshal(out.Bytes(), &res); err != nil {
				t.Fatalf("decode ADD %s: %v", cid, err)
			}
			return res.IPs[0].Address
		}

		ip1 := addPod("pod-1")
		if ip1 != "10.90.0.2/32" {
			t.Fatalf("expected 10.90.0.2/32 for pod-1, got %s", ip1)
		}

		// Simulate transient LinkDel failure on DEL: error must surface and
		// pod-1's lease MUST NOT be released while its link may remain present.
		fb.failTeardown = true
		var out bytes.Buffer
		del1 := CmdArgs{Command: "DEL", ContainerID: "pod-1", Netns: "/var/run/netns/pod-1", IfName: "eth0"}
		if err := Dispatch(del1, strings.NewReader(confJSON), &out, fb); err == nil {
			t.Fatalf("expected DEL to fail when TeardownPod fails")
		}

		// Subsequent ADD for pod-2 must NOT reuse pod-1's 10.90.0.2.
		ip2 := addPod("pod-2")
		if ip2 == ip1 || ip2 != "10.90.0.3/32" {
			t.Fatalf("pod-2 received %s while pod-1 (%s) teardown had failed", ip2, ip1)
		}

		// Retry DEL once LinkDel recovers: now lease is released and reusable.
		fb.failTeardown = false
		if err := Dispatch(del1, strings.NewReader(confJSON), &out, fb); err != nil {
			t.Fatalf("retry DEL pod-1: %v", err)
		}
		ip3 := addPod("pod-3")
		if ip3 != ip1 {
			t.Fatalf("expected pod-3 to reuse released %s after successful DEL retry, got %s", ip1, ip3)
		}
	})

	t.Run("add_rollback_teardown_failure_retains_ip", func(t *testing.T) {
		dir := t.TempDir()
		fb := newFakeCNIBackend()
		fb.ipamBackend = NewLinuxBackend()
		confJSON := `{
			"cniVersion": "1.0.0",
			"name": "rollback-net",
			"type": "xpf-cni",
			"mode": "veth",
			"gateway": "169.254.1.1",
			"ipam": {"type": "host-local", "subnet": "10.91.0.0/29", "dataDir": "` + dir + `"}
		}`
		fb.failAttach = true
		fb.failTeardown = true
		var out bytes.Buffer
		stuckArgs := CmdArgs{Command: "ADD", ContainerID: "pod-stuck", Netns: "/var/run/netns/pod-stuck", IfName: "eth0"}
		if err := Dispatch(stuckArgs, strings.NewReader(confJSON), &out, fb); err == nil {
			t.Fatalf("expected ADD to fail on attach failure")
		}

		// Next pod must NOT receive 10.91.0.2 because pod-stuck's teardown failed.
		fb.failAttach = false
		out.Reset()
		otherArgs := CmdArgs{Command: "ADD", ContainerID: "pod-other", Netns: "/var/run/netns/pod-other", IfName: "eth0"}
		if err := Dispatch(otherArgs, strings.NewReader(confJSON), &out, fb); err != nil {
			t.Fatalf("ADD pod-other: %v", err)
		}
		var res CNIResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if res.IPs[0].Address != "10.91.0.3/32" {
			t.Fatalf("expected pod-other to get 10.91.0.3/32 (preserving 10.91.0.2), got %s", res.IPs[0].Address)
		}

		// Once teardown succeeds on DEL, the quarantined lease releases cleanly.
		fb.failTeardown = false
		delStuck := stuckArgs
		delStuck.Command = "DEL"
		if err := Dispatch(delStuck, strings.NewReader(confJSON), &out, fb); err != nil {
			t.Fatalf("DEL pod-stuck: %v", err)
		}
		out.Reset()
		reuseArgs := CmdArgs{Command: "ADD", ContainerID: "pod-reuse", Netns: "/var/run/netns/pod-reuse", IfName: "eth0"}
		if err := Dispatch(reuseArgs, strings.NewReader(confJSON), &out, fb); err != nil {
			t.Fatalf("ADD pod-reuse: %v", err)
		}
		res = CNIResult{}
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if res.IPs[0].Address != "10.91.0.2/32" {
			t.Fatalf("expected pod-reuse to receive freed 10.91.0.2/32, got %s", res.IPs[0].Address)
		}
	})

	t.Run("wirepod_errHostLinkRetained_and_duplicate_add_preserve_lease", func(t *testing.T) {
		dir := t.TempDir()
		fb := newFakeCNIBackend()
		fb.ipamBackend = NewLinuxBackend()
		confJSON := `{
			"cniVersion": "1.0.0",
			"name": "dup-add-net",
			"type": "xpf-cni",
			"mode": "veth",
			"gateway": "169.254.1.1",
			"ipam": {"type": "host-local", "subnet": "10.92.0.0/29", "dataDir": "` + dir + `"}
		}`
		// 1. WirePod returning errHostLinkRetained must preserve newly allocated lease.
		fb.failWireErr = errors.Join(errors.New("configureHostVeth failed"), errHostLinkRetained)
		stuckArgs := CmdArgs{Command: "ADD", ContainerID: "pod-wire-stuck", Netns: "/var/run/netns/pws", IfName: "eth0"}
		if err := Dispatch(stuckArgs, strings.NewReader(confJSON), &bytes.Buffer{}, fb); err == nil {
			t.Fatalf("expected ADD error when WirePod returns errHostLinkRetained")
		}
		fb.failWireErr = nil
		var out bytes.Buffer
		liveArgs := CmdArgs{Command: "ADD", ContainerID: "pod-live", Netns: "/var/run/netns/pl", IfName: "eth0"}
		if err := Dispatch(liveArgs, strings.NewReader(confJSON), &out, fb); err != nil {
			t.Fatalf("ADD pod-live: %v", err)
		}
		var liveRes CNIResult
		if err := json.Unmarshal(out.Bytes(), &liveRes); err != nil {
			t.Fatal(err)
		}
		if liveRes.IPs[0].Address != "10.92.0.3/32" {
			t.Fatalf("expected pod-live to receive 10.92.0.3/32 (preserving 10.92.0.2), got %s", liveRes.IPs[0].Address)
		}

		// 2. Duplicate/retried ADD for pod-live that fails (e.g. EEXIST or attach
		// error) must NOT release pod-live's pre-existing 10.92.0.3 lease.
		fb.failWireErr = errors.New("create veth: file exists")
		if err := Dispatch(liveArgs, strings.NewReader(confJSON), &bytes.Buffer{}, fb); err == nil {
			t.Fatalf("expected duplicate ADD to fail when WirePod fails")
		}
		fb.failWireErr = nil
		out.Reset()
		nextArgs := CmdArgs{Command: "ADD", ContainerID: "pod-next", Netns: "/var/run/netns/pn", IfName: "eth0"}
		if err := Dispatch(nextArgs, strings.NewReader(confJSON), &out, fb); err != nil {
			t.Fatalf("ADD pod-next: %v", err)
		}
		var nextRes CNIResult
		if err := json.Unmarshal(out.Bytes(), &nextRes); err != nil {
			t.Fatal(err)
		}
		if nextRes.IPs[0].Address != "10.92.0.4/32" {
			t.Fatalf("duplicate ADD wiped pod-live's lease: pod-next got %s, want 10.92.0.4/32", nextRes.IPs[0].Address)
		}
	})
}

func TestCNIMultiAttachmentIndependentIdentityAndLifecycle19672(t *testing.T) {
	// Distinct (network, container, ifname) tuples in the same sandbox MUST
	// produce distinct Linux-valid host link names without framing ambiguity.
	hNetA := HostIfName("net-a", "sandbox-1", "eth0")
	hNetB := HostIfName("net-b", "sandbox-1", "eth0")
	hIf1 := HostIfName("net-a", "sandbox-1", "eth1")
	hFrame1 := HostIfName("a", "bc", "d")
	hFrame2 := HostIfName("ab", "c", "d")
	for _, h := range []string{hNetA, hNetB, hIf1, hFrame1, hFrame2} {
		if len(h) > 15 || !strings.HasPrefix(h, "xpf") {
			t.Fatalf("invalid HostIfName %q", h)
		}
	}
	if hNetA == hNetB {
		t.Fatalf("distinct networks in same sandbox collided on HostIfName %q", hNetA)
	}
	if hNetA == hIf1 {
		t.Fatalf("distinct interfaces in same sandbox+network collided on HostIfName %q", hNetA)
	}
	if hFrame1 == hFrame2 {
		t.Fatalf("tuple framing ambiguity collided on HostIfName %q", hFrame1)
	}

	// Two networks attached to one sandbox must coexist (veth and memif) and
	// DEL of one must leave the other's host link, memif socket, and lease intact.
	for _, mode := range []string{"veth", "memif"} {
		t.Run("two_networks_one_sandbox_"+mode, func(t *testing.T) {
			ipamDir := t.TempDir()
			memifDir := t.TempDir()
			fb := newFakeCNIBackend()
			fb.ipamBackend = NewLinuxBackend()

			confA := `{
				"cniVersion": "1.0.0",
				"name": "net-alpha",
				"type": "xpf-cni",
				"mode": "` + mode + `",
				"memifDir": "` + memifDir + `",
				"gateway": "169.254.1.1",
				"ipam": {"type": "host-local", "subnet": "10.100.1.0/24", "dataDir": "` + ipamDir + `"}
			}`
			confB := `{
				"cniVersion": "1.0.0",
				"name": "net-beta",
				"type": "xpf-cni",
				"mode": "` + mode + `",
				"memifDir": "` + memifDir + `",
				"gateway": "169.254.1.1",
				"ipam": {"type": "host-local", "subnet": "10.100.2.0/24", "dataDir": "` + ipamDir + `"}
			}`
			argsA := CmdArgs{Command: "ADD", ContainerID: "shared-sandbox", Netns: "/var/run/netns/sb1", IfName: "eth0"}
			argsB := CmdArgs{Command: "ADD", ContainerID: "shared-sandbox", Netns: "/var/run/netns/sb1", IfName: "net1"}

			var outA, outB bytes.Buffer
			if err := Dispatch(argsA, strings.NewReader(confA), &outA, fb); err != nil {
				t.Fatalf("ADD net-alpha: %v", err)
			}
			if err := Dispatch(argsB, strings.NewReader(confB), &outB, fb); err != nil {
				t.Fatalf("ADD net-beta: %v", err)
			}
			var resA, resB CNIResult
			if err := json.Unmarshal(outA.Bytes(), &resA); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(outB.Bytes(), &resB); err != nil {
				t.Fatal(err)
			}
			hostA, hostB := resA.Interfaces[0].Name, resB.Interfaces[0].Name
			if hostA == hostB {
				t.Fatalf("two networks in one sandbox got identical host interface %q", hostA)
			}
			if mode == "memif" && fb.wired[hostA].MemifSock == fb.wired[hostB].MemifSock {
				t.Fatalf("two memif attachments collided on socket %q", fb.wired[hostA].MemifSock)
			}

			// DEL net-beta must NOT disturb net-alpha's link, attachment, CHECK, or lease.
			delB := argsB
			delB.Command = "DEL"
			if err := Dispatch(delB, strings.NewReader(confB), &bytes.Buffer{}, fb); err != nil {
				t.Fatalf("DEL net-beta: %v", err)
			}
			chkA := argsA
			chkA.Command = "CHECK"
			if err := Dispatch(chkA, strings.NewReader(confA), &bytes.Buffer{}, fb); err != nil {
				t.Fatalf("CHECK net-alpha failed after DEL net-beta: %v", err)
			}
			if _, ok := fb.attached[hostA]; !ok {
				t.Fatalf("net-alpha dataplane attachment %q lost after DEL net-beta", hostA)
			}
			if _, ok := fb.attached[hostB]; ok {
				t.Fatalf("net-beta dataplane attachment %q still present after DEL", hostB)
			}
		})
	}

	// Two interfaces in the SAME network and sandbox must hold independent leases.
	t.Run("two_interfaces_same_network_independent_leases", func(t *testing.T) {
		ipamDir := t.TempDir()
		b := NewLinuxBackend()
		conf := &NetConf{
			CNIVersion: "1.0.0",
			Name:       "shared-net",
			Mode:       "veth",
			Gateway:    "169.254.1.1",
			IPAM:       IPAMConfig{Type: "host-local", Subnet: "10.101.0.0/24", DataDir: ipamDir},
		}
		a0 := CmdArgs{ContainerID: "sandbox-multi", IfName: "eth0"}
		a1 := CmdArgs{ContainerID: "sandbox-multi", IfName: "eth1"}
		p0, _, err := b.AllocateIP(conf, a0)
		if err != nil {
			t.Fatalf("AllocateIP eth0: %v", err)
		}
		p1, _, err := b.AllocateIP(conf, a1)
		if err != nil {
			t.Fatalf("AllocateIP eth1: %v", err)
		}
		if p0.Addr() == p1.Addr() {
			t.Fatalf("two interfaces in same sandbox+network received duplicate IP %s", p0.Addr())
		}
		if err := b.ReleaseIP(conf, a1); err != nil {
			t.Fatalf("ReleaseIP eth1: %v", err)
		}
		// eth0 lease must still be preserved (next pod must NOT get p0!).
		pOther, _, err := b.AllocateIP(conf, CmdArgs{ContainerID: "other-pod", IfName: "eth0"})
		if err != nil {
			t.Fatalf("AllocateIP other-pod: %v", err)
		}
		if pOther.Addr() == p0.Addr() {
			t.Fatalf("releasing eth1 freed eth0's IP %s", p0.Addr())
		}
		// Distinct network names that sanitize identically ("net.a" vs "net_a")
		// must map to distinct IPAM state files.
		if ipamStateFilename("net.a") == ipamStateFilename("net_a") {
			t.Fatalf("state filename collision for net.a vs net_a: %q", ipamStateFilename("net.a"))
		}
	})
}

func TestCNIIPAMMultiRangeFallbackAndUnsupportedShapeRejection19673(t *testing.T) {
	t.Run("fallback_to_second_range_when_first_slash30_full", func(t *testing.T) {
		dir := t.TempDir()
		fb := newFakeCNIBackend()
		fb.ipamBackend = NewLinuxBackend()
		confJSON := `{
			"cniVersion": "1.0.0",
			"name": "multi-range-net",
			"type": "xpf-cni",
			"mode": "veth",
			"gateway": "169.254.1.1",
			"ipam": {
				"type": "host-local",
				"dataDir": "` + dir + `",
				"ranges": [[
					{"subnet": "10.88.1.0/30", "gateway": "10.88.1.1"},
					{"subnet": "10.88.2.0/30", "gateway": "10.88.2.1"}
				]]
			}
		}`

		addPod := func(cid string) (CNIResult, error) {
			var out bytes.Buffer
			err := Dispatch(CmdArgs{
				Command:     "ADD",
				ContainerID: cid,
				Netns:       "/var/run/netns/" + cid,
				IfName:      "eth0",
			}, strings.NewReader(confJSON), &out, fb)
			if err != nil {
				return CNIResult{}, err
			}
			var res CNIResult
			if uerr := json.Unmarshal(out.Bytes(), &res); uerr != nil {
				t.Fatalf("decode ADD %s: %v", cid, uerr)
			}
			return res, nil
		}

		// First /30 has one usable address (.2).
		r1, err := addPod("pod-r1")
		if err != nil {
			t.Fatalf("ADD pod-r1: %v", err)
		}
		if r1.IPs[0].Address != "10.88.1.2/32" || r1.IPs[0].Gateway != "10.88.1.1" {
			t.Fatalf("unexpected pod-r1 result: %+v", r1.IPs[0])
		}

		// Second pod must spill over into the second range (10.88.2.2/32)
		// rather than falsely declaring exhaustion!
		r2, err := addPod("pod-r2")
		if err != nil {
			t.Fatalf("ADD pod-r2 should allocate from second range, got err: %v", err)
		}
		if r2.IPs[0].Address != "10.88.2.2/32" || r2.IPs[0].Gateway != "10.88.2.1" {
			t.Fatalf("unexpected pod-r2 result: %+v", r2.IPs[0])
		}

		// Third pod must exhaust only after ALL configured ranges are full.
		if r3, err := addPod("pod-r3"); err == nil {
			t.Fatalf("expected exhaustion after both /30 ranges filled, got %+v", r3)
		}
	})

	t.Run("rejects_unsupported_shapes_at_load_time", func(t *testing.T) {
		badConfigs := []struct {
			name string
			json string
		}{
			{
				name: "multiple_range_sets",
				json: `{"cniVersion":"1.0.0","name":"n","type":"xpf-cni","ipam":{"type":"host-local","ranges":[[{"subnet":"10.1.0.0/24"}],[{"subnet":"fd00:1::/64"}]]}}`,
			},
			{
				name: "empty_range_set",
				json: `{"cniVersion":"1.0.0","name":"n","type":"xpf-cni","ipam":{"type":"host-local","ranges":[[]]}}`,
			},
			{
				name: "subnet_and_ranges_combined",
				json: `{"cniVersion":"1.0.0","name":"n","type":"xpf-cni","ipam":{"type":"host-local","subnet":"10.1.0.0/24","ranges":[[{"subnet":"10.2.0.0/24"}]]}}`,
			},
			{
				name: "unsupported_ipam_type",
				json: `{"cniVersion":"1.0.0","name":"n","type":"xpf-cni","ipam":{"type":"dhcp","subnet":"10.1.0.0/24"}}`,
			},
			{
				name: "range_gateway_family_mismatch",
				json: `{"cniVersion":"1.0.0","name":"n","type":"xpf-cni","ipam":{"type":"host-local","ranges":[[{"subnet":"10.1.0.0/24","gateway":"fe80::1"}]]}}`,
			},
			{
				name: "memif_subnet_gateway_family_mismatch",
				json: `{"cniVersion":"1.0.0","name":"n","type":"xpf-cni","mode":"memif","gateway":"169.254.1.1","ipam":{"type":"host-local","subnet":"fd00:1::/64"}}`,
			},
			{
				name: "static_ip_gateway_family_mismatch",
				json: `{"cniVersion":"1.0.0","name":"n","type":"xpf-cni","mode":"memif","gateway":"169.254.1.1","ipam":{"type":"static","address":"fd00:1::10/64"}}`,
			},
		}
		for _, tc := range badConfigs {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := LoadNetConf([]byte(tc.json)); err == nil {
					t.Fatalf("LoadNetConf(%s) unexpectedly accepted invalid/unsupported IPAM shape", tc.name)
				}
			})
		}
	})

	t.Run("overlapping_ranges_and_ipv4_mapped_v6_normalization", func(t *testing.T) {
		// Range 0 has no per-range gateway and overlaps range 1 (which has a gateway);
		// effectiveGateway must stop at range 0 and use top-level conf.Gateway.
		conf := &NetConf{
			CNIVersion: "1.0.0",
			Name:       "overlap-net",
			Gateway:    "169.254.1.1",
			IPAM: IPAMConfig{
				Type: "host-local",
				Ranges: [][]IPAMRange{{
					{Subnet: "10.88.0.0/24"},
					{Subnet: "10.88.0.0/16", Gateway: "10.88.0.99"},
				}},
			},
		}
		gw, err := effectiveGateway(conf, netip.MustParseAddr("10.88.0.10"))
		if err != nil || gw != netip.MustParseAddr("169.254.1.1") {
			t.Fatalf("expected top-level gw 169.254.1.1 for first containing range, got %v err=%v", gw, err)
		}
		// IPv4-mapped IPv6 prefix ::ffff:10.42.0.0/120 must normalize cleanly to 10.42.0.0/24.
		norm := normalizePrefix(netip.MustParsePrefix("::ffff:10.42.0.0/120"))
		if norm != netip.MustParsePrefix("10.42.0.0/24") {
			t.Fatalf("normalizePrefix failed on IPv4-mapped IPv6 prefix: got %v", norm)
		}
	})
}

func extractInstallCNIScript(t *testing.T, manifest string) string {
	t.Helper()
	lines := strings.Split(manifest, "\n")
	inInit := false
	inScript := false
	scriptIndent := 0
	var out []string
	for _, line := range lines {
		if !inInit {
			if strings.Contains(line, "- name: install-cni") {
				inInit = true
			}
			continue
		}
		if !inScript {
			if strings.TrimSpace(line) == "- |" {
				inScript = true
			}
			continue
		}
		if strings.TrimSpace(line) == "" {
			out = append(out, "")
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if scriptIndent == 0 {
			scriptIndent = indent
		}
		if indent < scriptIndent {
			break
		}
		out = append(out, line[scriptIndent:])
	}
	if len(out) == 0 {
		t.Fatal("failed to extract install-cni shell script from deploy/k8s/xpf-daemonset.yaml")
	}
	return strings.Join(out, "\n") + "\n"
}

func TestDaemonSetInstallCNIResolvesPerNodePodCIDR19674(t *testing.T) {
	dsPath := filepath.Join("..", "..", "deploy", "k8s", "xpf-daemonset.yaml")
	tmplPath := filepath.Join("..", "..", "deploy", "k8s", "10-xpf.conflist")
	rawDS, err := os.ReadFile(dsPath)
	if err != nil {
		t.Fatalf("read %s: %v", dsPath, err)
	}
	dsText := string(rawDS)
	if strings.Contains(dsText, "10.42.0.0/24") {
		t.Fatalf("xpf-daemonset.yaml still hardcodes shared pod CIDR 10.42.0.0/24")
	}
	script := extractInstallCNIScript(t, dsText)

	nodeCIDRs := map[string]string{
		"node-a":       `{"metadata":{"name":"node-a"},"spec":{"podCIDR":"10.42.1.0/24"}}`,
		"node-b":       `{"metadata":{"name":"node-b"},"spec":{"podCIDR":"","podCIDRs":["10.42.2.0/24"]}}`,
		"node-missing": `{"metadata":{"name":"node-missing"},"spec":{}}`,
		"node-bad-v4":  `{"metadata":{"name":"node-bad-v4"},"spec":{"podCIDR":"999.999.999.999/99"}}`,
		"node-bad-v6":  `{"metadata":{"name":"node-bad-v6"},"spec":{"podCIDR":"deadbeef/999"}}`,
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-sa-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		node := strings.TrimPrefix(r.URL.Path, "/api/v1/nodes/")
		body, ok := nodeCIDRs[node]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	saDir := t.TempDir()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(saDir, "ca.crt"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(saDir, "token"), []byte("test-sa-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(t.TempDir(), "xpf-cni")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	runInstall := func(nodeName string) (string, error) {
		binDst := t.TempDir()
		confDst := t.TempDir()
		cmd := exec.Command("/bin/sh", "-eu", "-c", script)
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"NODE_NAME=" + nodeName,
			"KUBERNETES_SERVICE_HOST=" + u.Hostname(),
			"KUBERNETES_SERVICE_PORT_HTTPS=" + u.Port(),
			"XPF_K8S_SA_DIR=" + saDir,
			"XPF_CNI_BIN_SRC=" + fakeBin,
			"XPF_CNI_BIN_DST=" + binDst,
			"XPF_CNI_CONF_TMPL=" + tmplPath,
			"XPF_CNI_CONF_DST=" + confDst,
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			return filepath.Join(confDst, "10-xpf.conflist"), errors.New(string(out))
		}
		return filepath.Join(confDst, "10-xpf.conflist"), nil
	}

	// Missing or invalid node podCIDR must fail closed and never install a conflist.
	for _, badNode := range []string{"node-missing", "node-bad-v4", "node-bad-v6"} {
		badConf, err := runInstall(badNode)
		if err == nil {
			t.Fatalf("install-cni succeeded despite invalid/missing spec.podCIDR on %s", badNode)
		}
		if _, statErr := os.Stat(badConf); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected no conflist written for %s, stat err=%v", badNode, statErr)
		}
	}

	// Two nodes with distinct podCIDRs must render valid conflists that yield
	// disjoint first-pod allocations from empty node-local IPAM directories.
	allocateFirst := func(conflistPath string) netip.Prefix {
		t.Helper()
		raw, err := os.ReadFile(conflistPath)
		if err != nil {
			t.Fatalf("read rendered conflist %s: %v", conflistPath, err)
		}
		if strings.Contains(string(raw), "__XPF_NODE_POD_CIDR__") {
			t.Fatalf("rendered conflist still contains placeholder: %s", string(raw))
		}
		var list struct {
			CNIVersion string            `json:"cniVersion"`
			Name       string            `json:"name"`
			Plugins    []json.RawMessage `json:"plugins"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatalf("decode rendered conflist: %v", err)
		}
		var plug map[string]any
		if err := json.Unmarshal(list.Plugins[0], &plug); err != nil {
			t.Fatalf("decode plugin entry: %v", err)
		}
		plug["cniVersion"] = list.CNIVersion
		plug["name"] = list.Name
		plugBytes, err := json.Marshal(plug)
		if err != nil {
			t.Fatal(err)
		}
		conf, err := LoadNetConf(plugBytes)
		if err != nil {
			t.Fatalf("LoadNetConf rendered plugin: %v", err)
		}
		conf.IPAM.DataDir = t.TempDir()
		ip, _, err := NewLinuxBackend().AllocateIP(conf, CmdArgs{ContainerID: "first-pod", IfName: "eth0"})
		if err != nil {
			t.Fatalf("AllocateIP from rendered conflist: %v", err)
		}
		return ip
	}

	confA, err := runInstall("node-a")
	if err != nil {
		t.Fatalf("install-cni node-a failed: %v", err)
	}
	confB, err := runInstall("node-b")
	if err != nil {
		t.Fatalf("install-cni node-b failed: %v", err)
	}
	ipA := allocateFirst(confA)
	ipB := allocateFirst(confB)
	if ipA.Addr() == ipB.Addr() || ipA.Addr() != netip.MustParseAddr("10.42.1.2") || ipB.Addr() != netip.MustParseAddr("10.42.2.2") {
		t.Fatalf("two nodes must allocate disjoint per-node pod IPs; got node-a=%s node-b=%s", ipA, ipB)
	}
}

func TestCNIIPAMExcludesConfiguredGatewayAndRejectsStaticConflict19675(t *testing.T) {
	t.Run("ipv4_non_dot1_gateway_excluded_and_retry_safe", func(t *testing.T) {
		dir := t.TempDir()
		fb := newFakeCNIBackend()
		fb.ipamBackend = NewLinuxBackend()
		confJSON := `{
			"cniVersion": "1.0.0",
			"name": "gw-dot2-v4",
			"type": "xpf-cni",
			"mode": "veth",
			"gateway": "10.42.0.2",
			"ipam": {"type": "host-local", "subnet": "10.42.0.0/24", "dataDir": "` + dir + `"}
		}`
		args := CmdArgs{Command: "ADD", ContainerID: "pod-v4-1", Netns: "/var/run/netns/p1", IfName: "eth0"}

		// First attempt rolls back; retry must STILL skip 10.42.0.2 and assign 10.42.0.3/32.
		fb.failAttach = true
		if err := Dispatch(args, strings.NewReader(confJSON), &bytes.Buffer{}, fb); err == nil {
			t.Fatalf("expected attach failure")
		}
		fb.failAttach = false
		var out bytes.Buffer
		if err := Dispatch(args, strings.NewReader(confJSON), &out, fb); err != nil {
			t.Fatalf("retry ADD: %v", err)
		}
		var res CNIResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if res.IPs[0].Address != "10.42.0.3/32" || res.IPs[0].Gateway != "10.42.0.2" {
			t.Fatalf("expected 10.42.0.3/32 with gw 10.42.0.2 (skipping .2), got %+v", res.IPs[0])
		}
	})

	t.Run("ipv4_slash30_with_dot2_gateway_exhausts_cleanly", func(t *testing.T) {
		b := NewLinuxBackend()
		conf := &NetConf{
			CNIVersion: "1.0.0",
			Name:       "gw-dot2-slash30",
			Mode:       "veth",
			Gateway:    "10.88.0.2",
			IPAM:       IPAMConfig{Type: "host-local", Subnet: "10.88.0.0/30", DataDir: t.TempDir()},
		}
		if p, _, err := b.AllocateIP(conf, CmdArgs{ContainerID: "pod-1", IfName: "eth0"}); err == nil {
			t.Fatalf("expected /30 with .2 gateway to exhaust without handing out .2 or .3, got %s", p)
		}
	})

	t.Run("ipv6_non_1_gateway_excluded_and_exhausts_cleanly", func(t *testing.T) {
		b := NewLinuxBackend()
		conf := &NetConf{
			CNIVersion: "1.0.0",
			Name:       "gw-dot2-v6",
			Mode:       "veth",
			Gateway:    "fd00:42::2",
			IPAM:       IPAMConfig{Type: "host-local", Subnet: "fd00:42::/126", DataDir: t.TempDir()},
		}
		p1, _, err := b.AllocateIP(conf, CmdArgs{ContainerID: "pod-v6-1", IfName: "eth0"})
		if err != nil {
			t.Fatalf("AllocateIP IPv6: %v", err)
		}
		if p1.Addr() != netip.MustParseAddr("fd00:42::3") {
			t.Fatalf("expected fd00:42::3 (skipping gw fd00:42::2), got %s", p1)
		}
		if p2, _, err := b.AllocateIP(conf, CmdArgs{ContainerID: "pod-v6-2", IfName: "eth0"}); err == nil {
			t.Fatalf("expected /126 exhaustion after ::3, got %s", p2)
		}
	})

	t.Run("per_range_gateway_excluded_spills_to_next_range", func(t *testing.T) {
		b := NewLinuxBackend()
		conf := &NetConf{
			CNIVersion: "1.0.0",
			Name:       "per-range-gw",
			Mode:       "veth",
			Gateway:    "169.254.1.1",
			IPAM: IPAMConfig{
				Type:    "host-local",
				DataDir: t.TempDir(),
				Ranges: [][]IPAMRange{{
					{Subnet: "10.89.1.0/30", Gateway: "10.89.1.2"},
					{Subnet: "10.89.2.0/30", Gateway: "10.89.2.1"},
				}},
			},
		}
		p1, _, err := b.AllocateIP(conf, CmdArgs{ContainerID: "pod-1", IfName: "eth0"})
		if err != nil {
			t.Fatalf("AllocateIP: %v", err)
		}
		if p1.Addr() != netip.MustParseAddr("10.89.2.2") {
			t.Fatalf("expected spillover to 10.89.2.2 (excluding range0 gw 10.89.1.2), got %s", p1)
		}
	})

	t.Run("static_ip_and_wirepod_reject_gateway_collision", func(t *testing.T) {
		for _, tc := range []struct {
			ip string
			gw string
		}{
			{"10.42.0.2/24", "10.42.0.2"},
			{"fd00:42::2/64", "fd00:42::2"},
		} {
			raw := `{"cniVersion":"1.0.0","name":"static-gw","type":"xpf-cni","gateway":"` + tc.gw + `","ipam":{"type":"static","address":"` + tc.ip + `"}}`
			if _, err := LoadNetConf([]byte(raw)); err == nil {
				t.Fatalf("LoadNetConf must reject static ip %s conflicting with gateway %s", tc.ip, tc.gw)
			}
			b := NewLinuxBackend()
			conf := &NetConf{
				CNIVersion: "1.0.0",
				Name:       "static-gw",
				Mode:       "veth",
				Gateway:    tc.gw,
				IPAM:       IPAMConfig{Type: "static", StaticIP: tc.ip},
			}
			if _, _, err := b.AllocateIP(conf, CmdArgs{ContainerID: "p", IfName: "eth0"}); err == nil {
				t.Fatalf("AllocateIP must reject static ip %s conflicting with gateway %s", tc.ip, tc.gw)
			}
			if _, err := b.WirePod(conf, CmdArgs{ContainerID: "p", IfName: "eth0", Netns: "/nonexistent"}, netip.MustParsePrefix(tc.ip)); err == nil || !strings.Contains(err.Error(), "conflicts with configured gateway") {
				t.Fatalf("WirePod must reject pod IP == gateway (%s), got err=%v", tc.ip, err)
			}
		}
	})
}

func TestCNICheckValidatesPrevResultAddressAndRoutes19676(t *testing.T) {
	t.Run("prevResult_unmarshal_and_lease_fallback", func(t *testing.T) {
		raw := `{
			"cniVersion": "1.0.0",
			"name": "chk-net",
			"type": "xpf-cni",
			"mode": "veth",
			"gateway": "169.254.1.1",
			"ipam": {"type": "host-local", "subnet": "10.42.0.0/24"},
			"prevResult": {
				"cniVersion": "1.0.0",
				"interfaces": [
					{"name": "xpf1234567890ab"},
					{"name": "eth0", "sandbox": "/var/run/netns/pod1"}
				],
				"ips": [
					{"interface": 1, "address": "10.42.0.10/32", "gateway": "169.254.1.1"}
				],
				"routes": [
					{"dst": "169.254.1.1/32"},
					{"dst": "0.0.0.0/0", "gw": "169.254.1.1"}
				]
			}
		}`
		conf, err := LoadNetConf([]byte(raw))
		if err != nil {
			t.Fatalf("LoadNetConf with prevResult: %v", err)
		}
		if conf.PrevResult == nil || len(conf.PrevResult.IPs) != 1 {
			t.Fatalf("prevResult was not unmarshaled into NetConf: %+v", conf.PrevResult)
		}
		args := CmdArgs{ContainerID: "c1", Netns: "/var/run/netns/pod1", IfName: "eth0"}
		want, err := resolveExpectedPodState(conf, args, nil)
		if err != nil {
			t.Fatalf("resolveExpectedPodState(prevResult): %v", err)
		}
		if want.PodIP != netip.MustParsePrefix("10.42.0.10/32") || want.Gateway != netip.MustParseAddr("169.254.1.1") {
			t.Fatalf("unexpected resolved state: %+v", want)
		}

		// Without prevResult, falls back to retained lease with installed host mask.
		conf.PrevResult = nil
		lease := netip.MustParsePrefix("fd00:42::10/64")
		conf.Gateway = "fe80::1"
		wantV6, err := resolveExpectedPodState(conf, args, &lease)
		if err != nil {
			t.Fatalf("resolveExpectedPodState(lease): %v", err)
		}
		if wantV6.PodIP != netip.MustParsePrefix("fd00:42::10/128") || wantV6.Gateway != netip.MustParseAddr("fe80::1") {
			t.Fatalf("unexpected lease-derived v6 state: %+v", wantV6)
		}

		// Neither prevResult nor lease -> fail closed.
		if _, err := resolveExpectedPodState(conf, args, nil); err == nil {
			t.Fatalf("expected error when neither prevResult nor lease is available")
		}
	})

	t.Run("verifyPodLinkState_ipv4_and_ipv6_mutations", func(t *testing.T) {
		cases := []struct {
			name      string
			podIP     netip.Prefix
			wrongMask netip.Prefix
			gateway   netip.Addr
			wrongGW   netip.Addr
		}{
			{
				name:      "ipv4",
				podIP:     netip.MustParsePrefix("10.42.0.10/32"),
				wrongMask: netip.MustParsePrefix("10.42.0.10/24"),
				gateway:   netip.MustParseAddr("169.254.1.1"),
				wrongGW:   netip.MustParseAddr("169.254.1.2"),
			},
			{
				name:      "ipv6",
				podIP:     netip.MustParsePrefix("fd00:42::10/128"),
				wrongMask: netip.MustParsePrefix("fd00:42::10/64"),
				gateway:   netip.MustParseAddr("fe80::1"),
				wrongGW:   netip.MustParseAddr("fe80::2"),
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				const linkIdx = 5
				want := expectedPodState{PodIP: tc.podIP, Gateway: tc.gateway}
				goodAddr := *podLinkNetlinkAddr(tc.podIP)
				gwRoute, defRoute := podLinkNetlinkRoutes(linkIdx, tc.gateway)
				// Kernel RouteList returns Dst==nil for default routes; verify BOTH forms.
				defRouteNilDst := *defRoute
				defRouteNilDst.Dst = nil

				if err := verifyPodLinkState(linkIdx, []netlink.Addr{goodAddr}, []netlink.Route{*gwRoute, *defRoute}, want); err != nil {
					t.Fatalf("intact explicit-dst state must pass: %v", err)
				}
				if err := verifyPodLinkState(linkIdx, []netlink.Addr{goodAddr}, []netlink.Route{*gwRoute, defRouteNilDst}, want); err != nil {
					t.Fatalf("intact nil-dst kernel default route must pass: %v", err)
				}
				// Missing address must fail.
				if err := verifyPodLinkState(linkIdx, nil, []netlink.Route{*gwRoute, defRouteNilDst}, want); err == nil {
					t.Fatalf("CHECK must fail when pod address is removed")
				}
				// Wrong address mask must fail.
				wrongAddr := netlink.Addr{
					IPNet: &net.IPNet{
						IP:   tc.wrongMask.Addr().AsSlice(),
						Mask: net.CIDRMask(tc.wrongMask.Bits(), tc.wrongMask.Addr().BitLen()),
					},
				}
				if err := verifyPodLinkState(linkIdx, []netlink.Addr{wrongAddr}, []netlink.Route{*gwRoute, defRouteNilDst}, want); err == nil {
					t.Fatalf("CHECK must fail when pod address mask (%s) disagrees with expected (%s)", tc.wrongMask, tc.podIP)
				}
				// Missing on-link gateway route must fail.
				if err := verifyPodLinkState(linkIdx, []netlink.Addr{goodAddr}, []netlink.Route{defRouteNilDst}, want); err == nil {
					t.Fatalf("CHECK must fail when on-link gateway route is removed")
				}
				// Missing default route must fail.
				if err := verifyPodLinkState(linkIdx, []netlink.Addr{goodAddr}, []netlink.Route{*gwRoute}, want); err == nil {
					t.Fatalf("CHECK must fail when default route is removed")
				}
				// Default route pointing to wrong gateway must fail.
				badDef := defRouteNilDst
				badDef.Gw = net.IP(tc.wrongGW.AsSlice())
				if err := verifyPodLinkState(linkIdx, []netlink.Addr{goodAddr}, []netlink.Route{*gwRoute, badDef}, want); err == nil {
					t.Fatalf("CHECK must fail when default route gateway disagrees")
				}
			})
		}
	})

	t.Run("real_netns_checkpod_ipv4_and_ipv6", func(t *testing.T) {
		// Always isolate into a private user+net namespace via `unshare -Urn`
		// so unprivileged `go test` runs the real kernel netns checks without
		// skipping and privileged runs never mutate the host netns.
		if os.Getenv("XPF_CNI_IN_NETNS") == "" {
			self, err := os.Executable()
			if err != nil {
				t.Fatalf("os.Executable: %v", err)
			}
			cmd := exec.Command("unshare", "-Urn", self,
				"-test.run", "^TestCNICheckValidatesPrevResultAddressAndRoutes19676/real_netns_checkpod_ipv4_and_ipv6$",
				"-test.v",
			)
			cmd.Env = append(os.Environ(), "XPF_CNI_IN_NETNS=1")
			out, err := cmd.CombinedOutput()
			t.Logf("unshare -Urn output:\n%s", out)
			if err != nil {
				t.Fatalf("netns re-exec failed: %v", err)
			}
			return
		}
		for _, tc := range []struct {
			name    string
			subnet  string
			gateway string
		}{
			{"ipv4", "10.203.0.0/24", "169.254.1.1"},
			{"ipv6", "fd00:203::/64", "fe80::1"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()

				origNS, err := netns.Get()
				if err != nil {
					t.Fatalf("netns.Get: %v", err)
				}
				defer func() {
					_ = netns.Set(origNS)
					_ = origNS.Close()
				}()

				podNS, err := netns.New()
				if err != nil {
					t.Fatalf("netns.New inside isolated unshare -Urn: %v", err)
				}
				// netns.New switches the current thread into podNS; immediately return to origNS.
				if err := netns.Set(origNS); err != nil {
					_ = podNS.Close()
					t.Fatalf("restore origNS: %v", err)
				}
				defer func() { _ = podNS.Close() }()

				nsPath := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), int(podNS))
				b := NewLinuxBackend()
				ipamDir := t.TempDir()
				b.DefaultIPAMDir = ipamDir
				gwAddr := netip.MustParseAddr(tc.gateway)
				args := CmdArgs{ContainerID: "cid-" + tc.name, Netns: nsPath, IfName: "eth0"}
				conf := &NetConf{
					CNIVersion: "1.0.0",
					Name:       "nschk-" + tc.name,
					Mode:       "veth",
					Gateway:    tc.gateway,
					MTU:        1500,
					IPAM: IPAMConfig{
						Type:    "host-local",
						Subnet:  tc.subnet,
						DataDir: ipamDir,
					},
				}
				allocIP, _, err := b.AllocateIP(conf, args)
				if err != nil {
					t.Fatalf("AllocateIP: %v", err)
				}
				installed := installedPodPrefix(allocIP)
				hostIf := HostIfName(conf.Name, args.ContainerID, args.IfName)
				podIdx := 1
				prevRes := &CNIResult{
					CNIVersion: "1.0.0",
					Interfaces: []CNIInterface{
						{Name: hostIf},
						{Name: "eth0", Sandbox: nsPath},
					},
					IPs:    []CNIIPConfig{{Interface: &podIdx, Address: installed.String(), Gateway: tc.gateway}},
					Routes: installedPodRoutes(installed.Addr(), gwAddr),
				}
				conf.PrevResult = prevRes

				if _, err := b.WirePod(conf, args, allocIP); err != nil {
					t.Fatalf("WirePod: %v", err)
				}
				defer func() { _ = b.TeardownPod(conf, args) }()

				// 1. Intact pod interface passes CHECK both with prevResult and
				// with prevResult == nil (exercising b.lookupLease).
				if err := b.CheckPod(conf, args); err != nil {
					t.Fatalf("CheckPod(prevResult) failed on intact %s pod: %v", tc.name, err)
				}
				conf.PrevResult = nil
				if err := b.CheckPod(conf, args); err != nil {
					t.Fatalf("CheckPod(lease fallback) failed on intact %s pod: %v", tc.name, err)
				}
				conf.PrevResult = prevRes

				// 2. Host veth brought DOWN -> CHECK must fail; bring back UP -> passes.
				hl, err := netlink.LinkByName(hostIf)
				if err != nil {
					t.Fatalf("LinkByName host veth %q: %v", hostIf, err)
				}
				if err := netlink.LinkSetDown(hl); err != nil {
					t.Fatalf("LinkSetDown host veth: %v", err)
				}
				if err := b.CheckPod(conf, args); err == nil {
					t.Fatalf("CheckPod passed while host veth %q was DOWN (%s)", hostIf, tc.name)
				}
				if err := netlink.LinkSetUp(hl); err != nil {
					t.Fatalf("LinkSetUp host veth: %v", err)
				}

				inPodNS := func(fn func(pl netlink.Link) error) {
					t.Helper()
					if err := netns.Set(podNS); err != nil {
						t.Fatalf("enter podNS: %v", err)
					}
					defer func() { _ = netns.Set(origNS) }()
					pl, err := netlink.LinkByName("eth0")
					if err != nil {
						t.Fatalf("LinkByName eth0: %v", err)
					}
					if err := fn(pl); err != nil {
						t.Fatalf("mutate podNS: %v", err)
					}
				}

				// 3. Remove default route (interface stays UP) -> CHECK must fail.
				inPodNS(func(pl netlink.Link) error {
					_, defR := podLinkNetlinkRoutes(pl.Attrs().Index, gwAddr)
					return netlink.RouteDel(defR)
				})
				if err := b.CheckPod(conf, args); err == nil {
					t.Fatalf("CheckPod passed after removing default route (%s)", tc.name)
				}
				inPodNS(func(pl netlink.Link) error {
					_, defR := podLinkNetlinkRoutes(pl.Attrs().Index, gwAddr)
					return netlink.RouteAdd(defR)
				})

				// 4. Remove on-link gateway route (interface stays UP) -> CHECK must fail.
				inPodNS(func(pl netlink.Link) error {
					gwR, defR := podLinkNetlinkRoutes(pl.Attrs().Index, gwAddr)
					_ = netlink.RouteDel(defR)
					return netlink.RouteDel(gwR)
				})
				if err := b.CheckPod(conf, args); err == nil {
					t.Fatalf("CheckPod passed after removing on-link gateway route (%s)", tc.name)
				}
				inPodNS(func(pl netlink.Link) error {
					gwR, defR := podLinkNetlinkRoutes(pl.Attrs().Index, gwAddr)
					if err := netlink.RouteAdd(gwR); err != nil {
						return err
					}
					return netlink.RouteAdd(defR)
				})

				// 5. Remove pod IP address (interface stays UP) -> CHECK must fail.
				inPodNS(func(pl netlink.Link) error {
					return netlink.AddrDel(pl, podLinkNetlinkAddr(allocIP))
				})
				if err := b.CheckPod(conf, args); err == nil {
					t.Fatalf("CheckPod passed after removing pod IP address (%s)", tc.name)
				}
				// Restore address & routes -> CHECK must pass again.
				inPodNS(func(pl netlink.Link) error {
					if err := netlink.AddrAdd(pl, podLinkNetlinkAddr(allocIP)); err != nil {
						return err
					}
					gwR, defR := podLinkNetlinkRoutes(pl.Attrs().Index, gwAddr)
					if err := netlink.RouteAdd(gwR); err != nil && !errors.Is(err, unix.EEXIST) {
						return err
					}
					if err := netlink.RouteAdd(defR); err != nil && !errors.Is(err, unix.EEXIST) {
						return err
					}
					return nil
				})
				if err := b.CheckPod(conf, args); err != nil {
					t.Fatalf("CheckPod failed after restoring %s pod state: %v", tc.name, err)
				}

				// 6. Drop IPAM lease from state file -> CHECK must fail even with prevResult.
				if err := b.ReleaseIP(conf, args); err != nil {
					t.Fatalf("ReleaseIP: %v", err)
				}
				if err := b.CheckPod(conf, args); err == nil {
					t.Fatalf("CheckPod passed after IPAM lease was dropped (%s)", tc.name)
				}
			})
		}
	})
}
