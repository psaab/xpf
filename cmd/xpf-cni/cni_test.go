package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeCNIBackend struct {
	allocs       map[string]netip.Prefix
	wired        map[string]PodWireResult
	attached     map[string]netip.Prefix
	ipamBackend  *LinuxBackend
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

func (f *fakeCNIBackend) AllocateIP(conf *NetConf, containerID string) (netip.Prefix, error) {
	if f.ipamBackend != nil {
		pfx, err := f.ipamBackend.AllocateIP(conf, containerID)
		if err == nil {
			f.allocs[containerID] = pfx
		}
		return pfx, err
	}
	if f.fixedPrefix.IsValid() {
		f.allocs[containerID] = f.fixedPrefix
		return f.fixedPrefix, nil
	}
	ip := netip.AddrFrom4([4]byte{10, 42, 0, f.nextOctet})
	f.nextOctet++
	pfx := netip.PrefixFrom(ip, 24)
	f.allocs[containerID] = pfx
	return pfx, nil
}

func (f *fakeCNIBackend) ReleaseIP(conf *NetConf, containerID string) error {
	if f.ipamBackend != nil {
		if err := f.ipamBackend.ReleaseIP(conf, containerID); err != nil {
			return err
		}
	}
	delete(f.allocs, containerID)
	return nil
}

func (f *fakeCNIBackend) WirePod(conf *NetConf, args CmdArgs, podIP netip.Prefix) (PodWireResult, error) {
	w := PodWireResult{
		HostIfName: HostIfName(args.ContainerID),
		HostMAC:    "02:00:00:00:00:01",
		PodMAC:     "02:00:00:00:00:02",
	}
	if conf.Mode == "memif" {
		w.MemifSock = conf.MemifDir + "/" + w.HostIfName + ".sock"
	}
	f.wired[args.ContainerID] = w
	return w, nil
}

func (f *fakeCNIBackend) CheckPod(conf *NetConf, args CmdArgs) error {
	if _, ok := f.wired[args.ContainerID]; !ok {
		return errors.New("pod not wired")
	}
	return nil
}

func (f *fakeCNIBackend) TeardownPod(conf *NetConf, args CmdArgs) error {
	f.tornDownCnt++
	if f.failTeardown {
		return errors.New("simulated link deletion EBUSY")
	}
	delete(f.wired, args.ContainerID)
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
	h1 := HostIfName("sameprefix123456-a")
	h2 := HostIfName("sameprefix123456-b")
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
	p1, err := b.AllocateIP(conf, "pod-1")
	if err != nil || p1 != netip.MustParsePrefix("10.88.0.2/30") {
		t.Fatalf("expected 10.88.0.2/30, got %v err=%v", p1, err)
	}
	// Second pod must exhaust rather than allocating broadcast 10.88.0.3!
	if p2, err := b.AllocateIP(conf, "pod-2"); err == nil {
		t.Fatalf("expected subnet exhausted (broadcast .3 excluded), got %s", p2)
	}
	if err := b.ReleaseIP(conf, "pod-1"); err != nil {
		t.Fatalf("ReleaseIP: %v", err)
	}
	// Corrupt IPAM state file must fail closed rather than wiping state.
	if err := os.WriteFile(filepath.Join(dir, "tiny-net.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := b.AllocateIP(conf, "pod-3"); err == nil {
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
}
