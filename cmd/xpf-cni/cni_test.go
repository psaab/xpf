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
	allocs      map[string]netip.Prefix
	wired       map[string]PodWireResult
	attached    map[string]netip.Prefix
	failAttach  bool
	nextOctet   byte
	tornDownCnt int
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
	ip := netip.AddrFrom4([4]byte{10, 42, 0, f.nextOctet})
	f.nextOctet++
	pfx := netip.PrefixFrom(ip, 24)
	f.allocs[containerID] = pfx
	return pfx, nil
}

func (f *fakeCNIBackend) ReleaseIP(conf *NetConf, containerID string) error {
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
	if res.IPs[0].Version != "" || res.IPs[0].Address != "10.42.0.10/24" {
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
