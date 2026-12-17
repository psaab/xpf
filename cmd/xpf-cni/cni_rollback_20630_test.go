package main

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
)

func TestAddAttachFailureTearsDownNewlyWiredLinkWhenLeasePreExisted20630(t *testing.T) {
	conf := &NetConf{
		CNIVersion: "1.0.0",
		Name:       "xpf-k8s",
		Type:       "xpf-cni",
		Mode:       "veth",
		Gateway:    "10.42.0.1",
		MTU:        1500,
	}
	args := CmdArgs{
		Command:     "ADD",
		ContainerID: "pod-retry-20630",
		Netns:       "/var/run/netns/pod-retry-20630",
		IfName:      "eth0",
	}
	hostIf := HostIfName(conf.Name, args.ContainerID, args.IfName)

	// 1. Seed ONLY a surviving IPAM lease (no existing veth link).
	// WirePod creates a fresh link, then AttachDataplane fails:
	// the newly created link MUST be torn down while the surviving lease stays intact.
	fb := newFakeCNIBackend()
	fb.allocs[hostIf] = netip.MustParsePrefix("10.42.0.15/24")
	fb.failAttach = true

	var out bytes.Buffer
	if err := dispatchAdd(conf, args, &out, fb); err == nil {
		t.Fatal("expected ADD to fail when AttachDataplane fails")
	}
	if fb.tornDownCnt != 1 {
		t.Fatalf("TeardownPod calls = %d, want 1 (newly created veth must be removed)", fb.tornDownCnt)
	}
	if _, stillWired := fb.wired[hostIf]; stillWired {
		t.Fatal("newly wired link remained present after attach rollback")
	}
	if _, leaseKept := fb.allocs[hostIf]; !leaseKept {
		t.Fatal("pre-existing IPAM lease was unexpectedly released on rollback")
	}

	// 2. Control: duplicate LinkAdd EEXIST failure (errHostLinkRetained) must
	// NOT tear down the pre-existing link and must keep the lease.
	fbDup := newFakeCNIBackend()
	fbDup.allocs[hostIf] = netip.MustParsePrefix("10.42.0.16/24")
	fbDup.wired[hostIf] = PodWireResult{HostIfName: hostIf}
	fbDup.failWireErr = errors.Join(errHostLinkRetained, errors.New("file exists"))

	out.Reset()
	if err := dispatchAdd(conf, args, &out, fbDup); err == nil {
		t.Fatal("expected ADD to fail on duplicate LinkAdd EEXIST")
	}
	if fbDup.tornDownCnt != 0 {
		t.Fatalf("TeardownPod calls on EEXIST = %d, want 0 (existing link must stay intact)", fbDup.tornDownCnt)
	}
	if _, stillWired := fbDup.wired[hostIf]; !stillWired {
		t.Fatal("existing link was removed on duplicate LinkAdd failure")
	}
	if _, leaseKept := fbDup.allocs[hostIf]; !leaseKept {
		t.Fatal("IPAM lease was released when existing link was retained")
	}
}
