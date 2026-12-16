package daemon

import (
	"context"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/api"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestDaemonCNIAttachRefusesUnplumbedUserspaceVethAndMemif19980_20037(t *testing.T) {
	d := &Daemon{}
	d.setDataplane(&dpuserspace.Manager{})
	mgr := newDaemonCNIPortManager(d, nil)

	// #19980: veth ADD against live userspace dataplane must fail closed rather
	// than reporting success for a pod whose RX frames are discarded.
	_, err := mgr.AttachPort(context.Background(), api.CNIAttachRequest{
		HostIf:  "xpfpod19980",
		Mode:    "veth",
		PodIP:   "10.244.1.10",
		Gateway: "169.254.1.1",
		Zone:    "pods",
		VRF:     "default",
	})
	if err == nil || !strings.Contains(err.Error(), "19980") {
		t.Fatalf("expected #19980 fail-closed error for userspace veth attach, got: %v", err)
	}
	if len(mgr.ListPorts()) != 0 {
		t.Fatalf("failed attach leaked port entry: %+v", mgr.ListPorts())
	}

	// #20037: memif ADD must be rejected explicitly even without a dataplane.
	_, err = mgr.AttachPort(context.Background(), api.CNIAttachRequest{
		HostIf:    "xpfpod20037",
		Mode:      "memif",
		PodIP:     "10.244.1.11",
		Gateway:   "169.254.1.1",
		MemifSock: "/run/xpf/memif/xpfpod20037.sock",
	})
	if err == nil || !strings.Contains(err.Error(), "memif") {
		t.Fatalf("expected #20037 memif rejection, got: %v", err)
	}
}
