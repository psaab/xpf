package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func buildStaticTierServer19925(t *testing.T, m1, m2 string) *Server {
	t.Helper()
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"routing-options static route 10.10.0.0/16 qualified-next-hop 192.0.2.1 preference 10",
		"routing-options static route 10.10.0.0/16 qualified-next-hop 192.0.2.1 metric " + m1,
		"routing-options static route 10.10.0.0/16 qualified-next-hop 192.0.2.2 preference 10",
		"routing-options static route 10.10.0.0/16 qualified-next-hop 192.0.2.2 metric " + m2,
		"routing-options rib inet6.0 static route 2001:db8:10::/48 qualified-next-hop 2001:db8::1 preference 10",
		"routing-options rib inet6.0 static route 2001:db8:10::/48 qualified-next-hop 2001:db8::1 metric " + m1,
		"routing-options rib inet6.0 static route 2001:db8:10::/48 qualified-next-hop 2001:db8::2 preference 10",
		"routing-options rib inet6.0 static route 2001:db8:10::/48 qualified-next-hop 2001:db8::2 metric " + m2,
		"routing-instances vr1 instance-type virtual-router",
		"routing-instances vr1 routing-options static route 10.30.0.0/16 qualified-next-hop 198.51.100.1 preference 10",
		"routing-instances vr1 routing-options static route 10.30.0.0/16 qualified-next-hop 198.51.100.1 metric " + m1,
		"routing-instances vr1 routing-options static route 10.30.0.0/16 qualified-next-hop 198.51.100.2 preference 10",
		"routing-instances vr1 routing-options static route 10.30.0.0/16 qualified-next-hop 198.51.100.2 metric " + m2,
	} {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return &Server{store: store}
}

func TestGRPCShowStaticRouteTiersSwap19925(t *testing.T) {
	sFwd := buildStaticTierServer19925(t, "10", "20")
	sRev := buildStaticTierServer19925(t, "20", "10")

	rFwd, err := sFwd.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "routing-options"})
	if err != nil {
		t.Fatalf("ShowText(routing-options fwd): %v", err)
	}
	rRev, err := sRev.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "routing-options"})
	if err != nil {
		t.Fatalf("ShowText(routing-options rev): %v", err)
	}
	if rFwd.Output == rRev.Output {
		t.Fatalf("swapping metrics produced identical gRPC routing-options output:\n%s", rFwd.Output)
	}
	if idx1, idx2 := strings.Index(rRev.Output, "192.0.2.1 "), strings.Index(rRev.Output, "192.0.2.2 "); idx1 < 0 || idx2 < 0 || idx2 > idx1 {
		t.Fatalf("rev v4 tier order did not flip:\n%s", rRev.Output)
	}
	if idx1, idx2 := strings.Index(rRev.Output, "2001:db8::1 "), strings.Index(rRev.Output, "2001:db8::2 "); idx1 < 0 || idx2 < 0 || idx2 > idx1 {
		t.Fatalf("rev v6 tier order did not flip:\n%s", rRev.Output)
	}

	iFwd, err := sFwd.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "routing-instances-detail"})
	if err != nil {
		t.Fatalf("ShowText(routing-instances-detail fwd): %v", err)
	}
	iRev, err := sRev.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "routing-instances-detail"})
	if err != nil {
		t.Fatalf("ShowText(routing-instances-detail rev): %v", err)
	}
	if !strings.Contains(iFwd.Output, "10.30.0.0/16 -> 198.51.100.1 (tier 1, pref 10, metric 10)") ||
		!strings.Contains(iRev.Output, "10.30.0.0/16 -> 198.51.100.2 (tier 1, pref 10, metric 10)") {
		t.Fatalf("gRPC instance tiers did not reflect metric swap:\nfwd:\n%s\nrev:\n%s", iFwd.Output, iRev.Output)
	}
}
