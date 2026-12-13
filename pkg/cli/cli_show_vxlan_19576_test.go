package cli

import (
	"errors"
	"testing"

	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type fakeVxlanDP19576 struct {
	dataplane.DataPlane
	vteps    []dpuserspace.VxlanVtepStatus
	vtepErr  error
	evpn     []dpuserspace.EvpnDatabaseEntryStatus
	evpnErr  error
	lastBD   string
	vtepHits int
	evpnHits int
}

func (f *fakeVxlanDP19576) ReadVxlanVteps() ([]dpuserspace.VxlanVtepStatus, error) {
	f.vtepHits++
	return f.vteps, f.vtepErr
}

func (f *fakeVxlanDP19576) ReadEvpnDatabase(bdFilter string) ([]dpuserspace.EvpnDatabaseEntryStatus, error) {
	f.evpnHits++
	f.lastBD = bdFilter
	return f.evpn, f.evpnErr
}

func TestVxlanEvpnCLIValidationPrefixAndIPCErrors19576(t *testing.T) {
	c := &CLI{}

	// Reject malformed / trailing / pipe arguments fail-closed.
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"show evpn unknown subcommand", func() error { return c.handleShowEVPN([]string{"bogus"}) }},
		{"show evpn database unexpected arg", func() error { return c.handleShowEVPN([]string{"database", "bd100"}) }},
		{"show evpn database missing bd name", func() error { return c.handleShowEVPN([]string{"database", "bridge-domain"}) }},
		{"show evpn database trailing junk", func() error { return c.handleShowEVPN([]string{"database", "bridge-domain", "bd100", "extra"}) }},
		{"show evpn database pipe token", func() error { return c.handleShowEVPN([]string{"database", "bridge-domain", "bd100|match"}) }},
		{"show ethernet-switching vxlan trailing arg", func() error { return c.handleShowEthernetSwitching([]string{"vxlan-tunnel-end-point", "extra"}) }},
	} {
		if err := tc.call(); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}

	// Unambiguous Junos prefix resolution succeeds.
	if err := c.handleShowEVPN([]string{"dat", "bri", "bd100"}); err != nil {
		t.Fatalf("show evpn dat bri bd100 prefix failed: %v", err)
	}
	if err := c.handleShowEthernetSwitching([]string{"vxl"}); err != nil {
		t.Fatalf("show ethernet-switching vxl prefix failed: %v", err)
	}

	// cmdtree canonicalization + RequiresValue check.
	if _, res := cmdtree.Canonicalize(cmdtree.OperationalTree, []string{"show", "evpn", "database", "bridge-domain", "bd100"}); res != cmdtree.CanonicalOK {
		t.Fatalf("expected show evpn database bridge-domain bd100 to canonicalize, got %v", res)
	}
	if _, res := cmdtree.Canonicalize(cmdtree.OperationalTree, []string{"show", "ethernet-switching", "vxlan-tunnel-end-point"}); res != cmdtree.CanonicalOK {
		t.Fatalf("expected show ethernet-switching vxlan-tunnel-end-point to canonicalize, got %v", res)
	}
	bdNode := operationalTree["show"].Children["evpn"].Children["database"].Children["bridge-domain"]
	if bdNode == nil || !bdNode.RequiresValue {
		t.Fatal("show evpn database bridge-domain must set RequiresValue: true")
	}

	// Helper IPC errors must surface instead of silently printing empty output.
	vtepErr := errors.New("vxlan vtep ipc broken")
	evpnErr := errors.New("evpn db ipc broken")
	fake := &fakeVxlanDP19576{vtepErr: vtepErr, evpnErr: evpnErr}
	c.dp = fake
	if err := c.showVxlanVteps(); !errors.Is(err, vtepErr) {
		t.Fatalf("showVxlanVteps error = %v, want %v", err, vtepErr)
	}
	if err := c.showEvpnDatabase("bd100"); !errors.Is(err, evpnErr) {
		t.Fatalf("showEvpnDatabase error = %v, want %v", err, evpnErr)
	}
	if fake.vtepHits != 1 || fake.evpnHits != 1 || fake.lastBD != "bd100" {
		t.Fatalf("unexpected fake DP hits: vtep=%d evpn=%d lastBD=%q", fake.vtepHits, fake.evpnHits, fake.lastBD)
	}
}
