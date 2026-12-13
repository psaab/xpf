package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type fakeBridgeDP19575 struct {
	dataplane.DataPlane
	macErr       error
	domErr       error
	clearErr     error
	clearCalls   int
	lastClearArg string
}

func (f *fakeBridgeDP19575) ReadBridgeMACTable(string) ([]dpuserspace.L2MacEntryStatus, error) {
	return nil, f.macErr
}
func (f *fakeBridgeDP19575) ClearBridgeMACTable(bd string) (uint64, error) {
	f.clearCalls++
	f.lastClearArg = bd
	return 1, f.clearErr
}
func (f *fakeBridgeDP19575) ReadBridgeDomains(string) ([]dpuserspace.L2BridgeDomainStatus, error) {
	return nil, f.domErr
}

func TestBridgeCLIValidationAndPrefixResolution19575(t *testing.T) {
	c := &CLI{}

	// Reject trailing junk and pipe tokens on show & clear commands.
	for _, fn := range []struct {
		name string
		call func() error
	}{
		{"show bridge domain trailing junk", func() error { return c.handleShowBridge([]string{"domain", "bd1", "extra"}) }},
		{"show bridge mac-table pipe token", func() error { return c.handleShowBridge([]string{"mac-table", "bd1|match"}) }},
		{"show ethernet-switching dead bare arg", func() error { return c.handleShowEthernetSwitching([]string{"table", "bd1"}) }},
		{"show ethernet-switching missing bd value", func() error { return c.handleShowEthernetSwitching([]string{"table", "bridge-domain"}) }},
		{"show ethernet-switching trailing junk", func() error { return c.handleShowEthernetSwitching([]string{"table", "bridge-domain", "bd1", "extra"}) }},
		{"clear bridge mac-table trailing junk", func() error { return c.handleClearBridge([]string{"mac-table", "bd1", "extra"}) }},
		{"clear ethernet-switching table trailing junk", func() error { return c.handleClearEthernetSwitching([]string{"table", "bd1", "extra"}) }},
	} {
		if err := fn.call(); err == nil {
			t.Errorf("%s: expected error, got nil", fn.name)
		}
	}

	// Prefix resolution works for unambiguous Junos prefixes.
	if err := c.handleShowBridge([]string{"dom"}); err != nil {
		t.Errorf("show bridge dom prefix failed: %v", err)
	}
	if err := c.handleShowBridge([]string{"mac"}); err != nil {
		t.Errorf("show bridge mac prefix failed: %v", err)
	}
	if err := c.handleShowEthernetSwitching([]string{"tab", "bri", "bd1"}); err != nil {
		t.Errorf("show ethernet-switching tab bri bd1 failed: %v", err)
	}

	// cmdtree RequiresValue: true on show ethernet-switching table bridge-domain.
	if _, res := cmdtree.Canonicalize(cmdtree.OperationalTree, []string{"show", "ethernet-switching", "table", "bridge-domain", "bd100"}); res != cmdtree.CanonicalOK {
		t.Fatalf("expected show ethernet-switching table bridge-domain bd100 to canonicalize, got %v", res)
	}
	node := operationalTree["show"].Children["ethernet-switching"].Children["table"].Children["bridge-domain"]
	if node == nil || !node.RequiresValue {
		t.Fatal("show ethernet-switching table bridge-domain must set RequiresValue: true")
	}

	// Helper IPC errors must surface instead of silently printing empty output.
	macErr := errors.New("mac ipc broken")
	domErr := errors.New("dom ipc broken")
	clearErr := errors.New("clear ipc broken")
	fake := &fakeBridgeDP19575{macErr: macErr, domErr: domErr, clearErr: clearErr}
	c.dp = fake
	if err := c.showBridgeMACTable(""); !errors.Is(err, macErr) {
		t.Fatalf("showBridgeMACTable error = %v, want %v", err, macErr)
	}
	if err := c.showBridgeDomains(""); !errors.Is(err, domErr) {
		t.Fatalf("showBridgeDomains error = %v, want %v", err, domErr)
	}
	if err := c.clearBridgeMACTable("bd1"); !errors.Is(err, clearErr) {
		t.Fatalf("clearBridgeMACTable error = %v, want %v", err, clearErr)
	}
	if fake.clearCalls != 1 || fake.lastClearArg != "bd1" {
		t.Fatalf("clearBridgeMACTable calls=%d lastArg=%q, want 1 / bd1", fake.clearCalls, fake.lastClearArg)
	}

	if _, err := parseOptionalBridgeDomainArg19575("clear bridge mac-table", []string{"bd1\x1b[31m"}); err == nil {
		t.Fatal("expected control char in bridge-domain arg to be rejected")
	}
	if bd, err := parseOptionalBridgeDomainArg19575("clear bridge mac-table", []string{"bd100"}); err != nil || !strings.EqualFold(bd, "bd100") {
		t.Fatalf("expected valid bridge-domain arg bd100 to pass, got %q / %v", bd, err)
	}
}
