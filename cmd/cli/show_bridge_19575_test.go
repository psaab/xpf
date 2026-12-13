package main

import "testing"

func TestRemoteBridgeCLIValidation19575(t *testing.T) {
	c := &ctl{}
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"show bridge domain trailing junk", func() error { return c.handleShowBridge([]string{"domain", "bd1", "extra"}) }},
		{"show bridge mac-table pipe token", func() error { return c.handleShowBridge([]string{"mac-table", "bd1|match"}) }},
		{"show ethernet-switching bare arg rejected", func() error { return c.handleShowEthernetSwitching([]string{"table", "bd1"}) }},
		{"show ethernet-switching missing value", func() error { return c.handleShowEthernetSwitching([]string{"table", "bridge-domain"}) }},
		{"show ethernet-switching trailing junk", func() error { return c.handleShowEthernetSwitching([]string{"table", "bridge-domain", "bd1", "extra"}) }},
		{"clear bridge mac-table trailing junk", func() error { return c.handleClearBridge([]string{"mac-table", "bd1", "extra"}) }},
		{"clear ethernet-switching table trailing junk", func() error { return c.handleClearEthernetSwitching([]string{"table", "bd1", "extra"}) }},
		{"unknown show bridge subcommand", func() error { return c.handleShowBridge([]string{"bogus"}) }},
	} {
		if err := tc.call(); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
}
