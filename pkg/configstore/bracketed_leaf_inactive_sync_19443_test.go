package configstore

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestStoreBracketedInactiveSyncAndRollback19443 verifies end-to-end Store
// commit -> ShowActive() -> HA peer SyncApply -> reverse SyncApply -> disk
// rollback fidelity when flat `set` commands author bare `inactive:` inside
// bracketed value lists across leading, single-member, and trailing positions
// (#19443).
//
// FAIL-ON-REVERT: without quoting `inactive:` in bracketedLeafKey, ShowActive()
// and rollback slot files emit unquoted `inactive:` inside `[ ... ]`; peer
// SyncApply, reverse sync, and disk Rollback(1) re-parse that text and silently
// truncate `inactive:` and all subsequent list members.
func TestStoreBracketedInactiveSyncAndRollback19443(t *testing.T) {
	cases := []struct {
		name           string
		applyGroupsCmd string
		sourceAddrCmd  string
		wantApplyLine  string
		wantSourceLine string
		wantHostName   string
		wantDomainName string
		wantAddrs      []string
	}{
		{
			name:           "leading",
			applyGroupsCmd: "apply-groups [ inactive: G ]",
			sourceAddrCmd:  "security policies from-zone trust to-zone untrust policy p1 match source-address [ inactive: real-block ]",
			wantApplyLine:  `apply-groups [ "inactive:" G ];`,
			wantSourceLine: `source-address [ "inactive:" real-block ];`,
			wantHostName:   "from-g",
			wantDomainName: "from-inactive.example",
			wantAddrs:      []string{"inactive:", "real-block"},
		},
		{
			name:           "single",
			applyGroupsCmd: "apply-groups [ inactive: ]",
			sourceAddrCmd:  "security policies from-zone trust to-zone untrust policy p1 match source-address [ inactive: ]",
			wantApplyLine:  `apply-groups [ "inactive:" ];`,
			wantSourceLine: `source-address [ "inactive:" ];`,
			wantHostName:   "",
			wantDomainName: "from-inactive.example",
			wantAddrs:      []string{"inactive:"},
		},
		{
			name:           "trailing",
			applyGroupsCmd: "apply-groups [ G inactive: ]",
			sourceAddrCmd:  "security policies from-zone trust to-zone untrust policy p1 match source-address [ real-block inactive: ]",
			wantApplyLine:  `apply-groups [ G "inactive:" ];`,
			wantSourceLine: `source-address [ real-block "inactive:" ];`,
			wantHostName:   "from-g",
			wantDomainName: "from-inactive.example",
			wantAddrs:      []string{"real-block", "inactive:"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			primaryPath := filepath.Join(t.TempDir(), "primary.conf")
			primary := newTestStoreAt(t, primaryPath)
			peer := newTestStore(t)
			// Enable unshared-commit tracking on primary (cluster mode, ACK pending)
			// so reverse sync exercises divergence detection and rollback-history
			// non-shifting.
			primary.SetPeerReachableFn(func() bool { return true })

			if err := primary.EnterConfigure(); err != nil {
				t.Fatalf("EnterConfigure: %v", err)
			}
			for _, cmd := range []string{
				"groups inactive: system domain-name from-inactive.example",
				"groups G system host-name from-g",
				tc.applyGroupsCmd,
				"security zones security-zone trust",
				"security zones security-zone untrust",
				"security address-book global address inactive: 10.0.0.1/32",
				"security address-book global address real-block 10.0.0.2/32",
				tc.sourceAddrCmd,
				"security policies from-zone trust to-zone untrust policy p1 match destination-address any",
				"security policies from-zone trust to-zone untrust policy p1 match application any",
				"security policies from-zone trust to-zone untrust policy p1 then deny",
			} {
				if err := primary.SetFromInput(cmd); err != nil {
					t.Fatalf("SetFromInput(%q): %v", cmd, err)
				}
			}
			if _, err := primary.Commit(); err != nil {
				t.Fatalf("Commit: %v", err)
			}
			primary.ExitConfigure()

			activeText := primary.ShowActive()
			if !strings.Contains(activeText, tc.wantSourceLine) {
				t.Fatalf("ShowActive() missing %q:\n%s", tc.wantSourceLine, activeText)
			}
			if !strings.Contains(activeText, tc.wantApplyLine) {
				t.Fatalf("ShowActive() missing %q:\n%s", tc.wantApplyLine, activeText)
			}
			primaryHash := journalConfigHash(primary.ActiveTree())
			assertCompiled19443(t, "primary", primary.ActiveConfig(), tc.wantDomainName, tc.wantHostName, tc.wantAddrs)

			// Forward HA config sync: primary ShowActive() -> peer SyncApply().
			if _, err := peer.SyncApply(activeText, nil); err != nil {
				t.Fatalf("peer.SyncApply: %v", err)
			}
			peerText := peer.ShowActive()
			if peerText != activeText {
				t.Fatalf("peer ShowActive() diverged:\npeer:\n%s\nprimary:\n%s", peerText, activeText)
			}
			if got := journalConfigHash(peer.ActiveTree()); got != primaryHash {
				t.Fatalf("peer journalConfigHash = %s, want %s", got, primaryHash)
			}
			assertCompiled19443(t, "peer", peer.ActiveConfig(), tc.wantDomainName, tc.wantHostName, tc.wantAddrs)

			// Reverse HA config sync: peer -> primary while primary's unshared
			// mark is pending ACK. Must not push rollback history or raise
			// SyncDivergence, and must preserve identical journalConfigHash.
			histBefore := len(primary.ListHistory())
			if _, err := primary.SyncApply(peerText, nil); err != nil {
				t.Fatalf("primary.SyncApply(reverse): %v", err)
			}
			if histAfter := len(primary.ListHistory()); histAfter != histBefore {
				t.Fatalf("reverse sync pushed spurious rollback history: before=%d after=%d", histBefore, histAfter)
			}
			if div, slot, hasDiv := primary.ConfigSyncDivergence(); hasDiv {
				t.Fatalf("reverse sync raised false SyncDivergence alarm (slot=%d): %+v", slot, div)
			}
			if alarm := primary.ConfigSyncDivergenceAlarm(); alarm != "" {
				t.Fatalf("reverse sync raised false alarm line: %q", alarm)
			}
			if got := journalConfigHash(primary.ActiveTree()); got != primaryHash {
				t.Fatalf("primary reverse-sync journalConfigHash = %s, want %s", got, primaryHash)
			}

			// Second-hop sync (peer -> peer2) must be AST-equivalent including
			// quote provenance and journalConfigHash.
			peer2 := newTestStore(t)
			if _, err := peer2.SyncApply(peerText, nil); err != nil {
				t.Fatalf("peer2.SyncApply: %v", err)
			}
			if !config.ConfigTreesEquivalentForSync(peer.ActiveTree(), peer2.ActiveTree()) {
				t.Fatal("ConfigTreesEquivalentForSync(peer, peer2) = false")
			}
			if got := journalConfigHash(peer2.ActiveTree()); got != primaryHash {
				t.Fatalf("peer2 journalConfigHash = %s, want %s", got, primaryHash)
			}

			// Disk rollback round-trip: commit a second change, reopen Store
			// from disk so rollback slot 1 is loaded by parsing the persisted
			// hierarchical text, then rollback 1 + commit.
			if err := primary.EnterConfigure(); err != nil {
				t.Fatalf("EnterConfigure second: %v", err)
			}
			if err := primary.SetFromInput("system host-name fw-second"); err != nil {
				t.Fatalf("SetFromInput second: %v", err)
			}
			if _, err := primary.Commit(); err != nil {
				t.Fatalf("Commit second: %v", err)
			}
			primary.ExitConfigure()

			reopened := newTestStoreAt(t, primaryPath)
			if err := reopened.Load(); err != nil {
				t.Fatalf("reopened.Load: %v", err)
			}
			if err := reopened.EnterConfigure(); err != nil {
				t.Fatalf("reopened.EnterConfigure: %v", err)
			}
			if err := reopened.Rollback(1); err != nil {
				t.Fatalf("reopened.Rollback(1): %v", err)
			}
			if _, err := reopened.Commit(); err != nil {
				t.Fatalf("reopened.Commit after Rollback(1): %v", err)
			}
			reopened.ExitConfigure()

			if got := reopened.ShowActive(); got != activeText {
				t.Fatalf("ShowActive() after disk Rollback(1) diverged:\ngot:\n%s\nwant:\n%s", got, activeText)
			}
			if !config.ConfigTreesEquivalentForSync(peer.ActiveTree(), reopened.ActiveTree()) {
				t.Fatal("ConfigTreesEquivalentForSync(peer, reopened-after-disk-rollback) = false")
			}
			if got := journalConfigHash(reopened.ActiveTree()); got != primaryHash {
				t.Fatalf("disk rollback journalConfigHash = %s, want %s", got, primaryHash)
			}
			assertCompiled19443(t, "disk rollback", reopened.ActiveConfig(), tc.wantDomainName, tc.wantHostName, tc.wantAddrs)
		})
	}
}

func assertCompiled19443(t *testing.T, label string, cfg *config.Config, wantDomain, wantHost string, wantAddrs []string) {
	t.Helper()
	if cfg == nil {
		t.Fatalf("%s: ActiveConfig() is nil", label)
	}
	if cfg.System.DomainName != wantDomain {
		t.Fatalf("%s: System.DomainName = %q, want %q", label, cfg.System.DomainName, wantDomain)
	}
	if cfg.System.HostName != wantHost {
		t.Fatalf("%s: System.HostName = %q, want %q", label, cfg.System.HostName, wantHost)
	}
	if len(cfg.Security.Policies) != 1 || len(cfg.Security.Policies[0].Policies) != 1 {
		t.Fatalf("%s: expected 1 policy, got %+v", label, cfg.Security.Policies)
	}
	gotAddrs := cfg.Security.Policies[0].Policies[0].Match.SourceAddresses
	if !slices.Equal(gotAddrs, wantAddrs) {
		t.Fatalf("%s: SourceAddresses = %q, want %q", label, gotAddrs, wantAddrs)
	}
}
