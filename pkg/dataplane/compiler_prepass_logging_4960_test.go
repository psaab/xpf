package dataplane

// Single-pass compile logging verification (#4960 / #17301).
//
// With #17301's single-pass table compilation (no discarded pre-pass and no
// isValidationPass / compileInfo / compileWarn log gates), each phase logs its
// INFO/WARN records once through slog directly.
//
// Tradeoff (#6894 r8 F6): because the 11 host-pure table phases now execute
// once before Phase 2, an apply that later fails in beforeMutation or Phase 2
// may have emitted INFO lines for earlier completed table phases before the
// failure line (never duplicated, and never contradicting lo0 filter state
// because compileFlowConfig runs once after compileFirewallFilters).
// Persistent-NAT pool registration logs in natStaging.commit(), so an aborted
// compile never logs a pool registration that was not committed.

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// prepassSuccessLogMarkers are the message substrings that assert completed
// work. They are matched against the message only, not the whole record, so an
// attribute that happens to contain one of these words cannot produce a false
// match.
var prepassSuccessLogMarkers = []string{
	"compiled", "complete", "registered", "auto-assigned", "IP resolved",
}

// captureSlog redirects the default logger into a buffer for the duration of
// the test. Same idiom as armproof_5275_test.go.
func captureSlog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

// successLogLines returns the captured INFO records whose MESSAGE carries one
// of the completed-work markers.
func successLogLines(buf *bytes.Buffer) []string {
	var out []string
	for _, line := range strings.Split(buf.String(), "\n") {
		if line == "" || !strings.Contains(line, "level=INFO") {
			continue
		}
		i := strings.Index(line, `msg="`)
		if i < 0 {
			continue
		}
		rest := line[i+len(`msg="`):]
		j := strings.Index(rest, `"`)
		if j < 0 {
			continue
		}
		msg := rest[:j]
		for _, marker := range prepassSuccessLogMarkers {
			if strings.Contains(msg, marker) {
				out = append(out, line)
				break
			}
		}
	}
	return out
}

// warnLogLines returns the captured WARN records' lines.
func warnLogLines(buf *bytes.Buffer) []string {
	var out []string
	for _, line := range strings.Split(buf.String(), "\n") {
		if line == "" || !strings.Contains(line, "level=WARN") {
			continue
		}
		out = append(out, line)
	}
	return out
}

// logProbeConfig is idProbeConfig plus stanzas reaching every NAT, screen,
// timeout, and default-policy logging site.
func logProbeConfig() *config.Config {
	cfg := idProbeConfig()
	// compileFlowTimeouts' success record.
	cfg.Security.Flow.UDPSessionTimeout = 60
	// `source NAT off rule compiled`: the no-NAT exemption branch (#3844).
	cfg.Security.NAT.Source = append(cfg.Security.NAT.Source, &config.NATRuleSet{
		Name: "rs-off-6894", FromZone: "trust", ToZone: "dmz",
		Rules: []*config.NATRule{
			{Name: "r-off", Match: config.NATMatch{SourceAddress: "10.9.0.0/16"},
				Then: config.NATThen{Type: config.NATSource, Off: true}},
		},
	})
	// `persistent NAT pool registered`: requires a live PersistentNATTable.
	cfg.Security.NAT.SourcePools["pool-pnat-6894"] = &config.NATPool{
		Name: "pool-pnat-6894", Addresses: []string{"192.0.2.90"},
		PersistentNAT: &config.PersistentNATConfig{
			Permit:            config.PersistentNATPermitAnyRemoteHost,
			InactivityTimeout: 120,
		},
	}
	cfg.Security.NAT.Source = append(cfg.Security.NAT.Source, &config.NATRuleSet{
		Name: "rs-pnat-6894", FromZone: "dmz", ToZone: "egress",
		Rules: []*config.NATRule{
			{Name: "r-pnat", Match: config.NATMatch{SourceAddress: "10.8.0.0/16"},
				Then: config.NATThen{Type: config.NATSource, PoolName: "pool-pnat-6894"}},
		},
	})
	// `no IP addresses for interface SNAT`: interface-mode SNAT into a zone
	// whose member declares no addresses.
	cfg.Security.Zones["noaddr6894"] = &config.ZoneConfig{
		Name: "noaddr6894", Interfaces: []string{"xpfp4960n.0"},
	}
	cfg.Interfaces.Interfaces["xpfp4960n"] = &config.InterfaceConfig{
		Name: "xpfp4960n", RedundancyGroup: 1,
		Units: map[int]*config.InterfaceUnit{0: {Number: 0}},
	}
	cfg.Security.NAT.Source = append(cfg.Security.NAT.Source, &config.NATRuleSet{
		Name: "rs-noaddr-6894", FromZone: "trust", ToZone: "noaddr6894",
		Rules: []*config.NATRule{
			{Name: "r-noaddr", Match: config.NATMatch{SourceAddress: "10.7.0.0/16"},
				Then: config.NATThen{Type: config.NATSource, Interface: true}},
		},
	})
	return cfg
}

type persistentNATLoggingDP struct {
	discardingDataPlane
	pnat *PersistentNATTable
}

func (d *persistentNATLoggingDP) GetPersistentNAT() *PersistentNATTable { return d.pnat }

var expectedCompileRecords = []string{
	"source NAT rule compiled",
	"source NAT off rule compiled",
	"SNAT egress IP resolved",
	"persistent NAT pool registered",
	"destination NAT rule compiled",
	"static NAT rule compiled",
	"static NAT compilation complete",
	"nptv6 rule compiled",
	"nptv6 compilation complete",
	"compiled NAT64 prefix",
	"NAT64 compilation complete",
	"auto-assigned NAT64 source pool",
	"screen profile compiled",
	"flow timeouts compiled",
	`msg="default policy compiled" action=permit-all`,
	"flow config compiled",
}

func runSinglePassLogPhases(t *testing.T, cfg *config.Config) *bytes.Buffer {
	t.Helper()
	result := seededEgressResult()
	dp := &persistentNATLoggingDP{pnat: NewPersistentNATTable()}
	natStaging := newNATPersistentStaging(dp)
	buf := captureSlog(t)
	if err := compileTablePhasesBeforeMutation(dp, cfg, result, natStaging); err != nil {
		t.Fatalf("compileTablePhasesBeforeMutation: %v", err)
	}
	if err := compileFlowConfig(dp, cfg, result); err != nil {
		t.Fatalf("compileFlowConfig: %v", err)
	}
	natStaging.commit()
	return buf
}

// TestRealPassStillLogsItsSuccesses_4960 verifies that every table phase,
// flow config, and persistent-NAT commit emits its expected operator records
// under single-pass compilation (#4960, #17301).
func TestRealPassStillLogsItsSuccesses_4960(t *testing.T) {
	cfg := logProbeConfig()
	got := successLogLines(runSinglePassLogPhases(t, cfg))

	for _, want := range expectedCompileRecords {
		found := false
		for _, line := range got {
			if strings.Contains(line, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("single-pass compile did not log %q\n  have: %s",
				want, strings.Join(got, "\n        "))
		}
	}

	denyCfg := logProbeConfig()
	denyCfg.Security.DefaultPolicy = config.PolicyDeny
	denyGot := successLogLines(runSinglePassLogPhases(t, denyCfg))
	const wantDeny = `msg="default policy compiled" action=deny-all`
	found := false
	for _, line := range denyGot {
		if strings.Contains(line, wantDeny) {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("single-pass compile did not log %q\n  have: %s",
			wantDeny, strings.Join(denyGot, "\n        "))
	}

	const wantWarn = "no IP addresses for interface SNAT"
	warns := warnLogLines(runSinglePassLogPhases(t, logProbeConfig()))
	foundWarn := false
	for _, line := range warns {
		if strings.Contains(line, wantWarn) {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Errorf("single-pass compile did not warn %q\n  have: %s",
			wantWarn, strings.Join(warns, "\n        "))
	}
}
