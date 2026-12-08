package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/psaab/xpf/internal/testguard"
	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/frr"
)

// productionStateDefaults19084 records the declared production values of the
// redirected seams, so a test that pins the operator contract (where a real box
// writes, e.g. TestProductionDropInDirIsUnchanged7609) reads the declaration
// rather than the test-time redirect.
var productionStateDefaults19084 map[string]string

// testMainTempDir19084 records the per-run temporary directory created by
// TestMain so TestProductionStatePathsRedirectedUnderTest19084 can prove both
// in-package and cross-package redirects landed inside it (#19102).
var testMainTempDir19084 string

// redirectProductionStatePaths19084 points every production state path the
// package's in-process tests were measured to write or delete, as real root,
// at dir (#19084). Measured on a root leg of the whole package with each file
// pre-populated: the apply tail removed /etc/ssh/ssh_known_hosts,
// /etc/ssh/sshd_config.d/00-xpf.conf, /etc/chrony/sources.d/xpf.sources and
// /etc/rsyslog.d/10-xpf-*; cluster comms rewrote or removed the
// /var/lib/xpf HA epoch and grace records; the feed guard, the SNMP agent and
// a management server created feed-shrink-history.json, snmp-engine-id,
// snmp-engineboots and /etc/xpf/tls. Tests that exercise one of these
// reconcilers still save/restore the seam per test.
func redirectProductionStatePaths19084(dir string) {
	productionStateDefaults19084 = map[string]string{
		"sshdConfPath":      sshdConfPath,
		"sshKnownHostsPath": sshKnownHostsPath,
		"chronySourcesPath": chronySourcesPath,
		"rsyslogConfDir":    rsyslogConfDir,
		"localtimePath":     localtimePath,
		"timezoneFilePath":  timezoneFilePath,
	}
	etc := filepath.Join(dir, "etc")
	localtimePath = filepath.Join(etc, "localtime")
	timezoneFilePath = filepath.Join(etc, "timezone")
	chronySourcesPath = filepath.Join(etc, "chrony/sources.d/xpf.sources")
	chronyThresholdPath = filepath.Join(etc, "chrony/conf.d/xpf-threshold.conf")
	chronyAcquisitionPath = filepath.Join(etc, "chrony/conf.d/xpf-acquisition.conf")
	sshKnownHostsPath = filepath.Join(etc, "ssh/ssh_known_hosts")
	sshdConfPath = filepath.Join(etc, "ssh/sshd_config.d/00-xpf.conf")
	rsyslogConfDir = filepath.Join(etc, "rsyslog.d")
	for _, d := range []string{filepath.Dir(chronySourcesPath), filepath.Dir(chronyThresholdPath),
		filepath.Dir(sshKnownHostsPath), filepath.Dir(sshdConfPath), rsyslogConfDir} {
		_ = os.MkdirAll(d, 0o755)
	}
	state := filepath.Join(dir, "var-lib-xpf")
	_ = os.MkdirAll(state, 0o755)
	_ = cluster.SetStateDirForTesting(state)
	transitOwnershipRecordFile = filepath.Join(state, "transit-gate-owned")
	configstore.TransitOwnershipRecordPath = filepath.Join(state, "transit-gate-owned")
	feedShrinkHistoryPath = filepath.Join(state, "feed-shrink-history.json")
	defaultSNMPBootsPath = filepath.Join(state, "snmp-engineboots")
	defaultSNMPEngineIDPath = filepath.Join(state, "snmp-engine-id")
	ipsecQuarantineIdentityPath9506 = filepath.Join(state, "ipsec-quarantine-identity")
	// Codex B1/B2 on 42fed1d182, kept as defence in depth under the root
	// view: the no-redirects capture (an ICMP fixture's inactive reconcile
	// unlinked the host's), and event mode's security log (created or
	// chmodded to 0600 by the syslog fixtures).
	redirectKnobSnapshotFile = filepath.Join(state, "no-redirects-capture.json")
	eventModeSecurityLogPath = filepath.Join(dir, "var-log-xpf", "security.log")
	_ = api.SetDefaultTLSSelfSignedDirForTesting(filepath.Join(etc, "xpf/tls"))
	_ = dataplane.SetRSSBootKeyPathForTest(filepath.Join(dir, "run-xpf", "rss-hash-key"))
	bootNamingModeMarkerPath = filepath.Join(dir, "run-xpf", "naming-mode")
}

// TestMain points package-level external/stateful paths at disposable locations.
// Apply fixtures drive the real tail, so its DNS writer, resolved/systemctl op,
// sudoers sweep, and ownership inventory must not touch live host paths. The
// reset handoff, PAM policy, and hostname are isolated for the same reason.
// Host-name fixtures run through the real apply pipeline, so the real
// sethostname + /etc/hostname write would rename the test host when run as root.
// Per-test overrides save/restore these values. Tests touching package-global
// apply seams do not run in parallel.
func TestMain(m *testing.M) {
	testguard.ExitIfUnsafe()
	dir, err := os.MkdirTemp("", "daemon-reset-handoff")
	if err != nil {
		fmt.Fprintf(os.Stderr, "reset handoff test seam: %v\n", err)
		os.Exit(1)
	}
	testMainTempDir19084 = dir
	sudoersDir = filepath.Join(dir, "sudoers.d")
	if err := os.MkdirAll(sudoersDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "daemon test sudoers seam: %v\n", err)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	provisionedUsersDir = filepath.Join(dir, "provisioned-users")
	dnsDir := filepath.Join(dir, "dns")
	if err := os.MkdirAll(dnsDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "daemon test DNS seam: %v\n", err)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	newDNSReconcilerFn = func() *dnsReconciler {
		return &dnsReconciler{
			resolvConfPath:       filepath.Join(dnsDir, "resolv.conf"),
			legacyResolvedDropin: filepath.Join(dnsDir, "bpfrx.conf"),
			xpfResolvedDropin:    filepath.Join(dnsDir, "xpf.conf"),
			disableMaskResolved:  func() error { return nil },
		}
	}
	configstore.ResetHandoffPath = filepath.Join(dir, ".reset-handoff")
	resetPersistentNatGenerationStatePath = func() string {
		return filepath.Join(dir, "persistent-nat-lease-generation.json")
	}
	applianceMarkerFile = filepath.Join(dir, "appliance")
	sshdPAMCommonAuthPath = filepath.Join(dir, "common-auth")
	if err := os.WriteFile(sshdPAMCommonAuthPath, stockCommonAuth11492(), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "daemon test PAM seam: %v\n", err)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	sshdPAMModuleAvailable = func() bool { return true }
	sethostname = func([]byte) error { return os.ErrPermission }
	hostnamePath = filepath.Join(dir, "hostname")
	redirectProductionStatePaths19084(dir)
	installShadowUtilsTestGuard19102()
	// #16046 fold-2: default frr-group resolution for daemon fixtures
	// that write a seeded 0644 frr.conf through a NewForTest manager —
	// the process egid as service gid (pure-preserve tightening, no
	// root/host group needed). Per-test stubs restore via the seam.
	_ = frr.SetFRRGroupResolverForTest(func() (int, bool) { return os.Getegid(), true })
	// #19088: after the tests, no OS thread may be left outside the
	// package's network namespace (testguard.Run).
	runStart := time.Now()
	code := testguard.Run(m)
	// #19161: a Manager that outlived its test's injected unkeyed-grace clocks
	// can persist a fixture grace into this run's shared record, and every
	// later Manager in the run then loads it. The record must be one a
	// real-clock Manager could have written during this run.
	if leak := cluster.UnkeyedGraceRecordLeakForTesting(runStart); leak != "" {
		fmt.Fprintf(os.Stderr, "pkg/daemon TestMain (#19161): %s\n", leak)
		if code == 0 {
			code = 1
		}
	}
	if violations := shadowUtilsGuardViolations19102(); violations != "" {
		fmt.Fprintf(os.Stderr, "pkg/daemon TestMain (#19102): %s\n", violations)
		if code == 0 {
			code = 1
		}
	}
	os.RemoveAll(dir)
	os.Exit(code)
}
