package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/bootstrapshow"
	"github.com/psaab/xpf/pkg/clockskew"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane/mgmtview"
	dpformat "github.com/psaab/xpf/pkg/dataplane/userspace/format"
	"github.com/psaab/xpf/pkg/sysinfo"
	"github.com/psaab/xpf/pkg/sysservices"
	"github.com/psaab/xpf/pkg/upgrade"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/termsafe"
)

// readLinkSpeed reads the link speed in Mbps from sysfs. Returns 0 on error.

func (c *CLI) showSystemBuffers() error {
	// #2114/#6743-F3: `dp == nil` no longer detects "no dataplane" — the
	// daemon publishes a permanently non-nil live indirection, so a daemon
	// whose startup arm failed and cleared the cell would fall through to
	// the map branch and print "No BPF maps available" (a claim about a
	// loaded backend's maps) instead of "Dataplane not loaded".
	//
	// r7: ONE cell load feeds every decision here. dataplane.Published()
	// (a predicate deleted in r2-B6 — it was `Unwrap(p) != nil`),
	// dpProbe() and c.dp.GetMapStats() were three independent cell loads,
	// so a setDataplane(nil) between them re-created the very confusion
	// that check was added to prevent. Do not reintroduce a separate
	// publication predicate here; it is a second load.
	//
	// r4-F1 CORRECTION: r7 asserted this sentence here while the render
	// still took TWO loads — the map-stats arm ended in
	// c.dp.SessionCount(), which under the live indirection resolves the
	// cell again. Only the userspace arm had been converted. No CLI-side
	// test asserted a load count at all, so nothing could catch it. Now
	// bound by TestCLIShowSystemBuffersTakesOneCellLoad.
	backend := mgmtview.Probe(c.dp)
	if backend == nil {
		fmt.Println("Dataplane not loaded")
		return nil
	}
	if provider, ok := backend.(cliUserspaceStatusProvider); ok {
		status, err := provider.Status()
		if err != nil {
			fmt.Printf("Userspace buffer metrics unavailable: %v\n", err)
			return nil
		}
		fmt.Print(dpformat.FormatSystemBuffers(status, false))
		v4, v6 := backendSessionCount(backend)
		if v4 > 0 || v6 > 0 {
			fmt.Printf("\nActive sessions: %d IPv4, %d IPv6, %d total\n", v4, v6, v4+v6)
		}
		return nil
	}
	stats := backendMapStats(backend)
	if len(stats) == 0 {
		fmt.Println("No BPF maps available")
		return nil
	}
	fmt.Printf("%-24s %-14s %10s %10s %8s %s\n", "Map", "Type", "Max", "Used", "Usage%", "Status")
	fmt.Println(strings.Repeat("-", 78))
	var warnings int
	for _, s := range stats {
		usage := ""
		status := ""
		if s.MaxEntries > 0 && s.Type != "Array" && s.Type != "PerCPUArray" {
			pct := float64(s.UsedCount) / float64(s.MaxEntries) * 100
			usage = fmt.Sprintf("%.1f%%", pct)
			if pct >= 90 {
				status = "CRITICAL"
				warnings++
			} else if pct >= 80 {
				status = "WARNING"
				warnings++
			}
		} else {
			usage = "-"
		}
		used := fmt.Sprintf("%d", s.UsedCount)
		if s.Type == "Array" || s.Type == "PerCPUArray" {
			used = "-"
		}
		fmt.Printf("%-24s %-14s %10d %10s %8s %s\n", s.Name, s.Type, s.MaxEntries, used, usage, status)
	}
	if warnings > 0 {
		fmt.Printf("\n%d map(s) at high utilization — consider increasing max_entries\n", warnings)
	}

	// Session counts.
	//
	// #6743 r4-F1: backendSessionCount(backend), never c.dp.SessionCount().
	// The live indirection resolves the cell INSIDE SessionCount as well
	// (liveDataPlane.SessionCount -> resolve(), pkg/daemon's
	// daemon_dp_live.go), so calling it here is a SECOND load of the same
	// cell: the map table above would describe backend A while this line
	// described whatever the cell held an instant later, and against an
	// emptied cell it returns (0,0) and silently DROPS the "Active
	// sessions" line rather than reporting anything. The userspace arm
	// above was converted in the original #2114 pass for exactly this
	// reason; this arm was missed there because no fixture entered it.
	// Bound by TestCLIShowSystemBuffersTakesOneCellLoad.
	v4, v6 := backendSessionCount(backend)
	if v4 > 0 || v6 > 0 {
		fmt.Printf("\nActive sessions: %d IPv4, %d IPv6, %d total\n", v4, v6, v4+v6)
	}
	return nil
}

func (c *CLI) showSystemBuffersDetail() error {
	// #2114/#6743-F3 + r7: same SINGLE-LOAD contract as showSystemBuffers,
	// including the session-count tail — which read c.dp.SessionCount()
	// here too until the r4-F1 correction. Bound, for this render as well,
	// by TestCLIShowSystemBuffersTakesOneCellLoad.
	backend := mgmtview.Probe(c.dp)
	if backend == nil {
		fmt.Println("Dataplane not loaded")
		return nil
	}
	if provider, ok := backend.(cliUserspaceStatusProvider); ok {
		status, err := provider.Status()
		if err != nil {
			fmt.Printf("Userspace buffer metrics unavailable: %v\n", err)
			return nil
		}
		fmt.Print(dpformat.FormatSystemBuffers(status, true))
		v4, v6 := backendSessionCount(backend)
		if v4 > 0 || v6 > 0 {
			fmt.Printf("\nActive sessions: %d IPv4, %d IPv6, %d total\n", v4, v6, v4+v6)
		}
		return nil
	}
	stats := backendMapStats(backend)
	if len(stats) == 0 {
		fmt.Println("No BPF maps available")
		return nil
	}

	// Filter out Array/PerCPUArray types (always "full") and compute usage
	type mapDetail struct {
		name       string
		mapType    string
		maxEntries uint32
		usedCount  uint32
		keySize    uint32
		valueSize  uint32
		pct        float64
	}
	var details []mapDetail
	for _, s := range stats {
		if s.Type == "Array" || s.Type == "PerCPUArray" {
			continue
		}
		pct := float64(0)
		if s.MaxEntries > 0 {
			pct = float64(s.UsedCount) / float64(s.MaxEntries) * 100
		}
		details = append(details, mapDetail{
			name:       s.Name,
			mapType:    s.Type,
			maxEntries: s.MaxEntries,
			usedCount:  s.UsedCount,
			keySize:    s.KeySize,
			valueSize:  s.ValueSize,
			pct:        pct,
		})
	}

	// Sort by usage percentage descending
	sort.Slice(details, func(i, j int) bool {
		return details[i].pct > details[j].pct
	})

	fmt.Printf("BPF Map Details (sorted by utilization):\n\n")
	for _, d := range details {
		status := "OK"
		if d.pct >= 90 {
			status = "CRITICAL"
		} else if d.pct >= 80 {
			status = "WARNING"
		}
		fmt.Printf("Map: %s\n", d.name)
		fmt.Printf("  Type: %s, Max: %d, Used: %d, Usage: %.1f%%\n", d.mapType, d.maxEntries, d.usedCount, d.pct)
		fmt.Printf("  Key size: %d bytes, Value size: %d bytes\n", d.keySize, d.valueSize)
		fmt.Printf("  Status: %s\n\n", status)
	}

	// Session counts.
	//
	// #6743 r4-F1: backendSessionCount(backend), never c.dp.SessionCount().
	// The live indirection resolves the cell INSIDE SessionCount as well
	// (liveDataPlane.SessionCount -> resolve(), pkg/daemon's
	// daemon_dp_live.go), so calling it here is a SECOND load of the same
	// cell: the map table above would describe backend A while this line
	// described whatever the cell held an instant later, and against an
	// emptied cell it returns (0,0) and silently DROPS the "Active
	// sessions" line rather than reporting anything. The userspace arm
	// above was converted in the original #2114 pass for exactly this
	// reason; this arm was missed there because no fixture entered it.
	// Bound by TestCLIShowSystemBuffersTakesOneCellLoad.
	v4, v6 := backendSessionCount(backend)
	if v4 > 0 || v6 > 0 {
		fmt.Printf("Active sessions: %d IPv4, %d IPv6, %d total\n", v4, v6, v4+v6)
	}
	return nil
}

func (c *CLI) showCoreDumps() error {
	dirs := coreDumpDirs
	var found bool
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			info, err := e.Info()
			if err != nil {
				continue
			}
			if !found {
				fmt.Printf("%-40s %-20s %10s\n", "Name", "Date", "Size")
				found = true
			}
			fmt.Printf("%-40s %-20s %10d\n", sanitizeTerminalText(e.Name()),
				info.ModTime().Format("2006-01-02 15:04:05"), info.Size())
		}
	}
	if !found {
		fmt.Println("No core dumps found")
	}
	return nil
}

// showBootstrapImport renders the day-0 / bootstrap config-import outcome
// (#4184) recorded at boot — the answer to "why didn't my day-0 config apply?"
// (#6496).
//
// Before this the outcome existed only in the loopback /health JSON, so the
// operator standing at a fresh box in this very CLI had to know to leave it
// and curl 127.0.0.1:8080/health. It renders through pkg/bootstrapshow, the
// same implementation the gRPC ShowText path uses, so the console and the
// remote `cli` cannot disagree about the same recorded fact.
func (c *CLI) showBootstrapImport() error {
	snap := bootstrapshow.Snapshot{}
	if c.bootstrapImportFn != nil {
		snap = c.bootstrapImportFn()
	}
	bootstrapshow.Render(os.Stdout, snap)
	return nil
}

// showKernelUpgrade renders the #1930 LANE-1 kernel-channel state (#6495):
// the armed candidate, the durable promotion marker, the last completed roll
// and its reason, and whether this node is being held SECONDARY by the
// promotion gate.
//
// Renders through pkg/upgrade, the same implementation the gRPC ShowText path
// uses, so the console and the remote `cli` cannot tell an operator two
// different things about one node mid-roll.
func (c *CLI) showKernelUpgrade() error {
	st := upgrade.ChannelStatus{}
	if c.kernelUpgradeStatusFn != nil {
		st = c.kernelUpgradeStatusFn()
	}
	upgrade.RenderChannelStatus(os.Stdout, st)
	return nil
}

func (c *CLI) showTask() error {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	uptime := time.Since(c.startTime).Truncate(time.Second)
	fmt.Println("Task: xpfd daemon")
	fmt.Printf("  Goroutines: %d\n", runtime.NumGoroutine())
	fmt.Printf("  Memory allocated: %.1f MB\n", float64(m.Alloc)/1024/1024)
	fmt.Printf("  System memory: %.1f MB\n", float64(m.Sys)/1024/1024)
	fmt.Printf("  GC cycles: %d\n", m.NumGC)
	fmt.Printf("  Uptime: %s\n", uptime)
	return nil
}

func (c *CLI) showBackupRouter() error {
	cfg := c.store.ActiveConfig()
	if cfg == nil {
		fmt.Println("No active configuration")
		return nil
	}
	if cfg.System.BackupRouter == "" {
		fmt.Println("No backup router configured")
		return nil
	}
	fmt.Printf("Backup router: %s\n", cfg.System.BackupRouter)
	// #15780: show EVERY explicit destination; the default label must
	// match the next-hop family (an IPv6 next-hop defaults to ::/0, not
	// 0.0.0.0/0).
	dsts := cfg.System.BackupRouterDsts
	if len(dsts) == 0 && cfg.System.BackupRouterDst != "" {
		dsts = []string{cfg.System.BackupRouterDst}
	}
	if len(dsts) > 0 {
		for _, dst := range dsts {
			fmt.Printf("  Destination: %s\n", dst)
		}
	} else if strings.Contains(cfg.System.BackupRouter, ":") {
		fmt.Println("  Destination: ::/0 (default)")
	} else {
		fmt.Println("  Destination: 0.0.0.0/0 (default)")
	}
	return nil
}

func (c *CLI) showSystemNTP() error {
	cfg := c.store.ActiveConfig()
	if cfg == nil {
		fmt.Println("No active configuration")
		return nil
	}

	if len(cfg.System.NTPServers) == 0 {
		fmt.Println("No NTP servers configured")
		return nil
	}

	fmt.Println("NTP servers:")
	for _, server := range cfg.System.NTPServers {
		fmt.Printf("  %s\n", server)
	}
	if cfg.System.NTPThreshold > 0 && cfg.System.NTPThresholdAction != "" {
		fmt.Printf("  Threshold: %d seconds (%s)\n", cfg.System.NTPThreshold, cfg.System.NTPThresholdAction)
	}

	// Try chronyc tracking for detailed sync status
	if out, err := exec.Command("chronyc", "tracking").CombinedOutput(); err == nil {
		fmt.Println()
		printChronyTracking(string(out))
		// Also show source list
		if src, err := exec.Command("chronyc", "-n", "sources").CombinedOutput(); err == nil {
			fmt.Printf("\nNTP sources:\n%s", string(src))
		}
	} else if out, err := exec.Command("ntpq", "-pn").CombinedOutput(); err == nil {
		fmt.Printf("\nNTP peers:\n%s\n", string(out))
	} else if out, err := exec.Command("timedatectl", "show", "--property=NTPSynchronized", "--value").CombinedOutput(); err == nil {
		synced := strings.TrimSpace(string(out))
		fmt.Printf("\nNTP synchronized: %s\n", synced)
	}

	return nil
}

// printChronyTracking parses chronyc tracking output and prints key fields.

// effectiveListeners returns the shared management-listener snapshot for
// `show system services` (#6385): the daemon-owned effective addresses when
// wired (SetListenersFn -> Daemon.effectiveListeners), else the documented
// loopback defaults for an offline / no-daemon CLI. The defaults preserve the
// pre-#6385 output shape when there is no live bind to read.
func (c *CLI) effectiveListeners() sysservices.Listeners {
	if c.listenersFn != nil {
		return c.listenersFn()
	}
	return sysservices.Listeners{
		GRPC: sysservices.Listener{Addr: "127.0.0.1:50051", State: sysservices.StateListening},
		HTTP: sysservices.Listener{Addr: "127.0.0.1:8080", State: sysservices.StateListening},
	}
}

func (c *CLI) showSystemServices() error {
	cfg := c.store.ActiveConfig()
	if cfg == nil {
		fmt.Println("No active configuration")
		return nil
	}

	fmt.Println("System services:")

	// #6385: report the EFFECTIVE (post-clamp, post-bind) listener addresses
	// from the shared daemon-owned snapshot, not hardcoded requested defaults.
	// This is the SAME snapshot and the SAME renderer (Listeners.Lines) the
	// remote gRPC path uses, so the local console and the remote `cli` can never
	// disagree. listenersFn is nil only when the CLI is spawned outside the
	// daemon (offline recovery / unit test), where we fall back to the documented
	// loopback defaults.
	for _, line := range c.effectiveListeners().Lines() {
		fmt.Println(line)
	}

	if cfg.System.Services != nil && cfg.System.Services.SSH != nil {
		// #16735: report the EFFECTIVE root-login policy. An unset leaf
		// emits no PermitRootLogin in the managed drop-in, so the factory
		// prohibit-password posture applies — not "deny".
		fmt.Printf("  SSH:            enabled (root-login: %s)\n",
			config.SSHRootLoginDisplayName(cfg.System.Services.SSH.RootLogin))
	} else {
		var state sysservices.SSHDState
		if c.sshdStateFn != nil {
			state = c.sshdStateFn()
		} else {
			// Local command dispatch has no request context to propagate.
			state = sysservices.ProbeSSHDState(context.Background())
		}
		fmt.Println(sysservices.UnmanagedSSHLine(state))
	}
	if cfg.System.Services != nil && cfg.System.Services.NetconfSSH {
		fmt.Println("  NETCONF SSH:    configured but NOT served (no NETCONF daemon; tcp/830 not served)")
	}

	// SNMP
	if cfg.System.SNMP != nil {
		fmt.Println("  SNMP:           enabled")
		if cfg.System.SNMP.Description != "" {
			fmt.Printf("    Description:  %s\n", cfg.System.SNMP.Description)
		}
		if cfg.System.SNMP.Location != "" {
			fmt.Printf("    Location:     %s\n", cfg.System.SNMP.Location)
		}
		// #4111: the SNMP community name is a secret (it is the read/write
		// credential). Mask it for any non-super-user login class, mirroring
		// the #4099/#4106 config-render redaction decision (showConfigRedacted).
		// The authorization mode (read-only/read-write) stays visible; only the
		// secret community string is masked. Super-user / unset class reads
		// cleartext (console operator parity with #4057/#4106).
		// #6532: the mask itself now comes from the shared
		// config.SNMPCommunityDisplayName helper (one implementation across
		// CLI/REST/gRPC); the per-class predicate stays local to the CLI.
		// Sorted iteration for the same reason as `show snmp` — under
		// redaction every displayed key is the same placeholder, so an
		// unsorted map shuffles otherwise-identical lines between runs.
		redactCommunity := c.showConfigRedacted()
		for _, name := range sortedSNMPCommunityNames(cfg.System.SNMP.Communities) {
			comm := cfg.System.SNMP.Communities[name]
			fmt.Printf("    Community:    %s (%s)\n",
				config.SNMPCommunityDisplayName(name, redactCommunity), comm.Authorization)
		}
	}

	// Web management / API auth
	if cfg.System.Services != nil && cfg.System.Services.WebManagement != nil {
		wm := cfg.System.Services.WebManagement
		if wm.APIAuth != nil {
			apiKeyCount := wm.APIAuth.APIKeyCount()
			if len(wm.APIAuth.Users) > 0 || apiKeyCount > 0 {
				fmt.Printf("  API auth:       %d user(s), %d API key(s)\n", len(wm.APIAuth.Users), apiKeyCount)
			}
		}
	}
	if cfg.System.Services != nil && cfg.System.Services.WebManagement != nil {
		wm := cfg.System.Services.WebManagement
		if wm.HTTP {
			iface := "all"
			if wm.HTTPInterface != "" {
				iface = wm.HTTPInterface
			}
			fmt.Printf("  Web HTTP:       enabled (interface: %s)\n", iface)
		}
		if wm.HTTPS {
			iface := "all"
			if wm.HTTPSInterface != "" {
				iface = wm.HTTPSInterface
			}
			cert := ""
			if wm.SystemGeneratedCert {
				cert = ", system-generated-certificate"
			}
			fmt.Printf("  Web HTTPS:      enabled (interface: %s%s)\n", iface, cert)
		}
	}
	if cfg.System.Services != nil && cfg.System.Services.DNSEnabled {
		fmt.Println("  DNS:            enabled")
	}
	if cfg.Security.Log.Mode != "" {
		fmt.Printf("  Security log:   mode %s\n", cfg.Security.Log.Mode)
	}

	// DHCP server
	if cfg.System.DHCPServer.DHCPLocalServer != nil && len(cfg.System.DHCPServer.DHCPLocalServer.Groups) > 0 {
		fmt.Printf("  DHCP server:    %d group(s)\n", len(cfg.System.DHCPServer.DHCPLocalServer.Groups))
	}
	if cfg.System.DHCPServer.DHCPv6LocalServer != nil && len(cfg.System.DHCPServer.DHCPv6LocalServer.Groups) > 0 {
		fmt.Printf("  DHCPv6 server:  %d group(s)\n", len(cfg.System.DHCPServer.DHCPv6LocalServer.Groups))
	}

	// DNS
	if len(cfg.System.NameServers) > 0 {
		fmt.Printf("  DNS servers:    %s\n", strings.Join(cfg.System.NameServers, ", "))
	}

	// NTP
	if len(cfg.System.NTPServers) > 0 {
		fmt.Printf("  NTP servers:    %s\n", strings.Join(cfg.System.NTPServers, ", "))
		if cfg.System.NTPThreshold > 0 && cfg.System.NTPThresholdAction != "" {
			fmt.Printf("  NTP threshold:  %d seconds (%s)\n", cfg.System.NTPThreshold, cfg.System.NTPThresholdAction)
		}
	}

	// Syslog
	if len(cfg.Security.Log.Streams) > 0 {
		fmt.Printf("  Syslog:         %d stream(s)\n", len(cfg.Security.Log.Streams))
		streamNames := make([]string, 0, len(cfg.Security.Log.Streams))
		for name := range cfg.Security.Log.Streams {
			streamNames = append(streamNames, name)
		}
		sort.Strings(streamNames)
		for _, name := range streamNames {
			stream := cfg.Security.Log.Streams[name]
			sev := "all"
			if stream.Severity != "" {
				sev = stream.Severity + "+"
			}
			cat := "all"
			if stream.Category != "" && stream.Category != "all" {
				cat = stream.Category
			}
			fmt.Printf("    %-16s %s:%d (severity=%s, category=%s)\n", stream.Name, stream.Host, stream.Port, sev, cat)
		}
	}

	// Flow monitoring / NetFlow
	if cfg.Services.FlowMonitoring != nil && cfg.Services.FlowMonitoring.Version9 != nil {
		fmt.Printf("  NetFlow v9:     %d template(s)\n", len(cfg.Services.FlowMonitoring.Version9.Templates))
	}
	if cfg.Services.FlowMonitoring != nil && cfg.Services.FlowMonitoring.VersionIPFIX != nil {
		fmt.Printf("  IPFIX:          %d template(s)\n", len(cfg.Services.FlowMonitoring.VersionIPFIX.Templates))
	}

	// Application identification
	if cfg.Services.ApplicationIdentification {
		fmt.Println("  AppID:          enabled")
	}

	// RPM probes
	if cfg.Services.RPM != nil && len(cfg.Services.RPM.Probes) > 0 {
		total := 0
		for _, probe := range cfg.Services.RPM.Probes {
			total += len(probe.Tests)
		}
		fmt.Printf("  RPM probes:     %d probe(s), %d test(s)\n", len(cfg.Services.RPM.Probes), total)
	}

	return nil
}

// showSystemSyslog displays system syslog configuration.

func (c *CLI) showSystemSyslog() error {
	cfg := c.store.ActiveConfig()
	if cfg == nil {
		fmt.Println("No active configuration")
		return nil
	}

	if cfg.System.Syslog == nil {
		fmt.Println("No system syslog configuration")
		return nil
	}

	sys := cfg.System.Syslog

	if len(sys.Hosts) > 0 {
		fmt.Println("Syslog hosts:")
		for _, h := range sys.Hosts {
			fmt.Printf("  %-20s", h.Address)
			if h.AllowDuplicates {
				fmt.Print(" allow-duplicates")
			}
			fmt.Println()
			for _, f := range h.Facilities {
				fmt.Printf("    %-20s %s\n", f.Facility, f.Severity)
			}
		}
	}

	// #7187: one line per authored selector, matching the host sink above and
	// the gRPC renderer. Showing only the first would reproduce the discard
	// this change fixed, in the operator's own `show` output.
	if len(sys.Files) > 0 {
		fmt.Println("Syslog files:")
		for _, f := range sys.Files {
			fmt.Printf("  %-20s\n", f.Name)
			for _, sel := range f.Selectors {
				fmt.Printf("    %-20s %s\n", sel.Facility, sel.Severity)
			}
		}
	}

	if len(sys.Users) > 0 {
		fmt.Println("Syslog users:")
		for _, u := range sys.Users {
			fmt.Printf("  %-20s\n", u.User)
			for _, sel := range u.Selectors {
				fmt.Printf("    %-20s %s\n", sel.Facility, sel.Severity)
			}
		}
	}

	return nil
}

// matchPolicyAddr checks if an IP matches a list of address-book references.

func (c *CLI) showSystemUptime() error {
	// Read /proc/uptime
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return fmt.Errorf("reading uptime: %w", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) < 1 {
		return fmt.Errorf("unexpected /proc/uptime format")
	}
	var upSec float64
	fmt.Sscanf(fields[0], "%f", &upSec)

	days := int(upSec) / 86400
	hours := (int(upSec) % 86400) / 3600
	mins := (int(upSec) % 3600) / 60
	secs := int(upSec) % 60

	now := time.Now()
	fmt.Printf("Current time: %s\n", now.Format("2006-01-02 15:04:05 MST"))
	fmt.Printf("System booted: %s\n", now.Add(-time.Duration(upSec)*time.Second).Format("2006-01-02 15:04:05 MST"))
	fmt.Printf("Daemon uptime: %s\n", time.Since(c.startTime).Truncate(time.Second))
	if days > 0 {
		fmt.Printf("System uptime: %d days, %d hours, %d minutes, %d seconds\n", days, hours, mins, secs)
	} else {
		fmt.Printf("System uptime: %d hours, %d minutes, %d seconds\n", hours, mins, secs)
	}
	return nil
}

// showSystemBootMessages shows recent boot messages via journalctl.

func (c *CLI) showSystemBootMessages() error {
	// #16725: -k restricts to kernel messages only (the Junos
	// boot-messages contract). Without it, --boot returns the whole
	// system journal (sshd/sudo/other daemons) to a view-only class.
	// #6584: this is journald text like `show log`, buffered so it can
	// be sanitized; output is bounded at 100 lines.
	out, err := exec.Command("journalctl", "-k", "--boot", "-n", "100", "--no-pager").CombinedOutput()
	if err != nil {
		return fmt.Errorf("journalctl --boot: %w", err)
	}
	fmt.Print(termsafe.SanitizeBlockForDisplay(string(out)))
	return nil
}

// showSystemMemory shows memory usage (like Junos "show system memory").

func (c *CLI) showSystemMemory() error {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return fmt.Errorf("reading meminfo: %w", err)
	}

	info := make(map[string]uint64)
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			key := strings.TrimSuffix(parts[0], ":")
			val, _ := strconv.ParseUint(parts[1], 10, 64)
			info[key] = val
		}
	}

	total := info["MemTotal"]
	free := info["MemFree"]
	buffers := info["Buffers"]
	cached := info["Cached"]
	available := info["MemAvailable"]
	used := total - free - buffers - cached

	fmt.Printf("%-20s %10s\n", "Type", "kB")
	fmt.Printf("%-20s %10d\n", "Total memory", total)
	fmt.Printf("%-20s %10d\n", "Used memory", used)
	fmt.Printf("%-20s %10d\n", "Free memory", free)
	fmt.Printf("%-20s %10d\n", "Buffers", buffers)
	fmt.Printf("%-20s %10d\n", "Cached", cached)
	fmt.Printf("%-20s %10d\n", "Available", available)
	if total > 0 {
		fmt.Printf("Utilization: %.1f%%\n", float64(used)/float64(total)*100)
	}
	return nil
}

// showSystemProcesses shows top resource consumers.
// When summary=true, shows a top-like summary (Junos "show system processes summary" format).

func (c *CLI) showSystemProcesses(summary bool) error {
	if summary {
		out, err := exec.Command("ps", "-eo", "pid,user,pri,ni,vsz,rss,stat,time,pcpu,comm", "--sort=-pcpu").Output()
		if err != nil {
			return err
		}
		var output strings.Builder
		sysinfo.WriteProcessesSummary(&output, out)
		fmt.Print(output.String())
		return nil
	}
	cmd := exec.Command("ps", "aux", "--sort=-rss")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// showSystemStorage shows filesystem usage (like Junos "show system storage").

func (c *CLI) showSystemStorage() error {
	var stat unix.Statfs_t
	mounts := []struct {
		path string
		name string
	}{
		{"/", "Root (/)"},
		{"/var", "/var"},
		{"/tmp", "/tmp"},
	}

	fmt.Printf("%-20s %12s %12s %12s %6s\n", "Filesystem", "Size", "Used", "Avail", "Use%")
	for _, m := range mounts {
		if err := unix.Statfs(m.path, &stat); err != nil {
			continue
		}
		total := stat.Blocks * uint64(stat.Bsize)
		free := stat.Bavail * uint64(stat.Bsize)
		used := total - (stat.Bfree * uint64(stat.Bsize))
		pct := float64(0)
		if total > 0 {
			pct = float64(used) / float64(total) * 100
		}
		fmt.Printf("%-20s %12s %12s %12s %5.0f%%\n",
			m.name, fmtBytes(total), fmtBytes(used), fmtBytes(free), pct)
	}
	return nil
}

// showSystemUsers shows configured login users from the active config.

func (c *CLI) showSystemUsers() error {
	cfg := c.activeConfigForSystemShow()
	if cfg == nil || cfg.System.Login == nil || len(cfg.System.Login.Users) == 0 {
		fmt.Println("No login users configured")
		return nil
	}

	fmt.Printf("%-20s %-8s %-20s %s\n", "Username", "UID", "Class", "SSH Keys")
	for _, u := range cfg.System.Login.Users {
		uid := "-"
		if u.UID > 0 {
			uid = strconv.Itoa(u.UID)
		}
		class := u.Class
		if class == "" {
			class = "-"
		}
		keys := strconv.Itoa(len(u.SSHKeys))
		fmt.Printf("%-20s %-8s %-20s %s\n", u.Name, uid, class, keys)
	}
	return nil
}

// showSystemConnections shows active TCP connections.

func (c *CLI) showSystemConnections() error {
	cmd := exec.Command("ss", "-tnp")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// showVersion displays software version information.

func (c *CLI) showVersion() error {
	ver := c.version
	if ver == "" {
		ver = "dev"
	}
	fmt.Printf("xpf stateful firewall %s\n", ver)
	var uts unix.Utsname
	if err := unix.Uname(&uts); err == nil {
		sysname := strings.TrimRight(string(uts.Sysname[:]), "\x00")
		release := strings.TrimRight(string(uts.Release[:]), "\x00")
		machine := strings.TrimRight(string(uts.Machine[:]), "\x00")
		nodename := strings.TrimRight(string(uts.Nodename[:]), "\x00")
		fmt.Printf("Hostname: %s\n", nodename)
		fmt.Printf("Kernel: %s %s (%s)\n", sysname, release, machine)
	}
	return nil
}

// resolveShowLogPath validates a `show log <name>` filename against the
// operator-configured `system syslog file` allowlist and returns the /var/log
// path to tail (#4860). This restricts a view-only (PermView) account to the
// xpf-managed syslog destinations instead of any root-readable child of
// /var/log. A nil store fails closed (empty allowlist → refused).
func (c *CLI) resolveShowLogPath(name string) (string, error) {
	var cfg *config.Config
	if c.store != nil {
		cfg = c.store.ActiveConfig()
	}
	return config.SyslogLogFilePath(cfg, name)
}

// parseShowLogCount reads the operator-supplied line count at args[idx] for a
// `show log` request. It defaults to 50 when the operand is absent,
// non-positive, or unparseable (Junos-compatible leniency), and clamps any N
// above maxTailLines so a view-only (PermView) account cannot make `tail` /
// `journalctl` emit — and CombinedOutput buffer in-process — an unbounded
// number of lines (#5069). It shares the maxTailLines cap with the `| last N`
// ring (#5037): both bound the count of operator-requested log lines the
// control plane holds at once.
func parseShowLogCount(args []string, idx int) int {
	n := 50
	if idx < len(args) {
		if v, err := strconv.Atoi(args[idx]); err == nil && v > 0 {
			n = v
		}
	}
	if n > maxTailLines {
		n = maxTailLines
	}
	return n
}

// showDaemonLog displays recent daemon log entries from journald,
// or if a filename argument is given, reads from /var/log/<filename>.

func (c *CLI) showDaemonLog(args []string) error {
	// If first arg is not a number, treat it as a syslog file name
	if len(args) > 0 {
		if _, err := strconv.Atoi(args[0]); err != nil {
			// Argument is a filename like "messages"
			filename := args[0]
			n := parseShowLogCount(args, 1)
			logPath, err := c.resolveShowLogPath(filename)
			if err != nil {
				return err
			}
			out, err := exec.Command("tail", "-n", strconv.Itoa(n), logPath).CombinedOutput()
			if err != nil {
				return fmt.Errorf("read %s: %w", logPath, err)
			}
			// #6584: the syslog stream carries the very DHCP lease hostnames
			// #6468 was filed about, so reading the LOG bypasses the sanitized
			// lease table. Block variant: the line structure IS the output.
			fmt.Print(termsafe.SanitizeBlockForDisplay(string(out)))
			return nil
		}
	}

	n := parseShowLogCount(args, 0)

	out, err := exec.Command("journalctl", "-u", "xpfd", "-n", strconv.Itoa(n), "--no-pager").CombinedOutput()
	if err != nil {
		return fmt.Errorf("journalctl: %w", err)
	}
	// #6584: see the tail branch above — journald re-emits device-originated
	// text (DHCP hostnames, IKE identities, LLDP) verbatim.
	fmt.Print(termsafe.SanitizeBlockForDisplay(string(out)))
	return nil
}

// #1044c Phase 1: handleShowSystem relocated from cli.go (no behavior change).
func (c *CLI) handleShowSystem(args []string) error {
	sysTree := operationalTree["show"].Children["system"].Children
	if len(args) == 0 {
		fmt.Println("show system:")
		writeCompletionHelp(os.Stdout, treeHelpCandidates(sysTree))
		return nil
	}

	switch args[0] {
	case "commit":
		// "show system commit history"
		if len(args) >= 2 && args[1] == "history" {
			rows, err := c.store.ListCommitHistoryRows(50)
			if err != nil {
				return fmt.Errorf("commit history: %v", err)
			}
			// #16721: most-recent-first, rollback-slot labels,
			// <rollback pending> while a window is armed — shared
			// renderer with the gRPC surface.
			fmt.Print(configstore.RenderCommitHistory(rows, c.store.IsConfirmPending()))
			return nil
		}
		fmt.Println("show system commit:")
		fmt.Println("  history              Show recent commit log")
		return nil

	case "rollback":
		// Secret redaction (#4099): rollback slots render a historical config
		// AST that carries the same cleartext secret leaves as `show
		// configuration`. Route a VIEW-only login class through the #4051
		// *Redacted store methods so `show system rollback N [| display set]`
		// cannot harvest IKE PSKs / SNMP communities / auth-keys; super-user
		// (and the no-RBAC empty class) still sees cleartext.
		redact := c.showConfigRedacted()
		if len(args) >= 2 {
			// OPERATIONAL baseline (#15657 V45-03): Junos operational
			// `show system rollback compare <N>` diffs rollback N
			// against the ACTIVE configuration — the command tree's
			// own description ("Compare rollback with active config").
			// It must not require configuration mode and must not read
			// another session's dirty candidate. (Config-mode
			// `show | compare rollback <N>` keeps the candidate
			// baseline in handleConfigShow.) Because the baseline is
			// now committed state only, the handler serves view-level
			// callers; the gates were re-priced to match (see
			// permissions.go showSystemRollbackCompare).
			if args[1] == "compare" {
				if len(args) != 3 {
					return fmt.Errorf("usage: show system rollback compare <N>")
				}
				n, err := strconv.Atoi(args[2])
				if err != nil || n < 0 {
					return fmt.Errorf("usage: show system rollback compare <N> (0 = active configuration)")
				}
				var diff string
				if slotSnap := c.renderSnapshot15995("slot"); c.snapshotsCaptured15995() {
					if slotErr := c.renderSlotErr(); slotErr != nil {
						return slotErr
					}
					other := c.renderSnapshot15995("other")
					if redact {
						diff = configstore.RenderCompareRedacted(slotSnap, other, nil, true)
					} else {
						diff = configstore.RenderCompareCleartext(slotSnap, other, nil, true)
					}
				} else if redact {
					diff, err = c.store.ShowCompareRollbackActiveRedacted(n)
				} else {
					diff, err = c.store.ShowCompareRollbackActive(n)
				}
				if err != nil {
					return err
				}
				if diff == "" {
					fmt.Println("No differences found")
				} else {
					fmt.Print(diff)
				}
				return nil
			}

			// "show system rollback N" — show specific rollback
			// content. Junos rollback 0 is the active configuration.
			n, err := strconv.Atoi(args[1])
			if err != nil || n < 0 {
				return fmt.Errorf("usage: show system rollback <N> (0 = active configuration)")
			}
			// #14715/#13202 token-exact pipe parsing, #15657 V47-02:
			// `| compare` is a pipe like any other and is evaluated
			// BEFORE the generic unknown-pipe case (previously the
			// rbPiped arm matched first, making isCompare
			// unreachable). Pre-pipe tokens are the subtree path for
			// display formats and are only valid with one; a bare
			// `compare` token without `|` (the spelling the gates
			// historically recognised) keeps working, but any other
			// stray pre-pipe token fails loudly instead of being
			// silently ignored.
			rbPath, rbFormat, rbPipe, rbPiped, rbErr := splitDisplayPipe(args[2:])
			if rbErr != nil {
				fmt.Println(rbErr.Error())
				return nil
			}
			isPipeCompare := rbPiped && rbFormat == displayPipeNone && len(rbPipe) == 1 && rbPipe[0] == "compare"
			isBareCompare := false
			if !rbPiped {
				// #15942 H2-04: bare pre-pipe tokens are the subtree
				// path (`show system rollback 1 interfaces`), as they
				// already are in front of a display pipe — not a syntax
				// error. A bare `compare` token keeps its historic
				// whole-tree meaning and may not combine with a path.
				for _, a := range args[2:] {
					if a == "compare" {
						isBareCompare = true
					}
				}
				if isBareCompare && len(args[2:]) > 1 {
					fmt.Printf("syntax error: unexpected token for rollback (use '<path> | compare' or '| display <format>')\n")
					return nil
				}
				// A bare path must start at a real config top-level
				// stanza; anything else is the historic stray-token
				// syntax error (V47-02), not a scoped render of an
				// empty subtree. Valid-but-unmatched DEEPER paths keep
				// the `configuration path not found` answer below.
				if !isBareCompare && len(rbPath) > 0 {
					if !config.IsTopLevelStanza(rbPath[0]) {
						fmt.Printf("syntax error: unexpected token '%s' for rollback (use '| compare' or '| display <format>')\n", rbPath[0])
						return nil
					}
				}
			}
			switch {
			case isPipeCompare || isBareCompare:
				// #15942 H2-04: a PIPED compare honours the pre-pipe
				// subtree path as the display formats do. The BARE
				// `compare` token is syntax, not a path: it keeps its
				// historic whole-tree meaning.
				comparePath := rbPath
				if isBareCompare {
					comparePath = nil
				}
				var diff string
				if slotSnap := c.renderSnapshot15995("slot"); c.snapshotsCaptured15995() {
					if slotErr := c.renderSlotErr(); slotErr != nil {
						return slotErr
					}
					other := c.renderSnapshot15995("other")
					if redact {
						diff = configstore.RenderCompareRedacted(slotSnap, other, comparePath, true)
					} else {
						diff = configstore.RenderCompareCleartext(slotSnap, other, comparePath, true)
					}
				} else if redact {
					diff, err = c.store.ShowCompareRollbackActiveRedactedAtPath(n, comparePath)
				} else {
					diff, err = c.store.ShowCompareRollbackActiveAtPath(n, comparePath)
				}
				if err != nil {
					return err
				}
				if diff == "" {
					fmt.Println("No differences found")
				} else {
					fmt.Print(diff)
				}
			case rbPiped && rbFormat != displayPipeNone:
				// #15657 V48-02: every display format is honoured,
				// scoped to the pre-pipe subtree path.
				if c.snapshotsCaptured15995() {
					if slotErr := c.renderSlotErr(); slotErr != nil {
						return slotErr
					}
				}
				var content string
				slotSnap := c.renderSnapshot15995("slot")
				rbFormatName := ""
				switch rbFormat {
				case displayPipeSet:
					rbFormatName = "set"
				case displayPipeJSON:
					rbFormatName = "json"
				case displayPipeXML:
					rbFormatName = "xml"
				}
				switch rbFormat {
				case displayPipeSet, displayPipeJSON, displayPipeXML:
					switch {
					case c.snapshotsCaptured15995() && redact:
						content = configstore.RenderShowRedacted(slotSnap, rbPath, rbFormatName)
					case c.snapshotsCaptured15995():
						content = configstore.RenderShowCleartext(slotSnap, rbPath, rbFormatName)
					case redact && rbFormat == displayPipeSet:
						content, err = c.store.ShowRollbackSetRedactedPath(n, rbPath)
					case redact && rbFormat == displayPipeJSON:
						content, err = c.store.ShowRollbackJSONRedactedPath(n, rbPath)
					case redact:
						content, err = c.store.ShowRollbackXMLRedactedPath(n, rbPath)
					case rbFormat == displayPipeSet:
						content, err = c.store.ShowRollbackSetPath(n, rbPath)
					case rbFormat == displayPipeJSON:
						content, err = c.store.ShowRollbackJSONPath(n, rbPath)
					default:
						content, err = c.store.ShowRollbackXMLPath(n, rbPath)
					}
				case displayPipeInheritance:
					switch {
					case c.snapshotsCaptured15995() && redact:
						content, err = configstore.RenderShowInheritanceRedacted(slotSnap, rbPath, c.store.NodeID())
					case c.snapshotsCaptured15995():
						content, err = configstore.RenderShowInheritanceCleartext(slotSnap, rbPath, c.store.NodeID())
					case redact:
						content, err = c.store.ShowRollbackInheritanceRedactedPath(n, rbPath)
					default:
						content, err = c.store.ShowRollbackInheritancePath(n, rbPath)
					}
				}
				if err != nil {
					return err
				}
				if len(rbPath) > 0 && content == "" {
					fmt.Printf("configuration path not found: %s\n", strings.Join(rbPath, " "))
				} else {
					fmt.Print(content)
				}
			case rbPiped:
				fmt.Printf("syntax error: unknown pipe command '%s'\n", rbPipe[0])
			default:
				// #15942 H2-04: bare form, optionally scoped to the
				// pre-pipe subtree path (rbPath, empty = whole tree).
				var content string
				if slotSnap := c.renderSnapshot15995("slot"); c.snapshotsCaptured15995() {
					if slotErr := c.renderSlotErr(); slotErr != nil {
						return slotErr
					}
					if redact {
						content = configstore.RenderShowRedacted(slotSnap, rbPath, "text")
					} else {
						content = configstore.RenderShowCleartext(slotSnap, rbPath, "text")
					}
				} else if redact {
					content, err = c.store.ShowRollbackRedactedPath(n, rbPath)
				} else {
					content, err = c.store.ShowRollbackPath(n, rbPath)
				}
				if err != nil {
					return err
				}
				if len(rbPath) > 0 && content == "" {
					fmt.Printf("configuration path not found: %s\n", strings.Join(rbPath, " "))
				} else {
					fmt.Print(content)
				}
			}
			return nil
		}

		// List all rollback entries with timestamps.
		entries := c.store.ListHistory()
		if len(entries) == 0 {
			fmt.Println("No rollback history available")
			return nil
		}
		for i, entry := range entries {
			fmt.Printf("  rollback %d: %s\n", i+1, configstore.FormatRollbackTimestamp(entry.Timestamp))
		}
		return nil

	case "uptime":
		return c.showSystemUptime()

	case "memory":
		return c.showSystemMemory()

	case "processes":
		summary := len(args) >= 2 && args[1] == "summary"
		return c.showSystemProcesses(summary)

	case "storage":
		return c.showSystemStorage()

	case "alarms":
		cfg := c.store.ActiveConfig()
		var warnings []string
		// #9530: divergence is store-resident and remains actionable during
		// bootstrap/rollback windows where no compiled config is active.
		divergence := c.store.ConfigSyncDivergenceAlarm()
		if cfg != nil {
			warnings = config.ValidateConfig(cfg)
			warnings = append(warnings, config.ToleratedTypedLeafWarnings(cfg)...)
			warnings = append(warnings, config.ToleratedUnknownTopLevelStanzaWarnings(cfg)...)
			warnings = append(warnings, config.UnimplementedAAAWarnings(cfg)...)
			warnings = append(warnings, config.NamelessTermAlarmWarnings17257(cfg)...)
			warnings = append(warnings, config.ZoneInterfaceQuarantineAlarmWarnings(cfg)...)
		}
		// #10025: daemon-resident pre-break fabric-auth clock alarms remain
		// visible while a bootstrap or rollback has temporarily removed the
		// active configuration.
		var clockAlarms []clockskew.ActiveAlarm
		if c.clockSkewAlarmsFn != nil {
			clockAlarms = c.clockSkewAlarmsFn()
		}
		var peerSnapshotAlarm string
		if c.peerSnapshotProtocolAlarmFn != nil {
			peerSnapshotAlarm = c.peerSnapshotProtocolAlarmFn()
		}
		var fabricAuthAlarm string
		if c.fabricAuthUnarmedAlarmFn != nil {
			fabricAuthAlarm = c.fabricAuthUnarmedAlarmFn()
		}
		var peerLossDecisionAlarm string
		if c.cluster != nil {
			peerLossDecisionAlarm = c.cluster.UnconfirmedTakeoverAlarm()
		}
		n := len(warnings) + len(clockAlarms)
		if divergence != "" {
			n++
		}
		if peerSnapshotAlarm != "" {
			n++
		}
		if peerLossDecisionAlarm != "" {
			n++
		}
		if fabricAuthAlarm != "" {
			n++
		}
		if n == 0 {
			if cfg == nil {
				fmt.Println("No active configuration loaded")
			} else {
				fmt.Println("No alarms currently active")
			}
		} else {
			fmt.Printf("%d active alarm(s):\n", n)
			if divergence != "" {
				fmt.Printf("  CRITICAL: %s\n", divergence)
			}
			if peerSnapshotAlarm != "" {
				fmt.Printf("  CRITICAL: %s\n", peerSnapshotAlarm)
			}
			if peerLossDecisionAlarm != "" {
				fmt.Printf("  CRITICAL: %s\n", peerLossDecisionAlarm)
			}
			if fabricAuthAlarm != "" {
				fmt.Printf("  %s\n", fabricAuthAlarm)
			}
			for _, w := range warnings {
				fmt.Printf("  WARNING: %s\n", w)
			}
			for _, alarm := range clockAlarms {
				fmt.Printf("  CRITICAL: %s\n", alarm.Summary())
			}
		}
		return nil

	case "users":
		return c.showSystemUsers()

	case "connections":
		return c.showSystemConnections()

	case "boot-messages":
		return c.showSystemBootMessages()

	case "core-dumps":
		return c.showCoreDumps()

	case "kernel-upgrade":
		return c.showKernelUpgrade()
	case "bootstrap-import":
		return c.showBootstrapImport()

	case "license":
		config.LicenseText(c.store.ActiveConfig(), os.Stdout)
		return nil

	case "backup-router":
		return c.showBackupRouter()

	case "ntp":
		return c.showSystemNTP()

	case "services":
		return c.showSystemServices()

	case "syslog":
		return c.showSystemSyslog()

	case "buffers":
		if len(args) >= 2 && args[1] == "detail" {
			return c.showSystemBuffersDetail()
		}
		return c.showSystemBuffers()

	case "login":
		cfg := c.store.ActiveConfig()
		if cfg == nil {
			return fmt.Errorf("no active configuration")
		}
		// #4099: system login carries encrypted-password hashes — mask them
		// for a VIEW-only login class via the #4051 redacted renderer.
		fmt.Print(c.showActiveConfigPath([]string{"system", "login"}))
		return nil

	case "internet-options":
		cfg := c.activeConfigForSystemShow()
		if cfg == nil {
			return fmt.Errorf("no active configuration")
		}
		// #15707: render the same typed view as the gRPC path
		// (server_show_system.go showInternetOptions) instead of the raw
		// config text, so local CLI and gRPC agree on the knob's state.
		if cfg.System.InternetOptions == nil {
			fmt.Print("No internet-options configured\n")
			return nil
		}
		fmt.Print("Internet options:\n")
		fmt.Printf("  no-ipv6-reject-zero-hop-limit: %s\n", enabledStr(cfg.System.InternetOptions.NoIPv6RejectZeroHopLimit))
		return nil

	case "root-authentication":
		cfg := c.store.ActiveConfig()
		if cfg == nil {
			return fmt.Errorf("no active configuration")
		}
		// #4099: root-authentication is the encrypted root password — mask it
		// for a VIEW-only login class.
		fmt.Print(c.showActiveConfigPath([]string{"system", "root-authentication"}))
		return nil

	case "configuration":
		if len(args) >= 2 && args[1] == "rescue" {
			// #4099: rescue.conf is the full active config TEXT with cleartext
			// secret leaves (#4056). Mask them for a VIEW-only login class via
			// the reparse+RedactedClone path (fail-closed on parse error).
			var content string
			var err error
			if c.showConfigRedacted() {
				content, err = c.store.LoadRescueConfigRedacted()
			} else {
				content, err = c.store.LoadRescueConfig()
			}
			if err != nil {
				return err
			}
			if content == "" {
				fmt.Println("No rescue configuration saved")
			} else {
				fmt.Print(content)
			}
			return nil
		}
		fmt.Println("show system configuration:")
		writeCompletionHelp(os.Stdout, treeHelpCandidates(operationalTree["show"].Children["system"].Children["configuration"].Children))
		return nil

	default:
		return fmt.Errorf("unknown show system target: %s", args[0])
	}
}
