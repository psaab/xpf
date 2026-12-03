// Package daemon implements the xpf daemon lifecycle.
package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/fsatomic"
	"github.com/psaab/xpf/pkg/logging"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
)

// applySyslogConfig constructs syslog clients or local log writers from the
// config and applies them to the event reader. When mode is "event", events
// are written to a local file; when "stream" (default), events are forwarded
// to remote syslog servers. Also updates zone name resolution for structured logging.
// syslogClientFingerprint hashes everything applySyslogConfig's client rebuild
// reads, so an apply that changed none of it can skip the rebuild (#9326).
//
// It covers the RESOLVED source addresses, not just the stanza: a
// source-interface's address can change with no syslog edit at all (a DHCP
// renew, an address commit elsewhere), and the client is constructed from the
// resolved value. Hashing the stanza alone would pin a stream to a stale source
// until an unrelated commit happened to change the syslog config.
//
// ok=false means "could not fingerprint" and the caller must rebuild: skipping
// on an unknown hash would leave the previous config's clients forwarding.
func syslogClientFingerprint(cfg *config.Config) (string, bool) {
	if cfg == nil {
		return "", false
	}
	names := make([]string, 0, len(cfg.Security.Log.Streams))
	for name := range cfg.Security.Log.Streams {
		names = append(names, name)
	}
	sort.Strings(names)

	h := sha256.New()
	// #15078: the global source-interface has no single collector, so its
	// fingerprint term keeps the family-blind resolution; per-stream terms
	// below resolve against each stream's own collector family.
	fmt.Fprintf(h, "mode=%s\nformat=%s\nsrcif=%s\ngsrcaddr=%s\nsrcaddr=%s\nhostname=%s\n",
		cfg.Security.Log.Mode, cfg.Security.Log.Format,
		cfg.Security.Log.SourceInterface, cfg.Security.Log.SourceAddress,
		config.ResolveSyslogSourceAddr(cfg, cfg.Security.Log.SourceInterface),
		currentHostnameForFingerprint15231())
	for _, name := range names {
		st := cfg.Security.Log.Streams[name]
		if st == nil {
			fmt.Fprintf(h, "stream=%s\nNIL\n", name)
			continue
		}
		fmt.Fprintf(h, "stream=%s\nhost=%s\nport=%d\nproto=%s\nsev=%s\nfac=%s\ncat=%s\nfmt=%s\nsa=%s\nsi=%s\nrsi=%s\n",
			name, st.Host, st.Port, st.Transport.Protocol, st.Severity, st.Facility,
			st.Category, st.Format, st.SourceAddress, st.SourceInterface,
			config.ResolveSyslogSourceAddrForCollector(cfg, st.SourceInterface, st.Host))
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

// syslogStreamFingerprint15231 hashes one stream's resolved build inputs
// (#15231 A47-06). It mirrors the per-stream term of syslogClientFingerprint
// plus the effective source/format the builder derives, so a cached client
// is reused only when everything that would change its construction is
// unchanged.
func syslogStreamFingerprint15231(cfg *config.Config, name string, stream *config.SyslogStream, srcAddr, protocol, format string) string {
	if stream == nil {
		return name + "\x00NIL"
	}
	h := sha256.New()
	fmt.Fprintf(h, "name=%s\nhost=%s\nport=%d\nproto=%s\nsev=%s\nfac=%s\ncat=%s\nfmt=%s\ngfmt=%s\nsa=%s\nsi=%s\nsrc=%s\nrsi=%s\ngsa=%s\ngsi=%s\ngsrc=%s\n",
		name, stream.Host, stream.Port, protocol, stream.Severity, stream.Facility,
		stream.Category, format, cfg.Security.Log.Format, stream.SourceAddress, stream.SourceInterface, srcAddr,
		config.ResolveSyslogSourceAddrForCollector(cfg, stream.SourceInterface, stream.Host),
		cfg.Security.Log.SourceAddress,
		cfg.Security.Log.SourceInterface,
		config.ResolveSyslogSourceAddrForCollector(cfg, cfg.Security.Log.SourceInterface, stream.Host))
	return hex.EncodeToString(h.Sum(nil))
}

func (d *Daemon) syslogCachedClient15231(name, fp string) *logging.SyslogClient {
	d.syslogBuiltMu.Lock()
	defer d.syslogBuiltMu.Unlock()
	if d.syslogBuiltByName15231 == nil {
		return nil
	}
	if d.syslogBuiltFP15231[name] != fp {
		return nil
	}
	c := d.syslogBuiltByName15231[name]
	// #18368: a closed client is terminal — Send can never recover
	// (#4806) — so an unchanged fingerprint must not serve it. Evict
	// the exact cached pointer and miss, so the caller rebuilds.
	if c == nil || c.Closed() {
		delete(d.syslogBuiltByName15231, name)
		delete(d.syslogBuiltFP15231, name)
		return nil
	}
	return c
}

// syslogForgetCachedNotInstalled15231 evicts stream-cache entries whose
// clients are terminally closed or whose identity the EventReader no
// longer owns (#18368, the stream twin of
// systemSyslogForgetCachedNotInstalled). The identity check alone is
// not sufficient: external replacement can leave a cached client open.
// Eviction removes only this stale cache entry; other stream names are
// unaffected. A displaced open client is closed after releasing syslogBuiltMu.
func (d *Daemon) syslogForgetCachedNotInstalled15231(installed []*logging.SyslogClient) {
	var closeAfterUnlock []*logging.SyslogClient
	d.syslogBuiltMu.Lock()
	for name, cached := range d.syslogBuiltByName15231 {
		open := cached != nil && !cached.Closed()
		stillInstalled := false
		if open {
			for _, client := range installed {
				if client == cached {
					stillInstalled = true
					break
				}
			}
		}
		if !stillInstalled {
			delete(d.syslogBuiltByName15231, name)
			delete(d.syslogBuiltFP15231, name)
			if open {
				duplicate := false
				for _, alreadyQueued := range closeAfterUnlock {
					if alreadyQueued == cached {
						duplicate = true
						break
					}
				}
				if !duplicate {
					closeAfterUnlock = append(closeAfterUnlock, cached)
				}
			}
		}
	}
	d.syslogBuiltMu.Unlock()
	for _, cached := range closeAfterUnlock {
		_ = cached.Close()
	}
}

// syslogCachedClientsInstalled15231 reports whether every configured
// stream has an open cached client still installed in er, and the
// installed set has not drifted (#18368). Stream config is a map, so
// compare set membership rather than order (the apply loop's map order
// is intentionally unspecified).
func (d *Daemon) syslogCachedClientsInstalled15231(er *logging.EventReader, cfg *config.Config) bool {
	if er == nil || cfg == nil {
		return false
	}
	installed := er.SyslogClients()
	streams := cfg.Security.Log.Streams
	if len(installed) != len(streams) {
		return false
	}
	d.syslogBuiltMu.Lock()
	defer d.syslogBuiltMu.Unlock()
	if len(d.syslogBuiltByName15231) != len(streams) {
		return false
	}
	for _, client := range installed {
		if client == nil || client.Closed() {
			return false
		}
	}
	for name := range streams {
		cached, ok := d.syslogBuiltByName15231[name]
		if !ok || cached == nil || cached.Closed() {
			return false
		}
		found := false
		for _, client := range installed {
			if client == cached {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (d *Daemon) syslogCacheClient15231(name, fp string, c *logging.SyslogClient) {
	d.syslogBuiltMu.Lock()
	defer d.syslogBuiltMu.Unlock()
	if d.syslogBuiltByName15231 == nil {
		d.syslogBuiltByName15231 = map[string]*logging.SyslogClient{}
		d.syslogBuiltFP15231 = map[string]string{}
	}
	d.syslogBuiltByName15231[name] = c
	d.syslogBuiltFP15231[name] = fp
}

func (d *Daemon) syslogForgetCached15231(keep map[string]bool) []*logging.SyslogClient {
	d.syslogBuiltMu.Lock()
	defer d.syslogBuiltMu.Unlock()
	var stale []*logging.SyslogClient
	for name, c := range d.syslogBuiltByName15231 {
		if keep == nil || !keep[name] {
			stale = append(stale, c)
			delete(d.syslogBuiltByName15231, name)
			delete(d.syslogBuiltFP15231, name)
		}
	}
	return stale
}

func (d *Daemon) syslogClearCache15231() {
	// Teardown (event mode / zero streams): displaced OPEN cached
	// clients are not installed, so ReplaceSyslogClients cannot close
	// them; close them here after the forget releases syslogBuiltMu.
	var closeAfterUnlock []*logging.SyslogClient
	for _, c := range d.syslogForgetCached15231(nil) {
		if c == nil || c.Closed() {
			continue
		}
		duplicate := false
		for _, queued := range closeAfterUnlock {
			if queued == c {
				duplicate = true
				break
			}
		}
		if !duplicate {
			closeAfterUnlock = append(closeAfterUnlock, c)
		}
	}
	for _, c := range closeAfterUnlock {
		_ = c.Close()
	}
}

// installSyslogClientsPreserving15231 installs next while preserving any
// client object that appears in both sets (ReplaceSyslogClients would
// close it). Preserved clients are neither closed nor re-warmed by caller.
func installSyslogClientsPreserving15231(er *logging.EventReader, next []*logging.SyslogClient) (preserved map[*logging.SyslogClient]bool) {
	preserved = map[*logging.SyslogClient]bool{}
	old := er.SyslogClients()
	oldSet := map[*logging.SyslogClient]bool{}
	for _, c := range old {
		oldSet[c] = true
	}
	for _, c := range next {
		if oldSet[c] {
			preserved[c] = true
		}
	}
	if len(preserved) == 0 {
		er.ReplaceSyslogClients(next)
		return preserved
	}
	er.SetSyslogClients(next)
	for _, c := range old {
		if !preserved[c] {
			c.Close()
		}
	}
	return preserved
}

func currentHostnameForFingerprint15231() string {
	h, _ := osHostname()
	if h == "" {
		return "xpf"
	}
	return h
}

// ===== #16767 system-syslog idempotence =====

// newSystemSyslogClientFn constructs one system syslog host client.
// Test seam only; production is logging.NewSyslogClientWithSource. The
// mirror of syslogWarmFn (#9326): a cell that must count dials cannot
// do it by timing, and a real DNS dial cannot be made to fail on cue
// mid-test. Set/restored only by tests, which in this package never
// run applies in parallel.
var newSystemSyslogClientFn = logging.NewSyslogClientWithSource

// newSecuritySyslogUDPClientFn is the UDP security-stream constructor seam;
// production uses the real dialing transport, while NoDataplane tests can
// observe alarm delivery without relying on external networking.
var newSecuritySyslogUDPClientFn = logging.NewSyslogClientTransport

// systemSyslogHostPort resolves a host's effective UDP port.
func systemSyslogHostPort(host *config.SyslogHostConfig) int {
	if host == nil || host.Port <= 0 {
		return 514
	}
	return host.Port
}

// systemSyslogHostKey identifies one system syslog host destination
// for the per-host cache (#16767): everything that changes how its
// client is constructed.
func systemSyslogHostKey(host *config.SyslogHostConfig) string {
	if host == nil {
		return ""
	}
	return host.Address + "\x00" + strconv.Itoa(systemSyslogHostPort(host)) + "\x00" + host.SourceAddress
}

// systemSyslogHostFingerprint hashes one host's resolved build inputs
// (#16767): address, port, source, the facility the client will stamp,
// the severity threshold derived from its selectors, and the selectors
// themselves — so a cached client is reused only when everything that
// would change its construction is unchanged.
func systemSyslogHostFingerprint(host *config.SyslogHostConfig, facility, minSeverity int) string {
	h := sha256.New()
	fmt.Fprintf(h, "addr=%s\nport=%d\nsrc=%s\nfac=%d\nminsev=%d\n", host.Address, systemSyslogHostPort(host), host.SourceAddress, facility, minSeverity)
	for _, f := range host.Facilities {
		fmt.Fprintf(h, "sel=%s\x00%s\n", f.Facility, f.Severity)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// systemSyslogFingerprint hashes everything applySystemSyslog's client
// rebuild reads (#16767, the #9326 twin for the system surface): the
// stanza in authored order, the derived facility/threshold per host,
// and the system hostname.
//
// ok=false means "could not fingerprint" (nil host entry) and the
// caller must rebuild and must not let the gate hold.
func systemSyslogFingerprint(cfg *config.Config) (string, bool) {
	if cfg == nil || cfg.System.Syslog == nil {
		return "", false
	}
	h := sha256.New()
	fmt.Fprintf(h, "hostname=%s\n", currentHostnameForFingerprint15231())
	for _, host := range cfg.System.Syslog.Hosts {
		if host == nil {
			return "", false
		}
		facility, _, minSev := systemSyslogHostDerived(host)
		fmt.Fprintf(h, "host=%s\n", systemSyslogHostFingerprint(host, facility, minSev))
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

// systemSyslogHostDerived computes the stamped facility, whether a
// severity threshold applies, and the threshold itself for one host:
// the pure derivation applySystemSyslog stamps onto the client.
func systemSyslogHostDerived(host *config.SyslogHostConfig) (facility int, hasMin bool, minSeverity int) {
	facility = logging.FacilityDaemon
	if len(host.Facilities) > 0 {
		f, _ := logging.ParseFacilityChecked(host.Facilities[0].Facility)
		facility = f
		minSeverity = syslogHostMinSeverity(host.Facilities, facility)
		hasMin = true
	}
	return facility, hasMin, minSeverity
}

// warnSystemSyslogHostSelectors emits the #5797/#6829 facility
// diagnostics for one host. Pure config reads; called on every apply
// (the gate scopes the client rebuild alone, never the diagnostics).
func warnSystemSyslogHostSelectors(host *config.SyslogHostConfig, facility int) {
	if len(host.Facilities) == 0 {
		return
	}
	raw := host.Facilities[0].Facility
	_, known := logging.ParseFacilityChecked(raw)
	if !known && !logging.FacilityIsWildcard(raw) {
		slog.Warn("system syslog: unrecognized facility name; local0 selected — "+
			"this name is not in the Junos `[edit system syslog]` vocabulary, so "+
			"it is most likely a typo. If this host's client is installed, its "+
			"records will carry a facility the configuration does not name (#5797)",
			"host", host.Address, "facility", raw, "using", "local0")
	}
	for _, sel := range host.Facilities {
		if logging.FacilityIsWildcard(sel.Facility) ||
			logging.ParseFacility(sel.Facility) == facility {
			continue
		}
		slog.Warn("system syslog: selector names a facility this host's client does not "+
			"emit, so it selects nothing — every record to this host carries the "+
			"stamped facility (#5797)",
			"host", host.Address, "selector", sel.Facility,
			"severity", sel.Severity, "stamped", facility)
	}
}

func (d *Daemon) systemSyslogCachedClient(key, fp string) *logging.SyslogClient {
	d.systemSyslogBuiltMu.Lock()
	defer d.systemSyslogBuiltMu.Unlock()
	if d.systemSyslogBuiltByKey == nil {
		return nil
	}
	c, ok := d.systemSyslogBuiltByKey[key]
	if !ok {
		return nil
	}
	if fp == "" {
		// Seeded entry (adopted from a pre-installed handler set): any
		// fingerprint change must still rebuild it, so the cache only
		// vouches for identity, never for construction inputs.
		return nil
	}
	if d.systemSyslogBuiltFP[key] != fp {
		return nil
	}
	if c == nil || c.Closed() {
		delete(d.systemSyslogBuiltByKey, key)
		delete(d.systemSyslogBuiltFP, key)
		return nil
	}
	return c
}

func (d *Daemon) systemSyslogCacheClient(key, fp string, c *logging.SyslogClient) {
	d.systemSyslogBuiltMu.Lock()
	defer d.systemSyslogBuiltMu.Unlock()
	if d.systemSyslogBuiltByKey == nil {
		d.systemSyslogBuiltByKey = map[string]*logging.SyslogClient{}
		d.systemSyslogBuiltFP = map[string]string{}
	}
	d.systemSyslogBuiltByKey[key] = c
	d.systemSyslogBuiltFP[key] = fp
}

// systemSyslogForgetCached drops cache entries whose keys are not in
// keep (nil keep drops all). Returned clients are NOT closed here: the
// preserving install closes superseded installed clients, and a cached
// client that was never installed has no owner to close it through.
func (d *Daemon) systemSyslogForgetCached(keep map[string]bool) {
	d.systemSyslogBuiltMu.Lock()
	defer d.systemSyslogBuiltMu.Unlock()
	for key := range d.systemSyslogBuiltByKey {
		if keep == nil || !keep[key] {
			delete(d.systemSyslogBuiltByKey, key)
			delete(d.systemSyslogBuiltFP, key)
		}
	}
}

// systemSyslogForgetCachedNotInstalled evicts entries whose clients are
// terminally closed or whose identity the handler no longer owns. The identity
// check alone is not sufficient: SetClients closes even pointers reinstalled
// in the new set, and a closed client's sends can never recover.
func (d *Daemon) systemSyslogForgetCachedNotInstalled(installed []*logging.SyslogClient) {
	d.systemSyslogBuiltMu.Lock()
	defer d.systemSyslogBuiltMu.Unlock()
	for key, cached := range d.systemSyslogBuiltByKey {
		stillInstalled := false
		for _, client := range installed {
			if client == cached {
				stillInstalled = true
				break
			}
		}
		if cached == nil || cached.Closed() || !stillInstalled {
			delete(d.systemSyslogBuiltByKey, key)
			delete(d.systemSyslogBuiltFP, key)
		}
	}
}

// systemSyslogSeedCacheIfEmpty adopts the handler's currently
// installed clients into the cache on the first vetted apply, keyed by
// their config host keys with an empty fingerprint. Each installed
// client is matched by its own remote and source address; foreign
// destinations are not adopted. Adoption records the per-host
// association for a pre-installed set (e.g. clients planted before the
// cache existed) so later cache bookkeeping keys each client to its
// own host; the empty fingerprint means the next apply always re-dials
// it once, so adoption can never pin a stale construction. Only seeds
// when the cache is empty, so it runs at most once per daemon.
func (d *Daemon) systemSyslogSeedCacheIfEmpty(cfg *config.Config) {
	d.systemSyslogBuiltMu.Lock()
	empty := len(d.systemSyslogBuiltByKey) == 0
	d.systemSyslogBuiltMu.Unlock()
	if !empty {
		return
	}
	installed := d.slogHandler.Clients()
	if len(installed) == 0 {
		return
	}
	byKey := make(map[string]*logging.SyslogClient, len(cfg.System.Syslog.Hosts))
	for _, host := range cfg.System.Syslog.Hosts {
		if host == nil {
			continue
		}
		key := systemSyslogHostKey(host)
		remoteAddr := net.JoinHostPort(host.Address, strconv.Itoa(systemSyslogHostPort(host)))
		// Multiple distinct clients for one destination are ambiguous; do not
		// adopt either, while repeated references to one pointer remain safe.
		var matching *logging.SyslogClient
		ambiguous := false
		for _, c := range installed {
			if c == nil || c.RemoteAddr() != remoteAddr || c.SourceAddr() != host.SourceAddress {
				continue
			}
			if matching != nil && matching != c {
				ambiguous = true
				break
			}
			matching = c
		}
		if matching != nil && !ambiguous {
			byKey[key] = matching
		}
	}
	d.systemSyslogBuiltMu.Lock()
	defer d.systemSyslogBuiltMu.Unlock()
	if len(d.systemSyslogBuiltByKey) != 0 {
		return
	}
	if d.systemSyslogBuiltByKey == nil {
		d.systemSyslogBuiltByKey = map[string]*logging.SyslogClient{}
		d.systemSyslogBuiltFP = map[string]string{}
	}
	for key, c := range byKey {
		d.systemSyslogBuiltByKey[key] = c
		d.systemSyslogBuiltFP[key] = ""
	}
}

// installSystemSyslogClientsPreserving mirrors
// installSyslogClientsPreserving15231 for the slog handler: the
// preserving swap leaves shared clients open, and closes superseded
// ones exactly once.
func installSystemSyslogClientsPreserving(d *Daemon, next []*logging.SyslogClient) {
	d.slogHandler.SetClientsPreserving(next)
}

// buildIfNames builds the EventReader's kernel-ifindex -> operator-facing
// interface-name map (#15094), through config.SessionIfNamesByIfindex
// (#16065): the SAME per-unit derivation the session surfaces use, so
// flow-export / RT_FLOW attribution cannot drift from session display.
// Each unit registers both its parent/bind device and its OWN kernel
// device (per-unit tunnels, VLAN children, the shared WireGuard TUN),
// resolved through cfg.ResolveKernelIfName; the bare-ifindex
// projection names an ifindex only when every key for it agrees on
// one name and none was refused. An ifindex two DIFFERENT units share
// (wg0.0/wg0.1 on the one TUN, both VID 0; a parent carrying .50/.80)
// is REFUSED: no name is stored, so a record on that device resolves
// nameless ("", zone semantics for flow-export sampling) instead of
// being named after whichever sibling first-wins picked. The
// pre-#16065 builder used sorted first-wins, which named every record
// on a shared TUN after the first-visited sibling.
//
// An UNTAGGED unit 0 renders as the bare authored name (a tagged unit
// 0 keeps ".0"); a RETH spelling and its member naming one device
// under the same display name is agreement, not ambiguity. A bare
// parent with no unit contributes no entry — the session tables have
// always required a unit, and an event on such a device resolves
// nameless as before.
func buildIfNames(cfg *config.Config) map[uint32]string {
	return buildIfNamesWithLookup(cfg, func(name string) (int, error) {
		link, err := netlink.LinkByName(name)
		if err != nil || link == nil {
			return 0, fmt.Errorf("link %q: %w", name, err)
		}
		return link.Attrs().Index, nil
	})
}

// buildIfNamesWithLookup is buildIfNames with the kernel lookup
// injected; tests drive it with a fixed device table (no real netdevs).
func buildIfNamesWithLookup(cfg *config.Config, lookupIfindex func(string) (int, error)) map[uint32]string {
	return config.SessionIfNamesByIfindex(cfg, lookupIfindex)
}

func appliedSnapshotGenerationOf(rt dataplane.RuntimeDataPlane) uint64 {
	provider, ok := dataplane.Unwrap(rt).(interface {
		AppliedSnapshotGeneration() uint64
	})
	if !ok {
		return 0
	}
	return provider.AppliedSnapshotGeneration()
}

// eventModeSecurityLogPath is the local security log of event mode. Empty
// (production) means logging.NewLocalLogWriter's default,
// /var/log/xpf/security.log. A test seam (#19084 Codex B2): pkg/daemon's
// TestMain points it at a temp file, so an event-mode fixture cannot create
// or chmod the host's security log on a root run.
var eventModeSecurityLogPath string

func (d *Daemon) applySyslogConfig(er *logging.EventReader, cfg *config.Config) {
	if er == nil {
		return
	}
	// #15269 C09-02: survivor/quarantine-aware map (shared with CLI
	// syslogZoneNameMap via config.SyslogZoneNames); a naive loop let a
	// collision loser claim the shared id nondeterministically.
	er.SetZoneNames(config.SyslogZoneNames(cfg))

	// Resolve the published dataplane once: both the full-apply result and the
	// applied-snapshot identity must describe the same backend (#2114).
	rt := d.dataplane()
	cr := dataplane.LastApplyResultOf(rt)
	appliedGeneration := appliedSnapshotGenerationOf(rt)
	filterGeneration := appliedGeneration
	if filterGeneration == 0 && cr != nil {
		// Non-userspace backends do not expose the retained applied identity;
		// keep their established LastApplyResult generation as the fallback.
		filterGeneration = cr.Generation
	}
	if cr != nil {
		er.SetPolicyNamesForGeneration(cr.Generation, cr.PolicyNames)
		if cr.AppNames != nil {
			er.SetAppNames(cr.AppNames)
		}
		// #16775: FILTER_LOG terms are positional in the snapshot currently
		// enforced by the dataplane. LastApplyResult tracks full applies only;
		// successful partial publishes can advance the applied identity
		// without replacing it, so syslog retries must use filterGeneration.
		// SnapshotPublishDeferred remains set on that historical result after
		// the publish lands. Keep the prior map only while the applied identity
		// is still older than the deferred full snapshot.
		snapshotStillDeferred := cr.SnapshotPublishDeferred &&
			(appliedGeneration == 0 || appliedGeneration < cr.Generation)
		if !snapshotStillDeferred && filterGeneration != 0 {
			er.SetFilterTermSyslogForGeneration(filterGeneration, dpuserspace.FilterTermSyslogMap(cfg))
		} else if cr.Generation == 0 {
			er.SetFilterTermSyslog(dpuserspace.FilterTermSyslogMap(cfg))
		}
	} else if appliedGeneration != 0 {
		er.SetFilterTermSyslogForGeneration(appliedGeneration, dpuserspace.FilterTermSyslogMap(cfg))
	} else {
		// No applied or full-apply generation (no dataplane / not yet applied):
		// keep the unversioned install so the gate is still wired.
		er.SetFilterTermSyslog(dpuserspace.FilterTermSyslogMap(cfg))
	}

	// Wire interface names (ifindex -> operator-facing name) from config
	// through buildIfNames (#15094/#16065): per-unit resolution via
	// cfg.ResolveKernelIfName (the authored name, e.g. "ge-0/0/1", is
	// not a kernel device — "ge-0-0-1" is — so LinkByName on the
	// authored spelling silently skipped every Junos-spelled interface),
	// storing the AUTHORED name. Per-unit entries carry the unit's OWN
	// device ifindex (a VLAN child "ge-0-0-1.50", a RETH member device
	// rendering under the reth name), and an ifindex shared by two
	// different units (wg0.0/wg0.1 on one TUN) stores NO name — never a
	// first-wins sibling (#16065).
	er.SetIfNames(buildIfNames(cfg))

	// Event mode: write to local file instead of remote syslog
	if cfg.Security.Log.Mode == "event" {
		er.ReplaceSyslogClients(nil) // close + clear any remote clients (#3579)
		d.syslogClearCache15231()
		d.syslogHashSet = false
		d.setSyslogRetryOwed(false)
		lw, err := logging.NewLocalLogWriter(logging.LocalLogConfig{Path: eventModeSecurityLogPath})
		if err != nil {
			slog.Warn("failed to create local log writer", "err", err)
		} else {
			if cfg.Security.Log.Format != "" {
				lw.Format = cfg.Security.Log.Format
			}
			er.ReplaceLocalWriters([]*logging.LocalLogWriter{lw})
			slog.Info("security log event mode: writing to /var/log/xpf/security.log",
				"format", cfg.Security.Log.Format)
		}
		d.applyAggregator(er, cfg)
		return
	}

	// Stream mode (default): clear local writers, set up remote syslog
	er.ReplaceLocalWriters(nil)

	if len(cfg.Security.Log.Streams) == 0 {
		// Tear down any clients a prior config installed: a day-2 commit that
		// removes ALL streams must not leave lingering clients forwarding to a
		// deleted destination. This matches the event-mode (line ~65) and
		// applySystemSyslog teardown paths, which already clear clients. It
		// matters most after #3351: a down-at-apply TCP/TLS stream is now an
		// installed RECONNECTING client, so without this it would resume
		// sending audit logs to a removed receiver once that receiver recovers.
		// ReplaceSyslogClients (not the non-closing SetSyslogClients) also
		// Closes the superseded clients' connections so a CONNECTED stream's
		// fd is not leaked when all streams are removed (#3579).
		er.ReplaceSyslogClients(nil)
		d.syslogClearCache15231()
		d.syslogHashSet = false
		d.setSyslogRetryOwed(false)
		d.applyAggregator(er, cfg)
		return
	}
	// #9326 IDEMPOTENCE GATE. Rebuilding the client set tears down every live
	// connection (ReplaceSyslogClients closes the superseded set) and builds a
	// fresh one, so an apply that changed nothing about syslog still churned
	// every stream. Measured before this: four applies of an IDENTICAL 5-stream
	// stanza performed 20 dials. applySyslogConfig runs on EVERY commit, so an
	// unrelated stanza's change paid that cost.
	//
	// SCOPED TO THE CLIENT REBUILD, deliberately, and this is the part that is
	// easy to get wrong. Everything above this point — zone names, policy and
	// app names, the filter-term syslog map, interface names — is derived from
	// the apply RESULT and from netlink, not from the syslog stanza alone, so it
	// must be re-wired on every apply regardless. Gating the whole function on a
	// config hash would silently stop refreshing all of it, which is a much
	// larger defect than the one being fixed. The gate goes here, below them.
	//
	// The hash covers the stanza AND the resolved source addresses, because a
	// source-interface's ADDRESS can change with no syslog-stanza edit at all
	// (DHCP renew, an address commit elsewhere) and the client is built from the
	// resolved value. Hashing only the stanza would pin a stream to a stale
	// source until something else forced a rebuild.
	// #14597: the fingerprint is NOT latched here. It is latched only
	// after the build below, and only when every configured stream
	// produced a client. Latching here — before construction — pinned
	// a UDP stream skipped on a source-bind failure (DialUDP: cannot
	// assign requested address, e.g. a RETH VIP not yet present at the
	// boot apply) dead for the life of the config: the fingerprint for
	// an explicit source-address is config-only, so when the address
	// later appeared nothing about the hash changed and every later
	// apply hash-matched and skipped the rebuild.
	var pendingHash string
	var pendingHashOK bool
	if h, ok := syslogClientFingerprint(cfg); ok {
		if d.syslogHashSet && h == d.syslogHash &&
			d.syslogCachedClientsInstalled15231(er, cfg) {
			d.applyAggregator(er, cfg)
			return
		}
		pendingHash, pendingHashOK = h, true
	} else {
		// Fingerprint unavailable: fail OPEN and rebuild. An apply that skipped
		// the rebuild because it could not compute a hash would leave the
		// previous config's clients forwarding, which is the failure direction
		// that matters here.
		d.syslogHashSet = false
	}
	// The fingerprint gate can fail open after a closed client or handler drift.
	// Only still-installed clients are eligible for per-stream reuse (#18368).
	d.syslogForgetCachedNotInstalled15231(er.SyslogClients())

	var clients []*logging.SyslogClient
	var freshClients15231 []*logging.SyslogClient
	skipped := 0
	keepNames15231 := make(map[string]bool, len(cfg.Security.Log.Streams))
	for name := range cfg.Security.Log.Streams {
		keepNames15231[name] = true
	}
	for name, stream := range cfg.Security.Log.Streams {
		// #6875 precedence: an explicitly configured address beats one derived
		// from an interface, and both beat the global fallback.
		//
		//	source-address  >  source-interface  >  global source-interface
		//
		// The per-stream source-interface arm is the new one. Before #6875 the
		// leaf parsed (the stream subtree is open-world), compiled to nothing,
		// and the stream silently sourced from globalSourceAddr or from
		// nothing at all.
		//
		// A source-interface that resolves to no address falls through to the
		// global rather than pinning the stream to "": resolution reads
		// interface state, so an interface that is merely not up yet must not
		// permanently strip a source the operator did configure globally.
		//
		// #15078: both interface arms resolve against THIS stream's collector
		// family (ResolveSyslogSourceAddrForCollector). There is deliberately
		// no family-blind global fallback after them: for an IP-literal
		// collector it would pin the primary (IPv4 on a dual-stack unit) and
		// fail the dial, so no matching family leaves the bind unbound and
		// the resolver warns. A hostname collector carries no family, so its
		// global arm IS the legacy family-blind resolution.
		// #15270 precedence: stream source-address > stream source-interface
		// > global source-address > global source-interface.
		srcAddr := stream.SourceAddress
		if srcAddr == "" && stream.SourceInterface != "" {
			srcAddr = config.ResolveSyslogSourceAddrForCollector(cfg, stream.SourceInterface, stream.Host)
		}
		if srcAddr == "" && cfg.Security.Log.SourceAddress != "" {
			srcAddr = cfg.Security.Log.SourceAddress
		}
		if srcAddr == "" && cfg.Security.Log.SourceInterface != "" {
			srcAddr = config.ResolveSyslogSourceAddrForCollector(cfg, cfg.Security.Log.SourceInterface, stream.Host)
		}
		protocol := stream.Transport.Protocol
		if protocol == "" {
			protocol = "udp"
		}
		// #3350: the final *tls.Config is nil — a TLS stream trusts the system
		// CA roots (pkg/logging/syslog.go dialTLS). A named `transport
		// tls-profile` is NOT honored here (there is no TLS profile definition
		// stanza to resolve into a cert/CA/SNI config); it is rejected at commit
		// by validateSecurityLogStreamTLSProfileAST so it can never silently
		// degrade the secure-syslog posture. If profile resolution is ever
		// implemented, build the *tls.Config from stream.Transport.TLSProfile
		// here and lift that compiler reject.
		// #6829 round 8: classify the facility BEFORE constructing the client.
		// Construction DIALS, and an unmappable facility is the one diagnosis
		// that does not depend on the network being up — the same reasoning
		// already written at the host site. Measured before this change: a
		// stream with `host 192.0.2.10` (TEST-NET, UDP construction returns
		// nil,err) was skipped by the `client == nil` continue below and the
		// operator was never told the facility was ALSO unmappable.
		//
		// SPLIT, not moved, and this is the load-bearing part. The old position
		// supplied something besides ordering: `client` is guaranteed non-nil
		// there precisely BECAUSE the nil case already `continue`d. Hoisting the
		// whole block would put `client.Facility` on a pointer that does not
		// exist yet. So only the COMPUTE half moves — it needs nothing from
		// client — and the ASSIGN half stays below the continue, keeping the
		// same guarantee from the same source.
		//
		// haveFacility preserves the original conditional assignment: a stream
		// with no facility must keep the constructor default rather than be
		// overwritten with a zero value.
		var facility int
		var haveFacility bool
		if stream.Facility != "" {
			// #6829 A2: use the CHECKED form and report the substitution. The
			// schema enum gates this on the STRICT path only —
			// configstore.Store downgrades the gate to a warning on Load (boot)
			// and SyncApply (HA peer sync), so an unmappable name reaches here
			// on exactly the tolerant paths the severity belt is built for.
			// Untold, every record on this stream leaves under local0 while
			// `show system syslog` still reports the authored name.
			f, known := logging.ParseFacilityChecked(stream.Facility)
			// #6829 B2: NO wildcard suppression on this surface. `any` is the
			// Junos "all facilities" spelling on the system-syslog
			// host/file/user surface, whose facility key is an OPEN-ENDED
			// schema wildcard — and this is not that surface. A security
			// stream's facility is ValidateEnum(syslogFacilities) (#15703: the
			// BSD names plus the documented Junos names ParseFacilityChecked
			// maps) and does NOT include `any`; the stream carries a numeric
			// facility, so there is no wildcard for `any` to mean here.
			//
			// Suppressing on it therefore silenced the diagnostic on exactly
			// the population it was built for: `any` cannot arrive by strict
			// commit, so it arrives only via the TOLERANT paths
			// (configstore.Store's Load/SyncApply downgrade), and there it is
			// mapped to local0 with no warning at all — the silence this PR
			// exists to remove, reinstated by a helper borrowed from the other
			// surface.
			if !known {
				slog.Warn("security log: unmapped facility name; local0 selected — if this "+
					"stream's client is installed, its records will carry a facility the "+
					"configuration does not name (#5797)",
					"facility", stream.Facility, "using", "local0")
			}
			facility, haveFacility = f, true
		}
		// #9326: a TCP/TLS client is built WITHOUT dialing. The dial used to
		// happen here, synchronously, on the commit path: measured, three
		// unreachable TCP streams added 15.01s to a single apply — exactly
		// 3 x the 5s dialer timeout. A commit is the operator's control loop,
		// and blocking it on a third party's reachability couples config change
		// to a collector being up; on a cluster it also widens the window in
		// which the two nodes disagree about the committed config.
		//
		// Deferring is safe for stream protocols and ONLY for them: Send ->
		// writeMsg fails on a nil conn and the TCP/TLS branch performs one
		// cooldown-gated reconnect and retries, so the connection is
		// established on the first record. UDP has no such branch, so a
		// deferred UDP client would never connect at all — it keeps dialing at
		// construction, which is cheap (a UDP dial binds rather than
		// handshakes) and is now bounded by dialUDP's own 5s dialer.
		// NewSyslogClientDeferred REFUSES udp so that bound cannot be lost by a
		// later caller.
		//
		// The #3351 operator signal is preserved, not dropped: the reachability
		// probe moves to warmSyslogClients below, off the commit path.
		// #15231 A47-06: reuse a cached client for this stream when its
		// per-stream fingerprint is unchanged, so a retry owed only by a
		// sibling does not tear down healthy connections.
		effectiveFormat15231 := stream.Format
		if effectiveFormat15231 == "" {
			effectiveFormat15231 = cfg.Security.Log.Format
		}
		streamFP15231 := syslogStreamFingerprint15231(cfg, name, stream, srcAddr, protocol, effectiveFormat15231)
		if cached := d.syslogCachedClient15231(name, streamFP15231); cached != nil {
			clients = append(clients, cached)
			continue
		}
		var client *logging.SyslogClient
		var err error
		if protocol == "udp" {
			client, err = newSecuritySyslogUDPClientFn(stream.Host, stream.Port, srcAddr, protocol, nil)
		} else {
			client, err = logging.NewSyslogClientDeferred(stream.Host, stream.Port, srcAddr, protocol, nil)
		}
		if err != nil {
			if client == nil {
				// UDP / unrecoverable construction error: skip the stream.
				// #14597: count it — a skipped stream must stop the
				// fingerprint from latching and arm the retry owner, or
				// this stream stays dead until the stanza is edited.
				skipped++
				slog.Warn("failed to create syslog client",
					"stream", name, "host", stream.Host, "protocol", protocol, "err", err)
				continue
			}
			// #3351: a TCP/TLS receiver unreachable at apply returns a usable
			// but unconnected client. Install it in this reconnecting state so
			// audit logging resumes when the receiver comes back, instead of
			// silently dropping the stream for the life of this config.
			slog.Warn("syslog stream receiver unreachable at apply; installed in reconnecting state",
				"stream", name, "host", stream.Host, "protocol", protocol, "err", err)
		}
		if stream.Severity != "" {
			client.MinSeverity = logging.ParseSeverity(stream.Severity)
		}
		if haveFacility {
			// Assign half — see the classification block above the client
			// construction. This stays below the `client == nil` continue
			// because that continue is what makes the pointer safe here.
			client.Facility = facility
		}
		if stream.Category != "" {
			client.Categories = logging.ParseCategory(stream.Category)
		}
		// Per-stream format overrides global log format
		format := stream.Format
		if format == "" {
			format = cfg.Security.Log.Format
		}
		if format != "" {
			client.Format = format
		}
		slog.Info("syslog stream configured",
			"stream", name, "host", stream.Host, "port", stream.Port,
			"protocol", protocol, "severity", stream.Severity,
			"facility", stream.Facility, "format", format,
			"category", stream.Category)
		d.syslogCacheClient15231(name, streamFP15231, client)
		freshClients15231 = append(freshClients15231, client)
		clients = append(clients, client)
	}
	// Drop cache entries for streams no longer configured; install below
	// closes their installed clients via the preserving install.
	_ = d.syslogForgetCached15231(keepNames15231)
	// #3579 + #15231 A47-06: install the new set, closing superseded clients
	// that are not preserved. Cached healthy clients reused above appear in
	// both sets and are neither closed nor re-warmed.
	preserved15231 := installSyslogClientsPreserving15231(er, clients)
	_ = preserved15231
	if skipped == 0 {
		if pendingHashOK {
			d.syslogHash, d.syslogHashSet = pendingHash, true
		}
		d.setSyslogRetryOwed(false)
	} else {
		d.syslogHashSet = false
		d.setSyslogRetryOwed(true)
	}
	d.warmSyslogClients(freshClients15231)
	d.applyAggregator(er, cfg)
}

// warmSyslogClients connects the deferred TCP/TLS clients OFF the commit path
// and reports an unreachable receiver (#9326, preserving the #3351 signal).
//
// Asynchronous by design: it is the dial this change removed from the commit
// path, so running it inline would put it straight back. Each client's Connect
// is mutex-guarded and fails fast once Closed (#4806), so a warm racing a
// subsequent apply's ReplaceSyslogClients is safe — the superseded client is
// closed and its warm becomes a no-op rather than resurrecting a torn-down
// stream.
//
// A failure here is a WARN and nothing else: the client is installed in the
// reconnecting state either way, and the first record drives the retry. That is
// the pre-#9326 behaviour for an unreachable receiver, minus the commit stall.
func (d *Daemon) warmSyslogClients(clients []*logging.SyslogClient) {
	stream := make([]*logging.SyslogClient, 0, len(clients))
	for _, c := range clients {
		if c != nil && c.Protocol() != "udp" {
			stream = append(stream, c)
		}
	}
	if len(stream) == 0 {
		return
	}
	if fn := d.syslogWarmFn; fn != nil {
		fn(stream)
		return
	}
	go func() {
		for _, c := range stream {
			if err := c.Connect(); err != nil {
				slog.Warn("syslog stream receiver unreachable; installed in reconnecting "+
					"state and will connect on the first record",
					"remote", c.RemoteAddr(), "protocol", c.Protocol(), "err", err)
			}
		}
	}()
}

// aggregationCallback is the single, stable session-aggregation handler
// registered on the EventReader exactly ONCE (aggCBOnce). It reads the live
// SessionAggregator lock-free from the atomic pointer, so a config commit can
// swap the aggregator — or clear it to nil on disable — without ever
// registering a second callback. This is the #4964 fix mirroring the #3932
// flow-trace / #2075 flow-export indirection: the previous applyAggregator
// called er.AddCallback on every report-enabled reconcile, so a long-lived
// daemon leaked one callback (and one never-flushed aggregator) per commit and
// dispatched every event to all of them. A nil pointer (reporting disabled)
// makes this a no-op.
func (d *Daemon) aggregationCallback(rec logging.EventRecord, raw []byte) {
	agg := d.aggregatorPtr.Load()
	if agg == nil {
		return
	}
	agg.HandleEvent(rec, raw)
}

// aggregatorSig is the comparable, derived-config signature of one aggregator
// generation. applyAggregator retires+rebuilds the running aggregator only when
// the signature genuinely changes (#5313). Only `enabled` is config-driven
// today — window/topN are fixed defaults — but folding them into the signature
// keeps the equality gate correct if either becomes configurable later.
type aggregatorSig struct {
	enabled       bool
	flushInterval time.Duration
	topN          int
}

// Fixed defaults for the session aggregation reporter. NewSessionAggregator(0,
// 0) resolves to these same values internally; naming them here lets the
// equality-gate signature carry the parameters the aggregator is built from.
const (
	aggregatorFlushInterval = 5 * time.Minute
	aggregatorTopN          = 10
)

// applyAggregator starts, stops, or LEAVES-RUNNING the session aggregation
// reporter. The stable indirection callback (aggregationCallback) is registered
// on er exactly once — the first time reporting is enabled — so N report-enabled
// commits leave exactly one registered callback and one live aggregator (#4964).
//
// #5313 (equality gate + final flush): the pre-#5313 body cancelled+replaced the
// aggregator on EVERY call with no equality check. Because aggregator.Run only
// flushed on ticker.C and returned on ctx.Done WITHOUT flushing, any unrelated
// report-enabled commit (a syslog-stream edit, a hostname change — anything that
// re-runs applySyslogConfig) tore down the running aggregator and silently
// discarded up to a full flush window (~5 min) of pending SESSION_CLOSE counters.
// Two composed fixes close that:
//
//  1. Equality gate: if a live aggregator's derived signature is unchanged, keep
//     it — and its pending window — running instead of cancel+replace.
//  2. Final flush: aggregator.Run now flushes the pending window on ctx.Done, so
//     a genuine replace/disable emits the retiring window as a partial report
//     (the new generation starts from an empty window — no double count) rather
//     than dropping it.
//
// Disabling reporting stores a nil aggregator; the stable callback stays but
// becomes a no-op.
func (d *Daemon) applyAggregator(er *logging.EventReader, cfg *config.Config) {
	d.aggReconMu.Lock()
	defer d.aggReconMu.Unlock()

	// #5523 C179-093: once stopAggregator has run at shutdown, a late commit
	// (e.g. a racing apply) must NOT start a new aggregator generation — that
	// aggWg.Add would race the shutdown join. Mirrors the pinRetryStopped /
	// schedulerStopped latches (#5308).
	if d.aggStopped {
		return
	}

	desired := aggregatorSig{
		enabled:       cfg.Security.Log.Report,
		flushInterval: aggregatorFlushInterval,
		topN:          aggregatorTopN,
	}

	// Equality gate (#5313): a live aggregator whose derived config is unchanged
	// keeps running — do NOT cancel+replace it, which would discard its pending
	// flush window. Only a genuine change (enable/disable or a parameter change)
	// falls through to teardown.
	if d.aggCancel != nil && d.aggSig == desired {
		return
	}

	// Retire the running aggregator generation (config genuinely changed, or we
	// are disabling). Swap the published pointer to nil FIRST so no in-flight
	// event can enter the retired aggregator via the stable callback, THEN cancel
	// its flush goroutine. Retiring in the other order would let HandleEvent keep
	// feeding a cancelled aggregator (the #4964 leak). Cancelling now triggers
	// Run's final flush (#5313): the retiring generation emits its pending window
	// as a partial report before returning, so those ~5 min of counters are not
	// silently dropped.
	if d.aggCancel != nil {
		d.aggregatorPtr.Store(nil)
		d.aggCancel()
		d.aggCancel = nil
		d.aggSig = aggregatorSig{}
	}

	if !desired.enabled {
		return
	}

	agg := logging.NewSessionAggregator(desired.flushInterval, desired.topN)

	// Wire aggregator log output to the first available syslog client or local writer
	agg.SetLogFunc(func(severity int, msg string) {
		er.ForwardLogMsg(severity, msg)
	})

	ctx, cancel := context.WithCancel(context.Background())

	// Publish the new aggregator BEFORE arming the callback (and before Run
	// starts) so the stable callback, once registered, never observes a nil
	// during startup. Add accumulates immediately; Run only flushes.
	d.aggregatorPtr.Store(agg)
	d.aggCancel = cancel
	d.aggSig = desired

	// Register the single stable callback exactly once, the first time
	// reporting is enabled. A boot with reporting disabled registers nothing;
	// the first enable arms it. er is the same EventReader across every commit
	// (daemon_run.go assigns the boot reader to d.eventReader, daemon_apply.go
	// passes d.eventReader), so one registration covers all generations.
	d.aggCBOnce.Do(func() {
		er.AddCallback(d.aggregationCallback)
	})

	// Track the flush goroutine on aggWg so stopAggregator can JOIN it at
	// shutdown (#5523 C179-093). A retired generation (cancel+replace above)
	// stays tracked until its ctx.Done final flush returns, so the shutdown join
	// covers both the live generation and any still-flushing retired one.
	d.aggWg.Add(1)
	go func() {
		defer d.aggWg.Done()
		agg.Run(ctx)
	}()
	slog.Info("session aggregation reporting enabled (5 min interval)")
}

// aggregatorFlushJoinTimeout bounds how long stopAggregator waits for the
// session-aggregation final flush to complete before proceeding to teardown
// (#6395). The cancel below triggers SessionAggregator.Run's #5313 ctx.Done
// final flush, which forwards the pending report through `er.ForwardLogMsg`.
// Since #16083 the syslog branch queues on the bounded per-client writer, so
// a stalled collector drops-and-counts instead of blocking the join; the
// bound remains the belt for the synchronous local-writer branch. Since
// stopAggregator runs BEFORE the HA takeover fence in runShutdownSequence, an
// unbounded wait can push the whole stop past the systemd 20s TimeoutStopSec
// (test/incus/xpfd.service) and get the process SIGKILLed before the peer
// takeover fence runs. 3s is comfortably under a single write timeout and well
// under both the #5643/#19108 applyCloseoutDrainTimeout (2.5s) and the fence's share of
// the stop budget, so a stalled sink can never starve the fence.
const aggregatorFlushJoinTimeout = 3 * time.Second

// stopAggregator cancels the live session-aggregation generation and JOINS its
// flush goroutine (and any still-flushing retired generation) at shutdown. The
// cancel triggers SessionAggregator.Run's #5313 ctx.Done final flush, so the
// pending ~5 min window is emitted as a partial report instead of being dropped
// when the daemon stops. It latches aggStopped so a late applyAggregator cannot
// start a new generation after the join. Idempotent / nil-safe: with reporting
// never enabled there is no cancel and the WaitGroup is empty.
//
// The join is BOUNDED by aggregatorFlushJoinTimeout (#6395): the final flush
// forwards through `er.ForwardLogMsg` — queued for syslog since #16083, still
// synchronous for local writers — so a stalled sink would otherwise block
// this wait — which precedes the HA takeover fence — long enough to blow the
// systemd stop budget and get SIGKILLed before the fence runs. On the happy
// path the flush completes in milliseconds and the select returns
// immediately; on a stalled sink we log a warning and PROCEED to teardown,
// dropping the partial report (the acceptable fallback — a missed fence is
// worse). The join goroutine is left to finish late: the process is exiting,
// so leaking the flush's remaining lifetime is harmless.
//
// aggReconMu is held only to latch the flag and read+clear the handles, then
// RELEASED before the join: SessionAggregator.Run does not take aggReconMu, so
// releasing avoids holding the commit-path lock across the flush. Called from
// runShutdownSequence BEFORE the syslog/event teardown so the final flush still
// has a live forwarding path (SetLogFunc -> er.ForwardLogMsg). Mirrors the
// #5308 stopPinRetryLoop shape.
func (d *Daemon) stopAggregator() {
	d.stopAggregatorWithBudget(aggregatorFlushJoinTimeout)
}

// stopAggregatorWithBudget cancels and latches the session-aggregation flush
// goroutine, bounding the WaitGroup join to min(budget, aggregatorFlushJoinTimeout)
// (#19108). A non-positive budget still latches and cancels so Run's defensive
// defer never re-waits.
func (d *Daemon) stopAggregatorWithBudget(budget time.Duration) bool {
	d.aggReconMu.Lock()
	if d.aggStopped {
		d.aggReconMu.Unlock()
		return true
	}
	d.aggStopped = true
	cancel := d.aggCancel
	d.aggCancel = nil
	d.aggregatorPtr.Store(nil)
	d.aggSig = aggregatorSig{}
	d.aggReconMu.Unlock()
	if cancel != nil {
		cancel()
	}

	wait := clampBudget(budget, aggregatorFlushJoinTimeout)
	if wait <= 0 {
		slog.Warn("shutdown: skipping session-aggregation final flush join because shutdown budget is exhausted",
			"issue", "#19108")
		return false
	}
	done := make(chan struct{})
	go func() {
		d.aggWg.Wait()
		close(done)
	}()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		slog.Warn("shutdown: timed out waiting for session-aggregation final "+
			"flush; proceeding to teardown (partial report dropped)",
			"timeout", wait)
		return false
	}
}

// sethostname and hostnamePath are the kernel/disk seams of applyHostname,
// injectable so a unit test can exercise the post-rename management-TLS
// diagnostic (#6827) without CAP_SYS_ADMIN and without rewriting the test host's
// /etc/hostname.
var (
	sethostname  = syscall.Sethostname
	hostnamePath = "/etc/hostname"
	// osHostname reads the CURRENT kernel host name. The stale-cert diagnostic
	// reads it at delivery rather than storing a name at rename time (#6827).
	osHostname = os.Hostname
)

// applyHostname sets the system hostname from system { host-name } config.
func (d *Daemon) applyHostname(cfg *config.Config) {
	if cfg.System.HostName == "" {
		return
	}

	// Read through the seam, not os.Hostname directly. This early return is
	// LOAD-BEARING since #6827: the fenced rename below is reachable
	// only past it, so without it every commit carrying an unchanged
	// `system host-name` re-fires the debt and its delivery — and a box with a
	// genuinely stale durable cert would emit the "does not cover the current
	// host-name" WARN on EVERY commit. That is the diagnostic-muting failure
	// mode hostNameLikelyAccessIdentity's own doc block exists to avoid.
	//
	// It also has to use osHostname so a test can present a kernel name that
	// differs from the configured one. Reading os.Hostname here while the rest
	// of the function reads the seam made the guard untestable and let a
	// fixture describe a kernel state production cannot reach (#6827 r3).
	current, _ := osHostname()
	if current == cfg.System.HostName {
		return
	}
	// Tolerant Load/SyncApply can retain a legacy malformed value after
	// warning at config admission. Do not let that value cross the final
	// syscall/filesystem boundary; strict commits already reject it, while
	// this belt keeps tolerant boot from attempting an impossible or
	// identity-changing hostname. Keep this after the unchanged guard so an
	// unchanged tolerated value remains the documented no-op.
	if err := config.ValidateSystemHostname(cfg.System.HostName); err != nil {
		slog.Warn("refusing invalid hostname", "hostname", cfg.System.HostName, "err", err)
		return
	}

	// The rename and the staleness ledger move together, under ONE hold of
	// staleCertMu (#6827 round 7). Calling sethostname here and recording the
	// generation afterwards left a window in which the kernel had already been
	// renamed and nothing had recorded it, so a delivery running concurrently
	// re-validated against an unmoved generation and emitted a diagnosis naming
	// the host name the box had just left — the residual rounds 5 and 6 declared
	// unclosable. It is closable: make the generation exist before the window can
	// open. See renameHostNotingStaleMgmtCert.
	if err := d.renameHostNotingStaleMgmtCert(cfg.System.HostName); err != nil {
		slog.Warn("failed to set hostname", "err", err)
		return
	}

	// Persist to /etc/hostname (DurableState: node identity must survive
	// a power cut so the box keeps its configured name across reboot).
	if err := fsatomic.WriteFileDurable(hostnamePath, []byte(cfg.System.HostName+"\n"), 0644); err != nil {
		slog.Warn("failed to write /etc/hostname", "err", err)
	}
	slog.Info("hostname set", "hostname", cfg.System.HostName)

	// The kernel host name is one of the two identities baked into the DURABLE
	// management TLS cert (#1916 D6), and the cert is never re-minted, so the
	// rename above may have just made it stale. Deliver the diagnosis HERE,
	// inline with the successful rename, rather than anywhere earlier in the
	// apply: the management reconcile that could reload a cert runs EARLY in
	// applyConfigLocked (before the dataplane apply, so a credential revocation
	// survives an aborting commit) and would therefore see the OLD name. This
	// call site is both the only one a plain host-name commit reaches and the
	// only one where the new name is already the truth (#6827).
	//
	// It runs OUTSIDE the fence's hold because the delivery takes staleCertMu
	// itself; recording and attempting stay one path because this is the sole
	// caller of renameHostNotingStaleMgmtCert and it attempts unconditionally.
	d.deliverStaleMgmtCertDiagnosis()
}

// isProcessDisabled checks if a Junos process name is in the disabled list.
func isProcessDisabled(cfg *config.Config, name string) bool {
	for _, p := range cfg.System.DisabledProcesses {
		if p == name {
			return true
		}
	}
	return false
}

// DNS reconciliation moved to daemon_dns.go (#1715): xpf owns
// /etc/resolv.conf as a managed plain file via a single applySem-locked
// reconcileDNS. The former applySystemDNS (resolved drop-in + restart),
// restartResolved, and applyDNSService (disable resolved) were removed —
// their write-then-disable apply order was the dangling-symlink race.
// RenderResolvedDropin remains in pkg/daemon/system for any future
// resolved-owner mode but is no longer wired into the apply path.

// The two xpf-managed chrony files. Vars rather than consts so a test can
// point them at a temp dir and exercise the write/reload/retry-debt paths
// without a real /etc/chrony — the same seam convention sshdConfPath and
// sshKnownHostsPath already use in this file.
var (
	chronySourcesPath   = "/etc/chrony/sources.d/xpf.sources"
	chronyThresholdPath = "/etc/chrony/conf.d/xpf-threshold.conf"
	// #18584: the acquisition-device file. It shares the threshold file's
	// conf.d reload leg: chronyd reads conf.d only at start, so both need
	// the restart that leg falls back to.
	chronyAcquisitionPath = "/etc/chrony/conf.d/xpf-acquisition.conf"
)

// chronyAcqRestartOwed: the acquisition binding was just added, changed or
// removed and no chrony restart has succeeded since. While set (or while a
// binding is on disk) the conf.d leg restarts instead of reloading; cleared
// by a successful restart, so the #6800 retry owner replays a restart, not a
// reload.
var chronyAcqRestartOwed atomic.Bool

// renderChronyAcquisition renders the `bindacqdevice` directive that puts
// chrony's NTP client sockets in the routing instance every configured server
// names (#18584). "" leaves chrony in the default instance.
//
// On a chassis cluster this is what makes NTP work on BOTH nodes: the default
// instance's off-box route leaves through a RETH that only the WAN owner has,
// while the management VRF (fxp0) is present on each node. Measured on loss:
// a query to a public server from the secondary times out in the default
// instance and succeeds with `bindacqdevice vrf-mgmt`.
//
// config.NTPAcquisitionInstance owns the decision (one device for every
// server, or none); the device name is the single routing.VRFDeviceName.
func renderChronyAcquisition(cfg *config.Config) string {
	ri, dev := chronyAcquisitionDevice(cfg)
	if dev == "" {
		return ""
	}
	return fmt.Sprintf("# Managed by xpfd: NTP servers are reached through routing-instance %s (#18584)\nbindacqdevice %s\n", ri, dev)
}

// chronyAcquisitionBindingPresent reports whether the managed acquisition
// file currently carries a binding.
func chronyAcquisitionBindingPresent() bool {
	b, err := os.ReadFile(chronyAcquisitionPath)
	return err == nil && strings.Contains(string(b), "bindacqdevice ")
}

// chronySyncedFn reports whether chronyd currently reports a synchronised
// reference (`Leap status : Normal`). A var so the once-per-process restart's
// skip can be driven without a real chronyd.
var chronySyncedFn = func() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := chronyRunCmd(ctx, "chronyc", "-n", "tracking")
	return err == nil && chronyTrackingSynced(string(out))
}

// chronyLoadedBindingFn reports whether the RUNNING chronyd started after the
// acquisition file was last written, i.e. it read the binding (chrony reads
// conf.d only at start). The start is systemd's ExecMainStartTimestamp for
// chrony.service, read as unix seconds. Review seat AE: "synchronised" alone is not proof —
// an xpfd that wrote the file and died before restarting chrony leaves an old
// chronyd that may still sync through the default instance on the WAN owner.
// A var so the cells can drive it; any read failure answers false (restart).
var chronyLoadedBindingFn = func() bool {
	st, err := os.Stat(chronyAcquisitionPath)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := chronyRunCmd(ctx, "systemctl", "show", "--timestamp=unix", "-p", "ExecMainStartTimestamp", "--value", "chrony")
	if err != nil {
		return false
	}
	started, ok := parseSystemdUnixTimestamp(string(out))
	// Strictly later, at second resolution: a start in the same second as
	// the write is ambiguous, and the safe answer is "restart".
	return ok && started.Unix() > st.ModTime().Unix()
}

// parseSystemdUnixTimestamp parses `systemctl show --timestamp=unix` output
// ("@1793416386"). An empty value (the unit never started) is not ok.
func parseSystemdUnixTimestamp(out string) (time.Time, bool) {
	v := strings.TrimPrefix(strings.TrimSpace(out), "@")
	sec, err := strconv.ParseInt(v, 10, 64)
	if err != nil || sec <= 0 {
		return time.Time{}, false
	}
	return time.Unix(sec, 0), true
}

func chronyTrackingSynced(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(k) == "Leap status" {
			return strings.TrimSpace(v) == "Normal"
		}
	}
	return false
}

// chronyAcquisitionDevice returns the honoured routing instance and its VRF
// device, or ("", "") when chrony stays in the default instance.
func chronyAcquisitionDevice(cfg *config.Config) (string, string) {
	if cfg == nil {
		return "", ""
	}
	ri, ok, _ := config.NTPAcquisitionInstance(cfg)
	if !ok || ri == "" {
		return "", ""
	}
	return ri, routing.VRFDeviceName(ri)
}

// renderChronySources renders the chrony source lines. opts carries the #7132
// per-server modifiers keyed by address; a nil map renders exactly as before.
func renderChronySources(servers []string, opts map[string]config.NTPServerOption) string {
	var b strings.Builder
	for _, server := range servers {
		// #4902 render belt: a leniently-loaded / peer-synced value that is not
		// a bare IP or a safe DNS hostname (e.g. an embedded space carrying a
		// second chrony directive token, or a malformed value) is skipped so it
		// cannot inject an extra source-line token or fail the chrony reload. The
		// strict commit gate (config.ValidateNTPServer) rejects it at commit.
		if err := config.ValidateNTPServer(server); err != nil {
			slog.Warn("skipping invalid NTP server", "server", server, "err", err)
			continue
		}
		// Use "pool" for hostnames and "server" for literal IPs.
		directive := "pool"
		if net.ParseIP(server) != nil {
			directive = "server"
		}
		// #7132: per-server modifiers. Before #7132 these were absorbed into the
		// address list as if they were extra servers, so `prefer` reached this
		// function AS A SERVER NAME and was rendered as its own source line.
		// `version` takes chrony's own spelling. `routing-instance` has no
		// PER-SOURCE chrony equivalent: when every server names the same
		// VRF-backed instance it becomes the global `bindacqdevice`
		// (renderChronyAcquisition, #18584); otherwise the compiler retains it
		// in typed config and emits
		// a commit advisory rather than silently applying it here.
		//
		// #14596: `key` is NEVER rendered. xpf writes no chrony keyfile, so
		// `key <id>` would make chronyd log "Key <id> is missing" and never
		// poll the source. The compiler strips authored keys into
		// NTPServerKeyIDs with a commit warning; this belt covers
		// leniently-loaded / peer-synced options that still carry one.
		opt := opts[server]
		line := fmt.Sprintf("%s %s iburst", directive, server)
		if opt.Version > 0 {
			line += fmt.Sprintf(" version %d", opt.Version)
		}
		if opt.Prefer {
			line += " prefer"
		}
		fmt.Fprintf(&b, "%s\n", line)
	}
	return b.String()
}

// renderChronyPeers renders chrony `peer` lines for NTPPeers (#15709).
func renderChronyPeers(peers []string, opts map[string]config.NTPServerOption) string {
	var b strings.Builder
	for _, peer := range peers {
		if err := config.ValidateNTPServer(peer); err != nil {
			slog.Warn("skipping invalid NTP peer", "peer", peer, "err", err)
			continue
		}
		opt := opts[peer]
		line := fmt.Sprintf("peer %s iburst", peer)
		if opt.Version > 0 {
			line += fmt.Sprintf(" version %d", opt.Version)
		}
		if opt.Prefer {
			line += " prefer"
		}
		fmt.Fprintf(&b, "%s\n", line)
	}
	return b.String()
}

func renderChronyThreshold(threshold int, action string) string {
	if threshold <= 0 || action == "" {
		return ""
	}

	// Only "accept" and "reject" are valid actions. Log and ignore anything else.
	if action != "accept" && action != "reject" {
		slog.Warn("unsupported NTP threshold action, ignoring", "action", action)
		return ""
	}

	// Junos NTP threshold is configured in seconds; chrony directives use
	// seconds as well. "accept" logs offsets beyond the threshold while
	// allowing correction, and "reject" additionally refuses large changes
	// after the initial update.
	var b strings.Builder
	fmt.Fprintf(&b, "logchange %d\n", threshold)
	if action == "reject" {
		fmt.Fprintf(&b, "maxchange %d 1 -1\n", threshold)
	}
	return b.String()
}

func reconcileManagedFile(path, content string) (bool, error) {
	current, err := os.ReadFile(path)
	if err == nil && string(current) == content {
		return false, nil
	}
	if err != nil && !os.IsNotExist(err) {
		return false, fmt.Errorf("read %s: %w", path, err)
	}

	if content == "" {
		removeErr := os.Remove(path)
		if removeErr != nil && !os.IsNotExist(removeErr) {
			return false, fmt.Errorf("remove %s: %w", path, removeErr)
		}
		return removeErr == nil, nil
	}

	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return false, fmt.Errorf("create dir for %s: %w", path, err)
	}
	// AtomicGeneratedConfig: regenerated from active config every apply; a
	// torn file is unacceptable but a power-cut loss self-heals next apply.
	if err := fsatomic.WriteFileAtomic(path, []byte(content), 0644); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	return true, nil
}

// chronyRunCmd runs one chrony runtime-reload shell-out. A package var so the
// per-leg outcome reloadChronyRuntime reports (#6800) can be exercised
// hermetically — the leg outcomes are what the retained reload debt is built
// from, and driving them through a real chronyc/systemctl would make the cells
// depend on whether the dev host happens to run chrony.
//
// WaitDelay is the #1794 post-SIGKILL pipe-drain cap, preserved verbatim from
// the two call sites this replaced.
// chronySourcesReloadTimeout bounds the `chronyc reload sources` leg on its own,
// inside reloadChronyRuntime's 15s aggregate. See the call site for why.
var chronySourcesReloadTimeout = 5 * time.Second

var chronyRunCmd = func(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 5 * time.Second
	return cmd.CombinedOutput()
}

// chronyReloadOutcome reports which REQUESTED chrony reload legs did not
// complete (#6800). A leg that was not requested is never reported as failed,
// so the caller can assign the outcome straight onto the retained debt.
type chronyReloadOutcome struct {
	sourcesFailed   bool
	thresholdFailed bool
}

// reloadChronyRuntime drives the chrony runtime reload for the legs whose
// managed file changed, and REPORTS which of those legs failed.
//
// #6800: it used to return nothing. The two managed files had already been
// written by the time it ran, so a failed reload left the on-disk state
// converged and the running chrony stale, and the next apply's `changed` flags
// (computed against the converged files) were false — the debt was erased and
// the reload was never retried. The outcome returned here is what the caller
// latches so the retry owner can replay it.
func reloadChronyRuntime(sourcesChanged, thresholdChanged bool) chronyReloadOutcome {
	var out chronyReloadOutcome
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if sourcesChanged {
		// The sources leg gets its OWN bounded context. Sharing the aggregate
		// deadline meant a single hung `chronyc` could consume all 15s, leaving
		// every threshold fallback below to run against an already-expired
		// context and fail instantly — 15 seconds of apply latency buying no
		// convergence on either leg, and a threshold reload that was never
		// really attempted. Bounding it separately keeps the aggregate as the
		// ceiling while guaranteeing the fallbacks a share.
		srcCtx, srcCancel := context.WithTimeout(ctx, chronySourcesReloadTimeout)
		defer srcCancel()
		if cmdOut, err := chronyRunCmd(srcCtx, "chronyc", "reload", "sources"); err != nil {
			slog.Warn("failed to reload chrony sources; will retry", "err", err, "output", string(cmdOut))
			out.sourcesFailed = true
		}
	}

	if !thresholdChanged {
		return out
	}

	commands := [][]string{
		{"systemctl", "reload", "chrony"},
		{"systemctl", "reload", "chronyd"},
		{"systemctl", "restart", "chrony"},
		{"systemctl", "restart", "chronyd"},
	}
	// #18584: `bindacqdevice` (and the makestep window) take effect only at
	// chronyd start. The reload attempts above "work" today only because
	// Ubuntu's chrony.service has no ExecReload and they fail through to a
	// restart; a unit that gained one would report the reload done while
	// chronyd kept its unbound sockets. With a binding on disk, restart.
	if chronyAcquisitionBindingPresent() || chronyAcqRestartOwed.Load() {
		commands = commands[2:]
	}
	for _, cmd := range commands {
		if cmdOut, err := chronyRunCmd(ctx, cmd[0], cmd[1:]...); err == nil {
			if cmd[1] == "restart" {
				chronyAcqRestartOwed.Store(false)
			}
			return out
		} else {
			slog.Debug("chrony config reload attempt failed", "cmd", strings.Join(cmd, " "), "err", err, "output", string(cmdOut))
		}
	}
	slog.Warn("failed to reload chrony threshold config; will retry")
	out.thresholdFailed = true
	return out
}

// applySystemNTP configures chrony from system { ntp } config.
// Writes per-server source lines to /etc/chrony/sources.d/xpf.sources and
// optional threshold directives to /etc/chrony/conf.d/xpf-threshold.conf.
func (d *Daemon) applySystemNTP(cfg *config.Config) {
	// #6800: fold in any reload a previous apply still owes. The managed files
	// are already converged, so this apply's own change flags cannot re-derive
	// that debt — the ONLY record of it is what the failing reload latched.
	sourcesOwed, thresholdOwed := d.chronyReloadOwed()

	if isProcessDisabled(cfg, "ntp") {
		sourcesChanged, err := reconcileManagedFile(chronySourcesPath, "")
		if err != nil {
			slog.Warn("failed to remove chrony sources", "err", err)
		}
		thresholdChanged, err := reconcileManagedFile(chronyThresholdPath, "")
		if err != nil {
			slog.Warn("failed to remove chrony threshold config", "err", err)
		}
		acqChanged, err := reconcileManagedFile(chronyAcquisitionPath, "")
		if err != nil {
			slog.Warn("failed to remove chrony acquisition-device config", "err", err)
		}
		if acqChanged {
			chronyAcqRestartOwed.Store(true)
		}
		thresholdChanged = thresholdChanged || acqChanged
		sourcesChanged = sourcesChanged || sourcesOwed
		thresholdChanged = thresholdChanged || thresholdOwed
		if sourcesChanged || thresholdChanged {
			d.noteChronyReloadResult(chronyReloadFn(sourcesChanged, thresholdChanged))
			slog.Info("NTP disabled; chrony managed configuration removed")
		}
		return
	}

	sourcesChanged, err := reconcileManagedFile(chronySourcesPath, renderChronySources(cfg.System.NTPServers, cfg.System.NTPServerOptions)+renderChronyPeers(cfg.System.NTPPeers, cfg.System.NTPPeerOptions))
	if err != nil {
		slog.Warn("failed to reconcile chrony sources", "err", err)
		return
	}
	thresholdChanged, err := reconcileManagedFile(chronyThresholdPath, renderChronyThreshold(cfg.System.NTPThreshold, cfg.System.NTPThresholdAction))
	if err != nil {
		slog.Warn("failed to reconcile chrony threshold config", "err", err)
		return
	}
	acq := renderChronyAcquisition(cfg)
	acqChanged, err := reconcileManagedFile(chronyAcquisitionPath, acq)
	if err != nil {
		slog.Warn("failed to reconcile chrony acquisition-device config", "err", err)
		return
	}
	if acqChanged {
		chronyAcqRestartOwed.Store(true)
	}
	// #18584: the bound device is the VRF this daemon creates, so a chronyd
	// that started before it existed (every boot: chrony.service does not
	// order after xpfd) may hold client sockets it could not bind. Restart
	// chrony once per daemon process after the first apply that renders a
	// binding — this tail runs after the VRFs are applied. It also re-opens
	// chrony's `makestep` window, so a node that booted from a lagging RTC
	// is stepped as soon as the bound source answers.
	//
	// Review seat AE: skip it when chrony already reports a synchronised
	// reference AND the running chronyd started after the binding file was
	// written (so it loaded it) — its bound sockets work, and a gratuitous restart
	// leaves it "Not synchronised" for ~10 s, which the local clock monitor
	// raises as a CRITICAL alarm and a pending `commit confirmed` recovery
	// reads as a clock fault, and re-opens the makestep window for nothing.
	if acq != "" && !d.chronyAcqStartRestarted {
		if !acqChanged && chronySyncedFn() && chronyLoadedBindingFn() {
			d.chronyAcqStartRestarted = true
		} else {
			acqChanged = true
		}
	}
	thresholdChanged = thresholdChanged || acqChanged
	sourcesChanged = sourcesChanged || sourcesOwed
	thresholdChanged = thresholdChanged || thresholdOwed
	if !sourcesChanged && !thresholdChanged {
		return
	}

	d.noteChronyReloadResult(chronyReloadFn(sourcesChanged, thresholdChanged))
	// Requested is enough: a failed restart latches the conf.d reload debt,
	// and the #6800 retry owner replays it until it succeeds.
	if acq != "" && thresholdChanged {
		d.chronyAcqStartRestarted = true
	}
	slog.Info("NTP config applied via chrony",
		"servers", cfg.System.NTPServers,
		"acquisition_device", func() string { _, dev := chronyAcquisitionDevice(cfg); return dev }(),
		"threshold", cfg.System.NTPThreshold,
		"action", cfg.System.NTPThresholdAction)
}

// applyKernelTuning sets kernel sysctl parameters from config.
// Handles system { no-redirects } and system { internet-options }.
func (d *Daemon) applyKernelTuning(cfg *config.Config) {
	d.applyKernelTuningWithDataplaneOK(cfg, true)
}

func (d *Daemon) applyKernelTuningWithDataplaneOK(cfg *config.Config, dataplaneOK bool) {
	// Linux's `all` setting does not disable IPv6 Redirect acceptance on
	// existing interfaces. Apply the posture to every current sysctl
	// interface, and remember it so transit-gate ip_forward writes can
	// re-assert it after Linux resets the IPv4 defaults.
	reconcileNoRedirects(cfg.System.NoRedirects)

	// system { internet-options { no-ipv6-reject-zero-hop-limit; } }
	// #16841 (correcting #15707): this knob admits hop-limit-0 IPv6
	// packets addressed to the local host; by default they are
	// dropped. The dataplane enforces it from the snapshot
	// (ForwardingState.no_ipv6_reject_zero_hop_limit) and the shim
	// ctrl flag; transit Time Exceeded stays unconditional.
	// The kernel sysctl path must NOT be touched: writing 0 to
	// /proc/sys/net/ipv6/icmp/ratelimit DISABLES ICMPv6 error rate
	// limiting entirely (0 = unlimited in icmpv6_xrlim_allow), the
	// opposite of suppressing one error class, and the old code never
	// restored it on unset. Reconcile the knob back to the kernel
	// default (1000 ms) whenever this daemon previously zeroed it, so
	// deleting the stanza — or never having set it after an older
	// binary zeroed it — leaves rate limiting intact.
	reconcileICMPv6Ratelimit()

	// Kernel TRANSIT forwarding, gated on the arm (#5275) and, since #9725, a
	// live XDP link proven by a fresh kernel census.
	//
	// This tail runs on every apply, so it is also a useful latency path, but
	// the periodic tick remains authoritative for changes that happen outside
	// apply/writer call sites. Only a completed dataplane apply (dataplaneOK)
	// may recover an apply-stage coverage disarm (#19118).
	d.evaluateArmCoverageWithRearm("apply", dataplaneOK)
	d.reassertTransitGate("apply-tail")
}

// icmpv6RatelimitPath is the kernel ICMPv6 error rate-limit knob
// (milliseconds; 0 = unlimited). Overridable in tests.
var icmpv6RatelimitPath = "/proc/sys/net/ipv6/icmp/ratelimit"

// defaultICMPv6Ratelimit is the kernel default (1000 ms, net/ipv6/icmp.c).
const defaultICMPv6Ratelimit = "1000"

// reconcileICMPv6Ratelimit repairs the damage the pre-#15707
// applyKernelTuning did: it wrote "0" (rate limiting DISABLED) when
// `no-ipv6-reject-zero-hop-limit` was set and never restored it. If the
// knob is still at 0, restore the kernel default; any other value is
// the operator's/kernel's own and is left alone. Best-effort: a failed
// write is logged, never fatal to the apply.
func reconcileICMPv6Ratelimit() {
	current, err := fsatomic.ReadKernelKnob(icmpv6RatelimitPath)
	if err != nil {
		return
	}
	if current != "0" {
		return
	}
	if _, err := fsatomic.WriteKernelKnob(icmpv6RatelimitPath, defaultICMPv6Ratelimit); err != nil {
		slog.Warn("failed to restore sysctl", "path", icmpv6RatelimitPath, "err", err)
	}
}

// sshKnownHostsPath is the OpenSSH global known-hosts file xpfd owns and fully
// rewrites from security { ssh-known-hosts }. Overridable in tests so the
// write/remove side effects can be exercised against a temp dir.
var sshKnownHostsPath = "/etc/ssh/ssh_known_hosts"

// sshKnownHostsHeader marks the file as xpf-owned. Both the write path and the
// empty-desired-state removal path key off this exact string: the daemon
// rewrites the file only when it renders content, and removes it only when the
// on-disk file begins with this header — never a hand-maintained/foreign
// ssh_known_hosts.
const sshKnownHostsHeader = "# Managed by xpfd — do not edit\n"

// applySSHKnownHosts writes /etc/ssh/ssh_known_hosts from
// security { ssh-known-hosts { host ... } } config. When the desired trust is
// cleared (no configured hosts) the xpf-owned file is REMOVED, so a revoked or
// compromised host key can never outlive the config that trusted it (#5112):
// applied durable trust must not outlive desired trust. The removal is
// ownership-guarded — a file lacking the managed header is left untouched.
//
// #14692/#16770: every host/type/key is validated before rendering via the
// shared pkg/config validators (also enforced at strict commit, #16770).
// Wildcard or @cert-authority/@revoked hosts, negations, malformed
// [host]:port forms, unknown key types, type/key mismatches, and
// non-canonical key blobs are skipped fail-closed with a warning naming
// host and type (never the key). If entries were configured but none
// validate, the managed file is REMOVED (#16770, restoring #5112):
// keeping it would let a revoked key outlive the replacement config —
// the #14692 "leave untouched" direction was the unsafe one for
// revocation, however the invalid input arrived (tolerant load,
// peer-sync, or a pre-#16770 persisted config).
func (d *Daemon) applySSHKnownHosts(cfg *config.Config) {
	path := sshKnownHostsPath
	if len(cfg.Security.SSHKnownHosts) == 0 {
		removeManagedSSHKnownHosts(path)
		return
	}
	var hosts []string
	for h := range cfg.Security.SSHKnownHosts {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	var buf strings.Builder
	buf.WriteString(sshKnownHostsHeader)
	valid, skipped := 0, 0
	for _, host := range hosts {
		hostOK := config.ValidSSHKnownHostField(host)
		for _, key := range cfg.Security.SSHKnownHosts[host] {
			if !hostOK {
				skipped++
				slog.Warn("skipping ssh known-host entry with invalid host", "host", host, "type", key.Type)
				continue
			}
			sshType, blob, ok := config.ValidSSHKnownHostKey(key)
			if !ok {
				skipped++
				slog.Warn("skipping ssh known-host entry with invalid key", "host", host, "type", key.Type)
				continue
			}
			fmt.Fprintf(&buf, "%s %s %s\n", host, sshType, blob)
			valid++
		}
	}
	if valid == 0 {
		slog.Warn("ssh known hosts: no valid entries; removing managed file to revoke stale trust", "skipped", skipped)
		removeManagedSSHKnownHosts(path)
		return
	}
	content := buf.String()
	current, _ := os.ReadFile(path)
	if string(current) == content {
		return
	}
	// AtomicGeneratedConfig (D2b): regenerated from declarative config and
	// governs only outbound host-key verification — a torn/lost file
	// re-renders next apply; no power-loss durability needed.
	if err := fsatomic.WriteFileAtomic(path, []byte(content), 0644); err != nil {
		slog.Warn("failed to write ssh known hosts", "err", err)
		return
	}
	slog.Info("SSH known hosts written", "hosts", len(cfg.Security.SSHKnownHosts), "entries", valid, "skipped", skipped)
}

// removeManagedSSHKnownHosts removes the xpf-owned ssh_known_hosts file when
// the desired trust is empty. It deletes the file ONLY when the on-disk
// content begins with the managed header, so a hand-maintained or otherwise
// foreign ssh_known_hosts is never touched. An absent file is a no-op.
//
// Unlike the write path (fsatomic.WriteFileAtomic — no fsync, because a
// lost-on-power-cut rewrite simply re-renders the SAME trust next apply), the
// removal is the DANGEROUS direction: a lost unlink would resurrect a revoked,
// now-untrusted host key on reboot. So the parent directory is fsynced after
// the unlink to make the removal durable across power loss.
func removeManagedSSHKnownHosts(path string) {
	current, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			slog.Warn("failed to read ssh known hosts for removal", "path", path, "err", err)
		}
		return
	}
	if !strings.HasPrefix(string(current), sshKnownHostsHeader) {
		// Foreign / hand-maintained file — not ours to delete.
		return
	}
	if err := os.Remove(path); err != nil {
		if !os.IsNotExist(err) {
			slog.Warn("failed to remove ssh known hosts", "path", path, "err", err)
		}
		return
	}
	if err := fsatomic.SyncDir(filepath.Dir(path)); err != nil {
		slog.Warn("failed to fsync dir after ssh known hosts removal", "path", path, "err", err)
	}
	slog.Info("SSH known hosts cleared; managed file removed", "path", path)
}

// zoneinfoRoot is the directory tree a `system time-zone` value may reference.
// The /etc/localtime symlink target MUST resolve to a path within this root.
const zoneinfoRoot = "/usr/share/zoneinfo"

// zoneinfoTarget builds the /etc/localtime symlink target for the given
// time-zone value and reports whether it stays within zoneinfoRoot. It is the
// #5011 render belt: even if a traversal value ("../../etc/shadow") slips past
// the commit-time config.ValidateTimeZone gate on the tolerant load /
// peer-sync path (#1960), the daemon refuses to point /etc/localtime outside
// the zoneinfo tree. filepath.Join cleans the joined path (collapsing any ".."
// segments), so the containment test runs on the resolved target rather than
// the raw string; for a legitimate zone (America/Los_Angeles, UTC, Etc/GMT+5)
// the result is byte-identical to the old "/usr/share/zoneinfo/" + tz concat,
// so the symlink idempotence compare is unaffected.
func zoneinfoTarget(tz string) (string, bool) {
	// An empty or absolute value is never a legitimate zone. filepath.Join
	// would otherwise re-root an absolute value into the tree ("/etc/passwd"
	// -> "/usr/share/zoneinfo/etc/passwd"), silently reinterpreting it; refuse
	// it outright so the belt's rejection set matches ValidateTimeZone.
	if tz == "" || filepath.IsAbs(tz) {
		return "", false
	}
	target := filepath.Join(zoneinfoRoot, tz)
	rel, err := filepath.Rel(zoneinfoRoot, target)
	if err != nil {
		return "", false
	}
	// rel == "." means tz resolved to the root itself ("."), which is a
	// directory, not a zone file; a ".." or "../" prefix means it escaped.
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", false
	}
	return target, true
}

// applyTimezone sets the system timezone from system { time-zone } config.
func (d *Daemon) applyTimezone(cfg *config.Config) {
	if cfg.System.TimeZone == "" {
		return
	}

	// #1916 Step 2b r4 case-split. The /etc/localtime symlink and the
	// /etc/timezone file are two pieces of the same setting; a prior crash
	// between the symlink write and the file write could leave them
	// inconsistent. The old code returned early whenever the symlink alone
	// matched, so a stale /etc/timezone would never be repaired (AGY r2 #3).
	// The naive fix (require BOTH to match before skipping, else fall
	// through) re-ran os.Remove("/etc/localtime")+Symlink even when the
	// symlink was already correct — a crash after the Remove would break a
	// correct symlink (Codex r3). So split the cases explicitly: only touch
	// the symlink when it is wrong; always (re)write /etc/timezone when its
	// content differs, including when the symlink was already correct.
	current, _ := os.Readlink("/etc/localtime")
	// #5011 render belt: resolve the symlink target and refuse to create
	// /etc/localtime if it escapes the zoneinfo root. The commit-time
	// ValidateTimeZone gate rejects a `..`/absolute value, but #1960
	// downgrades that to a warning on the tolerant load / peer-sync path, so
	// this fail-closed check is the real boundary against a traversal target.
	target, ok := zoneinfoTarget(cfg.System.TimeZone)
	if !ok {
		slog.Warn("refusing time-zone: symlink target escapes zoneinfo root",
			"timezone", cfg.System.TimeZone)
		return
	}

	tzContent := cfg.System.TimeZone + "\n"
	tzCurrent, _ := os.ReadFile("/etc/timezone")
	tzMatches := string(tzCurrent) == tzContent

	// Case 1: both pieces already correct → nothing to do.
	if current == target && tzMatches {
		return
	}

	// Verify the zoneinfo file exists before mutating anything.
	if _, err := os.Stat(target); err != nil {
		slog.Warn("invalid timezone", "timezone", cfg.System.TimeZone, "err", err)
		return
	}

	// Case 2: only re-run the symlink mutation when localtime is wrong; do
	// NOT remove an already-correct symlink (that opens a crash window).
	if current != target {
		os.Remove("/etc/localtime")
		if err := os.Symlink(target, "/etc/localtime"); err != nil {
			slog.Warn("failed to set timezone", "err", err)
			return
		}
	}

	// Case 3: always write /etc/timezone (AtomicGeneratedConfig) whenever
	// its content differs — including the symlink-already-correct branch,
	// which is how a "timezone-only stale" state gets repaired without
	// touching the good symlink.
	if !tzMatches {
		if err := fsatomic.WriteFileAtomic("/etc/timezone", []byte(tzContent), 0644); err != nil {
			slog.Warn("failed to write /etc/timezone", "err", err)
			return
		}
	}
	slog.Info("timezone set", "timezone", cfg.System.TimeZone)
}

// applySystemSyslog configures system-level syslog forwarding from
// system { syslog { host ... } } config. This forwards daemon log
// messages (Go slog) to remote syslog servers.
// syslogHostMinSeverity computes the SyslogClient.MinSeverity threshold for
// one syslog host from its `<facility> <severity>` selectors. It returns 0
// (no filter / send-all) when no APPLICABLE entry names a severity, matching
// the SyslogClient zero value.
//
// stampedFacility is the numeric facility code this host's client will stamp
// into every record it emits (SyslogClient.Facility, chosen by the caller from
// the authored selector list). It is the key, and it is what makes the
// selection Junos-shaped rather than a blind fold.
//
// #5797 — WHICH SELECTORS APPLY. Junos evaluates `<facility> <severity>`
// pairs INDEPENDENTLY: `daemon info; authorization critical` forwards daemon
// records at info-or-higher and authorization records at critical-or-higher.
// This function previously folded every pair to the single most restrictive
// severity, so that config filtered the WHOLE destination at critical and
// silently dropped the daemon notice/info records the operator explicitly
// asked for. `daemon info; authorization none` was worse: `none` outranks
// everything, so ONE selector naming a facility this client never emits
// silenced the entire destination.
//
// A selector can only match a record whose facility it names. Every record
// this client sends carries stampedFacility, so a selector resolving to a
// DIFFERENT facility code matches nothing this client will ever send and must
// not constrain it. Only two kinds of selector apply:
//
//   - the `any` wildcard (FacilityIsWildcard), which matches every record;
//   - a selector whose facility resolves to stampedFacility.
//
// Resolution is by numeric CODE, not by authored name, because the code is
// what appears in the wire PRI. Unmapped Junos names all resolve to local0
// (ParseFacility's fallback, warned about at the call site), so a host that
// actually stamps local0 is correctly constrained by them — the selector and
// the emitted record genuinely share a facility on the wire.
//
// Junos more-specific-wins: when at least one exact-code selector applies, the
// `any` wildcard does NOT also constrain the threshold. Two selectors naming
// the SAME code are a genuine conflict on one facility and still fold to the
// most restrictive of the two.
//
// RESIDUAL (tracked separately, NOT fixed here): a client carries one facility,
// so a host naming two mappable facilities can still only honor one of them,
// and which one is stamped depends on selector order. Honoring both needs a
// source facility on the event envelope and per-facility routing.
//
// ParseSeverity maps ALL ten Junos severities (#5314): emergency
// (SeverityEmergency), alert/critical/error/warning/notice/info/debug (raw
// RFC levels), plus any (0 = send-all) and none (SeverityNone = send-nothing).
// The prior inline guard tested `if sev > 0`, which silently dropped
// emergency/critical/alert/notice/debug/none (ParseSeverity returned 0 for
// them), so `host H <facility> critical` left MinSeverity at the 0 send-all
// sentinel and over-forwarded info/warning/error records the operator never
// authorized.
func syslogHostMinSeverity(facilities []config.SyslogFacility, stampedFacility int) int {
	exact := 0 // fold of selectors naming stampedFacility
	exactSet := false
	wild := 0 // fold of `any` selectors
	wildSet := false

	for _, f := range facilities {
		if f.Severity == "" {
			continue
		}
		sev := logging.ParseSeverity(f.Severity)
		switch {
		case logging.FacilityIsWildcard(f.Facility):
			if !wildSet {
				wild, wildSet = sev, true
			} else {
				wild = logging.MoreRestrictiveMinSeverity(wild, sev)
			}
		case logging.ParseFacility(f.Facility) == stampedFacility:
			if !exactSet {
				exact, exactSet = sev, true
			} else {
				exact = logging.MoreRestrictiveMinSeverity(exact, sev)
			}
		}
		// Any other selector names a facility this client never emits. It
		// matches nothing here, so it contributes nothing — that is the whole
		// #5797 correction.
	}

	// Junos more-specific-wins: an exact selector displaces the wildcard.
	if exactSet {
		return exact
	}
	if wildSet {
		return wild
	}
	return 0 // no applicable selector named a severity: send-all
}

func (d *Daemon) applySystemSyslog(cfg *config.Config) {
	if d.slogHandler == nil {
		return
	}

	if cfg.System.Syslog == nil || len(cfg.System.Syslog.Hosts) == 0 {
		d.slogHandler.SetClients(nil)
		d.systemSyslogForgetCached(nil)
		d.systemSyslogHashSet = false
		d.setSystemSyslogRetryOwed(false)
		return
	}

	// #16767 IDEMPOTENCE GATE: the system-syslog twin of the
	// syslogClientFingerprint gate in applySyslogConfig (#9326). The
	// early return needs ALL of: a latched fingerprint, a fingerprint
	// match, no retry debt, and the handler still holding exactly the
	// cached set — drifted installed pointers (foreign SetClients,
	// ShutdownTimeout drain) must never be certified by the hash alone.
	// Computed and checked; a fingerprint failure fails OPEN (rebuild).
	syslogFP, syslogFPOK := systemSyslogFingerprint(cfg)
	fingerprintMatch := syslogFPOK && d.systemSyslogHashSet && syslogFP == d.systemSyslogHash
	pendingSystemHash, pendingSystemHashOK := syslogFP, syslogFPOK
	gateHeld := false
	if fingerprintMatch && !d.systemSyslogRetryOwed() {
		d.systemSyslogBuiltMu.Lock()
		cached := make([]*logging.SyslogClient, 0, len(d.systemSyslogBuiltByKey))
		fpOK := true
		for _, host := range cfg.System.Syslog.Hosts {
			if host == nil {
				fpOK = false
				break
			}
			key := systemSyslogHostKey(host)
			c, present := d.systemSyslogBuiltByKey[key]
			if !present || c == nil || c.Closed() || d.systemSyslogBuiltFP[key] == "" {
				fpOK = false
				break
			}
			cached = append(cached, c)
		}
		d.systemSyslogBuiltMu.Unlock()
		if fpOK {
			installed := d.slogHandler.Clients()
			if len(installed) == len(cached) {
				same := true
				for i := range cached {
					if installed[i] != cached[i] {
						same = false
						break
					}
				}
				if same {
					gateHeld = true
				}
			}
		}
	}

	// #5797/#6829: facility diagnostics are pure config reads and fire
	// on EVERY apply, gate-held or not — production warns once per
	// apply today, so the gate scopes the client rebuild alone.
	derived := make([]struct {
		facility    int
		hasMin      bool
		minSeverity int
	}, len(cfg.System.Syslog.Hosts))
	for i, host := range cfg.System.Syslog.Hosts {
		if host == nil {
			continue
		}
		facility, hasMin, minSev := systemSyslogHostDerived(host)
		derived[i].facility = facility
		derived[i].hasMin = hasMin
		derived[i].minSeverity = minSev
		warnSystemSyslogHostSelectors(host, facility)
	}

	if gateHeld {
		return
	}

	// First vetted apply after boot/restart: adopt any pre-installed
	// clients into the cache (see systemSyslogSeedCacheIfEmpty).
	// Seeded entries carry an empty fingerprint, so they never match
	// a real fingerprint below and are always re-dialed/superseded
	// on this apply; seeding records the per-host association only
	// and does not keep a seeded client alive across the swap.
	d.systemSyslogSeedCacheIfEmpty(cfg)
	// The gate can fail open after a foreign handler replacement or shutdown
	// drain. Only still-installed clients are eligible for per-host reuse.
	d.systemSyslogForgetCachedNotInstalled(d.slogHandler.Clients())

	var clients []*logging.SyslogClient
	skippedSystem15231 := 0
	keepKeys := make(map[string]bool, len(cfg.System.Syslog.Hosts))
	for i, host := range cfg.System.Syslog.Hosts {
		if host == nil {
			skippedSystem15231++
			continue
		}
		key := systemSyslogHostKey(host)
		keepKeys[key] = true
		fp := systemSyslogHostFingerprint(host, derived[i].facility, derived[i].minSeverity)
		if cached := d.systemSyslogCachedClient(key, fp); cached != nil {
			clients = append(clients, cached)
			continue
		}
		// #4303 S-1: honor `host <h> port <n>` and `source-address <ip>`.
		c, err := newSystemSyslogClientFn(host.Address, systemSyslogHostPort(host), host.SourceAddress)
		if err != nil || c == nil {
			if err == nil {
				err = fmt.Errorf("syslog: client constructor returned nil client")
			}
			skippedSystem15231++
			slog.Warn("failed to create system syslog client",
				"host", host.Address, "err", err)
			// The failed build omits this key from the preserving install, which
			// closes any previously cached client for it. Evict that cache entry
			// regardless of its old fingerprint: a later revert must dial a new
			// client instead of resurrecting the now-closed pointer.
			d.systemSyslogBuiltMu.Lock()
			delete(d.systemSyslogBuiltByKey, key)
			delete(d.systemSyslogBuiltFP, key)
			d.systemSyslogBuiltMu.Unlock()
			continue
		}

		c.Facility = derived[i].facility
		if derived[i].hasMin {
			c.MinSeverity = derived[i].minSeverity
		}
		d.systemSyslogCacheClient(key, fp, c)
		clients = append(clients, c)
		slog.Info("system syslog forwarding configured",
			"host", host.Address, "facility", c.Facility)
	}

	// A duplicate key can put the same client pointer in clients twice.
	// One physical client per key: dedup, keeping the first occurrence.
	seen := make(map[*logging.SyslogClient]bool, len(clients))
	deduped := clients[:0]
	for _, c := range clients {
		if seen[c] {
			continue
		}
		seen[c] = true
		deduped = append(deduped, c)
	}
	clients = deduped

	// Drop cache entries for hosts no longer configured (before the
	// install, mirroring the stream path). Their installed clients are
	// closed by the preserving install below.
	d.systemSyslogForgetCached(keepKeys)

	// #16767: a partial build must NOT latch the fingerprint — the
	// next apply (or the 30 s retry) then rebuilds only the unbuilt
	// hosts, and the preserving install keeps the healthy ones open.
	// This is the #14597 latch rule, applied to the system surface.
	if skippedSystem15231 == 0 {
		if pendingSystemHashOK {
			d.systemSyslogHash, d.systemSyslogHashSet = pendingSystemHash, true
		} else {
			d.systemSyslogHashSet = false
		}
	} else {
		d.systemSyslogHashSet = false
	}
	d.setSystemSyslogRetryOwed(skippedSystem15231 > 0)
	installSystemSyslogClientsPreserving(d, clients)
}

func (d *Daemon) systemSyslogRetryOwed() bool { return d.systemSyslogRetryDebt.Load() }

func (d *Daemon) setSystemSyslogRetryOwed(owed bool) { d.systemSyslogRetryDebt.Store(owed) }

// rsyslogConfDir is the directory holding the xpf-managed rsyslog drop-ins. A
// var rather than a literal so a test can reconcile against a temp dir instead
// of the host's real /etc/rsyslog.d.
var rsyslogConfDir = "/etc/rsyslog.d"

// applySyslogFiles writes rsyslog drop-in configs for system { syslog { file ... } }
// destinations. Each file entry generates a rule that directs matching
// facility/severity messages to /var/log/<name>.
func (d *Daemon) applySyslogFiles(cfg *config.Config) {
	confDir := rsyslogConfDir
	prefix := "10-xpf-"

	desired := syslogDropinContents(cfg, prefix)

	// Reconcile the on-disk managed drop-ins against `desired`. A removal OR a
	// (re)write flips `changed`, which gates the single restart below.
	changed := reconcileSyslogDropins(confDir, prefix, desired)

	// #6800: the `changed` gate alone erased the debt of a FAILED restart. The
	// reconcile above had already converged the drop-ins, so once a restart
	// failed, every later apply compared desired against the converged files,
	// saw no change, skipped the restart, and rsyslog kept serving the previous
	// ruleset — records still flowing to a destination the operator removed —
	// until an unrelated syslog edit or a reboot. The retained debt is the only
	// record of that owed restart, so it joins the gate here (the prompt path)
	// and is re-driven by serviceReloadDebtReassertLoop (the always-on path).
	if changed || d.rsyslogRestartOwed() {
		out, err := rsyslogRestartFn()
		d.noteRsyslogRestartResult(err)
		if err != nil {
			slog.Error("failed to restart rsyslog; the managed drop-ins are on disk "+
				"but rsyslog has not re-read them — will retry",
				"err", err, "output", strings.TrimSpace(string(out)))
		} else {
			slog.Info("rsyslog file configs applied", "files", len(desired))
		}
	}
}

// syslogDropinContents renders the xpf-managed rsyslog drop-ins for the
// `system syslog file` and `system syslog user` destinations, keyed by drop-in
// filename. It is the RENDER path: every value that reaches an rsyslog
// selector line is validated here, and a destination that fails validation is
// OMITTED from the returned map — which makes the caller's reconcile REMOVE any
// drop-in a previous apply wrote for it, rather than merely declining to
// rewrite it.
//
// Split out of applySyslogFiles (#5797 review) so the belts below are testable
// at the site that actually consults them. Testing syslogSelectorFacilitySafe
// / syslogSelectorSeveritySafe in isolation proves the predicates, not that the
// render path calls them; that gap is exactly how a belt gets deleted with a
// green suite.
// syslog_selector_render_5797_test.go drives this function.
func syslogDropinContents(cfg *config.Config, prefix string) map[string]string {
	desired := make(map[string]string) // filename -> content
	if cfg.System.Syslog != nil {
		for _, f := range cfg.System.Syslog.Files {
			if f.Name == "" {
				continue
			}
			// #4902 render belt: the name is formatted into /var/log/<name> and
			// the drop-in filename 10-xpf-<name>.conf. Skip a leniently-loaded /
			// peer-synced name with a path separator / `..` / whitespace /
			// control char so it cannot escape /var/log or inject an rsyslog
			// directive. The strict commit gate (config.ValidateSyslogFileName)
			// rejects it at commit.
			if err := config.ValidateSyslogFileName(f.Name); err != nil {
				slog.Warn("skipping invalid syslog file destination", "name", f.Name, "err", err)
				continue
			}
			// #5797 render belt: the facility and severity tokens are
			// interpolated VERBATIM into the rsyslog selector below — the very
			// line #4902 already belts the file NAME for. #4902 stopped one
			// field short: a selector metacharacter or control byte in either
			// token escapes the intended selector and injects rsyslog
			// configuration. Shape-check both, and skip the destination rather
			// than write a drop-in built from an unsafe token.
			//
			// The two tokens have DIFFERENT reachability, and the facility is
			// the worse one. The severity is a typed enum leaf at commit
			// (syslogFacilitySeverityLeaf -> ValidateEnum(junosSyslogSeverities)),
			// so an unsafe severity only arrives on the tolerant load /
			// peer-sync path, like #4902's fields. The FACILITY is the schema's
			// wildcard KEY and carries NO key validator, so
			// `set system syslog file audit "daemon;*.* /tmp/pwn" info` passes
			// SchemaValidate, compiles, and lands here verbatim from an ORDINARY
			// operator commit. This belt is the only thing between that string
			// and a written rsyslog directive.
			// TestSyslogRenderUnsafeFacilityIsLoadReachable_5797 pins that
			// chain end to end.
			//
			// This is deliberately a SHAPE check, not a facility-name allowlist.
			// Closing the name set requires first reconciling the Junos facility
			// vocabulary (`authorization`, `kernel`, `interactive-commands`, ...)
			// against the BSD/rsyslog names the runtime maps (`auth`, `kern`,
			// ...) — an operator-visible mapping decision tracked on #5797, not
			// something to guess at here. The shape check is correct regardless
			// of how that lands.
			//
			// The shape is POSITION-AWARE: rsyslog's facility position takes a
			// comma list and a bare `*`, its priority position takes `*` and the
			// `=`/`!`/`!=` modifiers, and neither position's native syntax is
			// the other's. One allowlist applied to both would have to be the
			// intersection, which drops working destinations.
			selector, ok := renderSyslogSelectorList(f.Selectors, "file", f.Name)
			if !ok {
				continue
			}
			logPath := fmt.Sprintf("/var/log/%s", f.Name)

			content := fmt.Sprintf("# Managed by xpf — do not edit\n%s\t%s\n", selector, logPath)
			confFile := prefix + f.Name + ".conf"
			desired[confFile] = content
		}
		// Syslog user destinations: forward to logged-in users via rsyslog omusrmsg
		for _, u := range cfg.System.Syslog.Users {
			if u.User == "" {
				continue
			}
			// #4902 render belt: the user token is formatted into the drop-in
			// filename and the rsyslog `:omusrmsg:<user>` directive. Skip a
			// leniently-loaded / peer-synced value that is not '*' or a safe
			// account name. The strict commit gate (config.ValidateSyslogUser)
			// rejects it at commit.
			if err := config.ValidateSyslogUser(u.User); err != nil {
				slog.Warn("skipping invalid syslog user destination", "user", u.User, "err", err)
				continue
			}
			// #5797 render belt: same rsyslog-selector interpolation as the file
			// destinations above, and the same asymmetry — the severity is
			// enum-gated at commit, the facility is an unvalidated wildcard KEY
			// and reaches here verbatim from an ordinary commit. Same
			// position-aware pair of predicates, deliberately kept identical to
			// the file site: a destination that renders as a file must render as
			// a user, and vice versa.
			selector, ok := renderSyslogSelectorList(u.Selectors, "user", u.User)
			if !ok {
				continue
			}
			target := u.User // "*" means all logged-in users
			content := fmt.Sprintf("# Managed by xpf — do not edit\n%s\t:omusrmsg:%s\n", selector, target)
			confFile := prefix + "user-" + target + ".conf"
			desired[confFile] = content
		}
	}
	return desired
}

// reconcileSyslogDropins removes stale xpf-managed rsyslog drop-ins (any file
// under confDir whose name starts with prefix that is not present in desired)
// and writes the desired drop-ins. It returns true when the on-disk managed
// set actually changed — a file was removed OR a file was (re)written — which
// the caller uses to gate the single `systemctl restart rsyslog`.
//
// #5111: a successful removal MUST count as a change, even when `desired` is
// empty. Removing the final managed destination leaves nothing to write, so
// the write loop cannot set `changed`; before this fix `changed` stayed false
// and the restart was skipped, leaving rsyslog with the deleted rule still
// loaded (logs kept flowing to a removed destination — an audit/confidentiality
// leak). A no-op remove of an already-absent file (os.IsNotExist) does NOT count
// so a steady-state reconcile does not spuriously restart rsyslog every apply.
// os.Remove errors are surfaced (slog.Warn) rather than discarded, and still
// mark a change so the restart re-reads config instead of silently stranding a
// stale rule with no restart.
func reconcileSyslogDropins(confDir, prefix string, desired map[string]string) bool {
	changed := false

	// Remove stale xpf-managed files.
	entries, _ := os.ReadDir(confDir)
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), prefix) {
			continue
		}
		if _, keep := desired[e.Name()]; keep {
			continue
		}
		path := filepath.Join(confDir, e.Name())
		if err := os.Remove(path); err != nil {
			if os.IsNotExist(err) {
				// Already gone — nothing was actually removed, so no restart
				// is owed for this entry.
				continue
			}
			// A partial/failed removal is still a config change we want
			// rsyslog to re-read; surface the error instead of discarding it.
			slog.Warn("failed to remove stale rsyslog config",
				"file", e.Name(), "err", err)
		}
		changed = true
	}

	// Write desired configs.
	for name, content := range desired {
		path := filepath.Join(confDir, name)
		current, _ := os.ReadFile(path)
		if string(current) != content {
			// AtomicGeneratedConfig: regenerated each apply.
			if err := fsatomic.WriteFileAtomic(path, []byte(content), 0644); err != nil {
				slog.Warn("failed to write rsyslog config", "file", name, "err", err)
				continue
			}
			changed = true
		}
	}

	return changed
}

// syslogSelectorAtomSafe reports whether a single selector ATOM — one facility
// name, or one severity name — is inert inside an rsyslog selector line
// (#5797).
//
// syslogDropinContents builds `<facility>.<severity>\t<target>` and writes it
// to a managed drop-in under /etc/rsyslog.d. #4902 already belts the file NAME
// and the user TOKEN on that same line, but left the two selector tokens
// unchecked — a `;` (rsyslog statement separator), a `.` (selector grammar), a
// space (selector/action separator) or a control byte in either one escapes the
// intended selector and injects rsyslog configuration.
//
// The severity reaches this only on the tolerant load / peer-sync path (it is
// an enum leaf at commit). The FACILITY reaches it from an ordinary commit: it
// is the schema's wildcard KEY and has no key validator, so
// `set system syslog file audit "daemon;*.* /tmp/pwn" info` commits clean.
//
// An atom is never empty: emptiness is a POSITION-level question (an unset
// facility folds to `*` at the render site, an empty member of a comma list is
// a malformed list), so the two position predicates below decide it and this
// one rejects it.
//
// What actually reaches these tokens, measured rather than assumed. A literal
// NEWLINE cannot: the lexer normalizes \n and \t inside a quoted value to a
// space, in both the hierarchical-quoted and the flat-set/peer-sync paths, so
// the classic "terminate the line and write a fresh directive" injection is
// not reachable through the config surface. But a newline is not required.
// Spaces and every rsyslog metacharacter survive VERBATIM — a quoted
// `"daemon;*.*"` arrives intact and a bare `*.*` arrives intact, on the
// FACILITY straight through SchemaValidate + CompileConfig, and on the
// severity via the tolerant load / peer-sync path. Because the emitted line is
// `<facility>.<severity>\t<target>` and rsyslog's grammar is
// `<selector><whitespace><action>`, a token containing a SPACE can push text
// into the ACTION position of a managed rsyslog line — e.g. a facility of
// `* @@collector.example:514` renders `* @@collector.example:514.info`
// ahead of the intended target. Whether rsyslog honours any specific such
// construction is NOT verified here (no rsyslog in the dev/CI environment), so
// this is deliberately not claimed as proven remote-forward exfiltration; it
// is more than a merely wrong selector, and the belt closes it either way by
// rejecting the space along with the metacharacters.
//
// Every real Junos facility and severity NAME — `daemon`, `authorization`,
// `change-log`, `interactive-commands`, `local0`..`local7`, `any`, `none`,
// `emergency`..`debug` — is ASCII letters, digits and hyphen, so this accepts
// the whole legitimate vocabulary (including the Junos names the runtime does
// not yet MAP) while rejecting anything that could alter the file's structure.
// It deliberately does NOT decide which facility NAMES are honoured; that is
// the deferred mapping question on #5797.
func syslogSelectorAtomSafe(atom string) bool {
	// #6844: SINGLE-SOURCED into pkg/config. The commit-time facility gate uses
	// the same predicate, so what the commit path ACCEPTS and what this belt
	// WRITES cannot diverge. Two copies would drift, and the drift has a name:
	// a config that commits cleanly and whose destination then silently
	// disappears at render. The rationale above now lives with the rule.
	return config.SyslogSelectorAtomSafe(atom)
}

// syslogSelectorFacilitySafe reports whether a facility token can be
// interpolated into the FACILITY position of an rsyslog selector without
// escaping it (#5797).
//
// The belt is position-aware because rsyslog's selector grammar is
// (rsyslog.conf(5), sysklogd format): the selector is
// `<facility>.<priority>`; `*` "stands for all facilities or all priorities,
// depending on where it is used (before or after the period)"; and "you can
// specify multiple facilities with the same priority pattern in one statement
// using the comma (`,`) operator". Both of those are NATIVE syntax in this
// position, and an earlier revision of this belt — a single byte-allowlist
// applied to both positions — rejected them.
//
// That was not a conservative choice, it was a silent regression. Both
// spellings pass SchemaValidate and compile verbatim (the facility is the
// schema's unvalidated wildcard KEY), and both rendered a working drop-in
// before the belt existed, so rejecting them made a strict-commit-clean,
// rsyslog-valid destination be warned-and-reconciled-AWAY on upgrade.
//
// Admitting them costs nothing, because neither can carry a payload:
//
//   - `*` is accepted only as the WHOLE token. `*` is one byte and the render
//     is `fmt.Sprintf("%s.%s", facility, severity)`, so it can only ever
//     produce `*.<severity>` — there is no room for an embedded `;`, space, or
//     second selector. It is not admitted as a list member (`*,auth`), which
//     is degenerate anyway: `*` already means every facility.
//   - a comma list is accepted only when EVERY member is a nonempty safe atom,
//     so `auth,authpriv` renders `auth,authpriv.info` while `auth,`, `,auth`
//     and `auth,,authpriv` are rejected. An empty member is malformed rsyslog,
//     and accepting it would let the length of the accepted set stop being a
//     function of the bytes in it.
//
// Everything the single allowlist rejected for structural reasons — `;`, `.`,
// `:`, whitespace, control bytes, arbitrary punctuation — is still rejected,
// in every position. `daemon;*.* /tmp/pwn` is still dropped; that is the
// injection this belt exists for.
//
// Empty is SAFE and expected: the call sites fold an empty facility to the `*`
// wildcard before building the selector, so an unset facility is ordinary
// configuration, not an omission to reject. `any` needs no special case — it
// is a safe atom, and the call sites fold it to `*` too.
//
// Note what this does NOT do, unchanged from the deferred #5797 mapping
// question: the render site's `change-log` -> `local6` remap and the
// `any` -> `*` fold are whole-token comparisons, so a LIST member spelled
// `change-log` or `any` is passed through verbatim and rsyslog will reject that
// selector. That is pre-existing behaviour (before any belt existed the whole
// facility rendered verbatim), and this belt deliberately does not decide
// facility NAMES.
func syslogSelectorFacilitySafe(tok string) bool {
	// #6844: SINGLE-SOURCED into pkg/config — see syslogSelectorAtomSafe above.
	return config.SyslogSelectorFacilitySafe(tok)
}

// syslogSelectorSeveritySafe reports whether a severity token can be
// interpolated into the PRIORITY position of an rsyslog selector without
// escaping it (#5797).
//
// The priority position has a different grammar from the facility position,
// which is why this is a separate predicate rather than the same one applied
// twice. Per rsyslog.conf(5): `*` stands for all priorities here too, and
// rsyslog extends BSD syslog with the modifiers `=` ("specify only this single
// priority and not any of the above"), `!` ("ignore all that priorities"), and
// the two combined — with the constraint that "the exclamation mark must occur
// before the equals sign". So `=info`, `!info` and `!=info` are native, and
// `=!info` is not; stripping only the three legal prefixes rejects the illegal
// ordering for free.
//
// A comma list is deliberately NOT accepted here. The comma operator is
// defined on the facility side only — rsyslog.conf(5) specifies multiple
// facilities "with the same priority pattern", and the priority itself is a
// single keyword. Multiple priorities are expressed by joining whole selectors
// with `;` (`kern.*;kern.!err`), and `;` is precisely the statement separator
// this belt exists to reject. So admitting a severity comma list would widen
// the accept set without recovering any working configuration: `daemon.info,err`
// was never a valid selector, on this branch or before the belt existed.
//
// Empty is SAFE for the same reason as the facility: the call sites fold it to
// `*`.
func syslogSelectorSeveritySafe(tok string) bool {
	if tok == "" {
		return true
	}
	// Order matters: `!=` must be stripped before `!`, or the `=` is left in
	// the atom and a legitimate `!=info` is rejected.
	rest := tok
	switch {
	case strings.HasPrefix(rest, "!="):
		rest = rest[2:]
	case strings.HasPrefix(rest, "!"), strings.HasPrefix(rest, "="):
		rest = rest[1:]
	}
	// A bare modifier with no priority after it (`!`, `=`, `!=`) leaves an
	// empty atom, which syslogSelectorAtomSafe rejects.
	if rest == "*" {
		return true
	}
	return syslogSelectorAtomSafe(rest)
}

// renderSyslogSelectorList turns a file/user destination's authored
// facility/severity pairs into ONE rsyslog selector field (#7187).
//
// WHY ONE FIELD AND NOT N DROP-INS. A destination is one target — a log path,
// or an omusrmsg account — and gets one xpf-managed drop-in named after it.
// rsyslog's selector field already expresses a set: semicolon-separated
// `facility.priority` pairs are OR'd, which is exactly Junos' meaning for two
// statements under one `file`/`user` stanza. So `daemon info; auth warning`
// renders `daemon.info;auth.warning<TAB>/var/log/messages`, not two files
// racing for the same path.
//
// EMPTY IS NOT `*.*` (#15708, superseding #7187): a destination with no
// selector (e.g. modifier-only `file messages { archive { size 10m; } }`)
// must not fabricate an unfiltered *.* sink logging everything. Return
// ("", false) so the destination is omitted.
//
// AN UNSAFE SELECTOR IS DROPPED, NOT THE WHOLE DESTINATION — unless it was the
// only one. The #5797 render belt skipped a destination whose single pair
// failed the position-aware safety predicates; with a list, skipping everything
// because one pair is unsafe would discard the operator's safe selectors too.
// Dropping just the offending pair is strictly closer to what was authored, and
// for a one-selector destination it is bit-identical to the old behaviour: the
// list ends up empty and the destination is skipped. `ok=false` means exactly
// that — nothing safe survived a non-empty list.
func renderSyslogSelectorList(sels []config.SyslogFacility, kind, name string) (string, bool) {
	if len(sels) == 0 {
		return "", false
	}
	parts := make([]string, 0, len(sels))
	for _, sel := range sels {
		if !syslogSelectorFacilitySafe(sel.Facility) || !syslogSelectorSeveritySafe(sel.Severity) {
			slog.Warn("skipping syslog selector with unsafe selector token (#5797)",
				"kind", kind, "name", name,
				"facility", sel.Facility, "severity", sel.Severity)
			continue
		}
		facility := sel.Facility
		if facility == "" || facility == "any" {
			facility = "*"
		}
		// Junos "change-log" maps to local6; rsyslog doesn't know the name.
		if facility == "change-log" {
			facility = "local6"
		}
		severity := sel.Severity
		if severity == "" || severity == "any" {
			severity = "*"
		}
		// Junos severity names map directly to rsyslog (info, warning, error, ...).
		parts = append(parts, fmt.Sprintf("%s.%s", facility, severity))
	}
	if len(parts) == 0 {
		slog.Warn("skipping syslog destination: every authored selector was unsafe (#5797)",
			"kind", kind, "name", name)
		return "", false
	}
	return strings.Join(parts, ";"), true
}
