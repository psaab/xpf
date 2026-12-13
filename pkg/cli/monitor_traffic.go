package cli

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/monitoriface"
	"github.com/psaab/xpf/pkg/termsafe"
)

// handleMonitor dispatches monitor sub-commands.
func (c *CLI) handleMonitor(args []string) error {
	monTree := operationalTree["monitor"].Children
	if len(args) == 0 {
		fmt.Println("monitor:")
		writeCompletionHelp(os.Stdout, treeHelpCandidates(monTree))
		return nil
	}

	resolved, err := resolveCommand(args[0], keysFromTree(monTree))
	if err != nil {
		return err
	}

	switch resolved {
	case "traffic":
		return c.handleMonitorTraffic(args[1:])
	case "interface":
		return c.handleMonitorInterface(args[1:])
	case "security":
		return c.handleMonitorSecurity(args[1:])
	default:
		return fmt.Errorf("unknown monitor target: %s", resolved)
	}
}

// monitorTrafficKeywords are the option keywords the monitor traffic
// grammar recognizes. They terminate a greedy `matching <filter>`
// expression so a multi-token filter never swallows a following option
// (e.g. `matching tcp port 80 count 20`).
const monitorTrafficHostInterfaceFlag = "allow-host-interface"

var monitorTrafficKeywords = map[string]bool{
	"interface":                     true,
	"matching":                      true,
	"count":                         true,
	"dataplane":                     true,
	"direction":                     true,
	"snaplen":                       true,
	"timeout":                       true,
	"format":                        true,
	monitorTrafficHostInterfaceFlag: true,
}

// splitMonitorTrafficHostOverride removes the host-interface override flag
// before the monitor-traffic parser sees its positional arguments.
func splitMonitorTrafficHostOverride(args []string) ([]string, bool) {
	hasOverride := false
	for _, arg := range args {
		if arg == monitorTrafficHostInterfaceFlag {
			hasOverride = true
			break
		}
	}
	if !hasOverride {
		return args, false
	}
	filtered := make([]string, 0, len(args)-1)
	for _, arg := range args {
		if arg != monitorTrafficHostInterfaceFlag {
			filtered = append(filtered, arg)
		}
	}
	return filtered, true
}

// resolveConfiguredMonitorTrafficInterface maps an operator-supplied
// configured name or kernel spelling to its configured kernel device.
func resolveConfiguredMonitorTrafficInterface(cfg *config.Config, requested string) (string, bool) {
	if cfg == nil || cfg.Interfaces.Interfaces == nil {
		return "", false
	}
	if _, ok := config.LookupInterface(cfg, requested); ok {
		return cfg.ResolveKernelIfName(requested), true
	}
	base, unitText, hasUnit := strings.Cut(requested, ".")
	unit, unitErr := strconv.Atoi(unitText)
	for name, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		linuxName := config.LinuxIfName(name)
		interfaceName := ifc.Name
		linuxInterfaceName := ""
		if interfaceName != "" {
			linuxInterfaceName = config.LinuxIfName(interfaceName)
		}
		if !hasUnit && (requested == name || requested == linuxName ||
			requested == interfaceName || requested == linuxInterfaceName) {
			return cfg.ResolveKernelIfName(name), true
		}
		baseMatches := base == name || base == linuxName ||
			base == interfaceName || base == linuxInterfaceName
		if hasUnit && unitErr == nil && baseMatches {
			if _, ok := config.LookupUnit(ifc, unit); ok {
				return cfg.ResolveKernelIfName(name + "." + unitText), true
			}
		}
	}
	return "", false
}

// resolveMonitorTrafficInterface enforces the configured-interface allowlist.
// A host device is available only when the operator supplies the explicit
// allow-host-interface override.
func resolveMonitorTrafficInterface(cfg *config.Config, requested string, allowHost bool) (string, error) {
	if kernelName, ok := resolveConfiguredMonitorTrafficInterface(cfg, requested); ok {
		return kernelName, nil
	}
	if !allowHost {
		return "", fmt.Errorf("monitor traffic: interface %q is not configured; use %q to capture a host interface",
			requested, monitorTrafficHostInterfaceFlag)
	}
	if _, err := net.InterfaceByName(requested); err != nil {
		return "", fmt.Errorf("monitor traffic: unknown host interface %q", requested)
	}
	return requested, nil
}

func monitorTrafficCaptureLine(captureInterface, requestedInterface string) string {
	return fmt.Sprintf("Capturing on %s (requested %s) (Ctrl+C to stop)...",
		captureInterface, requestedInterface)
}

func cutNumericVLANSuffix(name string) (string, bool) {
	idx := strings.LastIndexByte(name, '.')
	if idx <= 0 || idx == len(name)-1 {
		return "", false
	}
	vlan, err := strconv.Atoi(name[idx+1:])
	if err != nil || vlan < 1 || vlan > 4094 {
		return "", false
	}
	return name[:idx], true
}

func matchesFabricMemberTarget(member string, targets []string) bool {
	if member == "" {
		return false
	}
	memberLinux := config.LinuxIfName(member)
	memberParent, hasParent := cutNumericVLANSuffix(memberLinux)
	for _, target := range targets {
		if target == memberLinux || (hasParent && target == memberParent) {
			return true
		}
	}
	return false
}

func isMonitorTrafficFabricInterface(cfg *config.Config, origName, kernelIface, captureIface string, targets []string) bool {
	origBase, _, _ := config.SplitIfaceRef(origName)
	if strings.HasPrefix(origBase, "fab") {
		return true
	}
	if cfg == nil {
		return false
	}
	if cc := cfg.Chassis.Cluster; cc != nil {
		for _, fabName := range []string{cc.FabricInterface, cc.Fabric1Interface} {
			if fabName == "" {
				continue
			}
			fabLinux := config.LinuxIfName(fabName)
			if origBase == fabName || captureIface == fabLinux || kernelIface == fabLinux {
				return true
			}
			if cfg.Interfaces.Interfaces != nil {
				if fabIfc := cfg.Interfaces.Interfaces[fabName]; fabIfc != nil &&
					matchesFabricMemberTarget(fabIfc.LocalFabricMember, targets) {
					return true
				}
			}
		}
	}
	if cfg.Interfaces.Interfaces == nil {
		return false
	}
	for name, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil || !strings.HasPrefix(name, "fab") || ifc.LocalFabricMember == "" {
			continue
		}
		if matchesFabricMemberTarget(ifc.LocalFabricMember, targets) {
			return true
		}
	}
	return false
}

// unitResolvesOutsideParent reports whether a split unit ref resolves to a
// kernel L3 tunnel or other non-parent netdev rather than its physical parent
// (or a VLAN child on that parent). Such a unit does not inherit the parent's
// AF_XDP binding for AF_PACKET visibility warnings.
func unitResolvesOutsideParent(cfg *config.Config, s config.InterfaceRefSplit, kernelIface, parentKernel string) bool {
	if cfg != nil && cfg.Interfaces.Interfaces != nil {
		if ifc := cfg.Interfaces.Interfaces[s.Base]; ifc != nil {
			if ifc.Tunnel != nil {
				return true
			}
			if unitNum, err := strconv.Atoi(s.UnitTok); err == nil {
				if unit, ok := config.LookupUnit(ifc, unitNum); ok && unit != nil && unit.Tunnel != nil {
					return true
				}
			}
		}
	}
	if parentKernel != "" && kernelIface != parentKernel && !strings.HasPrefix(kernelIface, parentKernel+".") {
		return true
	}
	return false
}

func monitorTrafficBindTargets(cfg *config.Config, origName, kernelIface, captureIface string) []string {
	targets := make([]string, 0, 6)
	seen := make(map[string]struct{}, 6)
	add := func(name string) {
		if name == "" {
			return
		}
		if _, isControlPlane := dataplane.ControlPlaneNetdevNameClass(name); isControlPlane {
			return
		}
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		targets = append(targets, name)
	}

	add(captureIface)
	add(kernelIface)
	if parent, ok := cutNumericVLANSuffix(captureIface); ok {
		add(parent)
	}
	if parent, ok := cutNumericVLANSuffix(kernelIface); ok {
		add(parent)
	}
	if cfg != nil {
		if s := cfg.SplitInterfaceUnitRef(origName); s.HasUnit {
			parentKernel := cfg.ResolveKernelIfName(s.Base)
			if !unitResolvesOutsideParent(cfg, s, kernelIface, parentKernel) {
				add(monitoriface.ResolvePhysicalParent(parentKernel))
				add(parentKernel)
			}
		}
		origBase, _, _ := config.SplitIfaceRef(origName)
		if fabParent := cfg.ResolveFab(origBase); fabParent != origBase {
			fabLinux := config.LinuxIfName(fabParent)
			add(fabLinux)
			if parent, ok := cutNumericVLANSuffix(fabLinux); ok {
				add(parent)
			}
		}
	}
	return targets
}

// isActiveUserspaceBinding reports whether a helper binding currently diverts
// packets via AF_XDP. BindingStatus.Armed is control-plane desired-state intent
// and stays true during bind failures or link-cycle stop_workers quiesce while
// Bound, XSKRegistered, and Ready are all false, so Armed alone is excluded.
func isActiveUserspaceBinding(b dpuserspace.BindingStatus) bool {
	return b.Bound || b.XSKRegistered || b.Ready
}

func matchActiveUserspaceBinding(status dpuserspace.ProcessStatus, targets []string) (string, bool) {
	for _, target := range targets {
		for _, b := range status.Bindings {
			if b.Interface == target && isActiveUserspaceBinding(b) {
				return target, true
			}
		}
	}
	return "", false
}

func matchConfiguredUserspaceBinding(cfg *config.Config, targets []string) (string, bool) {
	bound := dpuserspace.UserspaceBoundLinuxInterfaces(cfg)
	if len(bound) == 0 {
		return "", false
	}
	boundSet := make(map[string]struct{}, len(bound))
	for _, name := range bound {
		boundSet[name] = struct{}{}
	}
	for _, target := range targets {
		if _, ok := boundSet[target]; ok {
			return target, true
		}
	}
	return "", false
}

func formatUserspaceMonitorTrafficWarning(captureIface, boundDev string, isFabric, clustered bool) string {
	safeCapture := termsafe.SanitizeForDisplay(captureIface)
	safeBound := termsafe.SanitizeForDisplay(boundDev)

	var lines []string
	if boundDev == captureIface {
		lines = append(lines, fmt.Sprintf(
			"WARNING: %s is AF_XDP-bound by the userspace dataplane; AF_XDP fast-path RX/TX bypasses AF_PACKET and will not appear in tcpdump.",
			safeBound))
	} else {
		lines = append(lines, fmt.Sprintf(
			"WARNING: %s uses AF_XDP-bound parent %s in the userspace dataplane; AF_XDP fast-path RX/TX bypasses AF_PACKET and will not appear in tcpdump.",
			safeCapture, safeBound))
	}
	lines = append(lines,
		"Only slow-path, host-bound, exception, or reinjected traffic is visible here; 0 packets captured does not mean traffic did not arrive.",
	)
	if clustered {
		lines = append(lines, fmt.Sprintf(
			"For fast-path telemetry, use: show chassis cluster data-plane statistics, monitor interface %s, or capture on an external endpoint.",
			safeBound))
		if isFabric {
			lines = append(lines, "For fabric redirect telemetry, use: show chassis cluster fabric statistics")
		}
	} else {
		lines = append(lines, fmt.Sprintf(
			"For fast-path telemetry, use: monitor interface %s, show chassis forwarding, or capture on an external endpoint.",
			safeBound))
	}
	return strings.Join(lines, "\n")
}

func formatFabricXDPMonitorTrafficWarning(clustered bool) string {
	line := "WARNING: XDP-redirected packets on fabric interfaces bypass AF_PACKET and will not appear in tcpdump."
	if clustered {
		return line + "\nFor fabric redirect telemetry, use: show chassis cluster fabric statistics"
	}
	return line
}

// monitorTrafficVisibilityWarning returns an operator advisory when the
// capture target is accelerated by AF_XDP (or loaded non-userspace XDP fabric
// redirect) so fast-path RX/TX bypasses AF_PACKET tcpdump (#19507).
// Control-plane interfaces (fxp*, em*) stay on the kernel path via
// dataplane.ControlPlaneNetdevNameClass (#18740) and never warn.
func (c *CLI) monitorTrafficVisibilityWarning(cfg *config.Config, origName, kernelIface, captureIface string) string {
	if _, isControlPlane := dataplane.ControlPlaneNetdevNameClass(origName); isControlPlane {
		return ""
	}
	if _, isControlPlane := dataplane.ControlPlaneNetdevNameClass(kernelIface); isControlPlane {
		return ""
	}
	if _, isControlPlane := dataplane.ControlPlaneNetdevNameClass(captureIface); isControlPlane {
		return ""
	}
	origBase, _, _ := config.SplitIfaceRef(origName)
	if cfg != nil {
		if fabParent := cfg.ResolveFab(origBase); fabParent != origBase {
			if _, isControlPlane := dataplane.ControlPlaneNetdevNameClass(fabParent); isControlPlane {
				return ""
			}
		}
	}

	clustered := (c != nil && c.cluster != nil) || (cfg != nil && cfg.Chassis.Cluster != nil)
	targets := monitorTrafficBindTargets(cfg, origName, kernelIface, captureIface)
	isFabric := isMonitorTrafficFabricInterface(cfg, origName, kernelIface, captureIface, targets)

	// Single backend probe (#2114/#6743): every capability and loaded check
	// below inspects the same resolved backend rather than re-reading c.dp.
	backend := c.dpProbe()
	isLoaded := false
	if loadedDP, ok := backend.(interface{ IsLoaded() bool }); ok {
		isLoaded = loadedDP.IsLoaded()
	}

	if provider, ok := backend.(cliUserspaceStatusProvider); ok {
		if status, err := provider.Status(); err == nil {
			boundDev, bound := matchActiveUserspaceBinding(status, targets)
			if !bound {
				return ""
			}
			return formatUserspaceMonitorTrafficWarning(captureIface, boundDev, isFabric, clustered)
		}
		// Userspace dataplane is installed, but helper status is temporarily
		// unavailable: fall back to the config-derived AF_XDP bind set only
		// when the dataplane is actually loaded.
		if !isLoaded {
			return ""
		}
		boundDev, bound := matchConfiguredUserspaceBinding(cfg, targets)
		if !bound {
			return ""
		}
		return formatUserspaceMonitorTrafficWarning(captureIface, boundDev, isFabric, clustered)
	}

	if isFabric && isLoaded {
		return formatFabricXDPMonitorTrafficWarning(clustered)
	}
	return ""
}

// handleMonitorTraffic wraps tcpdump for live packet capture, or dispatches to
// the in-dataplane AF_XDP capture ring when `dataplane` is requested (#19586).
func (c *CLI) handleMonitorTraffic(args []string) error {
	if hasDataplaneMonitorFlag(args) {
		return c.handleMonitorTrafficDataplane(args)
	}
	ifaceArgs, allowHost := splitMonitorTrafficHostOverride(args)
	iface, filter, count, err := parseMonitorTrafficArgs(ifaceArgs)
	if err != nil {
		return err
	}

	if iface == "" {
		fmt.Printf("usage: monitor traffic interface <name> [matching <filter>] [count <N>] [%s]\n",
			monitorTrafficHostInterfaceFlag)
		return nil
	}

	// Defense-in-depth (#4524): reject a filter that smuggles a tcpdump
	// option (`-w`, `-z`, ...) before it can reach the argv. The "--"
	// separator in buildMonitorTrafficArgv already neutralizes it, but a
	// clear rejection beats an opaque libpcap syntax error.
	if err := validateMonitorFilter(filter); err != nil {
		return err
	}

	var cfg *config.Config
	if c.store != nil {
		cfg = c.store.ActiveConfig()
	}
	kernelIface, err := resolveMonitorTrafficInterface(cfg, iface, allowHost)
	if err != nil {
		return err
	}

	// Resolve fabric IPVLAN overlays to physical parent (#136).
	origName := iface
	iface = monitoriface.ResolvePhysicalParent(kernelIface)

	// Warn when AF_XDP / XDP fast-path bypasses AF_PACKET tcpdump (#138, #19507).
	if warning := c.monitorTrafficVisibilityWarning(cfg, origName, kernelIface, iface); warning != "" {
		fmt.Println(warning)
		fmt.Println()
	}

	cmdArgs := buildMonitorTrafficArgv(iface, filter, count)

	fmt.Println(monitorTrafficCaptureLine(iface, origName))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.cmdMu.Lock()
	c.cmdCancel = cancel
	c.cmdMu.Unlock()
	defer func() {
		c.cmdMu.Lock()
		c.cmdCancel = nil
		c.cmdMu.Unlock()
	}()

	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
	// #7389: sanitize this command's output before it reaches the
	// terminal. See wireSanitizedOutput for why both streams go through one
	// call.
	defer wireSanitizedOutput(cmd)()
	err = cmd.Run()
	if ctx.Err() != nil {
		fmt.Println() // newline after ^C
		return nil
	}
	return err
}

// parseMonitorTrafficArgs parses the `monitor traffic ...` argument
// vector into the interface name, the pcap/BPF filter expression, and the
// packet count. The CLI tokenizer (strings.Fields) splits on whitespace
// and does NOT honor shell quoting, so a multi-token filter typed as
// `matching "tcp port 80"` arrives as the separate tokens `"tcp`, `port`,
// `80"`. The `matching` clause therefore consumes EVERY following token up
// to the next recognized option keyword (none of which are pcap
// primitives), joins them into one filter expression, and strips any
// surrounding quotes the operator typed. Reading only the first token
// truncated `tcp port 80` down to `tcp` and silently captured far more
// traffic than requested (#4005).
func parseMonitorTrafficArgs(args []string) (iface, filter, count string, err error) {
	count = "0" // 0 = unlimited

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "interface":
			// The value after `interface` must be a real interface name,
			// not a missing value or another grammar keyword. Without this
			// guard `interface matching tcp port 80` consumed `matching` as
			// the interface name → tcpdump "no such device" or an
			// unfiltered capture; a trailing bare `interface` consumed
			// nothing and fell through to the usage message (#4540).
			if i+1 >= len(args) || monitorTrafficKeywords[args[i+1]] {
				return "", "", "", fmt.Errorf("monitor traffic: 'interface' requires a value")
			}
			i++
			iface = args[i]
		case "matching":
			rest := make([]string, 0, len(args)-i-1)
			for j := i + 1; j < len(args); j++ {
				if monitorTrafficKeywords[args[j]] {
					break
				}
				rest = append(rest, args[j])
			}
			// `matching` with no filter expression — a trailing bare
			// `matching`, or `matching` immediately followed by another
			// grammar keyword (`matching count 20`) — previously left
			// filter="" and launched an UNFILTERED privileged capture that
			// exposes ALL interface traffic instead of the intended flow
			// (#4883-A). Require an actual filter expression.
			if len(rest) == 0 {
				return "", "", "", fmt.Errorf("monitor traffic: 'matching' requires a filter expression")
			}
			i += len(rest)
			filter = stripSurroundingQuotes(strings.Join(rest, " "))
		case "count":
			// `count` needs a numeric value. A missing value (a trailing
			// bare `count`, or a following grammar keyword) previously left
			// count at "0" = unlimited, silently ignoring the operator's
			// intent to bound the capture; a non-numeric value reached
			// tcpdump's `-c` and produced an opaque error (#4540).
			if i+1 >= len(args) || monitorTrafficKeywords[args[i+1]] {
				return "", "", "", fmt.Errorf("monitor traffic: 'count' requires a value")
			}
			i++
			count = args[i]
			n, cerr := strconv.Atoi(count)
			if cerr != nil {
				return "", "", "", fmt.Errorf("monitor traffic: 'count' requires a numeric value, got %q", count)
			}
			// Bound the count like the sibling `monitor security packet-drop`
			// (1..8192, monitor.go). 0 stays the explicit "unlimited" mode
			// (buildMonitorTrafficArgv omits `-c` when count=="0"); a negative
			// previously reached tcpdump's `-c` as an opaque "invalid packet
			// count" error, and an unbounded huge value is redundant with the
			// already-supported 0=unlimited mode. Reject both CLI-side so the
			// numeric leaf matches the project's sibling-command bounding.
			if n < 0 || n > 8192 {
				return "", "", "", fmt.Errorf("monitor traffic: 'count' must be 0 (unlimited) or 1..8192, got %q", count)
			}
		default:
			// Any token that is neither a grammar keyword nor a value
			// consumed by one is a typo/stray token. A mistyped predicate
			// like `matchng tcp port 443` used to hit no switch arm and be
			// silently discarded, dropping the filter and starting an
			// UNFILTERED capture (#4883-A). Reject it with a clear error
			// instead of broadening the capture.
			return "", "", "", fmt.Errorf("monitor traffic: unrecognized token %q", args[i])
		}
	}
	return iface, filter, count, nil
}

// buildMonitorTrafficArgv assembles the tcpdump argv for a live capture.
// The full filter expression is passed as trailing arguments exactly as
// tcpdump/libpcap expects a filter (all tokens, verbatim), but only AFTER
// an explicit "--" end-of-options separator so no filter token can be
// interpreted as a tcpdump option.
func buildMonitorTrafficArgv(iface, filter, count string) []string {
	cmdArgs := []string{"tcpdump", "-i", iface, "-n", "-l"}
	if count != "0" {
		cmdArgs = append(cmdArgs, "-c", count)
	}
	if filter != "" {
		// Insert a "--" end-of-options separator before the operator-supplied
		// filter (#4524), mirroring the diagcmd ping/traceroute #2084
		// treatment. The `matching <filter>` clause greedily absorbs every
		// token up to the next keyword, so without the separator a filter
		// like `-w /etc/cron.d/x` or `-z <cmd>` reaches tcpdump as an OPTION
		// under glibc getopt argv permutation — arbitrary root file-write
		// (-w) or post-rotate command execution (-z) past the capture-only
		// RBAC boundary. After "--", getopt stops scanning for options and
		// tcpdump treats every remaining token as part of the pcap filter
		// EXPRESSION, so an injected `-w`/`-z` becomes a (harmless) filter
		// operand that libpcap rejects at compile time rather than an option.
		//
		// tcpdump accepts the filter expression as separate argv tokens;
		// splitting on whitespace keeps a multi-token filter intact and
		// matches how tcpdump joins its own trailing filter arguments.
		cmdArgs = append(cmdArgs, "--")
		cmdArgs = append(cmdArgs, strings.Fields(filter)...)
	}
	return cmdArgs
}

// monitorFilterOptionToken reports whether tok would be interpreted by
// tcpdump/getopt as an option flag rather than as a pcap filter primitive.
// A legitimate pcap filter expression never begins a term with an option
// flag (`-w`, `-z`, `-r`, `--postrotate-command`, ...): filter primitives
// are keywords (host/port/tcp/udp/net/...), addresses, numbers, boolean
// operators (and/or/not) and parentheses. Such an option-looking token can
// therefore only be an attempt to smuggle a tcpdump option past the
// capture-only contract (#4524). A bare "-" (getopt's stdin sentinel, not
// an option) is allowed so an arithmetic subtraction term is never falsely
// rejected. This is defense-in-depth: the "--" separator in
// buildMonitorTrafficArgv already neutralizes the option, but rejecting the
// token here gives the operator a clear error instead of an opaque libpcap
// compile failure.
func monitorFilterOptionToken(tok string) bool {
	// #4556 N-01: a mismatched-quote wrapper (e.g. `'-w ...` / `"-z ...`)
	// can leave a literal leading quote on the token, so tok[0] is `'`/`"`
	// instead of `-` and a smuggled option would slip past the tok[0]=='-'
	// check. Peel one leading quote before testing. The "--" separator in
	// buildMonitorTrafficArgv already neutralizes any such option downstream
	// (#4527), so this only closes a defense-in-depth validator gap — but it
	// keeps the operator error clear rather than opaque. A legitimate pcap
	// filter primitive never begins with a quote, so peeling one is a no-op
	// for normal tokens (host/port/tcp/... and a bare "-").
	if len(tok) > 0 && (tok[0] == '\'' || tok[0] == '"') {
		tok = tok[1:]
	}
	return len(tok) > 1 && tok[0] == '-'
}

// validateMonitorFilter rejects a pcap filter that contains an
// option-looking token (see monitorFilterOptionToken). Returns nil for an
// empty filter or any legitimate pcap expression.
func validateMonitorFilter(filter string) error {
	for _, tok := range strings.Fields(filter) {
		if monitorFilterOptionToken(tok) {
			return fmt.Errorf("invalid filter token %q: a capture filter cannot contain a tcpdump option flag", tok)
		}
	}
	return nil
}

// wireSanitizedOutput points cmd's stdout and stderr at line-wise sanitizing
// writers and returns the flush to defer.
//
// #7389: extracted rather than written inline at each site, and it wires BOTH
// streams together on purpose. The #6584 census is FUNCTION-level -- it asks
// whether a forking function references termsafe at all -- so with the two
// streams wired separately, reverting only `cmd.Stdout` left the function
// still referencing termsafe through `cmd.Stderr` and the census stayed
// GREEN. That was a measured escape, not a hypothetical: the mutation
// survived. Routing both through one call makes the partial revert
// inexpressible, so the only way to unwire a site is to delete the call --
// which the census does catch.
func wireSanitizedOutput(cmd *exec.Cmd) func() {
	outw := termsafe.NewSanitizingWriter(os.Stdout)
	errw := termsafe.NewSanitizingWriter(os.Stderr)
	cmd.Stdout = outw
	cmd.Stderr = errw
	return func() {
		_ = outw.Flush()
		_ = errw.Flush()
	}
}
