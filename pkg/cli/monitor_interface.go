package cli

import (
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/psaab/xpf/pkg/cliterm"
	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/monitoriface"
	"golang.org/x/sys/unix"
)

type ifaceSnapshot = monitoriface.Snapshot
type userspaceIfaceSnapshot = monitoriface.UserspaceSnapshot

var _ monitoriface.RuntimeDataPlane = monitorInterfaceRuntimeDataPlane{}

type monitorInterfaceRuntimeDataPlane struct {
	cli *CLI
}

func (a monitorInterfaceRuntimeDataPlane) IsLoaded() bool {
	return a.cli != nil && a.cli.dp != nil && a.cli.dp.IsLoaded()
}

func (a monitorInterfaceRuntimeDataPlane) ReadInterfaceCounters(ifindex int) (monitoriface.InterfaceCounters, error) {
	if a.cli == nil || a.cli.dp == nil {
		return monitoriface.InterfaceCounters{}, fmt.Errorf("dataplane unavailable")
	}
	ctrs, err := a.cli.dp.ReadInterfaceCounters(ifindex)
	if err != nil {
		return monitoriface.InterfaceCounters{}, err
	}
	return monitoriface.InterfaceCounters{
		RxPackets: ctrs.RxPackets,
		RxBytes:   ctrs.RxBytes,
		TxPackets: ctrs.TxPackets,
		TxBytes:   ctrs.TxBytes,
	}, nil
}

// InterfaceCountersIncludeUserspace reports whether the published dataplane's
// ReadInterfaceCounters already aggregates userspace helper binding counters
// (#13273, #19373). Resolves through dpProbe() so live indirection wrappers
// preserve capability detection (#2114, #6743).
func (a monitorInterfaceRuntimeDataPlane) InterfaceCountersIncludeUserspace() bool {
	if a.cli == nil {
		return false
	}
	_, ok := a.cli.dpProbe().(cliUserspaceStatusProvider)
	return ok
}

// setRawMode puts the terminal into raw mode for single-character reads.
//
// VMIN=0/VTIME=1 selects a poll-with-timeout read: os.Stdin.Read returns
// immediately when a key is available and otherwise returns (0, nil) after
// 100ms with no data. This lets the key-reader goroutine observe its stop
// signal between reads and return, instead of staying parked forever in a
// blocking Read after the monitor exits (which would steal the next command's
// keystroke — #3985). VMIN=1/VTIME=0 would block indefinitely and could not be
// stopped without a keypress.
func setRawMode(fd int) (*unix.Termios, error) {
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	raw := *old
	raw.Lflag &^= unix.ECHO | unix.ICANON | unix.ISIG
	raw.Cc[unix.VMIN] = 0
	raw.Cc[unix.VTIME] = 1
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &raw); err != nil {
		return nil, err
	}
	return old, nil
}

// keyReader reads single bytes from r and forwards them on keyCh until done is
// closed or r fails/hangs up, delegating to the shared cliterm reader (#3985/#20613).
func keyReader(r io.Reader, keyCh chan<- byte, done <-chan struct{}) {
	cliterm.MonitorKeyReader(r, keyCh, done)
}

// startKeyReader launches a MonitorKeyReader goroutine reading from r and
// returns the key channel (closed on exit/hangup) plus a stop function (#3985/#20613).
func startKeyReader(r io.Reader) (<-chan byte, func()) {
	return cliterm.StartMonitorKeyReader(r)
}

func restoreTermMode(fd int, old *unix.Termios) {
	_ = unix.IoctlSetTermios(fd, unix.TCSETS, old)
}

const (
	enterAltScreen = "\x1b[?1049h"
	exitAltScreen  = "\x1b[?1049l"
	clearAndHome   = "\x1b[2J\x1b[H"
	hideCursor     = "\x1b[?25l"
	showCursor     = "\x1b[?25h"
)

func aggregateUserspaceIfaceSnapshot(kernelName string, status dpuserspace.ProcessStatus) *userspaceIfaceSnapshot {
	return monitoriface.AggregateUserspaceSnapshot(kernelName, status)
}

func renderSingleInterface(w io.Writer, hostname, displayName, kernelName string, snap, prev, baseline *ifaceSnapshot, startTime time.Time) {
	monitoriface.RenderSingleInterface(w, hostname, displayName, kernelName, snap, prev, baseline, startTime, "")
}

// handleMonitorInterface dispatches monitor interface sub-commands.
func (c *CLI) handleMonitorInterface(args []string) error {
	if len(args) == 0 {
		monTree := operationalTree["monitor"].Children["interface"]
		fmt.Println("monitor interface:")
		writeCompletionHelp(os.Stdout, treeHelpCandidates(monTree.Children))
		cfg := c.store.ActiveConfig()
		if monTree.DynamicFn != nil && cfg != nil {
			names := monTree.DynamicFn(cfg)
			sort.Strings(names)
			for _, n := range names {
				fmt.Printf("  %-30s Interface name\n", n)
			}
		}
		return nil
	}

	if args[0] == "traffic" {
		mode, err := parseMonitorSummaryMode(args[1:])
		if err != nil {
			return err
		}
		return c.monitorInterfaceTraffic(mode)
	}

	return c.monitorInterfaceSingle(args[0])
}

func parseMonitorSummaryMode(args []string) (monitoriface.SummaryMode, error) {
	if len(args) == 0 {
		return monitoriface.SummaryModeCombined, nil
	}
	mode, ok := monitoriface.ParseSummaryMode(args[0])
	if !ok {
		return monitoriface.SummaryModeCombined, fmt.Errorf("unknown monitor interface traffic mode: %s", args[0])
	}
	return mode, nil
}

// sortedConfiguredInterfaces returns sorted interface names from active config.
func (c *CLI) sortedConfiguredInterfaces() []string {
	cfg := c.store.ActiveConfig()
	if cfg == nil || cfg.Interfaces.Interfaces == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.Interfaces.Interfaces))
	for name := range cfg.Interfaces.Interfaces {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (c *CLI) sortedMonitorInterfaces() []string {
	names, _ := monitoriface.TrafficSummaryInterfaces(c.store.ActiveConfig())
	if len(names) > 0 {
		return names
	}
	return c.sortedConfiguredInterfaces()
}

func (c *CLI) summaryInterfaces() ([]string, map[string]string) {
	names, kernelNames := monitoriface.TrafficSummaryInterfaces(c.store.ActiveConfig())
	if len(names) > 0 {
		return names, kernelNames
	}
	names = c.sortedConfiguredInterfaces()
	kernelNames = make(map[string]string, len(names))
	for _, name := range names {
		kernelNames[name] = monitoriface.ResolvePhysicalParent(c.resolveToKernel(name))
	}
	return names, kernelNames
}

// resolveToKernel converts a config-level name (ge-0/0/0, reth0, fab0) to kernel name.
func (c *CLI) resolveToKernel(cfgName string) string {
	cfg := c.store.ActiveConfig()
	if cfg != nil {
		cfgName = cfg.ResolveReth(cfgName)
		cfgName = cfg.ResolveFab(cfgName)
	}
	return config.LinuxIfName(cfgName)
}

func (c *CLI) readMonitorSnapshot(kernelName string) (monitoriface.Snapshot, error) {
	return monitoriface.ReadSnapshot(c.monitorInterfaceDataplane(), c.userspaceDataplaneStatus, kernelName)
}

func (c *CLI) monitorInterfaceDataplane() monitoriface.RuntimeDataPlane {
	if c == nil || c.dp == nil {
		return nil
	}
	return monitorInterfaceRuntimeDataPlane{cli: c}
}

// renderSingleMonitorFrame performs one single-interface monitor refresh tick
// (#20639). On snapshot acquisition failure (e.g. device disappeared), it
// clears prev/baseline so recovery starts from a clean baseline without
// cross-incarnation deltas and renders an explicit unavailable frame instead
// of silently leaving the previous good frame frozen on screen.
func renderSingleMonitorFrame(
	out io.Writer,
	hostname string,
	displayName string,
	resolveKernel func(string) string,
	readSnapshot func(string) (monitoriface.Snapshot, error),
	trackedKernel *string,
	deviceNote *string,
	prev **monitoriface.Snapshot,
	baseline **monitoriface.Snapshot,
	startTime time.Time,
) {
	kn := resolveKernel(displayName)
	// #10838: the display name can re-resolve to a different kernel device
	// mid-stream (RG failover, member change, config commit). Deltas against
	// the old device's prev/baseline would be cross-device garbage
	// (clamped-0 or spikes), so drop them and say so — the same
	// reset/annotate contract the gRPC stream applies.
	if note := monitoriface.ResetOnDeviceChange(displayName, trackedKernel, kn, prev, baseline); note != "" {
		*deviceNote = note
	}
	snap, err := readSnapshot(kn)
	if err != nil {
		*prev = nil
		*baseline = nil
		fmt.Fprint(out, clearAndHome)
		fmt.Fprintf(out, "interface %s: not available (%v)\n", displayName, err)
		if *deviceNote != "" {
			fmt.Fprintf(out, "  %s\n", *deviceNote)
		}
		fmt.Fprintf(out, "\nKeys: q=quit  n=next interface  f=freeze  t=thaw  c=clear baseline\n")
		return
	}
	if *baseline == nil {
		snapCopy := snap
		*baseline = &snapCopy
	}
	fmt.Fprint(out, clearAndHome)
	monitoriface.RenderSingleInterface(out, hostname, displayName, kn, &snap, *prev, *baseline, startTime, *deviceNote)
	snapCopy := snap
	*prev = &snapCopy
}

// monitorInterfaceSingle shows full-screen stats for a single interface.
func (c *CLI) monitorInterfaceSingle(ifaceName string) error {
	displayName := ifaceName
	kernelName := monitoriface.ResolvePhysicalParent(c.resolveToKernel(ifaceName))
	if _, err := c.readMonitorSnapshot(kernelName); err != nil {
		return fmt.Errorf("interface %s not found", ifaceName)
	}

	fd := int(os.Stdin.Fd())
	old, err := setRawMode(fd)
	if err != nil {
		return fmt.Errorf("failed to set raw mode: %w", err)
	}
	defer restoreTermMode(fd, old)

	fmt.Print(enterAltScreen + hideCursor)
	defer fmt.Print(showCursor + exitAltScreen)

	// Stop the stdin reader before restoring the terminal so no goroutine is
	// left parked in os.Stdin.Read stealing the next command's key (#3985).
	keyCh, stopKeys := startKeyReader(os.Stdin)
	defer stopKeys()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	startTime := time.Now()
	var prev *monitoriface.Snapshot
	var baseline *monitoriface.Snapshot
	trackedKernel := kernelName
	deviceNote := ""
	frozen := false
	allIfaces := c.sortedMonitorInterfaces()

	renderNow := func() {
		renderSingleMonitorFrame(
			os.Stdout,
			c.hostname,
			displayName,
			func(name string) string {
				return monitoriface.ResolvePhysicalParent(c.resolveToKernel(name))
			},
			c.readMonitorSnapshot,
			&trackedKernel,
			&deviceNote,
			&prev,
			&baseline,
			startTime,
		)
	}
	renderNow()

	for {
		select {
		case <-ticker.C:
			if !frozen {
				renderNow()
			}
		case key, ok := <-keyCh:
			if !ok {
				return nil
			}
			switch key {
			case 'q', 'Q', 0x1b, 0x03:
				return nil
			case 'f', 'F':
				frozen = true
			case 't', 'T':
				frozen = false
			case 'c', 'C':
				baseline = nil
				prev = nil
				renderNow()
			case 'n', 'N':
				if len(allIfaces) > 1 {
					idx := 0
					for i, n := range allIfaces {
						if n == displayName {
							idx = (i + 1) % len(allIfaces)
							break
						}
					}
					displayName = allIfaces[idx]
					prev = nil
					baseline = nil
					deviceNote = ""
					trackedKernel = monitoriface.ResolvePhysicalParent(c.resolveToKernel(displayName))
					startTime = time.Now()
					renderNow()
				}
			}
		}
	}
}

// monitorInterfaceTraffic shows a full-screen all-interfaces summary table.
func (c *CLI) monitorInterfaceTraffic(mode monitoriface.SummaryMode) error {
	fd := int(os.Stdin.Fd())
	old, err := setRawMode(fd)
	if err != nil {
		return fmt.Errorf("failed to set raw mode: %w", err)
	}
	defer restoreTermMode(fd, old)

	fmt.Print(enterAltScreen + hideCursor)
	defer fmt.Print(showCursor + exitAltScreen)

	// Stop the stdin reader before restoring the terminal so no goroutine is
	// left parked in os.Stdin.Read stealing the next command's key (#3985).
	keyCh, stopKeys := startKeyReader(os.Stdin)
	defer stopKeys()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	startTime := time.Now()
	prevSnaps := make(map[string]*monitoriface.Snapshot)

	renderNow := func() {
		names, kernelNames := c.summaryInterfaces()
		// #20875: build one per-poll userspace binding index instead of
		// rescanning all bindings per interface row.
		snaps := monitoriface.ReadSummarySnapshots(
			c.monitorInterfaceDataplane(),
			c.userspaceDataplaneStatus,
			names,
			kernelNames,
		)
		fmt.Print(clearAndHome)
		monitoriface.RenderTrafficSummary(os.Stdout, c.hostname, names, kernelNames, snaps, prevSnaps, mode, startTime)
		prevSnaps = snaps
	}
	renderNow()

	for {
		select {
		case <-ticker.C:
			renderNow()
		case key, ok := <-keyCh:
			if !ok {
				return nil
			}
			switch key {
			case 'q', 'Q', 0x1b, 0x03:
				return nil
			case 'c', 'C':
				mode = monitoriface.SummaryModeCombined
				renderNow()
			case 'p', 'P':
				mode = monitoriface.SummaryModePackets
				renderNow()
			case 'b', 'B':
				mode = monitoriface.SummaryModeBytes
				renderNow()
			case 'd', 'D':
				mode = monitoriface.SummaryModeDelta
				renderNow()
			case 'r', 'R':
				mode = monitoriface.SummaryModeRate
				renderNow()
			}
		}
	}
}
