package nicjournal

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
)

const (
	maxLowerBFSDepth  = 16
	maxLowerBFSNodes  = 64
	ethtoolTimeout    = 10 * time.Second
	defaultLinkPinDir = "/sys/fs/bpf/xpf/links"
)

// ValidateIfname enforces strict Linux IFNAMSIZ safety and rejects path
// traversal, glob metacharacters, whitespace, and leading dashes.
func ValidateIfname(name string) error {
	if name == "" || len(name) >= 16 {
		return fmt.Errorf("invalid interface name %q (must be 1..15 chars)", name)
	}
	if name == "." || name == ".." || strings.HasPrefix(name, "-") {
		return fmt.Errorf("invalid interface name %q", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' || c == '*' || c == '?' || c == '[' || c == ']' {
			return fmt.Errorf("invalid character in interface name %q", name)
		}
	}
	return nil
}

// validateFeatureName validates an ethtool offload feature identifier (1..64
// ASCII letters, digits, '_' or '-', never starting with '-').
func validateFeatureName(name string) error {
	if len(name) == 0 || len(name) > 64 || strings.HasPrefix(name, "-") {
		return fmt.Errorf("invalid ethtool feature name %q", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '_' && c != '-' {
			return fmt.Errorf("invalid character in ethtool feature name %q", name)
		}
	}
	return nil
}

// FeatureState captures whether an ethtool offload feature is enabled and
// whether the driver permits toggling it.
type FeatureState struct {
	Active     bool
	Changeable bool
}

// LowerGROOps reads and toggles receive-coalescing features on lower devices.
type LowerGROOps interface {
	GetFeatures(ifname string) (map[string]FeatureState, error)
	SetFeatures(ifname string, features []string, enable bool) error
}

// ContextLowerGROOps is optionally implemented by LowerGROOps backends that
// honor a caller-provided context deadline/cancellation during lower-device
// feature restoration (#20688).
type ContextLowerGROOps interface {
	SetFeaturesContext(ctx context.Context, ifname string, features []string, enable bool) error
}

var groOffloadNames = []string{"rx-gro", "rx-gro-hw", "rx-lro"}

var groOffloadFlag = map[string]string{
	"rx-gro":    "gro",
	"rx-gro-hw": "rx-gro-hw",
	"rx-lro":    "lro",
}

// DecideGROOffloads determines which receive-coalescing features are currently
// active and toggleable (turnOff) versus active and fixed by the driver (stuck).
func DecideGROOffloads(have map[string]FeatureState) (turnOff, stuck []string) {
	for _, name := range groOffloadNames {
		st, known := have[name]
		if !known || !st.Active {
			continue
		}
		if st.Changeable {
			turnOff = append(turnOff, name)
		} else {
			stuck = append(stuck, name)
		}
	}
	return turnOff, stuck
}

// LowerDevices walks /sys/class/net/<ifName>/lower_* recursively (nearest
// first, deduplicated, bounded to depth 16 / 64 nodes). stranded is true when
// ifName is a VLAN whose parent resides in another network namespace.
func LowerDevices(sysNetRoot, ifName string) (lower []string, stranded bool) {
	lower, stranded, _ = discoverLowerDevices(sysNetRoot, ifName)
	return lower, stranded
}

// discoverLowerDevices walks /sys/class/net/<ifName>/lower_* recursively and
// additionally reports whether the observation was complete (every queued
// sysfs directory read succeeded without hitting BFS bounds) so Reconcile can
// release departed lower holds safely without dropping holds on transient
// sysfs read errors (#20679).
func discoverLowerDevices(sysNetRoot, ifName string) (lower []string, stranded, complete bool) {
	if ValidateIfname(ifName) != nil {
		return nil, false, false
	}
	if sysNetRoot == "" {
		sysNetRoot = "/sys/class/net"
	}
	type item struct {
		dev   string
		depth int
	}
	complete = true
	seen := map[string]bool{ifName: true}
	queue := []item{{dev: ifName, depth: 0}}
	for len(queue) > 0 && len(lower) < maxLowerBFSNodes {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= maxLowerBFSDepth {
			complete = false
			continue
		}
		entries, err := os.ReadDir(filepath.Join(sysNetRoot, cur.dev))
		if err != nil {
			complete = false
			continue
		}
		var names []string
		for _, ent := range entries {
			if strings.HasPrefix(ent.Name(), "lower_") {
				child := strings.TrimPrefix(ent.Name(), "lower_")
				if ValidateIfname(child) == nil {
					names = append(names, child)
				}
			}
		}
		sort.Strings(names)
		if len(names) == 0 && cur.dev == ifName && hasHiddenVLANParent(sysNetRoot, cur.dev) {
			stranded = true
		}
		for _, name := range names {
			if seen[name] {
				continue
			}
			if len(lower) >= maxLowerBFSNodes {
				complete = false
				break
			}
			seen[name] = true
			lower = append(lower, name)
			queue = append(queue, item{dev: name, depth: cur.depth + 1})
		}
	}
	if len(queue) > 0 {
		complete = false
	}
	return lower, stranded, complete
}

func hasHiddenVLANParent(sysNetRoot, dev string) bool {
	readInt := func(file string) int {
		b, err := os.ReadFile(filepath.Join(sysNetRoot, dev, file))
		if err != nil {
			return -1
		}
		v, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil {
			return -1
		}
		return v
	}
	idx, link := readInt("ifindex"), readInt("iflink")
	if idx <= 0 || link <= 0 || idx == link {
		return false
	}
	b, err := os.ReadFile(filepath.Join(sysNetRoot, dev, "uevent"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == "DEVTYPE=vlan" {
			return true
		}
	}
	return false
}

// LowerGROFinding summarizes warnings and actions taken by LowerGROGuard.
type LowerGROFinding struct {
	Port     string
	LowerDev string
	Disabled []string
	Stuck    []string
	Stranded bool
	Warning  string
	FixCmd   string
}

type groHold struct {
	ifname string
	turned []string
	refs   int
}

// LowerGROGuard disables receive coalescing on lower devices under generic-mode
// AF_XDP ports, journals every mutation before applying it (failing closed if
// journaling fails), deduplicates per-port holds, and restores lower devices
// when their last referencing upper port closes.
type LowerGROGuard struct {
	mu         sync.Mutex
	sysNetRoot string
	journal    *Journal
	ops        LowerGROOps
	holds      map[string]*groHold
	portHolds  map[string]map[string]struct{}
}

// NewLowerGROGuard creates a lower-device GRO safety guard.
func NewLowerGROGuard(sysNetRoot string, journal *Journal, ops LowerGROOps) *LowerGROGuard {
	if sysNetRoot == "" {
		sysNetRoot = "/sys/class/net"
	}
	return &LowerGROGuard{
		sysNetRoot: sysNetRoot,
		journal:    journal,
		ops:        ops,
		holds:      make(map[string]*groHold),
		portHolds:  make(map[string]map[string]struct{}),
	}
}

// Reconcile checks lower devices beneath ifName when xdpMode == "generic"
// (or "skb"). Transitioning a previously held port to native mode releases its
// existing holds cleanly.
func (g *LowerGROGuard) Reconcile(ifName, xdpMode string) []LowerGROFinding {
	if ValidateIfname(ifName) != nil {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(xdpMode))
	if mode != "generic" && mode != "skb" {
		g.Release(ifName)
		return nil
	}
	lower, stranded, complete := discoverLowerDevices(g.sysNetRoot, ifName)
	var findings []LowerGROFinding
	if stranded {
		findings = append(findings, LowerGROFinding{
			Port:     ifName,
			Stranded: true,
			Warning:  "generic-mode port sits on a VLAN parent outside this network namespace; lower-device GRO/LRO may cause >MTU drops on AF_XDP RX",
			FixCmd:   "ethtool -K <lower-device> gro off lro off",
		})
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	// Reconcile departed lower devices whenever topology discovery completed
	// authoritatively (#20679): drop stale per-port references and restore a
	// departed lower's GRO/LRO once its last referencing upper leaves.
	if complete {
		if devs := g.portHolds[ifName]; len(devs) > 0 {
			observed := make(map[string]struct{}, len(lower))
			for _, dev := range lower {
				observed[dev] = struct{}{}
			}
			var departed []string
			for dev := range devs {
				if _, stillPresent := observed[dev]; !stillPresent {
					departed = append(departed, dev)
				}
			}
			sort.Strings(departed)
			for _, dev := range departed {
				_ = g.releaseOneLocked(context.Background(), ifName, devs, dev)
			}
			if len(devs) == 0 {
				delete(g.portHolds, ifName)
			}
		}
	}

	if len(lower) == 0 || g.ops == nil {
		return findings
	}
	if g.portHolds[ifName] == nil {
		g.portHolds[ifName] = make(map[string]struct{})
	}

	for _, dev := range lower {
		if _, already := g.portHolds[ifName][dev]; already {
			continue
		}
		if h, ok := g.holds[dev]; ok {
			h.refs++
			g.portHolds[ifName][dev] = struct{}{}
			continue
		}
		have, err := g.ops.GetFeatures(dev)
		if err != nil {
			findings = append(findings, LowerGROFinding{
				Port:     ifName,
				LowerDev: dev,
				Warning:  fmt.Sprintf("could not inspect lower-device GRO on %s: %v", dev, err),
				FixCmd:   fmt.Sprintf("ethtool -k %s | grep -E 'receive-offload|gro'", dev),
			})
			continue
		}
		turnOff, stuck := DecideGROOffloads(have)
		if len(stuck) > 0 {
			findings = append(findings, LowerGROFinding{
				Port:     ifName,
				LowerDev: dev,
				Stuck:    stuck,
				Warning:  fmt.Sprintf("lower device %s has non-changeable receive coalescing (%s); oversized >MTU frames may drop on AF_XDP RX", dev, strings.Join(stuck, ",")),
				FixCmd:   formatGROOffCmd(dev, stuck),
			})
		}
		if len(turnOff) == 0 {
			continue
		}
		if g.journal != nil {
			if err := g.journal.Record(NicSnapshot{
				Ifname:     dev,
				FeaturesOn: turnOff,
			}); err != nil {
				findings = append(findings, LowerGROFinding{
					Port:     ifName,
					LowerDev: dev,
					Warning:  fmt.Sprintf("refusing unjournaled GRO change on %s: %v", dev, err),
					FixCmd:   formatGROOffCmd(dev, turnOff),
				})
				continue
			}
		}
		if err := g.ops.SetFeatures(dev, turnOff, false); err != nil {
			if g.journal != nil {
				_ = g.journal.ForgetFeatures(dev, turnOff)
			}
			findings = append(findings, LowerGROFinding{
				Port:     ifName,
				LowerDev: dev,
				Warning:  fmt.Sprintf("failed to disable lower-device GRO on %s: %v", dev, err),
				FixCmd:   formatGROOffCmd(dev, turnOff),
			})
			continue
		}
		g.holds[dev] = &groHold{ifname: dev, turned: turnOff, refs: 1}
		g.portHolds[ifName][dev] = struct{}{}
		findings = append(findings, LowerGROFinding{
			Port:     ifName,
			LowerDev: dev,
			Disabled: turnOff,
			Warning:  fmt.Sprintf("disabled lower-device coalescing (%s) on %s for generic-mode port %s", strings.Join(turnOff, ","), dev, ifName),
		})
	}
	return findings
}

// Release releases all lower-device GRO holds acquired for ifName, restoring a
// lower device's features when its last referencing upper port closes. If
// hardware restoration fails, the hold and journal entry are retained.
func (g *LowerGROGuard) Release(ifName string) {
	_ = g.ReleaseContext(context.Background(), ifName)
}

// ReleaseContext is the context-bounded form of Release (#20688). It checks
// ctx before starting each lower device's restoration and forwards ctx to
// ContextLowerGROOps when implemented, leaving any unstarted or cancelled
// holds and journal entries intact for retry/crash recovery.
func (g *LowerGROGuard) ReleaseContext(ctx context.Context, ifName string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	devs := g.portHolds[ifName]
	if len(devs) == 0 {
		return nil
	}
	ordered := make([]string, 0, len(devs))
	for dev := range devs {
		ordered = append(ordered, dev)
	}
	sort.Strings(ordered)
	var firstErr error
	for _, dev := range ordered {
		if err := ctx.Err(); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			break
		}
		if err := g.releaseOneLocked(ctx, ifName, devs, dev); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if ctx.Err() != nil {
				break
			}
		}
	}
	if len(devs) == 0 {
		delete(g.portHolds, ifName)
	}
	return firstErr
}

// releaseOneLocked releases ifName's hold on dev under g.mu, restoring dev's
// features when its last referencing upper port releases. Returns an error
// when hardware restoration fails (retaining hold and journal state).
func (g *LowerGROGuard) releaseOneLocked(ctx context.Context, _ string, devs map[string]struct{}, dev string) error {
	h, ok := g.holds[dev]
	if !ok {
		delete(devs, dev)
		return nil
	}
	if h.refs > 1 {
		h.refs--
		delete(devs, dev)
		return nil
	}
	if g.ops != nil {
		var err error
		if cops, hasCtx := g.ops.(ContextLowerGROOps); hasCtx {
			err = cops.SetFeaturesContext(ctx, dev, h.turned, true)
		} else {
			err = g.ops.SetFeatures(dev, h.turned, true)
		}
		if err != nil {
			return err // retain hold & journal entry for retry/crash-recovery
		}
	}
	delete(g.holds, dev)
	delete(devs, dev)
	if g.journal != nil {
		_ = g.journal.ForgetFeatures(dev, h.turned)
	}
	return nil
}

func formatGROOffCmd(dev string, names []string) string {
	parts := make([]string, 0, len(names))
	for _, n := range names {
		if flag, ok := groOffloadFlag[n]; ok {
			n = flag
		}
		parts = append(parts, n+" off")
	}
	return fmt.Sprintf("ethtool -K %s %s", dev, strings.Join(parts, " "))
}

// LinuxNicOps implements NicOps against live Linux /sys, /proc, netlink, and ethtool.
type LinuxNicOps struct {
	SysNetRoot      string
	LinkPinDir      string
	detachPinnedXDP func(pinPath string) error
	linkByName      func(ifname string) (netlink.Link, error)
	linkSetXdpFd    func(l netlink.Link, fd int) error
}

// NewLinuxNicOps returns the default live Linux NicOps implementation.
func NewLinuxNicOps() *LinuxNicOps {
	return &LinuxNicOps{
		SysNetRoot: "/sys/class/net",
		LinkPinDir: defaultLinkPinDir,
	}
}

func (o *LinuxNicOps) Ifindex(ifname string) (int, error) {
	if err := ValidateIfname(ifname); err != nil {
		return 0, err
	}
	root := o.SysNetRoot
	if root == "" {
		root = "/sys/class/net"
	}
	b, err := os.ReadFile(filepath.Join(root, ifname, "ifindex"))
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}

func (o *LinuxNicOps) ProcStartTime(pid int) (uint64, error) {
	if pid <= 0 {
		return 0, errors.New("invalid pid")
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	return ParseProcStatStartTime(string(b))
}

func runEthtool(args ...string) error {
	return runEthtoolContext(context.Background(), args...)
}

func runEthtoolContext(parent context.Context, args ...string) error {
	if parent == nil {
		parent = context.Background()
	}
	if err := parent.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, ethtoolTimeout)
	defer cancel()
	return exec.CommandContext(ctx, "ethtool", args...).Run()
}

func (o *LinuxNicOps) RestoreChannels(ifname string, ch ChannelState) error {
	return o.RestoreChannelsContext(context.Background(), ifname, ch)
}

func (o *LinuxNicOps) RestoreChannelsContext(ctx context.Context, ifname string, ch ChannelState) error {
	if err := ValidateIfname(ifname); err != nil {
		return err
	}
	args := []string{"-L", ifname}
	if ch.Combined > 0 {
		args = append(args, "combined", strconv.Itoa(ch.Combined))
	} else {
		if ch.RX > 0 {
			args = append(args, "rx", strconv.Itoa(ch.RX))
		}
		if ch.TX > 0 {
			args = append(args, "tx", strconv.Itoa(ch.TX))
		}
	}
	if len(args) == 2 {
		return nil
	}
	return runEthtoolContext(ctx, args...)
}

func (o *LinuxNicOps) RestoreRings(ifname string, rings RingState) error {
	return o.RestoreRingsContext(context.Background(), ifname, rings)
}

func (o *LinuxNicOps) RestoreRingsContext(ctx context.Context, ifname string, rings RingState) error {
	if err := ValidateIfname(ifname); err != nil {
		return err
	}
	args := []string{"-G", ifname}
	if rings.RXPending > 0 {
		args = append(args, "rx", strconv.FormatUint(uint64(rings.RXPending), 10))
	}
	if rings.TXPending > 0 {
		args = append(args, "tx", strconv.FormatUint(uint64(rings.TXPending), 10))
	}
	if len(args) == 2 {
		return nil
	}
	return runEthtoolContext(ctx, args...)
}

// RestoreCoalesceContext restores ethtool -C adaptive-rx/tx and rx/tx-usecs (#20270).
func (o *LinuxNicOps) RestoreCoalesceContext(ctx context.Context, ifname string, c CoalesceState) error {
	if err := ValidateIfname(ifname); err != nil {
		return err
	}
	adaptRX, adaptTX := "off", "off"
	if c.AdaptiveRX {
		adaptRX = "on"
	}
	if c.AdaptiveTX {
		adaptTX = "on"
	}
	return runEthtoolContext(ctx, "-C", ifname,
		"adaptive-rx", adaptRX,
		"adaptive-tx", adaptTX,
		"rx-usecs", strconv.Itoa(c.RXUsecs),
		"tx-usecs", strconv.Itoa(c.TXUsecs),
	)
}

func (o *LinuxNicOps) RestoreFeatures(ifname string, featuresOn []string) error {
	return o.RestoreFeaturesContext(context.Background(), ifname, featuresOn)
}

func (o *LinuxNicOps) RestoreFeaturesContext(ctx context.Context, ifname string, featuresOn []string) error {
	if err := ValidateIfname(ifname); err != nil {
		return err
	}
	if len(featuresOn) == 0 {
		return nil
	}
	args := []string{"-K", ifname}
	for _, f := range featuresOn {
		if flag, ok := groOffloadFlag[f]; ok {
			f = flag
		}
		if err := validateFeatureName(f); err != nil {
			continue
		}
		args = append(args, f, "on")
	}
	if len(args) == 2 {
		return nil
	}
	return runEthtoolContext(ctx, args...)
}

func (o *LinuxNicOps) RestorePromisc(ifname string, on bool) error {
	if err := ValidateIfname(ifname); err != nil {
		return err
	}
	link, err := netlink.LinkByName(ifname)
	if err != nil {
		return err
	}
	if on {
		return netlink.SetPromiscOn(link)
	}
	return netlink.SetPromiscOff(link)
}

type pinnedLinkHandle interface {
	Detach() error
	Unpin() error
	Close() error
}

var loadPinnedLinkFn = func(pinPath string) (pinnedLinkHandle, error) {
	return link.LoadPinnedLink(pinPath, nil)
}

func defaultDetachPinnedXDP(pinPath string) error {
	pinned, err := loadPinnedLinkFn(pinPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		rmErr := os.Remove(pinPath)
		if errors.Is(rmErr, os.ErrNotExist) {
			rmErr = nil
		}
		return fmt.Errorf("load pinned xdp link %s: %w", pinPath, errors.Join(err, rmErr))
	}
	defer func() { _ = pinned.Close() }()

	// Detach synchronously BEFORE Unpin/Close (matching pkg/dataplane/shim_pins.go)
	// so the kernel drops the bpf_link immediately before any subsequent netlink
	// IFLA_XDP_FD=-1 check (#20270).
	detErr := pinned.Detach()
	unpinErr := pinned.Unpin()
	if unpinErr != nil {
		if rmErr := os.Remove(pinPath); rmErr == nil || errors.Is(rmErr, os.ErrNotExist) {
			unpinErr = nil
		} else {
			unpinErr = errors.Join(unpinErr, rmErr)
		}
	}
	return errors.Join(detErr, unpinErr)
}

func (o *LinuxNicOps) DetachXDP(ifname string) error {
	if err := ValidateIfname(ifname); err != nil {
		return err
	}
	byName := o.linkByName
	if byName == nil {
		byName = netlink.LinkByName
	}
	nlLink, err := byName(ifname)
	if err != nil {
		return err
	}
	// Reclaim any pinned bpf_link for this ifindex BEFORE issuing legacy
	// netlink IFLA_XDP_FD=-1, which the kernel rejects with EBUSY while a
	// bpf_link remains attached (#20270).
	var pinErr error
	if ifindex := nlLink.Attrs().Index; ifindex > 0 {
		pinDir := o.LinkPinDir
		if pinDir == "" {
			pinDir = defaultLinkPinDir
		}
		pinPath := filepath.Join(pinDir, fmt.Sprintf("xdp_%d", ifindex))
		detachPin := o.detachPinnedXDP
		if detachPin == nil {
			detachPin = defaultDetachPinnedXDP
		}
		pinErr = detachPin(pinPath)
	}
	setXdp := o.linkSetXdpFd
	if setXdp == nil {
		setXdp = netlink.LinkSetXdpFd
	}
	if err := setXdp(nlLink, -1); err != nil {
		return errors.Join(pinErr, err)
	}
	return pinErr
}

// LinuxLowerGROOps implements LowerGROOps using ethtool -k / -K on Linux.
type LinuxLowerGROOps struct{}

// NewLinuxLowerGROOps returns the live Linux LowerGROOps implementation.
func NewLinuxLowerGROOps() *LinuxLowerGROOps {
	return &LinuxLowerGROOps{}
}

// ParseEthtoolFeatures parses `ethtool -k <ifname>` stdout into canonical
// receive-coalescing feature names (`rx-gro`, `rx-gro-hw`, `rx-lro`).
func ParseEthtoolFeatures(output string) map[string]FeatureState {
	out := make(map[string]FeatureState)
	for _, line := range strings.Split(output, "\n") {
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		rawName := strings.TrimSpace(line[:idx])
		rest := strings.TrimSpace(line[idx+1:])
		if rest == "" {
			continue
		}
		canon := canonicalGROFeatureName(rawName)
		if canon == "" {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		active := fields[0] == "on"
		changeable := !strings.Contains(rest, "[fixed]")
		out[canon] = FeatureState{Active: active, Changeable: changeable}
	}
	return out
}

func canonicalGROFeatureName(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "rx-gro", "generic-receive-offload":
		return "rx-gro"
	case "rx-gro-hw":
		return "rx-gro-hw"
	case "rx-lro", "large-receive-offload":
		return "rx-lro"
	default:
		return ""
	}
}

func (o *LinuxLowerGROOps) GetFeatures(ifname string) (map[string]FeatureState, error) {
	if err := ValidateIfname(ifname); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), ethtoolTimeout)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "ethtool", "-k", ifname).Output()
	if err != nil {
		return nil, err
	}
	return ParseEthtoolFeatures(string(raw)), nil
}

func (o *LinuxLowerGROOps) SetFeatures(ifname string, features []string, enable bool) error {
	return o.SetFeaturesContext(context.Background(), ifname, features, enable)
}

// SetFeaturesContext runs ethtool -K bounded by ctx (and ethtoolTimeout) so
// shutdown deadlines bound every lower-device restoration (#20688).
func (o *LinuxLowerGROOps) SetFeaturesContext(ctx context.Context, ifname string, features []string, enable bool) error {
	if err := ValidateIfname(ifname); err != nil {
		return err
	}
	if len(features) == 0 {
		return nil
	}
	state := "off"
	if enable {
		state = "on"
	}
	args := []string{"-K", ifname}
	for _, f := range features {
		if flag, ok := groOffloadFlag[f]; ok {
			f = flag
		}
		if err := validateFeatureName(f); err != nil {
			continue
		}
		args = append(args, f, state)
	}
	if len(args) == 2 {
		return nil
	}
	return runEthtoolContext(ctx, args...)
}
