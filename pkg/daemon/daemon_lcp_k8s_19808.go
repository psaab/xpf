package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/k8s"
	"github.com/psaab/xpf/pkg/lb"
	"github.com/psaab/xpf/pkg/lcp"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	k8sLBAgentName = "k8s-reconciler"
	k8sLBAgentTTL  = 120
)

// daemonLCPRawTxSink forwards TAP-originated control-plane Ethernet frames
// from mirrored LCP interfaces into the live userspace dataplane via the
// verbatim `pktio_inject_l2` control verb (#19808).
type daemonLCPRawTxSink struct {
	d *Daemon
}

func (s *daemonLCPRawTxSink) TxRawBatch(frames []lcp.RawFrame) error {
	if s == nil || s.d == nil || len(frames) == 0 {
		return nil
	}
	dp := s.d.dataplane()
	if dp == nil {
		return nil
	}
	us := unwrapUserspaceManager(dp)
	if us == nil {
		return nil
	}
	var errs []error
	for _, f := range frames {
		if len(f.Data) == 0 {
			continue
		}
		if err := us.InjectLCPRawFrame(f.PortID, f.Data); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ApplyLCPMirrors reconciles the daemon's live LCP TAP mirror set against specs.
// Zero overhead when specs is empty and no mirrors are active. Releases d.lcpMu
// before calling mgr.Close() so blocking TAP pump teardown never stalls readers.
func (d *Daemon) ApplyLCPMirrors(specs []lcp.PortSpec) error {
	if d == nil {
		return nil
	}
	d.lcpMu.Lock()
	if len(specs) == 0 {
		mgr := d.lcpMgr
		d.lcpMgr = nil
		d.lcpMirrored = nil
		d.lcpMu.Unlock()
		if mgr == nil {
			return nil
		}
		return mgr.Close()
	}
	defer d.lcpMu.Unlock()

	if d.lcpMgr == nil {
		sink := d.lcpSink
		if sink == nil {
			sink = &daemonLCPRawTxSink{d: d}
		}
		d.lcpMgr = lcp.NewManager(sink, d.lcpOpener)
		d.lcpMirrored = make(map[uint16]lcp.PortSpec)
	}

	desired := make(map[uint16]lcp.PortSpec, len(specs))
	for _, sp := range specs {
		desired[sp.PortID] = sp
	}

	var errs []error
	for portID := range d.lcpMirrored {
		if _, keep := desired[portID]; !keep {
			if err := d.lcpMgr.UnmirrorPort(portID); err != nil {
				errs = append(errs, err)
			}
			delete(d.lcpMirrored, portID)
		}
	}
	for _, sp := range specs {
		if prev, exists := d.lcpMirrored[sp.PortID]; exists && lcpSpecEqual(prev, sp) {
			continue
		} else if exists {
			if err := d.lcpMgr.UnmirrorPort(sp.PortID); err != nil {
				errs = append(errs, err)
				continue
			}
			delete(d.lcpMirrored, sp.PortID)
		}
		if err := d.lcpMgr.MirrorPort(sp); err != nil {
			errs = append(errs, err)
			continue
		}
		d.lcpMirrored[sp.PortID] = sp
	}
	return errors.Join(errs...)
}

// LCPManager returns the daemon's active LCP TAP mirror manager (nil when unconfigured).
func (d *Daemon) LCPManager() *lcp.Manager {
	if d == nil {
		return nil
	}
	d.lcpMu.Lock()
	defer d.lcpMu.Unlock()
	return d.lcpMgr
}

// PuntLCPFrame delivers a dataplane control-plane frame to the mirrored Linux
// TAP twin for logical interface ifID (no-op when LCP mirroring is inactive).
func (d *Daemon) PuntLCPFrame(ifID uint16, frame []byte) error {
	mgr := d.LCPManager()
	if mgr == nil {
		return nil
	}
	return mgr.PuntFrame(ifID, frame)
}

// SetLCPPortCarrier propagates a physical port carrier transition to its
// mirrored Linux TAP twin (no-op when LCP mirroring is inactive).
func (d *Daemon) SetLCPPortCarrier(portID uint16, up bool) error {
	mgr := d.LCPManager()
	if mgr == nil {
		return nil
	}
	return mgr.SetCarrier(portID, up)
}

// SetLCPPortCarrierByName resolves a mirrored port by physical interface name
// and updates its Linux TAP carrier state.
func (d *Daemon) SetLCPPortCarrierByName(ifName string, up bool) error {
	if d == nil || ifName == "" {
		return nil
	}
	d.lcpMu.Lock()
	mgr := d.lcpMgr
	var (
		portID uint16
		found  bool
	)
	for id, sp := range d.lcpMirrored {
		if sp.Name == ifName {
			portID = id
			found = true
			break
		}
	}
	d.lcpMu.Unlock()
	if mgr == nil || !found {
		return nil
	}
	return mgr.SetCarrier(portID, up)
}

// updateLCPCarrierFromLinkUpdate bridges live RTNL physical interface carrier
// notifications from the always-on transit-gate link watcher into mirrored LCP
// TAP twins (zero overhead when LCP mirroring is unconfigured) (#19808).
func (d *Daemon) updateLCPCarrierFromLinkUpdate(update netlink.LinkUpdate) {
	if d == nil || update.Link == nil {
		return
	}
	if d.LCPManager() == nil {
		return
	}
	attrs := update.Link.Attrs()
	if attrs == nil || attrs.Name == "" {
		return
	}
	up := false
	if update.Header.Type != unix.RTM_DELLINK {
		if attrs.RawFlags&unix.IFF_LOWER_UP != 0 || attrs.OperState == netlink.OperUp {
			up = true
		} else if attrs.OperState == netlink.OperUnknown && attrs.Flags&net.FlagUp != 0 {
			up = true
		}
	}
	if err := d.SetLCPPortCarrierByName(attrs.Name, up); err != nil {
		slog.Debug("lcp: carrier update skipped", "ifname", attrs.Name, "up", up, "err", err)
	}
}

// initLCPMirrorsFromEnv applies optional LCP TAP mirror specs from
// XPF_LCP_MIRROR_SPECS (JSON array of lcp.PortSpec) at startup. Zero overhead
// when unset.
func (d *Daemon) initLCPMirrorsFromEnv() {
	if d == nil {
		return
	}
	raw := strings.TrimSpace(os.Getenv("XPF_LCP_MIRROR_SPECS"))
	if raw == "" {
		return
	}
	var specs []lcp.PortSpec
	if err := json.Unmarshal([]byte(raw), &specs); err != nil {
		slog.Warn("lcp: invalid XPF_LCP_MIRROR_SPECS JSON", "err", err)
		return
	}
	if err := d.ApplyLCPMirrors(specs); err != nil {
		slog.Warn("lcp: failed to apply initial TAP mirror specs", "err", err)
	}
}

func (d *Daemon) stopLCPMirrors() {
	if d == nil {
		return
	}
	d.lcpMu.Lock()
	mgr := d.lcpMgr
	d.lcpMgr = nil
	d.lcpMirrored = nil
	d.lcpMu.Unlock()
	if mgr != nil {
		if err := mgr.Close(); err != nil {
			slog.Warn("shutdown: lcp TAP mirror manager close returned error", "err", err)
		}
	}
}

func lcpSpecEqual(a, b lcp.PortSpec) bool {
	if a.PortID != b.PortID || a.IfID != b.IfID || a.Name != b.Name ||
		a.TapName != b.TapName || a.MAC != b.MAC || a.MTU != b.MTU ||
		len(a.Addrs) != len(b.Addrs) || len(a.Subifs) != len(b.Subifs) {
		return false
	}
	for i := range a.Addrs {
		if a.Addrs[i] != b.Addrs[i] {
			return false
		}
	}
	for i := range a.Subifs {
		if a.Subifs[i].IfID != b.Subifs[i].IfID || a.Subifs[i].VID != b.Subifs[i].VID ||
			a.Subifs[i].MTU != b.Subifs[i].MTU || len(a.Subifs[i].Addrs) != len(b.Subifs[i].Addrs) {
			return false
		}
		for j := range a.Subifs[i].Addrs {
			if a.Subifs[i].Addrs[j] != b.Subifs[i].Addrs[j] {
				return false
			}
		}
	}
	return true
}

// --- Kubernetes API Watcher & Reconciler Wiring ---

// StartK8sReconciler starts the Kubernetes Pod/Service/EndpointSlice/NetworkPolicy
// reconciler using cfg (attaching daemon policy and LB programming hooks plus
// periodic LB agent lease heartbeats).
func (d *Daemon) StartK8sReconciler(ctx context.Context, cfg k8s.ReconcilerConfig) error {
	if d == nil {
		return nil
	}
	origOnPolicy := cfg.OnPolicyUpdate
	origOnService := cfg.OnServiceUpdate
	origOnReconcile := cfg.OnReconcile

	cfg.OnPolicyUpdate = func(st *k8s.CompiledState) {
		d.onK8sPolicyUpdate(st)
		if origOnPolicy != nil {
			origOnPolicy(st)
		}
	}
	cfg.OnServiceUpdate = func(groups []k8s.ServiceBackendGroup) {
		d.onK8sServiceUpdate(groups)
		if origOnService != nil {
			origOnService(groups)
		}
	}
	cfg.OnReconcile = func(snap k8s.ReconcileSnapshot) {
		d.k8sMu.Lock()
		d.k8sLastSnapshot = snap
		d.k8sMu.Unlock()
		if origOnReconcile != nil {
			origOnReconcile(snap)
		}
	}

	rec, err := k8s.NewReconciler(cfg)
	if err != nil {
		return err
	}

	d.k8sMu.Lock()
	prev := d.k8sReconciler
	prevHBCancel := d.k8sLBHBCancel
	prevHBDone := d.k8sLBHBDone
	d.k8sReconciler = nil
	d.k8sLBHBCancel = nil
	d.k8sLBHBDone = nil
	d.k8sMu.Unlock()

	if prevHBCancel != nil {
		prevHBCancel()
	}
	if prevHBDone != nil {
		<-prevHBDone
	}
	if prev != nil {
		prev.Stop()
	}

	hbCtx, hbCancel := context.WithCancel(ctx)
	hbDone := make(chan struct{})

	d.k8sMu.Lock()
	d.k8sReconciler = rec
	d.k8sLBHBCancel = hbCancel
	d.k8sLBHBDone = hbDone
	if d.k8sOwnedVIPs == nil {
		d.k8sOwnedVIPs = make(map[string]struct{})
	}
	d.k8sMu.Unlock()

	if err := rec.Start(ctx); err != nil {
		hbCancel()
		close(hbDone)
		return err
	}
	go d.runK8sLBHeartbeat(hbCtx, hbDone)
	slog.Info("k8s: started Kubernetes API reconciler", "apiserver", cfg.APIServer, "node", cfg.NodeName)
	return nil
}

func (d *Daemon) runK8sLBHeartbeat(ctx context.Context, done chan struct{}) {
	defer close(done)
	interval := time.Duration(k8sLBAgentTTL/3) * time.Second
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.k8sMu.Lock()
			hasOwned := len(d.k8sOwnedVIPs) > 0
			d.k8sMu.Unlock()
			if !hasOwned || d.lb == nil {
				continue
			}
			if err := d.lb.RegisterAgent(k8sLBAgentName, k8sLBAgentTTL); err != nil {
				slog.Warn("k8s: LB reconciler agent heartbeat refresh failed", "err", err)
			}
		}
	}
}

// startK8sReconcilerIfConfigured starts the K8s reconciler ONLY when explicitly
// configured via Options.K8sConfig or XPF_K8S_ENABLED=1 (zero overhead otherwise).
func (d *Daemon) startK8sReconcilerIfConfigured(ctx context.Context) {
	if d == nil {
		return
	}
	if d.opts.K8sConfig != nil {
		if err := d.StartK8sReconciler(ctx, *d.opts.K8sConfig); err != nil {
			slog.Warn("k8s: failed to start configured reconciler", "err", err)
		}
		return
	}
	if strings.TrimSpace(os.Getenv("XPF_K8S_ENABLED")) != "1" {
		return
	}
	nodeName := strings.TrimSpace(os.Getenv("XPF_K8S_NODE_NAME"))
	var (
		cfg k8s.ReconcilerConfig
		err error
	)
	if server := strings.TrimSpace(os.Getenv("XPF_K8S_APISERVER")); server != "" {
		cfg = k8s.ReconcilerConfig{
			APIServer:       server,
			BearerToken:     strings.TrimSpace(os.Getenv("XPF_K8S_TOKEN")),
			BearerTokenFile: strings.TrimSpace(os.Getenv("XPF_K8S_TOKEN_FILE")),
			CAFile:          strings.TrimSpace(os.Getenv("XPF_K8S_CA_FILE")),
			NodeName:        nodeName,
		}
	} else {
		cfg, err = k8s.LoadInClusterConfig(nodeName)
		if err != nil {
			slog.Warn("k8s: enabled but failed to load in-cluster config", "err", err)
			return
		}
	}
	if err := d.StartK8sReconciler(ctx, cfg); err != nil {
		slog.Warn("k8s: failed to start reconciler", "err", err)
	}
}

// K8sReconciler returns the active Kubernetes reconciler (nil when unconfigured).
func (d *Daemon) K8sReconciler() *k8s.Reconciler {
	if d == nil {
		return nil
	}
	d.k8sMu.Lock()
	defer d.k8sMu.Unlock()
	return d.k8sReconciler
}

// K8sLastSnapshot returns the latest compiled Kubernetes NetworkPolicy & LB snapshot.
func (d *Daemon) K8sLastSnapshot() k8s.ReconcileSnapshot {
	if d == nil {
		return k8s.ReconcileSnapshot{}
	}
	d.k8sMu.Lock()
	defer d.k8sMu.Unlock()
	return d.k8sLastSnapshot
}

// K8sPolicyOverlay holds the typed XPF security address-book, application
// definitions, and policy rules compiled from Kubernetes NetworkPolicy
// resources (#19808, #19981).
type K8sPolicyOverlay struct {
	AddressBook  *config.AddressBook
	Applications map[string]*config.Application
	Policies     []*config.Policy
	Stanzas      string
}

var errK8sPolicyNotEnforced = errors.New("k8s: compiled NetworkPolicy overlay cannot be enforced: no active dataplane or config store")

func k8sSanitizeIP(ip netip.Addr) string {
	ip = ip.Unmap()
	r := strings.NewReplacer(".", "-", ":", "-")
	return r.Replace(ip.String())
}

// CompileK8sPolicyOverlay translates a compiled Kubernetes NetworkPolicy state
// into typed XPF AddressBook + Application + Policy entries alongside its
// deterministic rendered stanza form (#19808, #19981).
func CompileK8sPolicyOverlay(st *k8s.CompiledState) *K8sPolicyOverlay {
	if st == nil {
		return nil
	}
	book := &config.AddressBook{
		Description: "kubernetes-networkpolicy-overlay",
		Addresses:   make(map[string]*config.Address),
		AddressSets: make(map[string]*config.AddressSet),
	}
	apps := make(map[string]*config.Application)
	setNames := make([]string, 0, len(st.PrefixSets))
	for name := range st.PrefixSets {
		setNames = append(setNames, name)
	}
	sort.Strings(setNames)
	for _, name := range setNames {
		pfxs := st.PrefixSets[name]
		as := &config.AddressSet{Name: name}
		for i, pfx := range pfxs {
			addrName := fmt.Sprintf("%s-%d", name, i)
			book.Addresses[addrName] = &config.Address{Name: addrName, Value: pfx.String()}
			as.Addresses = append(as.Addresses, addrName)
		}
		book.AddressSets[name] = as
	}

	podIPs := make([]netip.Addr, 0, len(st.PodPolicies))
	for ip := range st.PodPolicies {
		podIPs = append(podIPs, ip)
	}
	sort.Slice(podIPs, func(i, j int) bool { return podIPs[i].Compare(podIPs[j]) < 0 })

	var policies []*config.Policy
	for _, ip := range podIPs {
		pp := st.PodPolicies[ip]
		ipTag := k8sSanitizeIP(ip)
		podAddrName := fmt.Sprintf("k8s-pod-%s-%s-%s", pp.PodNamespace, pp.PodName, ipTag)
		bits := 32
		if ip.Is6() {
			bits = 128
		}
		book.Addresses[podAddrName] = &config.Address{
			Name:  podAddrName,
			Value: netip.PrefixFrom(ip, bits).String(),
		}
		if pp.Ingress.Selected {
			for idx, r := range pp.Ingress.Rules {
				src := r.PeerSet
				if src == "" {
					if r.InlinePrefix.IsValid() {
						src = fmt.Sprintf("%s-in-%d", podAddrName, idx)
						book.Addresses[src] = &config.Address{Name: src, Value: r.InlinePrefix.String()}
					} else {
						src = "any"
					}
				}
				appName, appDef := k8sRuleApplication(r)
				if appDef != nil {
					apps[appName] = appDef
				}
				policies = append(policies, &config.Policy{
					Name: fmt.Sprintf("k8s-in-allow-%s-%s-%s-%d", pp.PodNamespace, pp.PodName, ipTag, idx),
					Match: config.PolicyMatch{
						SourceAddresses:      []string{src},
						DestinationAddresses: []string{podAddrName},
						Applications:         []string{appName},
					},
					Action: config.PolicyPermit,
				})
			}
			policies = append(policies, &config.Policy{
				Name: fmt.Sprintf("k8s-in-deny-%s-%s-%s", pp.PodNamespace, pp.PodName, ipTag),
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"any"},
					DestinationAddresses: []string{podAddrName},
					Applications:         []string{"any"},
				},
				Action: config.PolicyDeny,
			})
		}
		if pp.Egress.Selected {
			for idx, r := range pp.Egress.Rules {
				dst := r.PeerSet
				if dst == "" {
					if r.InlinePrefix.IsValid() {
						dst = fmt.Sprintf("%s-eg-%d", podAddrName, idx)
						book.Addresses[dst] = &config.Address{Name: dst, Value: r.InlinePrefix.String()}
					} else {
						dst = "any"
					}
				}
				appName, appDef := k8sRuleApplication(r)
				if appDef != nil {
					apps[appName] = appDef
				}
				policies = append(policies, &config.Policy{
					Name: fmt.Sprintf("k8s-eg-allow-%s-%s-%s-%d", pp.PodNamespace, pp.PodName, ipTag, idx),
					Match: config.PolicyMatch{
						SourceAddresses:      []string{podAddrName},
						DestinationAddresses: []string{dst},
						Applications:         []string{appName},
					},
					Action: config.PolicyPermit,
				})
			}
			policies = append(policies, &config.Policy{
				Name: fmt.Sprintf("k8s-eg-deny-%s-%s-%s", pp.PodNamespace, pp.PodName, ipTag),
				Match: config.PolicyMatch{
					SourceAddresses:      []string{podAddrName},
					DestinationAddresses: []string{"any"},
					Applications:         []string{"any"},
				},
				Action: config.PolicyDeny,
			})
		}
	}
	return &K8sPolicyOverlay{
		AddressBook:  book,
		Applications: apps,
		Policies:     policies,
		Stanzas:      st.RenderXPFPolicyStanzas(),
	}
}

func k8sRuleApplication(r k8s.PolicyRule) (string, *config.Application) {
	if r.Protocol == k8s.ProtoAny && r.PortLo == 0 && r.PortHi == 0 {
		return "any", nil
	}
	proto := "tcp"
	switch r.Protocol {
	case k8s.ProtoTCP:
		proto = "tcp"
	case k8s.ProtoUDP:
		proto = "udp"
	case k8s.ProtoSCTP:
		proto = "sctp"
	}
	var dstPort string
	switch {
	case r.PortLo == 0 && r.PortHi == 0:
		dstPort = ""
	case r.PortLo == r.PortHi:
		dstPort = fmt.Sprintf("%d", r.PortLo)
	default:
		dstPort = fmt.Sprintf("%d-%d", r.PortLo, r.PortHi)
	}
	name := "k8s-app-" + proto
	if dstPort != "" {
		name += "-" + dstPort
	}
	return name, &config.Application{
		Name:            name,
		Protocol:        proto,
		DestinationPort: dstPort,
	}
}

// mergeK8sPolicyOverlay clones cfg and transactionally folds the active
// Kubernetes NetworkPolicy overlay (address book, custom applications, and
// global rules prepended before broad fallback rules) into the copy passed to
// the dataplane. Zero overhead when no K8s NetworkPolicy rules are active (#19981).
func (d *Daemon) mergeK8sPolicyOverlay(cfg *config.Config) *config.Config {
	if d == nil || cfg == nil {
		return cfg
	}
	overlay := d.K8sPolicyOverlay()
	if overlay == nil || len(overlay.Policies) == 0 {
		return cfg
	}
	clone := cfg.CloneForDNSRefresh()
	if clone == nil {
		return cfg
	}
	if overlay.AddressBook != nil {
		if clone.Security.AddressBook == nil {
			clone.Security.AddressBook = &config.AddressBook{
				Addresses:   make(map[string]*config.Address),
				AddressSets: make(map[string]*config.AddressSet),
			}
		}
		if clone.Security.AddressBook.Addresses == nil {
			clone.Security.AddressBook.Addresses = make(map[string]*config.Address)
		}
		if clone.Security.AddressBook.AddressSets == nil {
			clone.Security.AddressBook.AddressSets = make(map[string]*config.AddressSet)
		}
		for name, addr := range overlay.AddressBook.Addresses {
			if addr == nil {
				continue
			}
			cp := *addr
			clone.Security.AddressBook.Addresses[name] = &cp
		}
		for name, set := range overlay.AddressBook.AddressSets {
			if set == nil {
				continue
			}
			cp := *set
			cp.Addresses = append([]string(nil), set.Addresses...)
			cp.AddressSets = append([]string(nil), set.AddressSets...)
			clone.Security.AddressBook.AddressSets[name] = &cp
		}
	}
	if len(overlay.Applications) > 0 {
		if clone.Applications.Applications == nil {
			clone.Applications.Applications = make(map[string]*config.Application)
		}
		for name, app := range overlay.Applications {
			if app == nil {
				continue
			}
			cp := *app
			clone.Applications.Applications[name] = &cp
		}
	}
	clonePolicies := func() []*config.Policy {
		out := make([]*config.Policy, 0, len(overlay.Policies))
		for _, p := range overlay.Policies {
			if p == nil {
				continue
			}
			cp := *p
			cp.Match.SourceAddresses = append([]string(nil), p.Match.SourceAddresses...)
			cp.Match.DestinationAddresses = append([]string(nil), p.Match.DestinationAddresses...)
			cp.Match.Applications = append([]string(nil), p.Match.Applications...)
			out = append(out, &cp)
		}
		return out
	}
	mergedGlobal := append(clonePolicies(), clone.Security.GlobalPolicies...)
	clone.Security.GlobalPolicies = mergedGlobal
	// Prepend K8s NetworkPolicy rules ahead of every zone-pair policy set too,
	// because userspace-dp evaluates zone-pair policies before junos-global so
	// a zone-pair permit (e.g. trust->trust or k8s-pods->k8s-pods) must not
	// bypass K8s default-deny isolation (#19981).
	if len(clone.Security.Policies) > 0 {
		zppCopy := make([]*config.ZonePairPolicies, len(clone.Security.Policies))
		for i, zpp := range clone.Security.Policies {
			if zpp == nil {
				continue
			}
			cp := *zpp
			cp.Policies = append(clonePolicies(), zpp.Policies...)
			zppCopy[i] = &cp
		}
		clone.Security.Policies = zppCopy
	}
	return clone
}

var errK8sDataplanePending = errors.New("k8s network policy dataplane not initialized yet")

func (d *Daemon) applyK8sPolicyOverlay(_ *k8s.CompiledState, _ *K8sPolicyOverlay, _ string) error {
	if d == nil {
		return errK8sPolicyNotEnforced
	}
	if d.dataplane() == nil && d.applyBodyForTest == nil {
		return errK8sDataplanePending
	}
	if d.store != nil && d.store.ActiveConfig() != nil {
		return d.applyActiveConfigResult()
	}
	if rt := d.dataplane(); rt != nil {
		merged := d.mergeK8sPolicyOverlay(&config.Config{})
		_, err := rt.ApplyConfig(context.Background(), merged)
		return err
	}
	return errK8sPolicyNotEnforced
}

// SetK8sPolicyApplier configures a callback invoked whenever the Kubernetes
// NetworkPolicy reconciler produces an updated typed XPF policy overlay.
func (d *Daemon) SetK8sPolicyApplier(fn func(*k8s.CompiledState, *K8sPolicyOverlay, string) error) {
	if d == nil {
		return
	}
	d.k8sMu.Lock()
	d.k8sPolicyApplier = fn
	d.k8sMu.Unlock()
}

// K8sPolicyOverlay returns the latest compiled typed XPF policy overlay (#19808).
func (d *Daemon) K8sPolicyOverlay() *K8sPolicyOverlay {
	if d == nil {
		return nil
	}
	d.k8sMu.Lock()
	defer d.k8sMu.Unlock()
	return d.k8sLastPolicyOverlay
}

// K8sCompiledPolicies returns the latest compiled Kubernetes NetworkPolicy
// state and its deterministic rendered XPF policy stanzas (#19808).
func (d *Daemon) K8sCompiledPolicies() (*k8s.CompiledState, string) {
	if d == nil {
		return nil, ""
	}
	d.k8sMu.Lock()
	defer d.k8sMu.Unlock()
	return d.k8sLastSnapshot.Policies, d.k8sLastPolicyStanzas
}

func (d *Daemon) onK8sPolicyUpdate(st *k8s.CompiledState) {
	if d == nil || st == nil {
		return
	}
	d.k8sPolicyApplyMu.Lock()
	defer d.k8sPolicyApplyMu.Unlock()

	overlay := CompileK8sPolicyOverlay(st)
	rendered := overlay.Stanzas

	d.k8sMu.Lock()
	changed := rendered != d.k8sLastPolicyStanzas
	prevOverlay := d.k8sLastPolicyOverlay
	prevStanzas := d.k8sLastPolicyStanzas
	hook := d.k8sPolicyHook
	applier := d.k8sPolicyApplier
	if changed {
		d.k8sLastPolicyOverlay = overlay
	}
	d.k8sMu.Unlock()

	if changed {
		if applier == nil {
			applier = d.applyK8sPolicyOverlay
		}
		if err := applier(st, overlay, rendered); err != nil {
			if errors.Is(err, errK8sDataplanePending) {
				// Retain the compiled overlay as pending so the initial
				// setupDataplaneAndInitialConfig apply merges it immediately,
				// while keeping k8sLastPolicyStanzas at prevStanzas so a live
				// retry enforces once the dataplane is published (#19981).
				d.k8sMu.Lock()
				d.k8sLastPolicyStanzas = prevStanzas
				d.k8sMu.Unlock()
				slog.Info("k8s: dataplane not initialized yet; retaining NetworkPolicy overlay pending initial apply")
				if hook != nil {
					hook(st, rendered)
				}
				return
			}
			d.k8sMu.Lock()
			d.k8sLastPolicyOverlay = prevOverlay
			d.k8sLastPolicyStanzas = prevStanzas
			d.k8sMu.Unlock()
			slog.Warn("k8s: failed to enforce compiled NetworkPolicy overlay; retaining previous policy", "err", err)
			if hook != nil {
				hook(st, rendered)
			}
			return
		}
		d.k8sMu.Lock()
		d.k8sLastPolicyStanzas = rendered
		d.k8sMu.Unlock()
	}
	if hook != nil {
		hook(st, rendered)
	}
	if changed {
		slog.Info("k8s: enforced compiled NetworkPolicy overlay",
			"prefix_sets", len(st.PrefixSets),
			"pod_policies", len(st.PodPolicies),
			"compiled_rules", len(overlay.Policies))
	}
}

type k8sServiceOwner struct {
	Namespace   string
	ServiceName string
}

func (o k8sServiceOwner) String() string {
	return o.Namespace + "/" + o.ServiceName
}

func cloneK8sServiceGroups(in []k8s.ServiceBackendGroup) []k8s.ServiceBackendGroup {
	if len(in) == 0 {
		return nil
	}
	out := make([]k8s.ServiceBackendGroup, len(in))
	for i, g := range in {
		cp := g
		cp.ClusterIPs = append([]string(nil), g.ClusterIPs...)
		cp.Backends = append([]k8s.ServiceBackend(nil), g.Backends...)
		out[i] = cp
	}
	return out
}

func (d *Daemon) onK8sServiceUpdate(groups []k8s.ServiceBackendGroup) {
	if d == nil {
		return
	}
	cached := cloneK8sServiceGroups(groups)
	d.k8sMu.Lock()
	d.k8sLastServiceGroups = cached
	hook := d.k8sServiceHook
	d.k8sMu.Unlock()

	if hook != nil {
		hook(groups)
	}

	d.syncK8sServiceGroupsToLB()
}

// reconcileK8sServiceBackendsForLB re-matches the last observed Kubernetes
// Service snapshot after an LB VIP config commit (day-2 VIP creation or
// remove/re-add) so config-first and service-first orders converge identically
// without waiting for an unrelated cluster watch event (#20168).
func (d *Daemon) reconcileK8sServiceBackendsForLB() {
	if d == nil || d.lb == nil {
		return
	}
	d.k8sMu.Lock()
	hasWork := len(d.k8sLastServiceGroups) > 0 || len(d.k8sOwnedVIPs) > 0
	d.k8sMu.Unlock()
	if !hasWork {
		return
	}

	d.syncK8sServiceGroupsToLB()
}

func (d *Daemon) syncK8sServiceGroupsToLB() {
	lbMgr := d.lb
	if lbMgr == nil {
		return
	}
	d.k8sServiceSyncMu.Lock()
	defer d.k8sServiceSyncMu.Unlock()

	// Snapshot the latest cached Service groups INSIDE k8sServiceSyncMu so a
	// slower reconcile can never overwrite fresher backends (#20168).
	d.k8sMu.Lock()
	groups := cloneK8sServiceGroups(d.k8sLastServiceGroups)
	d.k8sMu.Unlock()

	// Use EffectiveProgram() rather than State() so K8s Service sync never
	// triggers an unnecessary lb_stats dataplane RPC (#20168).
	prog := lbMgr.EffectiveProgram()
	vipExists := make(map[string]struct{}, len(prog.VIPs))
	for _, v := range prog.VIPs {
		vipExists[v.Name] = struct{}{}
	}

	type vipClaim struct {
		owner  k8sServiceOwner
		inputs []lb.BackendInput
	}
	claimsByVIP := make(map[string]map[k8sServiceOwner][]lb.BackendInput)
	for _, g := range groups {
		vipName := matchK8sServiceToVIP(prog.VIPs, g)
		if vipName == "" {
			continue
		}
		owner := k8sServiceOwner{Namespace: g.Namespace, ServiceName: g.ServiceName}
		inputs := make([]lb.BackendInput, 0, len(g.Backends))
		for _, b := range g.Backends {
			inputs = append(inputs, lb.BackendInput{
				Address:    b.Address,
				TargetPort: b.Port,
				Weight:     b.Weight,
			})
		}
		if claimsByVIP[vipName] == nil {
			claimsByVIP[vipName] = make(map[k8sServiceOwner][]lb.BackendInput)
		}
		claimsByVIP[vipName][owner] = inputs
	}

	d.k8sMu.Lock()
	if d.k8sOwnedVIPs == nil {
		d.k8sOwnedVIPs = make(map[string]struct{})
	}
	if d.k8sVIPOwner == nil {
		d.k8sVIPOwner = make(map[string]k8sServiceOwner)
	}
	prevOwners := make(map[string]k8sServiceOwner, len(d.k8sVIPOwner))
	for k, v := range d.k8sVIPOwner {
		prevOwners[k] = v
	}
	prevOwned := make(map[string]struct{}, len(d.k8sOwnedVIPs))
	for k := range d.k8sOwnedVIPs {
		prevOwned[k] = struct{}{}
	}
	d.k8sMu.Unlock()

	nextOwned := make(map[string]struct{})
	nextOwners := make(map[string]k8sServiceOwner)
	byVIP := make(map[string][]lb.BackendInput)

	claimVIPNames := make([]string, 0, len(claimsByVIP))
	for vipName := range claimsByVIP {
		claimVIPNames = append(claimVIPNames, vipName)
	}
	sort.Strings(claimVIPNames)

	for _, vipName := range claimVIPNames {
		claimMap := claimsByVIP[vipName]
		claims := make([]vipClaim, 0, len(claimMap))
		for owner, inputs := range claimMap {
			claims = append(claims, vipClaim{owner: owner, inputs: inputs})
		}
		sort.Slice(claims, func(i, j int) bool {
			if claims[i].owner.Namespace != claims[j].owner.Namespace {
				return claims[i].owner.Namespace < claims[j].owner.Namespace
			}
			return claims[i].owner.ServiceName < claims[j].owner.ServiceName
		})

		if len(claims) == 1 {
			c := claims[0]
			nextOwned[vipName] = struct{}{}
			nextOwners[vipName] = c.owner
			byVIP[vipName] = c.inputs
			continue
		}

		// Multiple distinct Services claim the same VIP (#19982): reject
		// takeover, preserve the established owner if present, otherwise refuse
		// all ambiguous claimants and keep existing/static backends.
		claimantNames := make([]string, 0, len(claims))
		for _, c := range claims {
			claimantNames = append(claimantNames, c.owner.String())
		}
		if prevOwner, hasOwner := prevOwners[vipName]; hasOwner {
			if inputs, ok := claimMap[prevOwner]; ok {
				slog.Warn("k8s: conflicting Services claim LB VIP; preserving established owner",
					"vip", vipName, "owner", prevOwner.String(), "claimants", claimantNames)
				nextOwned[vipName] = struct{}{}
				nextOwners[vipName] = prevOwner
				byVIP[vipName] = inputs
				continue
			}
		}
		slog.Warn("k8s: ambiguous conflicting Services claim LB VIP with no established owner; rejecting takeover",
			"vip", vipName, "claimants", claimantNames)
	}

	var vanished []string
	for prevVIP := range prevOwned {
		if _, stillPresent := nextOwned[prevVIP]; !stillPresent {
			if _, ok := vipExists[prevVIP]; ok {
				vanished = append(vanished, prevVIP)
			}
		}
	}
	sort.Strings(vanished)

	if len(nextOwned) > 0 || len(vanished) > 0 {
		if err := lbMgr.RegisterAgent(k8sLBAgentName, k8sLBAgentTTL); err != nil {
			slog.Warn("k8s: failed to register LB reconciler agent", "err", err)
			return
		}
	}

	vipNames := make([]string, 0, len(byVIP))
	for vipName := range byVIP {
		vipNames = append(vipNames, vipName)
	}
	sort.Strings(vipNames)
	for _, vipName := range vipNames {
		if err := lbMgr.SyncBackends(k8sLBAgentName, vipName, byVIP[vipName]); err != nil {
			slog.Warn("k8s: failed to sync LB backends for VIP", "vip", vipName, "err", err)
		}
	}
	// Withdraw backends for any previously K8s-owned VIP whose Service was deleted (#19808).
	for _, vipName := range vanished {
		if err := lbMgr.SyncBackends(k8sLBAgentName, vipName, nil); err != nil {
			slog.Warn("k8s: failed to withdraw LB backends for deleted service VIP", "vip", vipName, "err", err)
		}
	}

	d.k8sMu.Lock()
	d.k8sOwnedVIPs = nextOwned
	d.k8sVIPOwner = nextOwners
	d.k8sMu.Unlock()
}

// matchK8sServiceToVIP matches a compiled (Service, address-family, ServicePort)
// group strictly by (protocol, service_port, VIP address-family) plus either
// apiserver-allocated ClusterIP equality or unambiguous slash-qualified name
// (`<namespace>/<service>`). Unqualified bare Service names, ambiguous
// dash-qualified `<namespace>-<service>` names, and user-controlled
// spec.externalIPs are never matched (#19982).
func matchK8sServiceToVIP(vips []lb.ProgramVIP, g k8s.ServiceBackendGroup) string {
	hasQualified := g.Namespace != "" && g.ServiceName != ""
	slashQualified := ""
	if hasQualified {
		slashQualified = g.Namespace + "/" + g.ServiceName
	}
	wantV6 := strings.EqualFold(g.AddressFamily, "IPv6")
	for _, v := range vips {
		if !strings.EqualFold(v.Protocol, g.Protocol) || v.Port != g.ServicePort {
			continue
		}
		if g.AddressFamily != "" {
			if vipAddr, err := netip.ParseAddr(v.Address); err == nil {
				if vipAddr.Unmap().Is6() != wantV6 {
					continue
				}
			}
		}
		for _, ip := range g.ClusterIPs {
			if v.Address == ip {
				return v.Name
			}
		}
		if hasQualified && v.Name == slashQualified {
			return v.Name
		}
	}
	return ""
}

func (d *Daemon) cancelK8sReconcilerNonBlocking() {
	if d == nil {
		return
	}
	d.k8sMu.Lock()
	rec := d.k8sReconciler
	hbCancel := d.k8sLBHBCancel
	d.k8sMu.Unlock()
	if hbCancel != nil {
		hbCancel()
	}
	if rec != nil {
		rec.Cancel()
	}
}

func (d *Daemon) stopK8sReconciler() {
	if d == nil {
		return
	}
	d.k8sMu.Lock()
	rec := d.k8sReconciler
	hbCancel := d.k8sLBHBCancel
	hbDone := d.k8sLBHBDone
	d.k8sReconciler = nil
	d.k8sLBHBCancel = nil
	d.k8sLBHBDone = nil
	d.k8sOwnedVIPs = nil
	d.k8sVIPOwner = nil
	d.k8sLastServiceGroups = nil
	d.k8sMu.Unlock()

	if hbCancel != nil {
		hbCancel()
	}
	if hbDone != nil {
		<-hbDone
	}
	if rec != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			rec.Stop()
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			slog.Warn("shutdown: timed out waiting for k8s reconciler to stop")
		}
	}
}
