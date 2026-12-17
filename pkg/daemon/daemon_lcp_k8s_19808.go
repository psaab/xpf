package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/k8s"
	"github.com/psaab/xpf/pkg/lb"
)

var (
	k8sDegradedLBMu   sync.Mutex
	k8sDegradedLBVIPs = make(map[*Daemon]map[string]string)
)

// K8sDegradedLBVIPs returns a copy of any Kubernetes-managed LB VIPs currently
// degraded due to pre-mutation capacity rejection (e.g. > MaxBackendsPerVIP)
// mapped to their error reason (#20603).
func (d *Daemon) K8sDegradedLBVIPs() map[string]string {
	if d == nil {
		return nil
	}
	k8sDegradedLBMu.Lock()
	defer k8sDegradedLBMu.Unlock()
	src := k8sDegradedLBVIPs[d]
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func (d *Daemon) setK8sDegradedLBVIPs(degraded map[string]string) {
	if d == nil {
		return
	}
	k8sDegradedLBMu.Lock()
	if len(degraded) == 0 {
		delete(k8sDegradedLBVIPs, d)
	} else {
		cp := make(map[string]string, len(degraded))
		for k, v := range degraded {
			cp[k] = v
		}
		k8sDegradedLBVIPs[d] = cp
	}
	k8sDegradedLBMu.Unlock()
}

const (
	k8sLBAgentName = "k8s-reconciler"
	k8sLBAgentTTL  = 120
)

// errLCPMirrorNotWired is returned when XPF_LCP_MIRROR_SPECS is configured while
// bidirectional LCP TAP mirroring lacks a production PktIO port source and
// Rust-to-Go dataplane punt channel (#20272).
var errLCPMirrorNotWired = errors.New("lcp: XPF_LCP_MIRROR_SPECS is unsupported until a production PktIO port source and dataplane punt channel are wired")

// initLCPMirrorsFromEnv refuses XPF_LCP_MIRROR_SPECS fail-closed so the daemon
// never creates non-functional LCP TAP mirrors without a live bidirectional
// punt/inject dataplane path (#20272). Zero overhead when unset.
func (d *Daemon) initLCPMirrorsFromEnv() error {
	if d == nil {
		return nil
	}
	raw := strings.TrimSpace(os.Getenv("XPF_LCP_MIRROR_SPECS"))
	if raw == "" {
		return nil
	}
	slog.Error("lcp: refusing to create half-wired TAP mirrors from XPF_LCP_MIRROR_SPECS", "err", errLCPMirrorNotWired)
	return errLCPMirrorNotWired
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

func (d *Daemon) k8sLBHeartbeatTick() {
	d.k8sMu.Lock()
	hasOwned := len(d.k8sOwnedVIPs) > 0
	d.k8sMu.Unlock()
	if !hasOwned || d.lb == nil {
		return
	}
	if err := d.lb.RegisterAgent(k8sLBAgentName, k8sLBAgentTTL); err != nil {
		slog.Warn("k8s: LB reconciler agent heartbeat refresh failed", "err", err)
	}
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
			d.k8sLBHeartbeatTick()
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

	// Use ConfiguredVIPs() rather than State()/EffectiveProgram() so K8s
	// Service sync never triggers an lb_stats RPC (#20168) or an extra full
	// LB program build before batching updates (#20772).
	vips := lbMgr.ConfiguredVIPs()
	vipExists := make(map[string]struct{}, len(vips))
	for _, v := range vips {
		vipExists[v.Name] = struct{}{}
	}

	type vipClaim struct {
		owner  k8sServiceOwner
		inputs []lb.BackendInput
	}
	claimsByVIP := make(map[string]map[k8sServiceOwner][]lb.BackendInput)
	for _, g := range groups {
		vipName := matchK8sServiceToVIP(vips, g)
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

	batch := make(map[string][]lb.BackendInput, len(byVIP)+len(vanished))
	for vipName, inputs := range byVIP {
		batch[vipName] = inputs
	}
	// Withdraw backends for any previously K8s-owned VIP whose Service was deleted (#19808).
	for _, vipName := range vanished {
		batch[vipName] = nil
	}

	degradedVIPs := make(map[string]string)
	if len(batch) > 0 {
		perVIPErrs, err := lbMgr.SyncBackendsBatch(k8sLBAgentName, batch)
		if err != nil {
			slog.Warn("k8s: failed to push batched LB backends", "vips", len(batch), "err", err)
		}
		if len(perVIPErrs) > 0 {
			errVIPs := make([]string, 0, len(perVIPErrs))
			for vipName := range perVIPErrs {
				errVIPs = append(errVIPs, vipName)
			}
			sort.Strings(errVIPs)
			var withdrawOversized map[string][]lb.BackendInput
			for _, vipName := range errVIPs {
				verr := perVIPErrs[vipName]
				if errors.Is(verr, lb.ErrTooManyBackends) {
					// Pre-mutation capacity rejection leaves the previous agent
					// overlay intact in lb.Manager; withdraw the obsolete backend
					// set, drop active ownership so heartbeats do not keep stale
					// endpoints alive indefinitely, and record degraded state while
					// retaining desired groups for subsequent retries (#20603).
					slog.Error("k8s: LB backend count exceeds capacity; withdrawing obsolete agent backends and marking VIP degraded",
						"vip", vipName, "backends", len(byVIP[vipName]), "max", lb.MaxBackendsPerVIP, "err", verr)
					degradedVIPs[vipName] = verr.Error()
					delete(nextOwned, vipName)
					if withdrawOversized == nil {
						withdrawOversized = make(map[string][]lb.BackendInput)
					}
					withdrawOversized[vipName] = nil
					continue
				}
				slog.Warn("k8s: failed to sync LB backends for VIP", "vip", vipName, "err", verr)
			}
			if len(withdrawOversized) > 0 {
				wErrs, wErr := lbMgr.SyncBackendsBatch(k8sLBAgentName, withdrawOversized)
				if wErr != nil {
					slog.Warn("k8s: failed to push withdrawal for oversized LB VIPs", "err", wErr)
				}
				for vipName, verr := range wErrs {
					slog.Warn("k8s: failed to withdraw obsolete LB backends for oversized VIP", "vip", vipName, "err", verr)
				}
			}
		}
	}

	d.setK8sDegradedLBVIPs(degradedVIPs)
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
	d.setK8sDegradedLBVIPs(nil)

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
