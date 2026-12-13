// Package k8s translates Kubernetes networking.k8s.io/v1 NetworkPolicy, Pod,
// and Namespace snapshots into deterministic xpf prefix-sets and per-pod
// security policy rules.
//
// Security invariants:
//   - Egress named ports are resolved PER INDIVIDUAL matching destination pod
//     (never as a Cartesian product across sibling pods, and never matched
//     against ipBlock peers), including when `to: []` selects all cluster pods.
//   - Any unparseable ipBlock `except` CIDR fails closed (empty allow set)
//     rather than silently dropping the exclusion.
//   - Finished (`Succeeded`/`Failed`) and `HostNetwork` pods are excluded.
//   - Output sets and rules are 100% deterministic across input orderings.
package k8s

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

const (
	ProtoAny  uint8 = 0
	ProtoTCP  uint8 = 6
	ProtoUDP  uint8 = 17
	ProtoSCTP uint8 = 132
)

// LabelSelectorRequirement mirrors metav1.LabelSelectorRequirement.
type LabelSelectorRequirement struct {
	Key      string   `json:"key" yaml:"key"`
	Operator string   `json:"operator" yaml:"operator"` // In, NotIn, Exists, DoesNotExist
	Values   []string `json:"values,omitempty" yaml:"values,omitempty"`
}

// LabelSelector mirrors metav1.LabelSelector.
type LabelSelector struct {
	MatchLabels      map[string]string          `json:"matchLabels,omitempty" yaml:"matchLabels,omitempty"`
	MatchExpressions []LabelSelectorRequirement `json:"matchExpressions,omitempty" yaml:"matchExpressions,omitempty"`
}

// Matches evaluates Kubernetes label selector semantics against labels.
func (s *LabelSelector) Matches(labels map[string]string) bool {
	if s == nil {
		return true
	}
	for k, want := range s.MatchLabels {
		if got, ok := labels[k]; !ok || got != want {
			return false
		}
	}
	for _, expr := range s.MatchExpressions {
		val, exists := labels[expr.Key]
		switch expr.Operator {
		case "In":
			if !exists || !sliceContains(expr.Values, val) {
				return false
			}
		case "NotIn":
			if exists && sliceContains(expr.Values, val) {
				return false
			}
		case "Exists":
			if !exists {
				return false
			}
		case "DoesNotExist":
			if exists {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// Namespace mirrors v1.Namespace (fields relevant to NetworkPolicy).
type Namespace struct {
	Name   string            `json:"name" yaml:"name"`
	Labels map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
}

// ContainerPort mirrors v1.ContainerPort.
type ContainerPort struct {
	Name          string `json:"name,omitempty" yaml:"name,omitempty"`
	ContainerPort uint16 `json:"containerPort" yaml:"containerPort"`
	Protocol      string `json:"protocol,omitempty" yaml:"protocol,omitempty"` // TCP (default), UDP, SCTP
}

// Pod mirrors v1.Pod (fields relevant to NetworkPolicy compilation).
type Pod struct {
	Namespace   string            `json:"namespace" yaml:"namespace"`
	Name        string            `json:"name" yaml:"name"`
	Labels      map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
	NodeName    string            `json:"nodeName" yaml:"nodeName"`
	Phase       string            `json:"phase" yaml:"phase"`
	HostNetwork bool              `json:"hostNetwork,omitempty" yaml:"hostNetwork,omitempty"`
	PodIPs      []string          `json:"podIPs,omitempty" yaml:"podIPs,omitempty"`
	Ports       []ContainerPort   `json:"ports,omitempty" yaml:"ports,omitempty"`
}

// IPBlock mirrors networking.k8s.io/v1 IPBlock.
type IPBlock struct {
	CIDR   string   `json:"cidr" yaml:"cidr"`
	Except []string `json:"except,omitempty" yaml:"except,omitempty"`
}

// NetworkPolicyPeer mirrors networking.k8s.io/v1 NetworkPolicyPeer.
type NetworkPolicyPeer struct {
	PodSelector       *LabelSelector `json:"podSelector,omitempty" yaml:"podSelector,omitempty"`
	NamespaceSelector *LabelSelector `json:"namespaceSelector,omitempty" yaml:"namespaceSelector,omitempty"`
	IPBlock           *IPBlock       `json:"ipBlock,omitempty" yaml:"ipBlock,omitempty"`
}

// NetworkPolicyPort mirrors networking.k8s.io/v1 NetworkPolicyPort.
type NetworkPolicyPort struct {
	Protocol string `json:"protocol,omitempty" yaml:"protocol,omitempty"` // TCP (default), UDP, SCTP
	Port     string `json:"port,omitempty" yaml:"port,omitempty"`         // numeric string or named port
	EndPort  uint16 `json:"endPort,omitempty" yaml:"endPort,omitempty"`
}

// NetworkPolicyIngressRule mirrors networking.k8s.io/v1 NetworkPolicyIngressRule.
type NetworkPolicyIngressRule struct {
	Ports []NetworkPolicyPort `json:"ports,omitempty" yaml:"ports,omitempty"`
	From  []NetworkPolicyPeer `json:"from,omitempty" yaml:"from,omitempty"`
}

// NetworkPolicyEgressRule mirrors networking.k8s.io/v1 NetworkPolicyEgressRule.
type NetworkPolicyEgressRule struct {
	Ports []NetworkPolicyPort `json:"ports,omitempty" yaml:"ports,omitempty"`
	To    []NetworkPolicyPeer `json:"to,omitempty" yaml:"to,omitempty"`
}

// NetworkPolicy mirrors networking.k8s.io/v1 NetworkPolicy.
type NetworkPolicy struct {
	Namespace   string                     `json:"namespace" yaml:"namespace"`
	Name        string                     `json:"name" yaml:"name"`
	PodSelector LabelSelector              `json:"podSelector" yaml:"podSelector"`
	PolicyTypes []string                   `json:"policyTypes,omitempty" yaml:"policyTypes,omitempty"`
	Ingress     []NetworkPolicyIngressRule `json:"ingress,omitempty" yaml:"ingress,omitempty"`
	Egress      []NetworkPolicyEgressRule  `json:"egress,omitempty" yaml:"egress,omitempty"`
}

// PolicyRule is one compiled allow rule referencing either a shared prefix-set
// name (PeerSet != "") or an inline prefix (InlinePrefix).
type PolicyRule struct {
	PeerSet      string
	InlinePrefix netip.Prefix
	Protocol     uint8
	PortLo       uint16
	PortHi       uint16
}

// DirectionPolicy is one direction's compiled policy for a local pod.
type DirectionPolicy struct {
	Selected bool
	Rules    []PolicyRule
}

// PodPolicy holds compiled ingress and egress policies for one local pod IP.
type PodPolicy struct {
	PodNamespace string
	PodName      string
	Zone         string
	Ingress      DirectionPolicy
	Egress       DirectionPolicy
}

// CompiledState is the deterministic output of CompileNetworkPolicies.
type CompiledState struct {
	PrefixSets  map[string][]netip.Prefix
	PodPolicies map[netip.Addr]*PodPolicy
}

// CompileNetworkPolicies compiles a Kubernetes cluster snapshot into generic
// xpf prefix-sets and per-local-pod allow/default-deny policies.
func CompileNetworkPolicies(pols []NetworkPolicy, pods []Pod, nss []Namespace, nodeName string) *CompiledState {
	out := &CompiledState{
		PrefixSets:  make(map[string][]netip.Prefix),
		PodPolicies: make(map[netip.Addr]*PodPolicy),
	}
	activePods := filterLivePods(pods)
	sort.Slice(activePods, func(i, j int) bool {
		if activePods[i].Namespace != activePods[j].Namespace {
			return activePods[i].Namespace < activePods[j].Namespace
		}
		return activePods[i].Name < activePods[j].Name
	})

	c := &compiler{out: out, pods: activePods, nss: nss}

	sortedPols := append([]NetworkPolicy(nil), pols...)
	sort.Slice(sortedPols, func(i, j int) bool {
		if sortedPols[i].Namespace != sortedPols[j].Namespace {
			return sortedPols[i].Namespace < sortedPols[j].Namespace
		}
		return sortedPols[i].Name < sortedPols[j].Name
	})

	for _, pol := range sortedPols {
		hasIn, hasEg := policyDirections(pol)
		for _, pod := range activePods {
			if pod.Namespace != pol.Namespace {
				continue
			}
			if nodeName != "" && pod.NodeName != nodeName {
				continue
			}
			if !pol.PodSelector.Matches(pod.Labels) {
				continue
			}
			for _, ip := range podAddrs(pod) {
				pp := out.PodPolicies[ip]
				if pp == nil {
					pp = &PodPolicy{
						PodNamespace: pod.Namespace,
						PodName:      pod.Name,
						Zone:         "k8s-" + sanitizeIdentifier(pod.Namespace),
					}
					out.PodPolicies[ip] = pp
				}
				if hasIn {
					pp.Ingress.Selected = true
					for _, r := range pol.Ingress {
						pp.Ingress.Rules = append(pp.Ingress.Rules, c.compileIngressRule(pol.Namespace, pod, r.Ports, r.From)...)
					}
				}
				if hasEg {
					pp.Egress.Selected = true
					for _, r := range pol.Egress {
						pp.Egress.Rules = append(pp.Egress.Rules, c.compileEgressRule(pol.Namespace, r.Ports, r.To)...)
					}
				}
			}
		}
	}
	return out
}

// RenderXPFPolicyStanzas renders the compiled state as deterministic Junos/xpf
// address-book prefix-sets (with sanitized Junos identifiers) and policy rules.
func (s *CompiledState) RenderXPFPolicyStanzas() string {
	var b strings.Builder
	setNames := make([]string, 0, len(s.PrefixSets))
	for name := range s.PrefixSets {
		setNames = append(setNames, name)
	}
	sort.Strings(setNames)
	setAliases := make(map[string]string, len(setNames))
	for _, name := range setNames {
		alias := sanitizeSetName(name)
		setAliases[name] = alias
		fmt.Fprintf(&b, "address-set %s {\n", alias)
		for _, pfx := range s.PrefixSets[name] {
			fmt.Fprintf(&b, "    prefix %s;\n", pfx.String())
		}
		b.WriteString("}\n")
	}

	ips := make([]netip.Addr, 0, len(s.PodPolicies))
	for ip := range s.PodPolicies {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].Compare(ips[j]) < 0 })
	for _, ip := range ips {
		pp := s.PodPolicies[ip]
		fmt.Fprintf(&b, "pod-policy %s (%s/%s zone=%s) {\n", ip.String(), pp.PodNamespace, pp.PodName, pp.Zone)
		if pp.Ingress.Selected {
			b.WriteString("    ingress default-action deny;\n")
			for idx, r := range pp.Ingress.Rules {
				fmt.Fprintf(&b, "    ingress-allow-%d %s;\n", idx, formatRule(r, setAliases))
			}
		}
		if pp.Egress.Selected {
			b.WriteString("    egress default-action deny;\n")
			for idx, r := range pp.Egress.Rules {
				fmt.Fprintf(&b, "    egress-allow-%d %s;\n", idx, formatRule(r, setAliases))
			}
		}
		b.WriteString("}\n")
	}
	return b.String()
}

func formatRule(r PolicyRule, aliases map[string]string) string {
	peer := r.InlinePrefix.String()
	if r.PeerSet != "" {
		if alias, ok := aliases[r.PeerSet]; ok {
			peer = alias
		} else {
			peer = sanitizeSetName(r.PeerSet)
		}
	}
	proto := "any"
	switch r.Protocol {
	case ProtoTCP:
		proto = "tcp"
	case ProtoUDP:
		proto = "udp"
	case ProtoSCTP:
		proto = "sctp"
	}
	if r.PortLo == 0 && r.PortHi == 0 {
		return fmt.Sprintf("peer=%s proto=%s port=any", peer, proto)
	}
	if r.PortLo == r.PortHi {
		return fmt.Sprintf("peer=%s proto=%s port=%d", peer, proto, r.PortLo)
	}
	return fmt.Sprintf("peer=%s proto=%s port=%d-%d", peer, proto, r.PortLo, r.PortHi)
}

type compiler struct {
	out  *CompiledState
	pods []Pod
	nss  []Namespace
}

type peerRef struct {
	setName string
	inline  netip.Prefix
}

type portRange struct {
	proto  uint8
	lo, hi uint16
}

func policyDirections(pol NetworkPolicy) (ingress, egress bool) {
	if len(pol.PolicyTypes) == 0 {
		return true, len(pol.Egress) > 0
	}
	for _, t := range pol.PolicyTypes {
		switch strings.ToLower(t) {
		case "ingress":
			ingress = true
		case "egress":
			egress = true
		}
	}
	return ingress, egress
}

func isValidPeer(pe NetworkPolicyPeer) bool {
	hasBlock := pe.IPBlock != nil
	hasSel := pe.PodSelector != nil || pe.NamespaceSelector != nil
	// Reject empty peer (all nil) or ambiguous ipBlock + selector combination.
	return hasBlock != hasSel
}

func (c *compiler) resolvePeers(polNS string, peers []NetworkPolicyPeer) []peerRef {
	if len(peers) == 0 {
		return []peerRef{
			{inline: netip.MustParsePrefix("0.0.0.0/0")},
			{inline: netip.MustParsePrefix("::/0")},
		}
	}
	var refs []peerRef
	for _, pe := range peers {
		if !isValidPeer(pe) {
			continue
		}
		if pe.IPBlock != nil {
			key := ipBlockKey(pe.IPBlock)
			c.ensureSet(key, func() []netip.Prefix { return compileIPBlock(pe.IPBlock) })
			refs = append(refs, peerRef{setName: key})
		} else {
			key := peerSelectorKey(polNS, pe)
			peCopy := pe
			c.ensureSet(key, func() []netip.Prefix { return c.selectorMembers(polNS, peCopy) })
			refs = append(refs, peerRef{setName: key})
		}
	}
	return refs
}

func (c *compiler) compileIngressRule(polNS string, pod Pod, ports []NetworkPolicyPort, peers []NetworkPolicyPeer) []PolicyRule {
	refs := c.resolvePeers(polNS, peers)
	var ranges []portRange
	if len(ports) == 0 {
		ranges = []portRange{{proto: ProtoAny}}
	}
	for _, np := range ports {
		proto, ok := parseProtocol(np.Protocol)
		if !ok {
			continue
		}
		if np.Port == "" {
			ranges = append(ranges, portRange{proto: proto})
			continue
		}
		if num, err := strconv.Atoi(np.Port); err == nil {
			if pr, valid := numericPortRange(proto, num, np.EndPort); valid {
				ranges = append(ranges, pr)
			}
			continue
		}
		// Named port resolves against ALL matching container ports on the selected pod.
		for _, pnum := range resolveNamedPorts(pod, np.Port, proto) {
			ranges = append(ranges, portRange{proto: proto, lo: pnum, hi: pnum})
		}
	}
	return expandRules(refs, ranges)
}

func (c *compiler) compileEgressRule(polNS string, ports []NetworkPolicyPort, peers []NetworkPolicyPeer) []PolicyRule {
	if len(ports) == 0 {
		return expandRules(c.resolvePeers(polNS, peers), []portRange{{proto: ProtoAny}})
	}

	var numericRanges []portRange
	type namedSpec struct {
		name  string
		proto uint8
	}
	var named []namedSpec
	for _, np := range ports {
		proto, ok := parseProtocol(np.Protocol)
		if !ok {
			continue
		}
		if np.Port == "" {
			numericRanges = append(numericRanges, portRange{proto: proto})
			continue
		}
		if num, err := strconv.Atoi(np.Port); err == nil {
			if pr, valid := numericPortRange(proto, num, np.EndPort); valid {
				numericRanges = append(numericRanges, pr)
			}
			continue
		}
		named = append(named, namedSpec{name: np.Port, proto: proto})
	}

	var rules []PolicyRule
	if len(numericRanges) > 0 {
		rules = append(rules, expandRules(c.resolvePeers(polNS, peers), numericRanges)...)
	}
	if len(named) == 0 {
		return rules
	}

	// Egress named ports: resolve PER INDIVIDUAL destination pod so pod A's
	// port number is NEVER granted on pod B and NEVER applied to ipBlock peers.
	var targetPods []Pod
	if len(peers) == 0 {
		targetPods = c.pods // empty `to:` matches all live non-hostNetwork pods
	} else {
		seenPod := map[string]bool{}
		for _, pe := range peers {
			if !isValidPeer(pe) || pe.IPBlock != nil {
				continue // named ports never match ipBlock peers
			}
			for _, p := range c.selectorPods(polNS, pe) {
				id := p.Namespace + "/" + p.Name
				if !seenPod[id] {
					seenPod[id] = true
					targetPods = append(targetPods, p)
				}
			}
		}
	}

	for _, dstPod := range targetPods {
		addrs := podAddrs(dstPod)
		if len(addrs) == 0 {
			continue
		}
		for _, ns := range named {
			for _, pnum := range resolveNamedPorts(dstPod, ns.name, ns.proto) {
				for _, addr := range addrs {
					rules = append(rules, PolicyRule{
						InlinePrefix: netip.PrefixFrom(addr, addr.BitLen()),
						Protocol:     ns.proto,
						PortLo:       pnum,
						PortHi:       pnum,
					})
				}
			}
		}
	}
	return rules
}

func numericPortRange(proto uint8, num int, endPort uint16) (portRange, bool) {
	if num <= 0 || num > 65535 {
		return portRange{}, false
	}
	lo := uint16(num)
	hi := lo
	if endPort > 0 {
		if endPort < lo {
			return portRange{}, false
		}
		hi = endPort
	}
	return portRange{proto: proto, lo: lo, hi: hi}, true
}

func expandRules(refs []peerRef, ranges []portRange) []PolicyRule {
	var out []PolicyRule
	for _, ref := range refs {
		for _, pr := range ranges {
			out = append(out, PolicyRule{
				PeerSet:      ref.setName,
				InlinePrefix: ref.inline,
				Protocol:     pr.proto,
				PortLo:       pr.lo,
				PortHi:       pr.hi,
			})
		}
	}
	return out
}

func (c *compiler) ensureSet(key string, build func() []netip.Prefix) {
	if _, ok := c.out.PrefixSets[key]; !ok {
		pfxs := build()
		sortPrefixes(pfxs)
		c.out.PrefixSets[key] = pfxs
	}
}

func (c *compiler) selectorPods(polNS string, pe NetworkPolicyPeer) []Pod {
	nsAllowed := map[string]bool{}
	if pe.NamespaceSelector != nil {
		for _, ns := range c.nss {
			if pe.NamespaceSelector.Matches(ns.Labels) {
				nsAllowed[ns.Name] = true
			}
		}
	} else {
		nsAllowed[polNS] = true
	}

	var matched []Pod
	for _, p := range c.pods {
		if !nsAllowed[p.Namespace] {
			continue
		}
		if pe.PodSelector != nil && !pe.PodSelector.Matches(p.Labels) {
			continue
		}
		matched = append(matched, p)
	}
	return matched
}

func (c *compiler) selectorMembers(polNS string, pe NetworkPolicyPeer) []netip.Prefix {
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, p := range c.selectorPods(polNS, pe) {
		for _, ip := range podAddrs(p) {
			pfx := netip.PrefixFrom(ip, ip.BitLen())
			if !seen[pfx] {
				seen[pfx] = true
				out = append(out, pfx)
			}
		}
	}
	return out
}

func filterLivePods(pods []Pod) []Pod {
	out := make([]Pod, 0, len(pods))
	for _, p := range pods {
		if p.HostNetwork {
			continue
		}
		switch strings.ToLower(p.Phase) {
		case "succeeded", "failed":
			continue
		default:
			out = append(out, p)
		}
	}
	return out
}

func podAddrs(p Pod) []netip.Addr {
	out := make([]netip.Addr, 0, len(p.PodIPs))
	for _, raw := range p.PodIPs {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err == nil {
			out = append(out, addr.Unmap())
		}
	}
	return out
}

func parseProtocol(s string) (uint8, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "", "TCP":
		return ProtoTCP, true
	case "UDP":
		return ProtoUDP, true
	case "SCTP":
		return ProtoSCTP, true
	default:
		return 0, false
	}
}

func resolveNamedPorts(pod Pod, name string, wantProto uint8) []uint16 {
	seen := map[uint16]bool{}
	var out []uint16
	for _, cp := range pod.Ports {
		p, ok := parseProtocol(cp.Protocol)
		if ok && cp.Name == name && p == wantProto && cp.ContainerPort > 0 && !seen[cp.ContainerPort] {
			seen[cp.ContainerPort] = true
			out = append(out, cp.ContainerPort)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func ipBlockKey(b *IPBlock) string {
	ex := append([]string(nil), b.Except...)
	sort.Strings(ex)
	return "ipblock|" + strings.TrimSpace(b.CIDR) + "|" + strings.Join(ex, ",")
}

func peerSelectorKey(polNS string, pe NetworkPolicyPeer) string {
	var sb strings.Builder
	sb.WriteString("sel|")
	if pe.NamespaceSelector != nil {
		sb.WriteString("ns=" + canonicalSelector(pe.NamespaceSelector))
	} else {
		sb.WriteString("ns:" + polNS)
	}
	sb.WriteString("|")
	if pe.PodSelector != nil {
		sb.WriteString("pod=" + canonicalSelector(pe.PodSelector))
	}
	return sb.String()
}

func canonicalSelector(s *LabelSelector) string {
	if s == nil {
		return "{}"
	}
	keys := make([]string, 0, len(s.MatchLabels))
	for k := range s.MatchLabels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys)+len(s.MatchExpressions))
	for _, k := range keys {
		parts = append(parts, k+"="+s.MatchLabels[k])
	}
	type normExpr struct {
		key  string
		op   string
		vals string
	}
	exprs := make([]normExpr, 0, len(s.MatchExpressions))
	for _, e := range s.MatchExpressions {
		vals := append([]string(nil), e.Values...)
		sort.Strings(vals)
		exprs = append(exprs, normExpr{key: e.Key, op: e.Operator, vals: strings.Join(vals, ",")})
	}
	sort.Slice(exprs, func(i, j int) bool {
		if exprs[i].key != exprs[j].key {
			return exprs[i].key < exprs[j].key
		}
		if exprs[i].op != exprs[j].op {
			return exprs[i].op < exprs[j].op
		}
		return exprs[i].vals < exprs[j].vals
	})
	for _, e := range exprs {
		parts = append(parts, fmt.Sprintf("%s %s (%s)", e.key, e.op, e.vals))
	}
	return "{" + strings.Join(parts, ";") + "}"
}

func compileIPBlock(b *IPBlock) []netip.Prefix {
	base, err := netip.ParsePrefix(strings.TrimSpace(b.CIDR))
	if err != nil {
		return nil
	}
	base = base.Masked()
	excepts := make([]netip.Prefix, 0, len(b.Except))
	for _, raw := range b.Except {
		ex, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			// Fail closed: an unparseable except must NEVER silently broaden access.
			return nil
		}
		excepts = append(excepts, ex.Masked())
	}
	return SubtractCIDRs(base, excepts)
}

// SubtractCIDRs returns the exact set of disjoint canonical prefixes covering
// base minus all except prefixes (supports both IPv4 and IPv6).
func SubtractCIDRs(base netip.Prefix, excepts []netip.Prefix) []netip.Prefix {
	if !base.IsValid() {
		return nil
	}
	cur := []netip.Prefix{base.Masked()}
	for _, ex := range excepts {
		if !ex.IsValid() {
			continue
		}
		ex = ex.Masked()
		if ex.Addr().BitLen() != base.Addr().BitLen() {
			continue
		}
		var next []netip.Prefix
		for _, p := range cur {
			next = append(next, subtractOne(p, ex)...)
		}
		cur = next
	}
	sortPrefixes(cur)
	return cur
}

func subtractOne(p, ex netip.Prefix) []netip.Prefix {
	if !p.Overlaps(ex) {
		return []netip.Prefix{p}
	}
	if ex.Bits() <= p.Bits() && ex.Contains(p.Addr()) {
		return nil
	}
	left, right := splitPrefix(p)
	var out []netip.Prefix
	out = append(out, subtractOne(left, ex)...)
	out = append(out, subtractOne(right, ex)...)
	return out
}

func splitPrefix(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits() + 1
	left := netip.PrefixFrom(p.Addr(), bits)
	raw := p.Addr().AsSlice()
	byteIdx := p.Bits() / 8
	bitMask := byte(0x80 >> (p.Bits() % 8))
	raw[byteIdx] |= bitMask
	rightAddr, _ := netip.AddrFromSlice(raw)
	right := netip.PrefixFrom(rightAddr, bits)
	return left, right
}

func sortPrefixes(pfxs []netip.Prefix) {
	sort.Slice(pfxs, func(i, j int) bool {
		if c := pfxs[i].Addr().Compare(pfxs[j].Addr()); c != 0 {
			return c < 0
		}
		return pfxs[i].Bits() < pfxs[j].Bits()
	})
}

func sliceContains(ss []string, target string) bool {
	for _, s := range ss {
		if s == target {
			return true
		}
	}
	return false
}

func sanitizeIdentifier(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "default"
	}
	return b.String()
}

func sanitizeSetName(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return "k8s-set-" + hex.EncodeToString(sum[:6])
}
