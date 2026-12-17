package config

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
)

// lbBackendIndexInserts counts canonical-address map insertions during
// load-balancer VIP compilation so tests can verify O(N) scaling across split
// services/VIP fragments (#20920).
var lbBackendIndexInserts atomic.Int64

// lbCompileIndex retains per-VIP canonical backend address maps for the
// duration of services assembly and is discarded before returning *Config
// (#20920).
type lbCompileIndex struct {
	byVIP map[string]map[string]*LoadBalancerBackend
}

func newLBCompileIndex() *lbCompileIndex {
	return &lbCompileIndex{byVIP: make(map[string]map[string]*LoadBalancerBackend)}
}

func (idx *lbCompileIndex) backendMapForVIP(vip *LoadBalancerVIP) map[string]*LoadBalancerBackend {
	if idx == nil {
		m := make(map[string]*LoadBalancerBackend, len(vip.Backends))
		for _, b := range vip.Backends {
			lbBackendIndexInserts.Add(1)
			m[b.Address] = b
		}
		return m
	}
	m := idx.byVIP[vip.Name]
	if m == nil {
		m = make(map[string]*LoadBalancerBackend, len(vip.Backends))
		for _, b := range vip.Backends {
			lbBackendIndexInserts.Add(1)
			m[b.Address] = b
		}
		idx.byVIP[vip.Name] = m
	}
	return m
}

const defaultLBBackendWeight = 100

func compileLoadBalancer(lbNode *Node, svc *ServicesConfig) error {
	return compileLoadBalancerWithIndex(lbNode, svc, nil)
}

func compileLoadBalancerWithIndex(lbNode *Node, svc *ServicesConfig, lbIdx *lbCompileIndex) error {
	if lbNode == nil {
		return nil
	}
	if svc.LoadBalancer == nil {
		svc.LoadBalancer = &LoadBalancerConfig{
			VIPs: make(map[string]*LoadBalancerVIP),
		}
	}
	for _, child := range lbNode.Children {
		if child.Name() != "vip" {
			return fmt.Errorf("services load-balancer: unknown statement %q", child.Name())
		}
	}
	for _, vipInst := range namedInstances(lbNode.FindChildren("vip")) {
		vipName := strings.TrimSpace(vipInst.name)
		if vipName == "" {
			return fmt.Errorf("services load-balancer vip: VIP name is required")
		}
		vip := svc.LoadBalancer.VIPs[vipName]
		if vip == nil {
			vip = &LoadBalancerVIP{
				Name: vipName,
			}
			svc.LoadBalancer.VIPs[vipName] = vip
		}
		if err := compileLoadBalancerVIPWithIndex(vipInst.node, vip, lbIdx); err != nil {
			return err
		}
	}
	return nil
}

func compileLoadBalancerVIP(vipNode *Node, vip *LoadBalancerVIP) error {
	return compileLoadBalancerVIPWithIndex(vipNode, vip, nil)
}

func compileLoadBalancerVIPWithIndex(vipNode *Node, vip *LoadBalancerVIP, lbIdx *lbCompileIndex) error {
	backendsByAddr := lbIdx.backendMapForVIP(vip)
	for _, prop := range vipNode.Children {
		switch prop.Name() {
		case "address":
			val := nodeVal(prop)
			if val == "" {
				continue
			}
			vip.Address = val
		case "protocol":
			raw := nodeVal(prop)
			if raw == "" {
				continue
			}
			val := strings.ToLower(raw)
			if val != "tcp" && val != "udp" {
				return fmt.Errorf("services load-balancer vip %q: protocol must be tcp or udp, got %q", vip.Name, val)
			}
			vip.Protocol = val
		case "port":
			raw := nodeVal(prop)
			if raw == "" {
				continue
			}
			p, err := strconv.Atoi(raw)
			if err != nil || p < 1 || p > 65535 {
				return fmt.Errorf("services load-balancer vip %q: port must be 1..65535, got %q", vip.Name, raw)
			}
			vip.Port = p
		case "mode":
			raw := nodeVal(prop)
			if raw == "" {
				continue
			}
			val := strings.ToLower(raw)
			switch val {
			case "dsr-l2", "dsr-encap", "dnat":
				vip.Mode = val
			default:
				return fmt.Errorf("services load-balancer vip %q: mode must be dsr-l2, dsr-encap, or dnat, got %q", vip.Name, val)
			}
		case "encap-source":
			val := nodeVal(prop)
			if val == "" {
				continue
			}
			vip.EncapSource = val
		case "snat-source":
			val := nodeVal(prop)
			if val == "" {
				continue
			}
			vip.SNATSource = val
		case "redundancy-group":
			raw := nodeVal(prop)
			if raw == "" {
				continue
			}
			rg, err := strconv.Atoi(raw)
			if err != nil || rg < 0 || rg > 65535 {
				return fmt.Errorf("services load-balancer vip %q: redundancy-group must be 0..65535, got %q", vip.Name, raw)
			}
			vip.RedundancyGroup = rg
		case "backend":
			for _, beInst := range namedInstances([]*Node{prop}) {
				rawAddr := strings.TrimSpace(beInst.name)
				if rawAddr == "" {
					return fmt.Errorf("services load-balancer vip %q: backend requires an IP address", vip.Name)
				}
				parsed, err := parseLBAddr(rawAddr)
				if err != nil {
					return fmt.Errorf("services load-balancer vip %q backend %q: %w", vip.Name, rawAddr, err)
				}
				canon := parsed.String()
				be := backendsByAddr[canon]
				if be == nil {
					be = &LoadBalancerBackend{
						Address: canon,
						Weight:  defaultLBBackendWeight,
					}
					lbBackendIndexInserts.Add(1)
					backendsByAddr[canon] = be
					vip.Backends = append(vip.Backends, be)
				}
				if err := compileLoadBalancerBackend(beInst.node, vip.Name, be); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("services load-balancer vip %q: unknown statement %q", vip.Name, prop.Name())
		}
	}
	return nil
}

func compileLoadBalancerBackend(beNode *Node, vipName string, be *LoadBalancerBackend) error {
	for _, prop := range beNode.Children {
		switch prop.Name() {
		case "weight":
			raw := nodeVal(prop)
			if raw == "" {
				continue
			}
			w, err := strconv.Atoi(raw)
			if err != nil || w < 0 || w > 65535 {
				return fmt.Errorf("services load-balancer vip %q backend %q: weight must be 0..65535, got %q", vipName, be.Address, raw)
			}
			be.Weight = w
			be.HasWeight = true
		case "target-port":
			raw := nodeVal(prop)
			if raw == "" {
				continue
			}
			tp, err := strconv.Atoi(raw)
			if err != nil || tp < 0 || tp > 65535 {
				return fmt.Errorf("services load-balancer vip %q backend %q: target-port must be 0..65535, got %q", vipName, be.Address, raw)
			}
			be.TargetPort = tp
		case "mac":
			raw := nodeVal(prop)
			if raw == "" {
				continue
			}
			hw, err := net.ParseMAC(raw)
			if err != nil || len(hw) != 6 {
				return fmt.Errorf("services load-balancer vip %q backend %q: invalid MAC %q", vipName, be.Address, raw)
			}
			be.MAC = hw.String()
		case "interface":
			val := nodeVal(prop)
			if val == "" {
				continue
			}
			be.Interface = val
		case "drain":
			be.Drain = true
			be.Weight = 0
			be.HasWeight = true
		default:
			return fmt.Errorf("services load-balancer vip %q backend %q: unknown statement %q", vipName, be.Address, prop.Name())
		}
	}
	return nil
}

func validateCompiledLoadBalancerVIP(name string, vip *LoadBalancerVIP) error {
	var vipAddr netip.Addr
	var hasVIPAddr bool
	if vip.Address != "" {
		parsed, err := parseLBAddr(vip.Address)
		if err != nil {
			return fmt.Errorf("services load-balancer vip %q address %q: %w", name, vip.Address, err)
		}
		vipAddr = parsed
		hasVIPAddr = true
		vip.Address = vipAddr.String()
	}
	if vip.Port != 0 && (vip.Port < 1 || vip.Port > 65535) {
		return fmt.Errorf("services load-balancer vip %q: port must be 1..65535", name)
	}
	explicitMode := vip.Mode
	if vip.Mode == "" {
		if vip.SNATSource != "" {
			vip.Mode = "dnat"
		} else {
			vip.Mode = "dsr-l2"
		}
	}
	if vip.Mode == "dsr-encap" {
		if vip.EncapSource == "" {
			return fmt.Errorf("services load-balancer vip %q: mode dsr-encap requires encap-source", name)
		}
		srcAddr, err := parseLBAddr(vip.EncapSource)
		if err != nil {
			return fmt.Errorf("services load-balancer vip %q encap-source %q: %w", name, vip.EncapSource, err)
		}
		if hasVIPAddr && srcAddr.Is4() != vipAddr.Is4() {
			return fmt.Errorf("services load-balancer vip %q: encap-source %s address family does not match VIP %s", name, srcAddr, vipAddr)
		}
		vip.EncapSource = srcAddr.String()
	} else if vip.EncapSource != "" {
		srcAddr, err := parseLBAddr(vip.EncapSource)
		if err != nil {
			return fmt.Errorf("services load-balancer vip %q encap-source %q: %w", name, vip.EncapSource, err)
		}
		if hasVIPAddr && srcAddr.Is4() != vipAddr.Is4() {
			return fmt.Errorf("services load-balancer vip %q: encap-source %s address family does not match VIP %s", name, srcAddr, vipAddr)
		}
		vip.EncapSource = srcAddr.String()
	}
	if vip.SNATSource != "" {
		if explicitMode != "" && explicitMode != "dnat" {
			return fmt.Errorf("services load-balancer vip %q: snat-source is only valid in mode dnat", name)
		}
		snatAddr, err := parseLBAddr(vip.SNATSource)
		if err != nil {
			return fmt.Errorf("services load-balancer vip %q snat-source %q: %w", name, vip.SNATSource, err)
		}
		if hasVIPAddr && snatAddr.Is4() != vipAddr.Is4() {
			return fmt.Errorf("services load-balancer vip %q: snat-source %s address family does not match VIP %s", name, snatAddr, vipAddr)
		}
		vip.SNATSource = snatAddr.String()
	}
	for _, be := range vip.Backends {
		beAddr, err := parseLBAddr(be.Address)
		if err != nil {
			return fmt.Errorf("services load-balancer vip %q backend %q: %w", name, be.Address, err)
		}
		if hasVIPAddr && beAddr.Is4() != vipAddr.Is4() {
			return fmt.Errorf("services load-balancer vip %q: backend %s address family does not match VIP %s", name, beAddr, vipAddr)
		}
		be.Address = beAddr.String()
	}
	return nil
}

type lbServiceTuple struct {
	address  string
	protocol string
	port     int
}

// validateServicesLoadBalancer enforces final-commit load-balancer invariants
// across all merged `services load-balancer` roots. Strict compile rejects
// violations; tolerant loads warn and continue (#1960 no-brick / #7484 spelling gate).
func validateServicesLoadBalancer(cfg *Config, tolerant bool) ([]string, error) {
	if cfg == nil || cfg.Services.LoadBalancer == nil || len(cfg.Services.LoadBalancer.VIPs) == 0 {
		return nil, nil
	}
	vips := cfg.Services.LoadBalancer.VIPs
	names := make([]string, 0, len(vips))
	for name := range vips {
		names = append(names, name)
	}
	sort.Strings(names)

	var configuredRG map[int]bool
	if cfg.Chassis.Cluster != nil {
		configuredRG = make(map[int]bool, len(cfg.Chassis.Cluster.RedundancyGroups))
		for _, rg := range cfg.Chassis.Cluster.RedundancyGroups {
			if rg != nil {
				configuredRG[rg.ID] = true
			}
		}
	}

	var warnings []string
	seenTuples := make(map[lbServiceTuple]string, len(names))
	for _, name := range names {
		vip := vips[name]
		if vip == nil {
			continue
		}
		// #20330: run per-VIP mode defaulting and cross-field validation once
		// after all services/load-balancer blocks have merged so block layout
		// does not change the commit verdict.
		if err := validateCompiledLoadBalancerVIP(name, vip); err != nil {
			if !tolerant {
				return nil, err
			}
			warnings = append(warnings, err.Error())
		}
		if vip.RedundancyGroup > 0 {
			var rgMsg string
			switch {
			case vip.RedundancyGroup >= MaxRedundancyGroups:
				rgMsg = fmt.Sprintf(
					"services load-balancer vip %q: redundancy-group %d exceeds supported dataplane slot limit (valid: 0..%d) (#20126)",
					name, vip.RedundancyGroup, MaxRedundancyGroups-1,
				)
			case cfg.Chassis.Cluster == nil:
				rgMsg = fmt.Sprintf(
					"services load-balancer vip %q: redundancy-group %d requires `chassis cluster` with `redundancy-group %d` defined; on a standalone node a nonzero redundancy-group is never active and drops all VIP traffic (use 0 or omit for always-active) (#20126)",
					name, vip.RedundancyGroup, vip.RedundancyGroup,
				)
			case !configuredRG[vip.RedundancyGroup]:
				rgMsg = fmt.Sprintf(
					"services load-balancer vip %q: redundancy-group %d is not defined under `chassis cluster`; an undefined group is never active and drops all VIP traffic (#20126)",
					name, vip.RedundancyGroup,
				)
			}
			if rgMsg != "" {
				if !tolerant {
					return nil, fmt.Errorf("%s", rgMsg)
				}
				warnings = append(warnings, rgMsg)
			}
		}
		var missing []string
		if strings.TrimSpace(vip.Address) == "" {
			missing = append(missing, "address")
		}
		if strings.TrimSpace(vip.Protocol) == "" {
			missing = append(missing, "protocol")
		}
		if vip.Port < 1 || vip.Port > 65535 {
			missing = append(missing, "port")
		}
		if len(missing) > 0 {
			msg := fmt.Sprintf(
				"services load-balancer vip %q: incomplete service key (missing %s)",
				name, strings.Join(missing, ", "),
			)
			if !tolerant {
				return nil, fmt.Errorf("%s", msg)
			}
			warnings = append(warnings, msg+" — VIP will remain inactive until complete")
			continue
		}
		canonAddr := vip.Address
		if parsed, err := parseLBAddr(vip.Address); err == nil {
			canonAddr = parsed.String()
		}
		key := lbServiceTuple{
			address:  canonAddr,
			protocol: strings.ToLower(vip.Protocol),
			port:     vip.Port,
		}
		if prev, dup := seenTuples[key]; dup {
			msg := fmt.Sprintf(
				"services load-balancer vip %q: duplicate service tuple (%s, %s, %d) already defined by vip %q",
				name, key.address, key.protocol, key.port, prev,
			)
			if !tolerant {
				return nil, fmt.Errorf("%s", msg)
			}
			warnings = append(warnings, msg)
		} else {
			seenTuples[key] = name
		}
	}
	return warnings, nil
}

func parseLBAddr(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid IP address: %w", err)
	}
	if addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("IP address must not carry a zone")
	}
	return addr.Unmap(), nil
}
