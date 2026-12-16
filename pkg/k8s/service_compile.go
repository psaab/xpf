package k8s

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// ServicePort mirrors v1.ServicePort.
type ServicePort struct {
	Name       string `json:"name,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Port       uint16 `json:"port"`
	TargetPort string `json:"targetPort,omitempty"`
	NodePort   uint16 `json:"nodePort,omitempty"`
}

// Service mirrors v1.Service (fields relevant to L4 LB reconciliation).
type Service struct {
	Namespace   string            `json:"namespace"`
	Name        string            `json:"name"`
	Labels      map[string]string `json:"labels,omitempty"`
	Type        string            `json:"type,omitempty"`
	ClusterIP   string            `json:"clusterIP,omitempty"`
	ClusterIPs  []string          `json:"clusterIPs,omitempty"`
	ExternalIPs []string          `json:"externalIPs,omitempty"`
	Ports       []ServicePort     `json:"ports,omitempty"`
}

// EndpointPort mirrors discovery.k8s.io/v1 EndpointPort.
type EndpointPort struct {
	Name     string `json:"name,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Port     uint16 `json:"port"`
}

// EndpointEntry mirrors one entry in discovery.k8s.io/v1 EndpointSlice.endpoints.
type EndpointEntry struct {
	Addresses []string `json:"addresses,omitempty"`
	Ready     bool     `json:"ready"`
	NodeName  string   `json:"nodeName,omitempty"`
	Zone      string   `json:"zone,omitempty"`
}

// EndpointSlice mirrors discovery.k8s.io/v1 EndpointSlice.
type EndpointSlice struct {
	Namespace   string          `json:"namespace"`
	Name        string          `json:"name"`
	ServiceName string          `json:"serviceName"`
	AddressType string          `json:"addressType,omitempty"`
	Endpoints   []EndpointEntry `json:"endpoints,omitempty"`
	Ports       []EndpointPort  `json:"ports,omitempty"`
}

// ServiceBackend is one ready backend resolved from EndpointSlices for a Service port.
type ServiceBackend struct {
	Address  string `json:"address"`
	Port     uint16 `json:"port"`
	Protocol string `json:"protocol"`
	NodeName string `json:"node_name,omitempty"`
	Zone     string `json:"zone,omitempty"`
	Weight   uint16 `json:"weight"`
}

// ServiceBackendGroup is the deterministic compiled LB backend target for one
// Kubernetes (Service, address-family, ServicePort) tuple.
type ServiceBackendGroup struct {
	Namespace     string           `json:"namespace"`
	ServiceName   string           `json:"service_name"`
	ServiceType   string           `json:"service_type"`
	AddressFamily string           `json:"address_family,omitempty"` // "IPv4" | "IPv6"
	ClusterIPs    []string         `json:"cluster_ips,omitempty"`
	PortName      string           `json:"port_name,omitempty"`
	Protocol      string           `json:"protocol"`
	ServicePort   uint16           `json:"service_port"`
	NodePort      uint16           `json:"node_port,omitempty"`
	Backends      []ServiceBackend `json:"backends"`
}

// CompileServiceBackends compiles Kubernetes Services and EndpointSlices into
// deterministic, family-isolated L4 load-balancer backend groups (#19808).
// Dual-stack services produce separate IPv4 and IPv6 groups so IPv4 and IPv6
// endpoints are never mixed under a single VIP.
func CompileServiceBackends(services []Service, slices []EndpointSlice) []ServiceBackendGroup {
	byService := make(map[string][]EndpointSlice)
	for _, es := range slices {
		if es.ServiceName == "" {
			continue
		}
		key := namespacedKey(es.Namespace, es.ServiceName)
		byService[key] = append(byService[key], es)
	}

	sortedSvcs := append([]Service(nil), services...)
	sort.Slice(sortedSvcs, func(i, j int) bool {
		if sortedSvcs[i].Namespace != sortedSvcs[j].Namespace {
			return sortedSvcs[i].Namespace < sortedSvcs[j].Namespace
		}
		return sortedSvcs[i].Name < sortedSvcs[j].Name
	})

	var groups []ServiceBackendGroup
	for _, svc := range sortedSvcs {
		v4IPs, v6IPs := effectiveServiceIPsByFamily(svc)
		if (len(v4IPs) == 0 && len(v6IPs) == 0) || len(svc.Ports) == 0 {
			continue
		}
		svcSlices := byService[namespacedKey(svc.Namespace, svc.Name)]
		ports := append([]ServicePort(nil), svc.Ports...)
		sort.Slice(ports, func(i, j int) bool {
			if ports[i].Protocol != ports[j].Protocol {
				return ports[i].Protocol < ports[j].Protocol
			}
			return ports[i].Port < ports[j].Port
		})
		for _, sp := range ports {
			proto := normalizeServiceProto(sp.Protocol)
			if len(v4IPs) > 0 {
				groups = append(groups, ServiceBackendGroup{
					Namespace:     svc.Namespace,
					ServiceName:   svc.Name,
					ServiceType:   svc.Type,
					AddressFamily: "IPv4",
					ClusterIPs:    v4IPs,
					PortName:      sp.Name,
					Protocol:      proto,
					ServicePort:   sp.Port,
					NodePort:      sp.NodePort,
					Backends:      resolveReadyBackends(svcSlices, sp, proto, false),
				})
			}
			if len(v6IPs) > 0 {
				groups = append(groups, ServiceBackendGroup{
					Namespace:     svc.Namespace,
					ServiceName:   svc.Name,
					ServiceType:   svc.Type,
					AddressFamily: "IPv6",
					ClusterIPs:    v6IPs,
					PortName:      sp.Name,
					Protocol:      proto,
					ServicePort:   sp.Port,
					NodePort:      sp.NodePort,
					Backends:      resolveReadyBackends(svcSlices, sp, proto, true),
				})
			}
		}
	}
	return groups
}

func effectiveServiceIPsByFamily(svc Service) (v4, v6 []string) {
	seen := make(map[string]bool)
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.EqualFold(raw, "None") {
			return
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return
		}
		addr = addr.Unmap()
		s := addr.String()
		if seen[s] {
			return
		}
		seen[s] = true
		if addr.Is6() {
			v6 = append(v6, s)
		} else {
			v4 = append(v4, s)
		}
	}
	for _, ip := range svc.ClusterIPs {
		add(ip)
	}
	add(svc.ClusterIP)
	// Do NOT fold user-controlled spec.externalIPs into ClusterIPs (#19982):
	// ClusterIPs are apiserver-allocated unique identities used for VIP
	// ownership matching, whereas any namespace tenant can set externalIPs.
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6
}

func resolveReadyBackends(slices []EndpointSlice, sp ServicePort, proto string, wantV6 bool) []ServiceBackend {
	type dedupKey struct {
		addr string
		port uint16
	}
	seen := make(map[dedupKey]bool)
	var out []ServiceBackend
	for _, es := range slices {
		if es.AddressType != "" {
			if wantV6 && !strings.EqualFold(es.AddressType, "IPv6") {
				continue
			}
			if !wantV6 && !strings.EqualFold(es.AddressType, "IPv4") {
				continue
			}
		}
		targetPort := resolveSlicePort(es.Ports, sp, proto)
		if targetPort == 0 {
			continue
		}
		for _, ep := range es.Endpoints {
			if !ep.Ready {
				continue
			}
			for _, rawAddr := range ep.Addresses {
				addr, err := netip.ParseAddr(strings.TrimSpace(rawAddr))
				if err != nil {
					continue
				}
				addr = addr.Unmap()
				if addr.Is6() != wantV6 {
					continue
				}
				ipStr := addr.String()
				k := dedupKey{addr: ipStr, port: targetPort}
				if seen[k] {
					continue
				}
				seen[k] = true
				out = append(out, ServiceBackend{
					Address:  ipStr,
					Port:     targetPort,
					Protocol: proto,
					NodeName: ep.NodeName,
					Zone:     ep.Zone,
					Weight:   100,
				})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Address != out[j].Address {
			return out[i].Address < out[j].Address
		}
		return out[i].Port < out[j].Port
	})
	return out
}

// resolveSlicePort resolves the backend container port from EndpointSlice ports.
// If sp.TargetPort is a named port (non-numeric) and is absent from es.Ports,
// returns 0 (fail-closed) rather than silently substituting sp.Port (#19808).
func resolveSlicePort(ports []EndpointPort, sp ServicePort, proto string) uint16 {
	for _, ep := range ports {
		if normalizeServiceProto(ep.Protocol) != proto {
			continue
		}
		if sp.Name != "" && ep.Name == sp.Name && ep.Port > 0 {
			return ep.Port
		}
		if sp.Name == "" && ep.Name == "" && ep.Port > 0 {
			return ep.Port
		}
	}
	if sp.TargetPort != "" {
		if n, err := strconv.Atoi(sp.TargetPort); err == nil {
			if n > 0 && n <= 65535 {
				return uint16(n)
			}
			return 0
		}
		// Named targetPort: look up by targetPort name explicitly; fail closed if missing.
		for _, ep := range ports {
			if normalizeServiceProto(ep.Protocol) == proto && ep.Name == sp.TargetPort && ep.Port > 0 {
				return ep.Port
			}
		}
		return 0
	}
	return sp.Port
}

func normalizeServiceProto(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "TCP":
		return "tcp"
	case "UDP":
		return "udp"
	case "SCTP":
		return "sctp"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}
