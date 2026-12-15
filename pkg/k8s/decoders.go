package k8s

import (
	"encoding/json"
	"strconv"
)

type k8sListEnvelope struct {
	Metadata struct {
		ResourceVersion string `json:"resourceVersion"`
	} `json:"metadata"`
	Items []json.RawMessage `json:"items"`
}

type k8sWatchEvent struct {
	Type   string          `json:"type"`
	Object json.RawMessage `json:"object"`
}

type k8sStatusObject struct {
	Kind    string `json:"kind"`
	Status  string `json:"status"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
	Code    int    `json:"code"`
}

type k8sObjectMeta struct {
	Name            string            `json:"name"`
	Namespace       string            `json:"namespace"`
	Labels          map[string]string `json:"labels"`
	ResourceVersion string            `json:"resourceVersion"`
}

func decodeK8sNamespace(raw json.RawMessage) (Namespace, string, error) {
	var obj struct {
		Metadata k8sObjectMeta `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return Namespace{}, "", err
	}
	return Namespace{
		Name:   obj.Metadata.Name,
		Labels: obj.Metadata.Labels,
	}, obj.Metadata.ResourceVersion, nil
}

func decodeK8sPod(raw json.RawMessage) (Pod, string, error) {
	var obj struct {
		Metadata k8sObjectMeta `json:"metadata"`
		Spec     struct {
			NodeName    string `json:"nodeName"`
			HostNetwork bool   `json:"hostNetwork"`
			Containers  []struct {
				Ports []ContainerPort `json:"ports"`
			} `json:"containers"`
		} `json:"spec"`
		Status struct {
			Phase  string `json:"phase"`
			PodIP  string `json:"podIP"`
			PodIPs []struct {
				IP string `json:"ip"`
			} `json:"podIPs"`
		} `json:"status"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return Pod{}, "", err
	}
	var ips []string
	for _, entry := range obj.Status.PodIPs {
		if entry.IP != "" {
			ips = append(ips, entry.IP)
		}
	}
	if len(ips) == 0 && obj.Status.PodIP != "" {
		ips = append(ips, obj.Status.PodIP)
	}
	var ports []ContainerPort
	for _, c := range obj.Spec.Containers {
		ports = append(ports, c.Ports...)
	}
	return Pod{
		Namespace:   obj.Metadata.Namespace,
		Name:        obj.Metadata.Name,
		Labels:      obj.Metadata.Labels,
		NodeName:    obj.Spec.NodeName,
		Phase:       obj.Status.Phase,
		HostNetwork: obj.Spec.HostNetwork,
		PodIPs:      ips,
		Ports:       ports,
	}, obj.Metadata.ResourceVersion, nil
}

func decodeK8sService(raw json.RawMessage) (Service, string, error) {
	var obj struct {
		Metadata k8sObjectMeta `json:"metadata"`
		Spec     struct {
			Type        string   `json:"type"`
			ClusterIP   string   `json:"clusterIP"`
			ClusterIPs  []string `json:"clusterIPs"`
			ExternalIPs []string `json:"externalIPs"`
			Ports       []struct {
				Name       string          `json:"name"`
				Protocol   string          `json:"protocol"`
				Port       uint16          `json:"port"`
				TargetPort json.RawMessage `json:"targetPort"`
				NodePort   uint16          `json:"nodePort"`
			} `json:"ports"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return Service{}, "", err
	}
	ports := make([]ServicePort, 0, len(obj.Spec.Ports))
	for _, p := range obj.Spec.Ports {
		ports = append(ports, ServicePort{
			Name:       p.Name,
			Protocol:   p.Protocol,
			Port:       p.Port,
			TargetPort: decodeIntOrString(p.TargetPort),
			NodePort:   p.NodePort,
		})
	}
	return Service{
		Namespace:   obj.Metadata.Namespace,
		Name:        obj.Metadata.Name,
		Labels:      obj.Metadata.Labels,
		Type:        obj.Spec.Type,
		ClusterIP:   obj.Spec.ClusterIP,
		ClusterIPs:  obj.Spec.ClusterIPs,
		ExternalIPs: obj.Spec.ExternalIPs,
		Ports:       ports,
	}, obj.Metadata.ResourceVersion, nil
}

func decodeK8sEndpointSlice(raw json.RawMessage) (EndpointSlice, string, error) {
	var obj struct {
		Metadata    k8sObjectMeta `json:"metadata"`
		AddressType string        `json:"addressType"`
		Endpoints   []struct {
			Addresses  []string `json:"addresses"`
			Conditions struct {
				Ready *bool `json:"ready"`
			} `json:"conditions"`
			NodeName string `json:"nodeName"`
			Zone     string `json:"zone"`
		} `json:"endpoints"`
		Ports []struct {
			Name     string `json:"name"`
			Protocol string `json:"protocol"`
			Port     uint16 `json:"port"`
		} `json:"ports"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return EndpointSlice{}, "", err
	}
	eps := make([]EndpointEntry, 0, len(obj.Endpoints))
	for _, e := range obj.Endpoints {
		ready := true
		if e.Conditions.Ready != nil {
			ready = *e.Conditions.Ready
		}
		eps = append(eps, EndpointEntry{
			Addresses: e.Addresses,
			Ready:     ready,
			NodeName:  e.NodeName,
			Zone:      e.Zone,
		})
	}
	ports := make([]EndpointPort, 0, len(obj.Ports))
	for _, p := range obj.Ports {
		ports = append(ports, EndpointPort{
			Name:     p.Name,
			Protocol: p.Protocol,
			Port:     p.Port,
		})
	}
	return EndpointSlice{
		Namespace:   obj.Metadata.Namespace,
		Name:        obj.Metadata.Name,
		ServiceName: obj.Metadata.Labels["kubernetes.io/service-name"],
		AddressType: obj.AddressType,
		Endpoints:   eps,
		Ports:       ports,
	}, obj.Metadata.ResourceVersion, nil
}

func decodeK8sNetworkPolicy(raw json.RawMessage) (NetworkPolicy, string, error) {
	var obj struct {
		Metadata k8sObjectMeta `json:"metadata"`
		Spec     struct {
			PodSelector LabelSelector `json:"podSelector"`
			PolicyTypes []string      `json:"policyTypes"`
			Ingress     []struct {
				Ports []rawK8sNPPort      `json:"ports"`
				From  []NetworkPolicyPeer `json:"from"`
			} `json:"ingress"`
			Egress []struct {
				Ports []rawK8sNPPort      `json:"ports"`
				To    []NetworkPolicyPeer `json:"to"`
			} `json:"egress"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return NetworkPolicy{}, "", err
	}
	inRules := make([]NetworkPolicyIngressRule, 0, len(obj.Spec.Ingress))
	for _, r := range obj.Spec.Ingress {
		inRules = append(inRules, NetworkPolicyIngressRule{
			Ports: decodeNPPorts(r.Ports),
			From:  r.From,
		})
	}
	egRules := make([]NetworkPolicyEgressRule, 0, len(obj.Spec.Egress))
	for _, r := range obj.Spec.Egress {
		egRules = append(egRules, NetworkPolicyEgressRule{
			Ports: decodeNPPorts(r.Ports),
			To:    r.To,
		})
	}
	return NetworkPolicy{
		Namespace:   obj.Metadata.Namespace,
		Name:        obj.Metadata.Name,
		PodSelector: obj.Spec.PodSelector,
		PolicyTypes: obj.Spec.PolicyTypes,
		Ingress:     inRules,
		Egress:      egRules,
	}, obj.Metadata.ResourceVersion, nil
}

type rawK8sNPPort struct {
	Protocol string          `json:"protocol"`
	Port     json.RawMessage `json:"port"`
	EndPort  uint16          `json:"endPort"`
}

func decodeNPPorts(raw []rawK8sNPPort) []NetworkPolicyPort {
	out := make([]NetworkPolicyPort, 0, len(raw))
	for _, p := range raw {
		out = append(out, NetworkPolicyPort{
			Protocol: p.Protocol,
			Port:     decodeIntOrString(p.Port),
			EndPort:  p.EndPort,
		})
	}
	return out
}

func decodeIntOrString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		return strconv.Itoa(n)
	}
	return ""
}
