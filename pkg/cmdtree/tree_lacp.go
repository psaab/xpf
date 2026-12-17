package cmdtree

import "github.com/psaab/xpf/pkg/config"

func aeInterfaceNames(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	specs := cfg.AEBondSpecs()
	if len(specs) == 0 {
		return nil
	}
	out := make([]string, len(specs))
	for i, s := range specs {
		out[i] = s.Name
	}
	return out
}

func lacpShowNode() *Node {
	return &Node{
		Desc: "Show IEEE 802.1AX LACP and 802.3ad link aggregation status",
		Children: map[string]*Node{
			"interfaces": {
				Desc:      "Show LACP aggregate interface negotiation state",
				DynamicFn: aeInterfaceNames,
			},
			"statistics": {
				Desc:      "Show LACP protocol packet and error counters",
				DynamicFn: aeInterfaceNames,
			},
		},
	}
}
