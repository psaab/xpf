package userspace

import "github.com/psaab/xpf/pkg/config"

// buildStaticTierNextHopsAndWeights encodes a single static-route tier's
// next-hops and optional WCMP weights for RouteSnapshot (#19587).
// When every next-hop has default weight (0 or 1), weights is returned as nil
// so the wire payload omits next_hop_weights.
func buildStaticTierNextHopsAndWeights(
	tier config.StaticRouteNextHopTier,
	staticNHIfaces *staticNextHopInterfaceIndex19366,
) ([]string, []uint32) {
	nextHops := make([]string, 0, len(tier.NextHops))
	weights := make([]uint32, 0, len(tier.NextHops))
	for _, nh := range tier.NextHops {
		nhIf := staticNHIfaces.resolve(nh.Interface)
		w := uint32(1)
		if nh.Weight > 0 {
			w = uint32(nh.Weight)
		}
		switch {
		case nh.Address != "" && nhIf != "":
			nextHops = append(nextHops, nh.Address+"@"+nhIf)
			weights = append(weights, w)
		case nh.Address != "":
			nextHops = append(nextHops, nh.Address)
			weights = append(weights, w)
		case nhIf != "":
			nextHops = append(nextHops, "@"+nhIf)
			weights = append(weights, w)
		}
	}
	return nextHops, nonDefaultRouteWeights(weights)
}
