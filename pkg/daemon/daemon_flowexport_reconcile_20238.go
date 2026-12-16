package daemon

import (
	"github.com/psaab/xpf/pkg/flowexport"
)

// flowGroupConfigHash computes a deterministic hash for one template group's
// own configuration, normalizing instance-wide ServesInet/ServesInet6 flags so
// unchanged healthy groups are reused across partial-failure retries without
// resetting their 1-in-N sampler counter, UDP socket, or sequence state
// (#20238). alignInstanceSamplingRates derives ServesInet/ServesInet6 from the
// surviving groups of each instance on every reconcile.
func flowGroupConfigHash(ec *flowexport.ExportConfig) [32]byte {
	if ec == nil {
		return [32]byte{}
	}
	cp := ec.CloneWithSamplingPolicy(nil)
	cp.ServesInet = false
	cp.ServesInet6 = false
	return flowExportConfigHash([]*flowexport.ExportConfig{cp})
}

// alignInstanceSamplingRates ensures that when a same-instance partial rebuild
// mixes freshly built, reused, and retained template groups (or changes which
// address families survive), every sibling in that instance shares one coherent
// sampling rate, zones, 1-in-N counter, surviving ServesInet/ServesInet6 flags,
// and advertised IPFIX sampler options (#19707, #20238).
//
// When a healthy sibling is reused unchanged (reusedByKey), its live counter
// and stats remain authoritative so a recovering sibling joins the existing
// sampling cadence without resetting it. When no sibling was reused (policy
// changed across the instance), the freshly built policy governs retained
// siblings as required by #19707.
func alignInstanceSamplingRates(published []flowGroup, newByKey, reusedByKey map[string]flowGroup) {
	for i := 0; i < len(published); {
		inst := published[i].ec.InstanceName
		j := i
		var reusedPolicy *flowexport.ExportConfig
		var freshPolicy *flowexport.ExportConfig
		var servesInet, servesInet6 bool
		for j < len(published) && published[j].ec.InstanceName == inst {
			if published[j].ec.GroupIsV6 {
				servesInet6 = true
			} else {
				servesInet = true
			}
			k := flowGroupKey(published[j].ec)
			if reusedPolicy == nil {
				if rg, ok := reusedByKey[k]; ok {
					reusedPolicy = rg.ec
				}
			}
			if freshPolicy == nil {
				if ng, ok := newByKey[k]; ok {
					freshPolicy = ng.ec
				}
			}
			j++
		}
		for k := i; k < j; k++ {
			gk := flowGroupKey(published[k].ec)
			_, isReused := reusedByKey[gk]
			_, isFresh := newByKey[gk]
			var policy *flowexport.ExportConfig
			if reusedPolicy != nil && !isReused {
				policy = reusedPolicy
			} else if reusedPolicy == nil && freshPolicy != nil && !isFresh {
				policy = freshPolicy
			}
			flagsDiffer := published[k].ec.ServesInet != servesInet || published[k].ec.ServesInet6 != servesInet6
			if policy != nil || flagsDiffer {
				cp := published[k].ec.CloneWithSamplingPolicy(policy)
				cp.ServesInet = servesInet
				cp.ServesInet6 = servesInet6
				published[k].ec = cp
				if policy != nil {
					published[k].exp.SetSamplingRate(policy.SamplingRate)
					// Clearing hash marks a policy-mutated group non-reusable so a
					// later rollback to its pre-mutation rate cannot match the stale
					// build hash and wedge the instance on the mutated policy (#20238).
					if !isFresh {
						published[k].hash = [32]byte{}
					}
				}
			}
		}
		i = j
	}
}
