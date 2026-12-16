package natshow

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

type armedZeroGuardReader20240 struct {
	reads int
}

func (r *armedZeroGuardReader20240) IsLoaded() bool { return true }
func (r *armedZeroGuardReader20240) IterateSessions(func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	return nil
}
func (r *armedZeroGuardReader20240) IterateSessionsV6(func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	return nil
}
func (r *armedZeroGuardReader20240) ReadNATRuleCounter(uint32) (dataplane.CounterValue, error) {
	r.reads++
	return dataplane.CounterValue{}, nil
}
func (r *armedZeroGuardReader20240) GetPersistentNAT() *dataplane.PersistentNATTable { return nil }

// TestNATShowRendersZeroCounterIDUnavailable20240 pins #20240: if an apply
// result carries counter ID 0 for a source or destination NAT rule, natshow
// renders natCounterNoID without calling ReadNATRuleCounter(0) rather than
// printing a deceptive "0 packets  0 bytes".
func TestNATShowRendersZeroCounterIDUnavailable20240(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"trust":   {Name: "trust"},
				"untrust": {Name: "untrust"},
			},
			NAT: config.NATConfig{
				Source: []*config.NATRuleSet{
					{
						Name:     "rs-src",
						FromZone: "trust",
						ToZone:   "untrust",
						Rules: []*config.NATRule{
							{
								Name:  "r-zero",
								Match: config.NATMatch{SourceAddress: "10.0.0.0/24"},
								Then:  config.NATThen{Type: config.NATSource, Interface: true},
							},
						},
					},
				},
				Destination: &config.DestinationNATConfig{
					Pools: map[string]*config.NATPool{
						"dp1": {Name: "dp1", Address: "10.0.30.5"},
					},
					RuleSets: []*config.NATRuleSet{
						{
							Name:     "rs-dst",
							FromZone: "untrust",
							Rules: []*config.NATRule{
								{
									Name:  "d-zero",
									Match: config.NATMatch{DestinationAddress: "203.0.113.10/32"},
									Then:  config.NATThen{Type: config.NATDestination, PoolName: "dp1"},
								},
							},
						},
					},
				},
			},
		},
	}

	srcKey := dataplane.NATCounterKey(dataplane.NATCounterTypeSource, "rs-src", "r-zero")
	dstKey := dataplane.NATCounterKey(dataplane.NATCounterTypeDest, "rs-dst", "d-zero")
	cr := &dataplane.ApplyResult{
		NATCounterIDs: map[string]uint32{
			srcKey: 0,
			dstKey: 0,
		},
	}
	reader := &armedZeroGuardReader20240{}

	var srcBuf bytes.Buffer
	RenderSourceRuleDetail(context.Background(), &srcBuf, cfg, reader, func() *dataplane.ApplyResult { return cr })
	if srcOut := srcBuf.String(); strings.Contains(srcOut, "0 packets") || !strings.Contains(srcOut, natCounterNoID) {
		t.Fatalf("source NAT counter ID 0 must render %q, not 0 packets:\n%s", natCounterNoID, srcOut)
	}

	var dstBuf bytes.Buffer
	RenderDestRuleDetail(context.Background(), &dstBuf, cfg, reader, func() *dataplane.ApplyResult { return cr })
	if dstOut := dstBuf.String(); strings.Contains(dstOut, "0 packets") || !strings.Contains(dstOut, natCounterNoID) {
		t.Fatalf("dest NAT counter ID 0 must render %q, not 0 packets:\n%s", natCounterNoID, dstOut)
	}

	if reader.reads != 0 {
		t.Fatalf("ReadNATRuleCounter called %d times for counter ID 0, want 0", reader.reads)
	}
}
