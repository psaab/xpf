package api

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/nat"
)

// #19446: REST deterministic lookup and Prometheus deterministic-pool gauges
// must NOT fabricate IPv4 subscriber attributions or deterministic-block
// telemetry for an IPv4-host deterministic pool wired to a nat64 rule-set
// (which silently falls back to round-robin PAT in the dataplane), nor for
// port no-translation, degenerate, malformed-NAT64-only, or runtime-quarantined
// deterministic pools.

type verdictsMetricDP19446 struct {
	*descriptorCoverageDP
	verdicts dpuserspace.AppliedNATSnapshotVerdicts
}

func (d *verdictsMetricDP19446) AppliedNATSnapshotVerdicts() dpuserspace.AppliedNATSnapshotVerdicts {
	return d.verdicts
}

func TestRESTDeterministicRefusesNAT64OnlyIPv4Pool19446(t *testing.T) {
	view := deterministicV4APIView(17)
	view.Config.Security.NAT.NAT64 = []*config.NAT64RuleSet{{
		Name:       "rs64",
		Prefix:     "64:ff9b::/96",
		SourcePool: "cgn-pool",
	}}
	s := &Server{dp: &appliedViewAPIDP{Manager: dataplane.New(), view: view}}

	for _, tc := range []struct {
		name string
		url  string
		want string
	}{
		{"forward-named", "/api/v1/security/nat/deterministic?internal-host=100.64.0.5&pool=cgn-pool", nat.ErrCodeNotDeterministic},
		{"reverse-named", "/api/v1/security/nat/deterministic?nat-ip=203.0.113.1&nat-port=3900&pool=cgn-pool", nat.ErrCodeNotDeterministic},
		{"forward-unscoped", "/api/v1/security/nat/deterministic?internal-host=100.64.0.5", nat.ErrCodeOutOfRange},
		{"reverse-unscoped", "/api/v1/security/nat/deterministic?nat-ip=203.0.113.1&nat-port=3900", nat.ErrCodeNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tc.url, nil)
			rec := httptest.NewRecorder()
			s.natDeterministicHandler(rec, req)
			info := decodeNATDeterministic(t, rec.Body.Bytes())
			if info.Found || info.ErrorCode != tc.want {
				t.Fatalf("#19446 REST %s: got found=%v code=%q detail=%q, want found=false code=%q",
					tc.name, info.Found, info.ErrorCode, info.ErrorDetail, tc.want)
			}
		})
	}
}

func TestCollectNATPoolMetricsOmitsUnenforceableDeterministicPools19446(t *testing.T) {
	store := newConfigStore(t, t.TempDir())
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if _, err := store.LoadSet(strings.Join([]string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		// Control 1: enforced mode-1 IPv4 deterministic pool (SNAT).
		"set security nat source pool snat-v4-ok address 203.0.113.5/32",
		"set security nat source pool snat-v4-ok port deterministic block-size 512",
		"set security nat source pool snat-v4-ok port deterministic host address 100.64.1.0/26",
		"set security nat source rule-set rs-v4 from zone trust",
		"set security nat source rule-set rs-v4 to zone untrust",
		"set security nat source rule-set rs-v4 rule r1 match source-address 100.64.1.0/26",
		"set security nat source rule-set rs-v4 rule r1 then source-nat pool snat-v4-ok",
		// Control 2: enforced mode-2 IPv6 deterministic pool (NAT64).
		"set security nat source pool nat64-v6-ok address 203.0.113.9/32",
		"set security nat source pool nat64-v6-ok port deterministic block-size 512",
		"set security nat source pool nat64-v6-ok port deterministic host address 2001:db8::/64",
		"set security nat nat64 rule-set rs64-ok prefix 64:ff9b:1::/96",
		"set security nat nat64 rule-set rs64-ok source-pool nat64-v6-ok",
		// Control 3: enforced mode-1 IPv4 pool alongside a skipped malformed
		// NAT64 rule-set (added below) stays enforced.
		"set security nat source pool snat-v4-skip-nat64 address 203.0.113.11/32",
		"set security nat source pool snat-v4-skip-nat64 port deterministic block-size 512",
		"set security nat source pool snat-v4-skip-nat64 port deterministic host address 100.64.2.0/26",
		"set security nat source rule-set rs-v4 rule r2 match source-address 100.64.2.0/26",
		"set security nat source rule-set rs-v4 rule r2 then source-nat pool snat-v4-skip-nat64",
		// Disqualified at runtime by quarantine verdict (#16547).
		"set security nat source pool snat-v4-quarantined address 203.0.113.12/32",
		"set security nat source pool snat-v4-quarantined port deterministic block-size 512",
		"set security nat source pool snat-v4-quarantined port deterministic host address 100.64.3.0/26",
		"set security nat source rule-set rs-v4 rule r3 match source-address 100.64.3.0/26",
		"set security nat source rule-set rs-v4 rule r3 then source-nat pool snat-v4-quarantined",
	}, "\n")); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	// Inject leniently-loaded unenforceable shapes onto ActiveConfig.
	cfg := store.ActiveConfig()
	cfg.Security.NAT.SourcePools["nat64-v4-bad"] = &config.NATPool{
		Name:      "nat64-v4-bad",
		Addresses: []string{"203.0.113.1/32"},
		Deterministic: &config.DeterministicNATConfig{
			BlockSize:   512,
			HostAddress: "100.64.0.0/26",
		},
	}
	cfg.Security.NAT.SourcePools["notrans-det"] = &config.NATPool{
		Name:              "notrans-det",
		Addresses:         []string{"203.0.113.2/32"},
		PortNoTranslation: true,
		Deterministic: &config.DeterministicNATConfig{
			BlockSize:   512,
			HostAddress: "100.64.4.0/26",
		},
	}
	cfg.Security.NAT.SourcePools["degen-range"] = &config.NATPool{
		Name:      "degen-range",
		Addresses: []string{"203.0.113.3/32"},
		PortLow:   2000,
		PortHigh:  2099,
		Deterministic: &config.DeterministicNATConfig{
			BlockSize:   200,
			HostAddress: "100.64.5.0/26",
		},
	}
	cfg.Security.NAT.SourcePools["nat64-v6-bad-prefix"] = &config.NATPool{
		Name:      "nat64-v6-bad-prefix",
		Addresses: []string{"203.0.113.4/32"},
		Deterministic: &config.DeterministicNATConfig{
			BlockSize:   512,
			HostAddress: "2001:db8:2::/64",
		},
	}
	cfg.Security.NAT.NAT64 = append(cfg.Security.NAT.NAT64,
		&config.NAT64RuleSet{Name: "rs64-bad", Prefix: "64:ff9b::/96", SourcePool: "nat64-v4-bad"},
		&config.NAT64RuleSet{Name: "rs64-v6-malformed", Prefix: "64:ff9b:2::/64", SourcePool: "nat64-v6-bad-prefix"},
		&config.NAT64RuleSet{Name: "rs64-v4-malformed", Prefix: "64:ff9b:3::/64", SourcePool: "snat-v4-skip-nat64"},
	)

	c := newCollector(&Server{store: store})
	dp := &verdictsMetricDP19446{
		descriptorCoverageDP: &descriptorCoverageDP{
			Manager: dataplane.New(),
			apply:   &dataplane.ApplyResult{},
		},
		verdicts: dpuserspace.AppliedNATSnapshotVerdicts{
			Available: true,
			SourceNATPools: map[string]string{
				"snat-v4-quarantined": "iface_snat_egress_overlap",
			},
		},
	}

	ch := make(chan prometheus.Metric)
	go func() {
		c.collectNATPoolMetrics(ch, dp, &dpuserspace.ProcessStatus{})
		close(ch)
	}()

	type key struct {
		desc *prometheus.Desc
		pool string
	}
	seen := map[key]float64{}
	for m := range ch {
		var pb dto.Metric
		if err := m.Write(&pb); err != nil {
			t.Fatalf("metric.Write: %v", err)
		}
		var pool string
		for _, l := range pb.GetLabel() {
			if l.GetName() == "pool" {
				pool = l.GetValue()
			}
		}
		seen[key{m.Desc(), pool}] = pb.GetGauge().GetValue()
	}

	// FAIL-ON-REVERT: every unenforceable or runtime-quarantined pool must
	// omit all three deterministic gauges.
	for _, poolName := range []string{
		"nat64-v4-bad",
		"notrans-det",
		"degen-range",
		"nat64-v6-bad-prefix",
		"snat-v4-quarantined",
	} {
		for _, desc := range []*prometheus.Desc{
			c.natPoolDeterministicInfo,
			c.natPoolDetBlocksTotal,
			c.natPoolDetBlocksAllocated,
		} {
			if _, ok := seen[key{desc, poolName}]; ok {
				t.Fatalf("#19446: unenforceable/quarantined pool %q must NOT emit %s", poolName, desc)
			}
		}
	}

	// CONTROLS: genuine mode-1 SNAT, mode-2 NAT64, and mode-1 SNAT with a
	// skipped malformed NAT64 rule-set keep emitting info + block metrics.
	for _, poolName := range []string{"snat-v4-ok", "nat64-v6-ok", "snat-v4-skip-nat64"} {
		for _, desc := range []*prometheus.Desc{
			c.natPoolDeterministicInfo,
			c.natPoolDetBlocksTotal,
			c.natPoolDetBlocksAllocated,
		} {
			if _, ok := seen[key{desc, poolName}]; !ok {
				t.Fatalf("#19446 control: enforced deterministic pool %q missing %s", poolName, desc)
			}
		}
	}
}
