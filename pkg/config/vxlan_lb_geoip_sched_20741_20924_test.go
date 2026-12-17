package config

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// TestVXLANIPv4MappedStaticRemoteVTEPCanonicalized20741 pins #20741: an
// accepted IPv4-mapped IPv6 static-remote-vtep (::ffff:192.0.2.2) must be
// unmapped and canonicalized to IPv4 ("192.0.2.2") before deduplication and
// snapshot publication, while a genuine IPv6 remote against an IPv4 local VTEP
// still fails strict validation.
func TestVXLANIPv4MappedStaticRemoteVTEPCanonicalized20741(t *testing.T) {
	plain := parseHierText(t, `
interfaces {
    lo0 { unit 0 { family inet { address 192.0.2.1/32; } } }
}
bridge-domains {
    bd100 {
        vxlan {
            vni 100;
            source-interface lo0.0;
            static-remote-vtep 192.0.2.2;
        }
    }
}`)
	mapped := parseHierText(t, `
interfaces {
    lo0 { unit 0 { family inet { address 192.0.2.1/32; } } }
}
bridge-domains {
    bd100 {
        vxlan {
            vni 100;
            source-interface lo0.0;
            static-remote-vtep [ ::ffff:192.0.2.2 192.0.2.2 ];
        }
    }
}`)

	cfgPlain, err := CompileConfig(plain)
	if err != nil {
		t.Fatalf("plain CompileConfig: %v", err)
	}
	cfgMapped, err := CompileConfig(mapped)
	if err != nil {
		t.Fatalf("mapped CompileConfig: %v", err)
	}
	wantPeers := []string{"192.0.2.2"}
	if got := cfgPlain.BridgeDomains[0].VXLAN.StaticRemoteVTEPs; !reflect.DeepEqual(got, wantPeers) {
		t.Fatalf("plain StaticRemoteVTEPs = %v, want %v", got, wantPeers)
	}
	if got := cfgMapped.BridgeDomains[0].VXLAN.StaticRemoteVTEPs; !reflect.DeepEqual(got, wantPeers) {
		t.Fatalf("mapped StaticRemoteVTEPs = %v, want canonical deduplicated %v (#20741)", got, wantPeers)
	}

	// Genuine IPv6 remote against IPv4 local VTEP still fails strict validation.
	mismatch := parseHierText(t, `
interfaces {
    lo0 { unit 0 { family inet { address 192.0.2.1/32; } } }
}
bridge-domains {
    bd100 {
        vxlan {
            vni 100;
            source-interface lo0.0;
            static-remote-vtep 2001:db8::2;
        }
    }
}`)
	if _, err := CompileConfig(mismatch); err == nil || !strings.Contains(err.Error(), "address family") {
		t.Fatalf("IPv6 remote with IPv4 local error = %v, want address family mismatch", err)
	}
}

// TestEVPNExtendedVNIListLinearAssemblyAndO1Queries20924 pins #20924:
// assembling V distinct extended VNIs scales linearly O(V) and per-domain
// BridgeDomainEVPNEnabled queries run in O(1) while preserving order,
// duplicate suppression, `all`, per-domain overrides, and manually constructed
// EVPNConfig coherence.
func TestEVPNExtendedVNIListLinearAssemblyAndO1Queries20924(t *testing.T) {
	buildEVPN := func(v int) *ConfigTree {
		var b strings.Builder
		b.WriteString("protocols { evpn { encapsulation vxlan; extended-vni-list [ ")
		for i := 1; i <= v; i++ {
			fmt.Fprintf(&b, "%d ", 1000+i)
		}
		// Include a duplicate to verify dedup and presentation order.
		b.WriteString("1001 ]; } }\n")
		return parseHierText(t, b.String())
	}

	measure := func(v, nonMemberDomains int) (prepSteps, querySteps int64, cfg *Config) {
		tree := buildEVPN(v)
		before := evpnVNIComparisons.Load()
		var err error
		cfg, err = CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig(%d): %v", v, err)
		}
		prepSteps = evpnVNIComparisons.Load() - before

		beforeQ := evpnVNIComparisons.Load()
		for i := 0; i < nonMemberDomains; i++ {
			bd := &BridgeDomainConfig{VXLAN: &BridgeVXLANConfig{VNI: uint32(50000 + i)}}
			if BridgeDomainEVPNEnabled(cfg, bd) {
				t.Fatalf("non-member VNI %d falsely reported enabled", bd.VXLAN.VNI)
			}
		}
		querySteps = evpnVNIComparisons.Load() - beforeQ
		return prepSteps, querySteps, cfg
	}

	prep100, q100, cfg100 := measure(100, 50)
	prep200, q200, cfg200 := measure(200, 50)
	if len(cfg100.Protocols.EVPN.ExtendedVNIList) != 100 || len(cfg200.Protocols.EVPN.ExtendedVNIList) != 200 {
		t.Fatalf("unexpected deduplicated VNI lengths: %d, %d",
			len(cfg100.Protocols.EVPN.ExtendedVNIList), len(cfg200.Protocols.EVPN.ExtendedVNIList))
	}
	if cfg100.Protocols.EVPN.ExtendedVNIList[0] != 1001 || cfg100.Protocols.EVPN.ExtendedVNIList[99] != 1100 {
		t.Fatalf("presentation order lost: first=%d last=%d",
			cfg100.Protocols.EVPN.ExtendedVNIList[0], cfg100.Protocols.EVPN.ExtendedVNIList[99])
	}
	// Exact O(V) preparation (V+1 lookups including duplicate) and O(1) per domain query (50 queries = 50 lookups).
	if prep100 != 101 || prep200 != 201 {
		t.Fatalf("prep comparisons = (100->%d, 200->%d), want exact linear (101, 201) (#20924)", prep100, prep200)
	}
	if q100 != 50 || q200 != 50 {
		t.Fatalf("query comparisons for 50 non-member domains = (V=100->%d, V=200->%d), want O(1) (50, 50) (#20924)", q100, q200)
	}
	// Member hit, per-domain override, and manually constructed fallback.
	if !BridgeDomainEVPNEnabled(cfg100, &BridgeDomainConfig{VXLAN: &BridgeVXLANConfig{VNI: 1050}}) {
		t.Fatal("member VNI 1050 not detected")
	}
	if !BridgeDomainEVPNEnabled(nil, &BridgeDomainConfig{VXLAN: &BridgeVXLANConfig{VNI: 9999, EVPN: true}}) {
		t.Fatal("per-domain EVPN override failed")
	}
	manual := &Config{Protocols: ProtocolsConfig{EVPN: &EVPNConfig{ExtendedVNIList: []uint32{777, 888}}}}
	if !BridgeDomainEVPNEnabled(manual, &BridgeDomainConfig{VXLAN: &BridgeVXLANConfig{VNI: 888}}) {
		t.Fatal("manually constructed EVPNConfig membership failed")
	}
	if BridgeDomainEVPNEnabled(manual, &BridgeDomainConfig{VXLAN: &BridgeVXLANConfig{VNI: 999}}) {
		t.Fatal("manually constructed EVPNConfig non-member matched")
	}
}

// TestLoadBalancerSplitVIPFragmentsLinearIndex20920 pins #20920: split
// `services { load-balancer { vip ... } }` fragments must retain one per-VIP
// canonical backend index across fragments (O(N) insertions, not O(N^2)),
// matching single-body output and coalescing alternate IPv6 spellings.
func TestLoadBalancerSplitVIPFragmentsLinearIndex20920(t *testing.T) {
	buildSplit := func(n int) *ConfigTree {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "services { load-balancer { vip web { address 203.0.113.10; protocol tcp; port 80; mode dsr-l2; backend 10.0.%d.%d { weight 100; } } } }\n", i/200, (i%200)+1)
		}
		return parseHierText(t, b.String())
	}

	measure := func(n int) (int64, *LoadBalancerVIP) {
		tree := buildSplit(n)
		before := lbBackendIndexInserts.Load()
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig(%d): %v", n, err)
		}
		return lbBackendIndexInserts.Load() - before, cfg.Services.LoadBalancer.VIPs["web"]
	}

	ins100, vip100 := measure(100)
	ins200, vip200 := measure(200)
	if len(vip100.Backends) != 100 || len(vip200.Backends) != 200 {
		t.Fatalf("unexpected backend counts: %d, %d", len(vip100.Backends), len(vip200.Backends))
	}
	if ins100 != 100 || ins200 != 200 {
		t.Fatalf("lbBackendIndexInserts = (100->%d, 200->%d), want exact linear (100, 200) (#20920)", ins100, ins200)
	}

	// Alternate IPv6 spellings across split fragments still coalesce into one backend.
	splitV6 := parseHierText(t, `
services {
    load-balancer {
        vip v6web {
            address 2001:db8::10;
            protocol tcp;
            port 443;
            mode dsr-l2;
            backend 2001:db8:0:0::1 { weight 100; }
        }
    }
}
services {
    load-balancer {
        vip v6web {
            backend 2001:0db8::0001 { weight 250; }
        }
    }
}`)
	cfgV6, err := CompileConfig(splitV6)
	if err != nil {
		t.Fatalf("splitV6 CompileConfig: %v", err)
	}
	vip := cfgV6.Services.LoadBalancer.VIPs["v6web"]
	if len(vip.Backends) != 1 || vip.Backends[0].Address != "2001:db8::1" || vip.Backends[0].Weight != 250 {
		t.Fatalf("IPv6 backend coalescing failed: %+v", vip.Backends)
	}
}

// TestGeoIPRejectsUnusedProductChecksum20763 pins #20763: GeoIP strict
// validation must reject sha256/asn-sha256 for any product the selected
// provider never downloads (downgraded to warning on tolerant load), while
// accepting checksums bound to planned downloads.
func TestGeoIPRejectsUnusedProductChecksum20763(t *testing.T) {
	digest := strings.Repeat("a", 64)

	t.Run("ipinfo-asn-sha256-rejected-strict-warned-tolerant", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set services geoip auto-update provider ipinfo",
			"set services geoip auto-update url https://example.com/ipinfo.mmdb",
			"set services geoip auto-update asn-sha256 " + digest,
		})
		_, err := CompileConfig(tree)
		if err == nil || !strings.Contains(err.Error(), "sha256") {
			t.Fatalf("ipinfo+asn-sha256 strict error = %v, want rejection naming sha256 (#20763)", err)
		}
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("tolerant load must not brick: %v", err)
		}
		if !strings.Contains(strings.Join(cfg.Warnings, "\n"), "asn-sha256") {
			t.Fatalf("tolerant load missing asn-sha256 warning: %v", cfg.Warnings)
		}
	})

	t.Run("ipinfo-sha256-accepted", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set services geoip auto-update provider ipinfo",
			"set services geoip auto-update url https://example.com/ipinfo.mmdb",
			"set services geoip auto-update sha256 " + digest,
		})
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("ipinfo+sha256 control failed: %v", err)
		}
	})

	t.Run("custom-country-only-rejects-asn-sha256", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set services geoip auto-update provider custom",
			"set services geoip auto-update url https://example.com/country.mmdb",
			"set services geoip auto-update asn-sha256 " + digest,
		})
		if _, err := CompileConfig(tree); err == nil {
			t.Fatal("custom country-only + asn-sha256 passed strict compile (#20763)")
		}
	})

	t.Run("custom-asn-only-rejects-sha256", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set services geoip auto-update provider custom",
			"set services geoip auto-update asn-url https://example.com/asn.mmdb",
			"set services geoip auto-update sha256 " + digest,
		})
		if _, err := CompileConfig(tree); err == nil {
			t.Fatal("custom asn-only + sha256 passed strict compile (#20763)")
		}
	})

	t.Run("custom-dual-product-accepts-both-digests", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set services geoip auto-update provider custom",
			"set services geoip auto-update url https://example.com/country.mmdb",
			"set services geoip auto-update asn-url https://example.com/asn.mmdb",
			"set services geoip auto-update sha256 " + digest,
			"set services geoip auto-update asn-sha256 " + digest,
		})
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("custom dual-product control failed: %v", err)
		}
	})
}

// TestSchedulerRejectsFractionalSeconds20852 pins #20852: dot and comma
// fractional seconds in scheduler time-of-day bounds must be rejected in both
// flat and hierarchical validation while preserving HH:MM, whole seconds, and
// the 09:00 vs 09:00:00 equality warning.
func TestSchedulerRejectsFractionalSeconds20852(t *testing.T) {
	for _, bad := range []string{"09:00:00.1", "09:00:00.9", "09:00:00,5", "09:00:00.123456"} {
		if _, err := ParseSchedulerTimeOfDay(bad); err == nil {
			t.Errorf("ParseSchedulerTimeOfDay(%q) succeeded, want error (#20852)", bad)
		}
		if err := ValidateTimeOfDay(bad); err == nil {
			t.Errorf("ValidateTimeOfDay(%q) succeeded, want error (#20852)", bad)
		}
		flatTree := buildTree(t, []string{
			"set schedulers scheduler s1 daily start-time " + bad,
			"set schedulers scheduler s1 daily stop-time 17:00:00",
		})
		if err := SchemaValidate(flatTree); err == nil {
			t.Errorf("flat SchemaValidate accepted fractional bound %q (#20852)", bad)
		}
		hierTree := parseHierText(t, fmt.Sprintf(`
schedulers {
    scheduler s1 {
        daily {
            start-time %s;
            stop-time 17:00:00;
        }
    }
}`, bad))
		if err := SchemaValidate(hierTree); err == nil {
			t.Errorf("hierarchical SchemaValidate accepted fractional bound %q (#20852)", bad)
		}
	}

	// Controls: HH:MM, whole HH:MM:SS, and 09:00 vs 09:00:00 equality warning still work.
	for _, okVal := range []string{"09:00", "09:00:00", "17:30:45", "00:00:00", "23:59:59"} {
		if _, err := ParseSchedulerTimeOfDay(okVal); err != nil {
			t.Errorf("ParseSchedulerTimeOfDay(%q) failed: %v", okVal, err)
		}
	}
	eqTree := buildTree(t, []string{
		"set schedulers scheduler eq daily start-time 09:00",
		"set schedulers scheduler eq daily stop-time 09:00:00",
	})
	if err := SchemaValidate(eqTree); err != nil {
		t.Fatalf("SchemaValidate equal-bounds control failed: %v", err)
	}
	cfg, err := CompileConfig(eqTree)
	if err != nil {
		t.Fatalf("equal-bounds control failed: %v", err)
	}
	warns := ValidateConfig(cfg)
	if !strings.Contains(strings.Join(warns, "\n"), "start-time == stop-time") {
		t.Fatalf("09:00 vs 09:00:00 missing equality warning: %v", warns)
	}
}
