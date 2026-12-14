package daemon

import (
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/logging"
)

func twoTemplateSameInstanceIPFIXConfig19707(rate int, portAlpha, portBeta int, srcAlpha, srcBeta string) *config.Config {
	return &config.Config{
		Services: config.ServicesConfig{
			FlowMonitoring: &config.FlowMonitoringConfig{
				VersionIPFIX: &config.NetFlowIPFIXConfig{
					Templates: map[string]*config.NetFlowIPFIXTemplate{
						"t-alpha": {Name: "t-alpha"},
						"t-beta":  {Name: "t-beta"},
					},
				},
			},
		},
		ForwardingOptions: config.ForwardingOptionsConfig{
			Sampling: &config.SamplingConfig{
				Instances: map[string]*config.SamplingInstance{
					"s": {
						Name:      "s",
						InputRate: rate,
						FamilyInet: &config.SamplingFamily{
							FlowServers: []*config.FlowServer{
								{
									Address:              "127.0.0.1",
									Port:                 portAlpha,
									Version:              config.FlowServerVersionIPFIX,
									VersionIPFIXTemplate: "t-alpha",
									SourceAddress:        srcAlpha,
								},
								{
									Address:              "127.0.0.1",
									Port:                 portBeta,
									Version:              config.FlowServerVersionIPFIX,
									VersionIPFIXTemplate: "t-beta",
									SourceAddress:        srcBeta,
								},
							},
						},
					},
				},
			},
		},
	}
}

// readAdvertisedSamplerRate19707 reads IPFIX Options Data Set ID 258 from pc
// and returns (interval, spacing, found). Layout of Set 258 record:
// observationDomainId(4B) + flowSelectorAlgorithm(2B) +
// samplingFlowInterval(8B) + samplingFlowSpacing(8B) = 22 bytes.
func readAdvertisedSamplerRate19707(pc *net.UDPConn, wait time.Duration) (uint64, uint64, bool) {
	deadline := time.Now().Add(wait)
	buf := make([]byte, 2048)
	var lastInterval, lastSpacing uint64
	var found bool
	for time.Now().Before(deadline) {
		_ = pc.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
		n, _, err := pc.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		off := 16
		for off+4 <= n {
			setID := binary.BigEndian.Uint16(buf[off : off+2])
			setLen := int(binary.BigEndian.Uint16(buf[off+2 : off+4]))
			if setLen < 4 || off+setLen > n {
				break
			}
			if setID == 258 && setLen-4 >= 22 {
				body := buf[off+4 : off+setLen]
				lastInterval = binary.BigEndian.Uint64(body[6:14])
				lastSpacing = binary.BigEndian.Uint64(body[14:22])
				found = true
			}
			off += setLen
		}
	}
	return lastInterval, lastSpacing, found
}

// TestPartialSameInstanceRebuildKeepsSamplingRateAndOptionsCoherent_19707 pins
// #19707 for both fresh-first and retained-first template orderings:
// Changing an instance from 1-in-10 to 1-in-100 while one sibling fails to
// build and retains its old exporter must keep both the actual open-selection
// rate and every recipient's advertised RFC 7014 sampler options coherent at
// 1-in-100 (interval=1, spacing=99).
func TestPartialSameInstanceRebuildKeepsSamplingRateAndOptionsCoherent_19707(t *testing.T) {
	cases := []struct {
		name     string
		srcAlpha string
		srcBeta  string
	}{
		{"fresh_first_retained_second", "127.0.0.1", "203.0.113.250"},
		{"retained_first_fresh_second", "203.0.113.250", "127.0.0.1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pcAlpha, portAlpha := listenUDP(t)
			defer pcAlpha.Close()
			pcBeta, portBeta := listenUDP(t)
			defer pcBeta.Close()

			d := newFlowTestDaemon()
			t.Cleanup(d.stopFlowExportRetryLoop)
			t.Cleanup(d.stopIPFIXExporter)
			t.Cleanup(d.stopFlowExporter)

			// Initial healthy build at rate 10 for both templates.
			initCfg := twoTemplateSameInstanceIPFIXConfig19707(10, portAlpha, portBeta, "127.0.0.1", "127.0.0.1")
			if !d.reconcileFlowExporters(initCfg) {
				t.Fatal("initial reconcile failed")
			}
			// Drain initial rate-10 options datagrams.
			_, _, _ = readAdvertisedSamplerRate19707(pcAlpha, 200*time.Millisecond)
			_, _, _ = readAdvertisedSamplerRate19707(pcBeta, 200*time.Millisecond)

			// Partial rebuild: rate changes 10 -> 100 while one sibling fails source bind.
			partialCfg := twoTemplateSameInstanceIPFIXConfig19707(100, portAlpha, portBeta, tc.srcAlpha, tc.srcBeta)
			if !d.reconcileFlowExporters(partialCfg) {
				t.Fatal("partial reconcile must report a change")
			}
			b := d.ipfixFamily().bundle.Load()
			if b == nil || len(b.groups) != 2 {
				t.Fatalf("expected 2 published groups (1 fresh + 1 retained), got %+v", b)
			}
			for _, g := range b.groups {
				if g.ec.SamplingRate != 100 {
					t.Fatalf("group %s SamplingRate = %d, want 100", g.ec.TemplateName, g.ec.SamplingRate)
				}
			}

			// Feed 200 distinct opens: actual selection must be 1-in-100 (2 selected, not 20).
			beforeEval, beforeSel, _ := b.groups[0].ec.SamplingStats()
			for i := 0; i < 200; i++ {
				d.trackFlowOpen(logging.EventRecord{
					Time:        time.Now(),
					Type:        "SESSION_OPEN",
					SrcAddr:     fmt.Sprintf("10.1.0.1:%d", 20000+i),
					DstAddr:     "198.51.100.1:443",
					ProtocolNum: 6,
				})
			}
			afterEval, afterSel, _ := b.groups[0].ec.SamplingStats()
			if gotEval, gotSel := afterEval-beforeEval, afterSel-beforeSel; gotEval != 200 || gotSel != 2 {
				t.Fatalf("open sampling = %d/%d, want 200/2 (1-in-100)", gotEval, gotSel)
			}

			// Trigger template + options emission via TestFlowExport and verify BOTH
			// collectors advertise interval=1, spacing=99 (1-in-100).
			if _, err := d.TestFlowExport(); err != nil {
				t.Fatalf("TestFlowExport: %v", err)
			}
			for _, pair := range []struct {
				name string
				pc   *net.UDPConn
			}{
				{"t-alpha", pcAlpha},
				{"t-beta", pcBeta},
			} {
				interval, spacing, found := readAdvertisedSamplerRate19707(pair.pc, 300*time.Millisecond)
				if !found {
					t.Fatalf("%s collector received no RFC 7014 sampler options record", pair.name)
				}
				if interval != 1 || spacing != 99 {
					t.Fatalf("%s advertised interval=%d spacing=%d, want 1/99 (1-in-100)", pair.name, interval, spacing)
				}
			}
		})
	}
}

// TestAlignInstanceServesFamiliesAndZonesOnRetainedSiblings_19707 pins the
// #19707 review fix:
//  1. Adding family inet6 while retaining an inet sibling updates ServesInet6
//     and SamplingZones on the retained lead ExportConfig (so IPv6 opens are
//     not dropped 100%).
//  2. Removing family inet6 while retaining only the inet sibling clears
//     ServesInet6 back to false (preventing #9172 sampling dilution even when
//     all surviving groups were retained).
func TestAlignInstanceServesFamiliesAndZonesOnRetainedSiblings_19707(t *testing.T) {
	pc4, port4 := listenUDP(t)
	defer pc4.Close()
	pc6, port6 := listenUDP(t)
	defer pc6.Close()

	d := newFlowTestDaemon()
	t.Cleanup(d.stopFlowExportRetryLoop)
	t.Cleanup(d.stopIPFIXExporter)
	t.Cleanup(d.stopFlowExporter)

	baseCfg := func(includeV6 bool, v4Src string, rate int, zoneName string) *config.Config {
		cfg := &config.Config{
			Services: config.ServicesConfig{
				FlowMonitoring: &config.FlowMonitoringConfig{
					VersionIPFIX: &config.NetFlowIPFIXConfig{
						Templates: map[string]*config.NetFlowIPFIXTemplate{
							"t-v4": {Name: "t-v4"},
							"t-v6": {Name: "t-v6"},
						},
					},
				},
			},
			ForwardingOptions: config.ForwardingOptionsConfig{
				Sampling: &config.SamplingConfig{
					Instances: map[string]*config.SamplingInstance{
						"s": {
							Name:      "s",
							InputRate: rate,
							FamilyInet: &config.SamplingFamily{
								FlowServers: []*config.FlowServer{
									{
										Address:              "127.0.0.1",
										Port:                 port4,
										Version:              config.FlowServerVersionIPFIX,
										VersionIPFIXTemplate: "t-v4",
										SourceAddress:        v4Src,
									},
								},
							},
						},
					},
				},
			},
		}
		if includeV6 {
			cfg.ForwardingOptions.Sampling.Instances["s"].FamilyInet6 = &config.SamplingFamily{
				FlowServers: []*config.FlowServer{
					{
						Address:              "127.0.0.1",
						Port:                 port6,
						Version:              config.FlowServerVersionIPFIX,
						VersionIPFIXTemplate: "t-v6",
						SourceAddress:        "127.0.0.1",
					},
				},
			}
		}
		if zoneName != "" {
			cfg.Security.Zones = map[string]*config.ZoneConfig{
				zoneName: {Name: zoneName, Interfaces: []string{"ge-0/0/0.0"}},
			}
			cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
				"ge-0/0/0": {
					Name: "ge-0/0/0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, SamplingV4Input: true, SamplingV6Input: includeV6},
					},
				},
			}
		}
		return cfg
	}

	// 1. Start with inet-only (ServesInet=true, ServesInet6=false).
	if !d.reconcileFlowExporters(baseCfg(false, "127.0.0.1", 10, "")) {
		t.Fatal("initial inet-only reconcile failed")
	}
	b := d.ipfixFamily().bundle.Load()
	if len(b.groups) != 1 || !b.groups[0].ec.ServesInet || b.groups[0].ec.ServesInet6 {
		t.Fatalf("initial flags wrong: %+v", b.groups[0].ec)
	}

	// 2. Add inet6 + zone filter + new rate 50 while inet fails source bind (retained).
	if !d.reconcileFlowExporters(baseCfg(true, "203.0.113.250", 50, "trust")) {
		t.Fatal("partial add-inet6 reconcile failed")
	}
	b = d.ipfixFamily().bundle.Load()
	if len(b.groups) != 2 {
		t.Fatalf("expected 2 groups after adding inet6, got %d", len(b.groups))
	}
	for _, g := range b.groups {
		if !g.ec.ServesInet || !g.ec.ServesInet6 {
			t.Fatalf("group %s has stale family flags ServesInet=%v ServesInet6=%v, want true/true",
				g.ec.TemplateName, g.ec.ServesInet, g.ec.ServesInet6)
		}
		if g.ec.SamplingRate != 50 {
			t.Fatalf("group %s SamplingRate = %d, want 50", g.ec.TemplateName, g.ec.SamplingRate)
		}
		if len(g.ec.SamplingZones.V4) == 0 || len(g.ec.SamplingZones.V6) == 0 {
			t.Fatalf("group %s missing updated SamplingZones: %+v", g.ec.TemplateName, g.ec.SamplingZones)
		}
	}

	// 3. Remove inet6 while inet is STILL retained (source bind still fails):
	// all surviving groups are retained, yet ServesInet6 MUST reset to false.
	if !d.reconcileFlowExporters(baseCfg(false, "203.0.113.250", 50, "trust")) {
		t.Fatal("remove-inet6 reconcile failed")
	}
	b = d.ipfixFamily().bundle.Load()
	if len(b.groups) != 1 {
		t.Fatalf("expected 1 surviving group after removing inet6, got %d", len(b.groups))
	}
	if !b.groups[0].ec.ServesInet || b.groups[0].ec.ServesInet6 {
		t.Fatalf("retained group after inet6 removal kept stale flags ServesInet=%v ServesInet6=%v, want true/false",
			b.groups[0].ec.ServesInet, b.groups[0].ec.ServesInet6)
	}
}
