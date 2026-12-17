package lacpshow

import (
	"bytes"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestRenderInterfacesStatisticsAndAEDetail_20932(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ae0": {
					Name: "ae0",
					AggregatedEtherOpts: &config.AggregatedEtherOptions{
						LACPActive:         true,
						LACPPeriodic:       "fast",
						LACPSystemPriority: 32768,
						MinimumLinks:       2,
					},
				},
				"ge-0/0/1": {Name: "ge-0/0/1", LAGParent: "ae0"},
				"ge-0/0/2": {Name: "ge-0/0/2", LAGParent: "ae0"},
			},
		},
	}

	st := &dpuserspace.PktIOStatusWire{
		LACPRxBlockedDrops: 3,
		LACPTxBlockedDrops: 4,
		LACPBonds: []dpuserspace.PktIOLACPBondStatusWire{
			{
				BondIfID:       100,
				Name:           "ae0",
				Mode:           "active",
				Rate:           "fast",
				SystemPriority: 32768,
				SystemMAC:      "02:aa:00:00:00:01",
				Key:            101,
				MinLinks:       2,
				State:          "up",
				RxDropped:      1,
				Members: []dpuserspace.PktIOLACPMemberStatusWire{
					{
						Name:                  "ge-0/0/1",
						PortID:                10,
						LinkUp:                true,
						State:                 "distributing",
						Detail:                "distributing",
						ActorFlags:            "AFGSCD--",
						HasPartner:            true,
						PartnerSystemPriority: 32768,
						PartnerSystem:         "02:bb:00:00:00:02",
						PartnerKey:            7,
						PartnerPort:           1,
						PartnerFlags:          "AFGSCD--",
						RxPDUs:                50,
						TxPDUs:                51,
						RxMarker:              2,
					},
				},
			},
		},
	}

	var buf bytes.Buffer
	RenderInterfaces(&buf, cfg, st, "ae0")
	got := buf.String()
	for _, want := range []string{"Aggregated interface: ae0", "distributing", "AFGSCD--", "02:bb:00:00:00:02", "min-links: 2"} {
		if !strings.Contains(got, want) {
			t.Errorf("RenderInterfaces missing %q:\n%s", want, got)
		}
	}

	buf.Reset()
	RenderStatistics(&buf, cfg, st, "ae0")
	gotStats := buf.String()
	for _, want := range []string{"ge-0/0/1", "50", "51", "rx-not-collecting=3", "tx-not-distributing=4"} {
		if !strings.Contains(gotStats, want) {
			t.Errorf("RenderStatistics missing %q:\n%s", want, gotStats)
		}
	}

	buf.Reset()
	if !RenderAEDetailForInterface(&buf, cfg, st, "ae0") {
		t.Fatal("RenderAEDetailForInterface returned false for ae0")
	}
	if RenderAEDetailForInterface(&buf, cfg, st, "ge-0/0/1") {
		t.Fatal("RenderAEDetailForInterface must not render ae0 under unrelated ge-0/0/1")
	}
	if !strings.Contains(buf.String(), "Aggregated-ethernet: mode 802.3ad, lacp active") {
		t.Fatalf("unexpected inline AE detail:\n%s", buf.String())
	}

	// Synthetic block renders ONLY when ae0 was not already rendered inline.
	buf.Reset()
	if RenderSyntheticAEDetailBlocks(&buf, cfg, st, "", map[string]bool{"ae0": true}) {
		t.Fatalf("RenderSyntheticAEDetailBlocks must skip already-rendered ae0:\n%s", buf.String())
	}
	if !RenderSyntheticAEDetailBlocks(&buf, cfg, st, "", map[string]bool{}) {
		t.Fatal("RenderSyntheticAEDetailBlocks must render absent kernel ae0 with its own header")
	}
	if !strings.Contains(buf.String(), "Physical interface: ae0, Enabled, Physical link is Up") {
		t.Fatalf("unexpected synthetic AE block:\n%s", buf.String())
	}

	// Sanitization check (#6584): ANSI escape sequences in untrusted strings must never pass raw.
	st.LACPBonds[0].Members[0].Detail = "distributing\x1b[31m"
	buf.Reset()
	RenderInterfaces(&buf, cfg, st, "ae0")
	if strings.ContainsRune(buf.String(), '\x1b') {
		t.Fatalf("raw ESC leaked into RenderInterfaces output: %q", buf.String())
	}
}
