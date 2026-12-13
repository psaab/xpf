package userspace

import (
	"encoding/json"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestPacketLengthAndPpsPolicerSnapshotEncoding19585(t *testing.T) {
	p := config.NewParser(`
firewall {
	policer syn-pps {
		if-exceeding {
			pps-limit 25k;
			burst-packets 500;
		}
		then discard;
	}
	policer remark-pps {
		if-exceeding {
			pps-limit 1000;
			burst-packets 50;
		}
		then dscp af11;
	}
	policer byte-pol {
		if-exceeding {
			bandwidth-limit 10m;
			burst-size-limit 64k;
		}
		then discard;
	}
	family inet {
		filter edge {
			term small-udp {
				from {
					protocol udp;
					packet-length [ 0-63 512 1400-1500 ];
				}
				then {
					policer syn-pps;
					accept;
				}
			}
			term default {
				then accept;
			}
		}
	}
}
`)
	tree, errs := p.Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse failed: %v", errs)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}

	// Verify FirewallTermSnapshot encoding
	terms := buildFilterTermSnapshots("edge", cfg.Firewall.FiltersInet["edge"], cfg)
	if len(terms) != 2 {
		t.Fatalf("terms = %d, want 2", len(terms))
	}
	gotLens := terms[0].PacketLengths
	wantLens := []string{"0-63", "512", "1400-1500"}
	if len(gotLens) != len(wantLens) {
		t.Fatalf("PacketLengths = %v, want %v", gotLens, wantLens)
	}
	for i := range wantLens {
		if gotLens[i] != wantLens[i] {
			t.Fatalf("PacketLengths[%d] = %q, want %q", i, gotLens[i], wantLens[i])
		}
	}
	if terms[0].PacketLengthUnrepresentable {
		t.Fatal("valid packet-lengths must not set PacketLengthUnrepresentable")
	}

	// Unconstrained term omits packet_lengths on the wire (omitempty)
	rawDefault, err := json.Marshal(terms[1])
	if err != nil {
		t.Fatalf("marshal default term: %v", err)
	}
	var defaultFields map[string]json.RawMessage
	if err := json.Unmarshal(rawDefault, &defaultFields); err != nil {
		t.Fatalf("unmarshal default term: %v", err)
	}
	if _, ok := defaultFields["packet_lengths"]; ok {
		t.Fatalf("unconstrained term unexpectedly emitted packet_lengths: %s", rawDefault)
	}

	// Verify PolicerSnapshot encoding
	policers := map[string]PolicerSnapshot{}
	for _, snap := range buildPolicerSnapshots(cfg) {
		policers[snap.Name] = snap
	}
	syn := policers["syn-pps"]
	if syn.PpsLimit != 25_000 || syn.BurstPackets != 500 || !syn.DiscardExcess || syn.BandwidthBps != 0 || syn.BurstBytes != 0 {
		t.Fatalf("syn-pps snapshot = %+v", syn)
	}
	rem := policers["remark-pps"]
	if rem.PpsLimit != 1_000 || rem.BurstPackets != 50 || rem.DiscardExcess || rem.ThenAction != "dscp af11" {
		t.Fatalf("remark-pps snapshot = %+v", rem)
	}
	bytePol := policers["byte-pol"]
	rawByte, err := json.Marshal(bytePol)
	if err != nil {
		t.Fatalf("marshal byte policer: %v", err)
	}
	var byteFields map[string]json.RawMessage
	if err := json.Unmarshal(rawByte, &byteFields); err != nil {
		t.Fatalf("unmarshal byte policer: %v", err)
	}
	for _, k := range []string{"pps_limit", "burst_packets"} {
		if _, ok := byteFields[k]; ok {
			t.Fatalf("byte-rate policer unexpectedly emitted %q: %s", k, rawByte)
		}
	}
}
