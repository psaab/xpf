package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

type loadedZeroCounterDP19565 struct {
	*dataplane.Manager
}

func (d *loadedZeroCounterDP19565) IsLoaded() bool { return true }

func (d *loadedZeroCounterDP19565) ReadInterfaceCounters(int) (dataplane.InterfaceCounterValue, error) {
	return dataplane.InterfaceCounterValue{}, nil
}

func compileLenientRESTServer19565(t *testing.T, text string) *Server {
	t.Helper()
	tree, errs := config.NewParser(text).Parse()
	if len(errs) != 0 {
		t.Fatalf("Parse() errors = %v", errs)
	}
	cfg, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	store.SetCompiledForTesting(cfg)
	return &Server{
		store: store,
		dp:    &loadedZeroCounterDP19565{Manager: dataplane.New()},
	}
}

func restInterfaceByName19565(t *testing.T, rows []InterfaceStats, name string) *InterfaceStats {
	t.Helper()
	for i := range rows {
		if rows[i].Name == name {
			return &rows[i]
		}
	}
	t.Fatalf("REST interface response omitted %q: %+v", name, rows)
	return nil
}

func decodeRawRESTInterfaces19565(t *testing.T, body []byte) []map[string]json.RawMessage {
	t.Helper()
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	var raw []map[string]json.RawMessage
	if err := json.Unmarshal(env.Data, &raw); err != nil {
		t.Fatalf("decode raw array: %v", err)
	}
	return raw
}

func rawRESTInterfaceByName19565(t *testing.T, raw []map[string]json.RawMessage, name string) map[string]json.RawMessage {
	t.Helper()
	for _, row := range raw {
		var got string
		if err := json.Unmarshal(row["name"], &got); err == nil && got == name {
			return row
		}
	}
	t.Fatalf("raw REST interfaces omitted %q: %+v", name, raw)
	return nil
}

func TestRESTInterfacesDuplicateMembershipQuarantine19565(t *testing.T) {
	requireLoopback(t)
	s := compileLenientRESTServer19565(t, `
interfaces {
    lo { unit 0 { family inet { address 127.0.0.1/8; } } }
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
}
security {
    zones {
        security-zone trust { interfaces [ lo.0 ge-0/0/0.0 ge-0/0/1.0 ]; }
        security-zone untrust { interfaces [ lo.0 ge-0/0/0.0 ]; }
    }
}
`)

	assertDuplicateRow := func(t *testing.T, surface string, iter int, row *InterfaceStats) {
		t.Helper()
		if row.Zone != "" {
			t.Fatalf("iter %d: %s %s Zone = %q, want empty (unbound)", iter, surface, row.Name, row.Zone)
		}
		if row.ZoneQuarantine == nil ||
			row.ZoneQuarantine.State != InterfaceZoneQuarantineStateDuplicateMembership ||
			!reflect.DeepEqual(row.ZoneQuarantine.Claimants, []string{"trust", "untrust"}) ||
			!strings.Contains(row.ZoneQuarantine.Reason, "trust and untrust") {
			t.Fatalf("iter %d: %s %s ZoneQuarantine = %+v, want duplicate_membership [trust untrust]",
				iter, surface, row.Name, row.ZoneQuarantine)
		}
	}

	for iter := 0; iter < 50; iter++ {
		rr := httptest.NewRecorder()
		s.interfacesHandler(rr, httptest.NewRequest(http.MethodGet, "/api/v1/interfaces", nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("iter %d: interfacesHandler status = %d", iter, rr.Code)
		}
		rows := decodeInterfaceStats(t, rr.Body.Bytes())
		assertDuplicateRow(t, "/api/v1/interfaces", iter, restInterfaceByName19565(t, rows, "ge-0/0/0"))
		assertDuplicateRow(t, "/api/v1/interfaces", iter, restInterfaceByName19565(t, rows, "lo"))

		bound := restInterfaceByName19565(t, rows, "ge-0/0/1")
		if bound.Zone != "trust" || bound.ZoneQuarantine == nil ||
			bound.ZoneQuarantine.State != InterfaceZoneQuarantineStateNotQuarantined ||
			len(bound.ZoneQuarantine.Claimants) != 0 || bound.ZoneQuarantine.Reason != "" {
			t.Fatalf("iter %d: /api/v1/interfaces control ge-0/0/1 = %+v, want trust / not_quarantined", iter, bound)
		}

		unzoned := restInterfaceByName19565(t, rows, "ge-0/0/2")
		if unzoned.Zone != "" || unzoned.ZoneQuarantine == nil ||
			unzoned.ZoneQuarantine.State != InterfaceZoneQuarantineStateNotQuarantined {
			t.Fatalf("iter %d: /api/v1/interfaces unzoned ge-0/0/2 = %+v, want empty / not_quarantined", iter, unzoned)
		}

		if iter == 0 {
			raw := decodeRawRESTInterfaces19565(t, rr.Body.Bytes())
			rawDup := rawRESTInterfaceByName19565(t, raw, "ge-0/0/0")
			if _, hasZone := rawDup["zone"]; hasZone {
				t.Fatalf("quarantined row must omit zone key in JSON: %s", rawDup["zone"])
			}
			if _, hasZQ := rawDup["zone_quarantine"]; !hasZQ {
				t.Fatalf("quarantined row missing zone_quarantine key: %+v", rawDup)
			}
			rawBound := rawRESTInterfaceByName19565(t, raw, "ge-0/0/1")
			if _, hasZQ := rawBound["zone_quarantine"]; !hasZQ {
				t.Fatalf("non-quarantined row missing explicit zone_quarantine presence key: %+v", rawBound)
			}
		}

		rrStats := httptest.NewRecorder()
		s.ifaceStatsHandler(rrStats, httptest.NewRequest(http.MethodGet, "/api/v1/statistics/interfaces", nil))
		if rrStats.Code != http.StatusOK {
			t.Fatalf("iter %d: ifaceStatsHandler status = %d", iter, rrStats.Code)
		}
		statRows := decodeInterfaceStats(t, rrStats.Body.Bytes())
		assertDuplicateRow(t, "/api/v1/statistics/interfaces", iter, restInterfaceByName19565(t, statRows, "lo"))
	}
}

func TestRESTInterfacesQuarantinedZoneCollisionAndPoison19565(t *testing.T) {
	requireLoopback(t)
	if config.StableZoneID("zzq17760") != config.StableZoneID("zzq8100") {
		t.Fatal("test premise broken: zzq17760/zzq8100 no longer collide")
	}
	s := compileLenientRESTServer19565(t, `
interfaces {
    lo { unit 0 { family inet { address 127.0.0.1/8; } } }
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
    ge-0/0/3 { unit 0 { family inet { address 10.0.3.1/24; } } }
}
security {
    zones {
        security-zone zzq17760 { interfaces [ ge-0/0/0.0 ]; }
        security-zone zzq8100 { interfaces [ lo.0 ge-0/0/1.0 ]; }
        security-zone poisoned {
            unknown-enforcement-knob 1;
            interfaces [ ge-0/0/2.0 ge-0/0/3.0 ge-0/0/9.0 ];
        }
        security-zone trust { interfaces [ ge-0/0/3.0 ]; }
    }
}
`)

	for iter := 0; iter < 50; iter++ {
		rr := httptest.NewRecorder()
		s.interfacesHandler(rr, httptest.NewRequest(http.MethodGet, "/api/v1/interfaces", nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("iter %d: interfacesHandler status = %d", iter, rr.Code)
		}
		rows := decodeInterfaceStats(t, rr.Body.Bytes())

		survivor := restInterfaceByName19565(t, rows, "ge-0/0/0")
		if survivor.Zone != "zzq17760" || survivor.ZoneQuarantine == nil ||
			survivor.ZoneQuarantine.State != InterfaceZoneQuarantineStateNotQuarantined {
			t.Fatalf("iter %d: survivor ge-0/0/0 = %+v, want zzq17760 / not_quarantined", iter, survivor)
		}

		loser := restInterfaceByName19565(t, rows, "ge-0/0/1")
		if loser.Zone != "" || loser.ZoneQuarantine == nil ||
			loser.ZoneQuarantine.State != InterfaceZoneQuarantineStateQuarantinedZone ||
			!reflect.DeepEqual(loser.ZoneQuarantine.Claimants, []string{"zzq8100"}) ||
			!strings.Contains(loser.ZoneQuarantine.Reason, "zzq17760") {
			t.Fatalf("iter %d: collision-loser ge-0/0/1 = %+v", iter, loser)
		}

		poisonOnly := restInterfaceByName19565(t, rows, "ge-0/0/2")
		if poisonOnly.Zone != "" || poisonOnly.ZoneQuarantine == nil ||
			poisonOnly.ZoneQuarantine.State != InterfaceZoneQuarantineStateQuarantinedZone ||
			!reflect.DeepEqual(poisonOnly.ZoneQuarantine.Claimants, []string{"poisoned"}) ||
			!strings.Contains(poisonOnly.ZoneQuarantine.Reason, "DroppedEnforcementChild") {
			t.Fatalf("iter %d: poisoned ge-0/0/2 = %+v", iter, poisonOnly)
		}

		poisonZoneOnly := restInterfaceByName19565(t, rows, "ge-0/0/9")
		if poisonZoneOnly.Zone != "" || poisonZoneOnly.ZoneQuarantine == nil ||
			poisonZoneOnly.ZoneQuarantine.State != InterfaceZoneQuarantineStateQuarantinedZone ||
			!reflect.DeepEqual(poisonZoneOnly.ZoneQuarantine.Claimants, []string{"poisoned"}) {
			t.Fatalf("iter %d: zone-only poisoned ge-0/0/9 = %+v", iter, poisonZoneOnly)
		}

		poisonContested := restInterfaceByName19565(t, rows, "ge-0/0/3")
		if poisonContested.Zone != "" || poisonContested.ZoneQuarantine == nil ||
			poisonContested.ZoneQuarantine.State != InterfaceZoneQuarantineStateDuplicateMembership ||
			!reflect.DeepEqual(poisonContested.ZoneQuarantine.Claimants, []string{"poisoned", "trust"}) {
			t.Fatalf("iter %d: poisoned-contested ge-0/0/3 = %+v", iter, poisonContested)
		}

		rrStats := httptest.NewRecorder()
		s.ifaceStatsHandler(rrStats, httptest.NewRequest(http.MethodGet, "/api/v1/statistics/interfaces", nil))
		if rrStats.Code != http.StatusOK {
			t.Fatalf("iter %d: ifaceStatsHandler status = %d", iter, rrStats.Code)
		}
		statRows := decodeInterfaceStats(t, rrStats.Body.Bytes())
		statLo := restInterfaceByName19565(t, statRows, "lo")
		if statLo.Zone != "" || statLo.ZoneQuarantine == nil ||
			statLo.ZoneQuarantine.State != InterfaceZoneQuarantineStateQuarantinedZone ||
			!reflect.DeepEqual(statLo.ZoneQuarantine.Claimants, []string{"zzq8100"}) ||
			!strings.Contains(statLo.ZoneQuarantine.Reason, "zzq17760") {
			t.Fatalf("iter %d: /api/v1/statistics/interfaces collision-loser lo = %+v", iter, statLo)
		}
	}

	// Poisoned zone on lo directly also surfaces through ifaceStatsHandler.
	sPoison := compileLenientRESTServer19565(t, `
interfaces {
    lo { unit 0 { family inet { address 127.0.0.1/8; } } }
}
security {
    zones {
        security-zone poisoned {
            unknown-enforcement-knob 1;
            interfaces [ lo.0 ];
        }
    }
}
`)
	rrPoison := httptest.NewRecorder()
	sPoison.ifaceStatsHandler(rrPoison, httptest.NewRequest(http.MethodGet, "/api/v1/statistics/interfaces", nil))
	if rrPoison.Code != http.StatusOK {
		t.Fatalf("ifaceStatsHandler poisoned status = %d", rrPoison.Code)
	}
	statLo := restInterfaceByName19565(t, decodeInterfaceStats(t, rrPoison.Body.Bytes()), "lo")
	if statLo.Zone != "" || statLo.ZoneQuarantine == nil ||
		statLo.ZoneQuarantine.State != InterfaceZoneQuarantineStateQuarantinedZone ||
		!reflect.DeepEqual(statLo.ZoneQuarantine.Claimants, []string{"poisoned"}) {
		t.Fatalf("/api/v1/statistics/interfaces poisoned lo = %+v", statLo)
	}

	// Healthy lo on ifaceStatsHandler reports bound Zone + explicit not_quarantined.
	sHealthy := compileLenientRESTServer19565(t, `
interfaces {
    lo { unit 0 { family inet { address 127.0.0.1/8; } } }
}
security {
    zones {
        security-zone trust { interfaces [ lo.0 ]; }
    }
}
`)
	rrHealthy := httptest.NewRecorder()
	sHealthy.ifaceStatsHandler(rrHealthy, httptest.NewRequest(http.MethodGet, "/api/v1/statistics/interfaces", nil))
	if rrHealthy.Code != http.StatusOK {
		t.Fatalf("ifaceStatsHandler healthy status = %d", rrHealthy.Code)
	}
	healthyLo := restInterfaceByName19565(t, decodeInterfaceStats(t, rrHealthy.Body.Bytes()), "lo")
	if healthyLo.Zone != "trust" || healthyLo.ZoneQuarantine == nil ||
		healthyLo.ZoneQuarantine.State != InterfaceZoneQuarantineStateNotQuarantined ||
		len(healthyLo.ZoneQuarantine.Claimants) != 0 || healthyLo.ZoneQuarantine.Reason != "" {
		t.Fatalf("/api/v1/statistics/interfaces healthy lo = %+v, want trust / not_quarantined", healthyLo)
	}
}

func TestWriteInterfacesDetailPoisonedAndHealthyPlusCollisionLoser19565(t *testing.T) {
	requireLoopback(t)
	if config.StableZoneID("zzq17760") != config.StableZoneID("zzq8100") {
		t.Fatal("test premise broken: zzq17760/zzq8100 no longer collide")
	}

	// Poisoned zone's retained DroppedEnforcementInterfaces must still produce
	// a qualified Zone line on /api/v1/interfaces/detail rather than omitting Zone.
	poisonOut := renderInterfacesDetail18446(t, `
interfaces {
    lo { unit 0 { family inet { address 127.0.0.1/8; } } }
}
security {
    zones {
        security-zone poisoned {
            unknown-enforcement-knob 1;
            interfaces [ lo.0 ];
        }
    }
}
`)
	wantPoison := "  Zone: poisoned " + config.ZoneQuarantineInterfacesQualifier + "\n"
	if !strings.Contains(poisonOut, wantPoison) {
		t.Fatalf("poisoned-zone detail missing qualified Zone line %q:\n%s", wantPoison, poisonOut)
	}

	// A lexicographically later collision-loser zone (zzq8100 > trust) must NOT
	// shadow a live healthy zone (trust) on /api/v1/interfaces/detail.
	healthyPlusLoserOut := renderInterfacesDetail18446(t, `
interfaces {
    lo { unit 0 { family inet { address 127.0.0.1/8; } } }
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
}
security {
    zones {
        security-zone trust { interfaces [ lo.0 ]; }
        security-zone zzq17760 { interfaces [ ge-0/0/0.0 ]; }
        security-zone zzq8100 { interfaces [ lo.0 ]; }
    }
}
`)
	if !strings.Contains(healthyPlusLoserOut, "  Zone: trust\n") {
		t.Fatalf("healthy+collision-loser detail lost live binding Zone: trust:\n%s", healthyPlusLoserOut)
	}
	if strings.Contains(healthyPlusLoserOut, "zzq8100") {
		t.Fatalf("collision-loser shadowed live trust binding in detail output:\n%s", healthyPlusLoserOut)
	}
}

func TestRESTInterfacesQuarantineJSONSkewUnknown19565(t *testing.T) {
	// An older server omitting zone_quarantine decodes to nil (UNKNOWN),
	// distinct from explicit state="not_quarantined".
	var legacy InterfaceStats
	if err := json.Unmarshal([]byte(`{"name":"ge-0/0/0","ifindex":2,"zone":"trust"}`), &legacy); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if legacy.ZoneQuarantine != nil {
		t.Fatalf("omitted zone_quarantine decoded as %+v, want nil (UNKNOWN)", legacy.ZoneQuarantine)
	}
}
