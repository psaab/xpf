package api

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/policymatch"
)

// TestMatchPoliciesRESTFunctionalZone19294 pins #19294 on the REST surface:
// transit queries naming functional-zone management return
// functional_zone_transit=true with FunctionalZoneTransitActionString, while
// `management -> junos-host` stays policy-exempt (host_inbound_unmatched=true).
func TestMatchPoliciesRESTFunctionalZone19294(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(`
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.2.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 192.168.100.1/24; } } }
}
security {
    zones {
        functional-zone management {
            host-inbound-traffic { system-services { ssh; } }
            interfaces { ge-0/0/2.0; }
        }
        security-zone trust { interfaces { ge-0/0/0.0; } }
        security-zone untrust { interfaces { ge-0/0/1.0; } }
    }
    policies {
        default-policy permit-all;
        from-zone any to-zone any {
            policy wild-allow {
                match { source-address any; destination-address any; application any; }
                then { permit; }
            }
        }
        from-zone any to-zone junos-host {
            policy host-deny {
                match { source-address any; destination-address any; application any; }
                then { deny; }
            }
        }
    }
}
`); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	s := &Server{store: store}

	type resp struct {
		Success bool `json:"success"`
		Data    struct {
			Matched               bool   `json:"matched"`
			Action                string `json:"action"`
			FunctionalZoneTransit bool   `json:"functional_zone_transit"`
			HostInboundUnmatched  bool   `json:"host_inbound_unmatched"`
			UnzonedIngress        bool   `json:"unzoned_ingress"`
			UnzonedEgress         bool   `json:"unzoned_egress"`
			DefaultUsed           bool   `json:"default_used"`
		} `json:"data"`
	}
	call := func(q url.Values) resp {
		t.Helper()
		rr := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/api/v1/security/match?"+q.Encode(), nil)
		s.matchPoliciesHandler(rr, req)
		if rr.Code != 200 {
			t.Fatalf("status = %d, want 200; body: %s", rr.Code, rr.Body.String())
		}
		var out resp
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal: %v; body: %s", err, rr.Body.String())
		}
		if !out.Success {
			t.Fatalf("success = false; body: %s", rr.Body.String())
		}
		return out
	}

	ft := call(url.Values{"from_zone": {"management"}, "to_zone": {"untrust"}, "protocol": {"tcp"}})
	if !ft.Data.FunctionalZoneTransit || ft.Data.Matched || ft.Data.DefaultUsed || ft.Data.UnzonedIngress || ft.Data.UnzonedEgress {
		t.Fatalf("management->untrust must be functional_zone_transit only, got %+v", ft.Data)
	}
	if ft.Data.Action != policymatch.FunctionalZoneTransitActionString {
		t.Fatalf("action = %q, want FunctionalZoneTransitActionString", ft.Data.Action)
	}

	toMgmt := call(url.Values{"from_zone": {"trust"}, "to_zone": {"management"}, "protocol": {"tcp"}})
	if !toMgmt.Data.FunctionalZoneTransit || toMgmt.Data.Matched || toMgmt.Data.DefaultUsed || toMgmt.Data.UnzonedIngress || toMgmt.Data.UnzonedEgress {
		t.Fatalf("trust->management must be functional_zone_transit only, got %+v", toMgmt.Data)
	}
	if toMgmt.Data.Action != policymatch.FunctionalZoneTransitActionString {
		t.Fatalf("trust->management action = %q, want FunctionalZoneTransitActionString", toMgmt.Data.Action)
	}

	hi := call(url.Values{"from_zone": {"management"}, "to_zone": {"junos-host"}, "protocol": {"tcp"}})
	if hi.Data.FunctionalZoneTransit || hi.Data.Matched || !hi.Data.HostInboundUnmatched || hi.Data.Action != policymatch.HostInboundActionString {
		t.Fatalf("management->junos-host must be host_inbound_unmatched, got %+v", hi.Data)
	}

	// Positive control: ordinary trust -> untrust still matches wild-allow.
	ctrl := call(url.Values{"from_zone": {"trust"}, "to_zone": {"untrust"}, "protocol": {"tcp"}})
	if ctrl.Data.FunctionalZoneTransit || !ctrl.Data.Matched || ctrl.Data.Action != "permit" {
		t.Fatalf("control trust->untrust must permit via wild-allow, got %+v", ctrl.Data)
	}
}
