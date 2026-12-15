package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
)

func TestPoliciesHandlerExposesSteeringOverrides19921(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	cmds := []string{
		"security zones security-zone trust",
		"security zones security-zone untrust",
		"routing-instances wan-alt instance-type virtual-router",
		"class-of-service forwarding-classes queue 2 expedited-forwarding",
		"security policies from-zone trust to-zone untrust policy zp-plain match source-address any",
		"security policies from-zone trust to-zone untrust policy zp-plain match destination-address any",
		"security policies from-zone trust to-zone untrust policy zp-plain match application any",
		"security policies from-zone trust to-zone untrust policy zp-plain then permit",
		"security policies from-zone trust to-zone untrust policy zp-steer match source-address any",
		"security policies from-zone trust to-zone untrust policy zp-steer match destination-address any",
		"security policies from-zone trust to-zone untrust policy zp-steer match application any",
		"security policies from-zone trust to-zone untrust policy zp-steer then permit",
		"security policies from-zone trust to-zone untrust policy zp-steer then forwarding-class expedited-forwarding",
		"security policies from-zone trust to-zone untrust policy zp-steer then routing-instance wan-alt",
		"security policies global policy gl-plain match source-address any",
		"security policies global policy gl-plain match destination-address any",
		"security policies global policy gl-plain match application any",
		"security policies global policy gl-plain then permit",
		"security policies global policy gl-steer match source-address any",
		"security policies global policy gl-steer match destination-address any",
		"security policies global policy gl-steer match application any",
		"security policies global policy gl-steer then permit",
		"security policies global policy gl-steer then forwarding-class expedited-forwarding",
		"security policies global policy gl-steer then routing-instance wan-alt",
	}
	for _, cmd := range cmds {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	srv := &Server{store: store, dp: dataplane.New()}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/security/policies", nil)
	rec := httptest.NewRecorder()
	srv.policiesHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data []PolicyInfo `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	byName := map[string]PolicyRule{}
	for _, g := range envelope.Data {
		for _, r := range g.Rules {
			byName[r.Name] = r
		}
	}
	for _, name := range []string{"zp-steer", "gl-steer"} {
		r, ok := byName[name]
		if !ok {
			t.Fatalf("missing %s in REST inventory", name)
		}
		if r.ForwardingClass != "expedited-forwarding" || r.RoutingInstance != "wan-alt" {
			t.Fatalf("%s: got fc=%q ri=%q, want expedited-forwarding / wan-alt", name, r.ForwardingClass, r.RoutingInstance)
		}
	}

	// Plain permits without steering overrides must omit both JSON keys (omitempty).
	var rawEnvelope struct {
		Data []struct {
			Rules []map[string]any `json:"rules"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rawEnvelope); err != nil {
		t.Fatalf("unmarshal raw: %v", err)
	}
	rawByName := map[string]map[string]any{}
	for _, g := range rawEnvelope.Data {
		for _, r := range g.Rules {
			if name, ok := r["name"].(string); ok {
				rawByName[name] = r
			}
		}
	}
	for _, name := range []string{"zp-plain", "gl-plain"} {
		raw, ok := rawByName[name]
		if !ok {
			t.Fatalf("missing plain policy %s in raw JSON", name)
		}
		if _, hasFC := raw["forwarding_class"]; hasFC {
			t.Errorf("%s plain permit unexpectedly serialized forwarding_class: %v", name, raw)
		}
		if _, hasRI := raw["routing_instance"]; hasRI {
			t.Errorf("%s plain permit unexpectedly serialized routing_instance: %v", name, raw)
		}
	}
}
