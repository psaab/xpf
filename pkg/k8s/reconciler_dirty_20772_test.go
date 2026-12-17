package k8s

import (
	"encoding/json"
	"testing"
)

func TestPodOnlyWatchEventSkipsServiceUpdate20772(t *testing.T) {
	policyCalls := 0
	serviceCalls := 0
	var lastBackends []ServiceBackendGroup

	r, err := NewReconciler(ReconcilerConfig{
		APIServer: "https://127.0.0.1:6443",
		OnPolicyUpdate: func(*CompiledState) {
			policyCalls++
		},
		OnServiceUpdate: func(groups []ServiceBackendGroup) {
			serviceCalls++
			lastBackends = groups
		},
	})
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	// Seed a Service and two EndpointSlices via replaceKind, then run initial reconcile.
	svcJSON := json.RawMessage(`{"metadata":{"name":"web","namespace":"default","resourceVersion":"1"},"spec":{"clusterIP":"10.96.0.10","ports":[{"name":"http","protocol":"TCP","port":80,"targetPort":8080}]}}`)
	es1JSON := json.RawMessage(`{"metadata":{"name":"web-1","namespace":"default","labels":{"kubernetes.io/service-name":"web"},"resourceVersion":"2"},"addressType":"IPv4","ports":[{"name":"http","protocol":"TCP","port":8080}],"endpoints":[{"addresses":["10.244.0.11"],"conditions":{"ready":true}}]}`)
	if err := r.replaceKind(kindServices, []json.RawMessage{svcJSON}, "1"); err != nil {
		t.Fatalf("replaceKind services: %v", err)
	}
	if err := r.replaceKind(kindEndpointSlices, []json.RawMessage{es1JSON}, "2"); err != nil {
		t.Fatalf("replaceKind slices: %v", err)
	}

	r.reconcileNow(false)
	if serviceCalls != 1 || policyCalls != 1 {
		t.Fatalf("initial reconcile counts: policy=%d service=%d, want 1, 1", policyCalls, serviceCalls)
	}
	if len(lastBackends) != 1 || len(lastBackends[0].Backends) != 1 {
		t.Fatalf("unexpected initial backends: %+v", lastBackends)
	}

	// Pod-only watch event: policy update runs, service update MUST NOT run (0 calls).
	podJSON := json.RawMessage(`{"metadata":{"name":"app-1","namespace":"default","labels":{"app":"web"},"resourceVersion":"3"},"status":{"podIP":"10.244.0.55","phase":"Running"}}`)
	if _, mutated, err := r.applyWatchEvent(kindPods, "ADDED", podJSON); err != nil || !mutated {
		t.Fatalf("applyWatchEvent pod: mutated=%v err=%v", mutated, err)
	}
	snap := r.reconcileNow(false)
	if policyCalls != 2 {
		t.Fatalf("pod-only update policyCalls = %d, want 2", policyCalls)
	}
	if serviceCalls != 1 {
		t.Fatalf("pod-only update triggered OnServiceUpdate: serviceCalls = %d, want 1 (0 new service builds)", serviceCalls)
	}
	if len(snap.ServiceBackends) != 1 {
		t.Fatalf("pod-only snapshot dropped preserved ServiceBackends: %+v", snap.ServiceBackends)
	}

	// Two EndpointSlice updates before one reconcile pass: one service update sees both.
	es2JSON := json.RawMessage(`{"metadata":{"name":"web-2","namespace":"default","labels":{"kubernetes.io/service-name":"web"},"resourceVersion":"4"},"addressType":"IPv4","ports":[{"name":"http","protocol":"TCP","port":8080}],"endpoints":[{"addresses":["10.244.0.12"],"conditions":{"ready":true}}]}`)
	es3JSON := json.RawMessage(`{"metadata":{"name":"web-3","namespace":"default","labels":{"kubernetes.io/service-name":"web"},"resourceVersion":"5"},"addressType":"IPv4","ports":[{"name":"http","protocol":"TCP","port":8080}],"endpoints":[{"addresses":["10.244.0.13"],"conditions":{"ready":true}}]}`)
	if _, _, err := r.applyWatchEvent(kindEndpointSlices, "ADDED", es2JSON); err != nil {
		t.Fatalf("applyWatchEvent es2: %v", err)
	}
	if _, _, err := r.applyWatchEvent(kindEndpointSlices, "ADDED", es3JSON); err != nil {
		t.Fatalf("applyWatchEvent es3: %v", err)
	}
	r.reconcileNow(false)
	if serviceCalls != 2 {
		t.Fatalf("coalesced slice updates serviceCalls = %d, want 2", serviceCalls)
	}
	if len(lastBackends) != 1 || len(lastBackends[0].Backends) != 3 {
		t.Fatalf("expected 3 backends after two slice updates, got %+v", lastBackends)
	}
	if policyCalls != 2 {
		t.Fatalf("slice-only update unexpectedly triggered OnPolicyUpdate: policyCalls = %d, want 2", policyCalls)
	}

	// Explicit forceAll (SyncOnce / day-two replay) invokes both callbacks.
	r.reconcileNow(true)
	if policyCalls != 3 || serviceCalls != 3 {
		t.Fatalf("forceAll replay counts: policy=%d service=%d, want 3, 3", policyCalls, serviceCalls)
	}
}
