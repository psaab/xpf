package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReconcilerListWatch410RelistAndCompile19808(t *testing.T) {
	var (
		mu             sync.Mutex
		podLists       int
		podWatchCalls  int
		svcWatchCalls  int
		authHeaderSeen atomic.Bool
	)

	podListJSON := func(rv string, podIP string) string {
		return fmt.Sprintf(`{
			"metadata": {"resourceVersion": %q},
			"items": [{
				"metadata": {"name": "web-0", "namespace": "prod", "labels": {"app": "web"}, "resourceVersion": %q},
				"spec": {"nodeName": "node-1", "containers": [{"ports": [{"name": "http", "containerPort": 8080, "protocol": "TCP"}]}]},
				"status": {"phase": "Running", "podIP": %q}
			}]
		}`, rv, rv, podIP)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer test-token-19808" {
			authHeaderSeen.Store(true)
		}
		if r.URL.Query().Get("watch") == "true" {
			w.Header().Set("Content-Type", "application/json")
			fl, _ := w.(http.Flusher)
			_, _ = fmt.Fprintln(w, `{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"11"}}}`)
			if fl != nil {
				fl.Flush()
			}
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprint(w, `{"metadata":{"resourceVersion":"10"},"items":[{"metadata":{"name":"prod","labels":{"env":"prod"}}}]}`)
	})
	mux.HandleFunc("/api/v1/pods", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "true" {
			mu.Lock()
			podWatchCalls++
			call := podWatchCalls
			mu.Unlock()
			if call == 1 {
				// Simulate HTTP 410 Gone watch expiry to verify automatic relist!
				w.WriteHeader(http.StatusGone)
				_, _ = fmt.Fprint(w, `{"kind":"Status","status":"Failure","reason":"Expired","code":410}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fl, _ := w.(http.Flusher)
			// Emit ADDED + MODIFIED + DELETED + BOOKMARK events.
			_, _ = fmt.Fprintln(w, `{"type":"ADDED","object":{"metadata":{"name":"client-0","namespace":"prod","labels":{"role":"client"},"resourceVersion":"21"},"spec":{"nodeName":"node-2"},"status":{"phase":"Running","podIP":"10.244.2.20"}}}`)
			_, _ = fmt.Fprintln(w, `{"type":"ADDED","object":{"metadata":{"name":"ephemeral-0","namespace":"prod","labels":{"role":"tmp"},"resourceVersion":"22"},"spec":{"nodeName":"node-2"},"status":{"phase":"Running","podIP":"10.244.2.21"}}}`)
			_, _ = fmt.Fprintln(w, `{"type":"MODIFIED","object":{"metadata":{"name":"client-0","namespace":"prod","labels":{"role":"client","tier":"edge"},"resourceVersion":"23"},"spec":{"nodeName":"node-2"},"status":{"phase":"Running","podIP":"10.244.2.25"}}}`)
			_, _ = fmt.Fprintln(w, `{"type":"DELETED","object":{"metadata":{"name":"ephemeral-0","namespace":"prod","resourceVersion":"24"}}}`)
			_, _ = fmt.Fprintln(w, `{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"25"}}}`)
			if fl != nil {
				fl.Flush()
			}
			<-r.Context().Done()
			return
		}
		mu.Lock()
		podLists++
		n := podLists
		mu.Unlock()
		if n == 1 {
			_, _ = fmt.Fprint(w, podListJSON("10", "10.244.1.10"))
		} else {
			_, _ = fmt.Fprint(w, podListJSON("20", "10.244.1.11"))
		}
	})
	mux.HandleFunc("/api/v1/services", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "true" {
			mu.Lock()
			svcWatchCalls++
			call := svcWatchCalls
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			fl, _ := w.(http.Flusher)
			if call == 1 {
				// Simulate inline JSON watch ERROR event with Status code 410!
				_, _ = fmt.Fprintln(w, `{"type":"ERROR","object":{"kind":"Status","status":"Failure","reason":"Expired","code":410}}`)
				if fl != nil {
					fl.Flush()
				}
				return
			}
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprint(w, `{
			"metadata": {"resourceVersion": "10"},
			"items": [{
				"metadata": {"name": "web-svc", "namespace": "prod"},
				"spec": {
					"type": "ClusterIP",
					"clusterIP": "10.96.0.10",
					"ports": [{"name": "http", "protocol": "TCP", "port": 80, "targetPort": "http"}]
				}
			}]
		}`)
	})
	mux.HandleFunc("/apis/discovery.k8s.io/v1/endpointslices", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "true" {
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprint(w, `{
			"metadata": {"resourceVersion": "10"},
			"items": [{
				"metadata": {"name": "web-svc-abc", "namespace": "prod", "labels": {"kubernetes.io/service-name": "web-svc"}},
				"addressType": "IPv4",
				"endpoints": [
					{"addresses": ["10.244.1.11"], "conditions": {"ready": true}, "nodeName": "node-1"},
					{"addresses": ["10.244.1.99"], "conditions": {"ready": false}, "nodeName": "node-1"}
				],
				"ports": [{"name": "http", "protocol": "TCP", "port": 8080}]
			}]
		}`)
	})
	mux.HandleFunc("/apis/networking.k8s.io/v1/networkpolicies", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "true" {
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprint(w, `{
			"metadata": {"resourceVersion": "10"},
			"items": [{
				"metadata": {"name": "allow-client", "namespace": "prod"},
				"spec": {
					"podSelector": {"matchLabels": {"app": "web"}},
					"policyTypes": ["Ingress"],
					"ingress": [{
						"from": [{"podSelector": {"matchLabels": {"role": "client"}}}],
						"ports": [{"protocol": "TCP", "port": "http"}]
					}]
				}
			}]
		}`)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	convergedCh := make(chan ReconcileSnapshot, 32)
	rec, err := NewReconciler(ReconcilerConfig{
		APIServer:      srv.URL,
		BearerToken:    "test-token-19808",
		NodeName:       "node-1",
		HTTPClient:     srv.Client(),
		InitialBackoff: 10 * time.Millisecond,
		MaxBackoff:     50 * time.Millisecond,
		OnReconcile: func(snap ReconcileSnapshot) {
			select {
			case convergedCh <- snap:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := rec.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	deadline := time.After(5 * time.Second)
	var converged ReconcileSnapshot
	ready := false
	hasModifiedIP := func(snap ReconcileSnapshot) bool {
		if snap.Policies == nil {
			return false
		}
		want := netip.MustParseAddr("10.244.2.25")
		for _, pfxs := range snap.Policies.PrefixSets {
			for _, pfx := range pfxs {
				if pfx.Addr() == want {
					return true
				}
			}
		}
		return false
	}
	for !ready {
		select {
		case snap := <-convergedCh:
			st := rec.Stats()
			ip := netip.MustParseAddr("10.244.1.11")
			// Wait until HTTP 410 + inline JSON ERROR 410 + ADDED/MODIFIED/DELETED/BOOKMARK(25) all settle.
			if st.Gone410Resets >= 2 && st.Pods == 2 && st.LastRVs["pods"] == "25" &&
				hasModifiedIP(snap) &&
				snap.Policies != nil && snap.Policies.PodPolicies[ip] != nil &&
				len(snap.ServiceBackends) == 1 && len(snap.ServiceBackends[0].Backends) == 1 {
				converged = snap
				ready = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for 410 relist + watch convergence; stats=%+v snap=%+v", rec.Stats(), rec.Snapshot())
		}
	}

	rec.Stop()
	// Start after Stop must fail cleanly (no WaitGroup reuse panic).
	if err := rec.Start(ctx); err == nil {
		t.Fatal("expected error calling Start after Stop")
	}

	if !authHeaderSeen.Load() {
		t.Fatal("expected Bearer token Authorization header on Kubernetes API requests")
	}
	st := rec.Stats()
	if st.Running {
		t.Fatal("reconciler still reports running after Stop()")
	}
	if st.Gone410Resets < 2 || st.Relists < 7 {
		t.Fatalf("expected >=2 410 Gone resets (HTTP + inline JSON ERROR) and >=7 relists, got %+v", st)
	}
	if st.LastRVs["pods"] != "25" {
		t.Fatalf("pods RV = %q, want bookmark RV 25", st.LastRVs["pods"])
	}

	// Verify MODIFIED event updated client-0 IP to 10.244.2.25 in compiled PrefixSets.
	foundModifiedIP := false
	for _, pfxs := range converged.Policies.PrefixSets {
		for _, pfx := range pfxs {
			if pfx.Addr() == netip.MustParseAddr("10.244.2.25") {
				foundModifiedIP = true
			}
		}
	}
	if !foundModifiedIP {
		t.Fatalf("expected MODIFIED pod IP 10.244.2.25 in compiled PrefixSets, got %+v", converged.Policies.PrefixSets)
	}

	// Verify compiled NetworkPolicy selected web-0 (10.244.1.11) on named port http -> 8080.
	pp := converged.Policies.PodPolicies[netip.MustParseAddr("10.244.1.11")]
	if pp == nil || !pp.Ingress.Selected || len(pp.Ingress.Rules) != 1 || pp.Ingress.Rules[0].PortLo != 8080 {
		t.Fatalf("unexpected compiled PodPolicy: %+v", pp)
	}
	// Verify compiled Service/EndpointSlice excludes non-ready 10.244.1.99 and resolves port 8080.
	grp := converged.ServiceBackends[0]
	if grp.ServiceName != "web-svc" || grp.ServicePort != 80 || len(grp.Backends) != 1 || grp.Backends[0].Address != "10.244.1.11" || grp.Backends[0].Port != 8080 {
		raw, _ := json.Marshal(grp)
		t.Fatalf("unexpected ServiceBackendGroup: %s", raw)
	}
}

func TestReconcilerTokenRotationSyncOnceDualStackAndValidation19808(t *testing.T) {
	// 1. Half-configured client cert/key must return error (Seat 1 m4).
	if _, err := NewReconciler(ReconcilerConfig{
		APIServer:      "https://127.0.0.1:6443",
		ClientCertFile: "/tmp/client.crt",
	}); err == nil {
		t.Fatal("expected error when ClientCertFile is set without ClientKeyFile")
	}

	// 2. Live BearerTokenFile rotation across SyncOnce calls (Seat 1 C5).
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("token-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var (
		mu          sync.Mutex
		seenAuths   []string
		emptyListJS = `{"metadata":{"resourceVersion":"1"},"items":[]}`
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenAuths = append(seenAuths, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = fmt.Fprint(w, emptyListJS)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rec, err := NewReconciler(ReconcilerConfig{
		APIServer:       srv.URL,
		BearerToken:     "stale-static-token",
		BearerTokenFile: tokenFile,
		HTTPClient:      srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}
	if _, err := rec.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce v1: %v", err)
	}

	// Rotate token file on disk with a bumped mtime and expire cache.
	if err := os.WriteFile(tokenFile, []byte("token-v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(tokenFile, future, future)
	rec.tokenMu.Lock()
	rec.tokenReadAt = time.Time{}
	rec.tokenMu.Unlock()

	if _, err := rec.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce v2: %v", err)
	}

	mu.Lock()
	var sawV1, sawV2 bool
	for _, a := range seenAuths {
		if a == "Bearer token-v1" {
			sawV1 = true
		}
		if a == "Bearer token-v2" {
			sawV2 = true
		}
	}
	mu.Unlock()
	if !sawV1 || !sawV2 {
		t.Fatalf("expected rotated BearerTokenFile tokens v1 & v2, saw %v", seenAuths)
	}

	// 3. Dual-stack family isolation + missing named targetPort fails closed (returns 0 backends).
	services := []Service{
		{
			Name:       "dual-svc",
			Namespace:  "prod",
			ClusterIPs: []string{"10.96.0.20", "fd00:96::20"},
			Ports: []ServicePort{
				{Name: "web", Protocol: "TCP", Port: 80, TargetPort: "web"},
				{Name: "missing-named", Protocol: "TCP", Port: 81, TargetPort: "does-not-exist"},
			},
		},
	}
	slices := []EndpointSlice{
		{
			Name:        "dual-v4",
			Namespace:   "prod",
			ServiceName: "dual-svc",
			AddressType: "IPv4",
			Endpoints:   []EndpointEntry{{Addresses: []string{"10.244.1.10"}, Ready: true}},
			Ports:       []EndpointPort{{Name: "web", Protocol: "TCP", Port: 8080}},
		},
		{
			Name:        "dual-v6",
			Namespace:   "prod",
			ServiceName: "dual-svc",
			AddressType: "IPv6",
			Endpoints:   []EndpointEntry{{Addresses: []string{"fd00:244::10"}, Ready: true}},
			Ports:       []EndpointPort{{Name: "web", Protocol: "TCP", Port: 8080}},
		},
	}
	groups := CompileServiceBackends(services, slices)
	var v4Web, v6Web, missingPort *ServiceBackendGroup
	for i := range groups {
		g := &groups[i]
		if g.ServicePort == 80 && g.AddressFamily == "IPv4" {
			v4Web = g
		}
		if g.ServicePort == 80 && g.AddressFamily == "IPv6" {
			v6Web = g
		}
		if g.ServicePort == 81 && g.AddressFamily == "IPv4" {
			missingPort = g
		}
	}
	if v4Web == nil || len(v4Web.Backends) != 1 || v4Web.Backends[0].Address != "10.244.1.10" {
		t.Fatalf("expected isolated IPv4 backends for dual-svc:80, got %+v", v4Web)
	}
	if v6Web == nil || len(v6Web.Backends) != 1 || v6Web.Backends[0].Address != "fd00:244::10" {
		t.Fatalf("expected isolated IPv6 backends for dual-svc:80, got %+v", v6Web)
	}
	if missingPort == nil || len(missingPort.Backends) != 0 {
		t.Fatalf("missing named targetPort must resolve to 0 backends (fail closed), got %+v", missingPort)
	}
}
