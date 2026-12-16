package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/k8s"
	"github.com/psaab/xpf/pkg/lb"
	"github.com/psaab/xpf/pkg/nicjournal"
)

func TestDaemonLCPMirrorEnvRefusedUntilWired20272(t *testing.T) {
	d := &Daemon{}
	t.Setenv("XPF_LCP_MIRROR_SPECS", "")
	if err := d.initLCPMirrorsFromEnv(); err != nil {
		t.Fatalf("unset XPF_LCP_MIRROR_SPECS must be a no-op, got %v", err)
	}
	t.Setenv("XPF_LCP_MIRROR_SPECS", `[{"port_id":1,"if_id":10,"name":"eth0","tap_name":"lcp-eth0","mtu":1500}]`)
	if err := d.initLCPMirrorsFromEnv(); !errors.Is(err, errLCPMirrorNotWired) {
		t.Fatalf("expected errLCPMirrorNotWired when XPF_LCP_MIRROR_SPECS is set, got %v", err)
	}
}

func TestDaemonK8sReconcilerWiringPolicyOverlayAndDeletedServiceWithdraw19808(t *testing.T) {
	var deleteSvc atomic.Bool
	svcWatchCh := make(chan struct{}, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "true" {
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprint(w, `{"metadata":{"resourceVersion":"1"},"items":[{"metadata":{"name":"default"}}]}`)
	})
	mux.HandleFunc("/api/v1/pods", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "true" {
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprint(w, `{"metadata":{"resourceVersion":"1"},"items":[{"metadata":{"name":"api-0","namespace":"default","labels":{"app":"api"}},"spec":{"nodeName":"n1"},"status":{"phase":"Running","podIP":"10.244.0.5"}}]}`)
	})
	mux.HandleFunc("/api/v1/services", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "true" {
			w.Header().Set("Content-Type", "application/json")
			fl, _ := w.(http.Flusher)
			select {
			case <-svcWatchCh:
				_, _ = fmt.Fprintln(w, `{"type":"DELETED","object":{"metadata":{"name":"api-vip","namespace":"default","resourceVersion":"2"}}}`)
				if fl != nil {
					fl.Flush()
				}
			case <-r.Context().Done():
				return
			}
			<-r.Context().Done()
			return
		}
		if deleteSvc.Load() {
			_, _ = fmt.Fprint(w, `{"metadata":{"resourceVersion":"2"},"items":[]}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"metadata":{"resourceVersion":"1"},"items":[{"metadata":{"name":"api-vip","namespace":"default"},"spec":{"type":"ClusterIP","clusterIP":"10.96.1.10","ports":[{"name":"https","protocol":"TCP","port":443}]}}]}`)
	})
	mux.HandleFunc("/apis/discovery.k8s.io/v1/endpointslices", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "true" {
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprint(w, `{"metadata":{"resourceVersion":"1"},"items":[{"metadata":{"name":"api-vip-1","namespace":"default","labels":{"kubernetes.io/service-name":"api-vip"}},"addressType":"IPv4","endpoints":[{"addresses":["10.244.0.5"],"conditions":{"ready":true}}],"ports":[{"name":"https","protocol":"TCP","port":8443}]}]}`)
	})
	mux.HandleFunc("/apis/networking.k8s.io/v1/networkpolicies", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "true" {
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprint(w, `{"metadata":{"resourceVersion":"1"},"items":[{"metadata":{"name":"deny-all","namespace":"default"},"spec":{"podSelector":{"matchLabels":{"app":"api"}},"policyTypes":["Ingress"]}}]}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	lbMgr := lb.New(nil, nil)
	if err := lbMgr.SetConfig(&config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"api-vip": {
				Name:     "api-vip",
				Address:  "10.96.1.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
			},
		},
	}); err != nil {
		t.Fatalf("lb.SetConfig: %v", err)
	}

	applierCh := make(chan *K8sPolicyOverlay, 4)
	d := &Daemon{
		lb: lbMgr,
	}
	d.SetK8sPolicyApplier(func(_ *k8s.CompiledState, overlay *K8sPolicyOverlay, _ string) error {
		select {
		case applierCh <- overlay:
		default:
		}
		return nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := d.StartK8sReconciler(ctx, k8s.ReconcilerConfig{
		APIServer:      srv.URL,
		NodeName:       "n1",
		HTTPClient:     srv.Client(),
		InitialBackoff: 10 * time.Millisecond,
		MaxBackoff:     50 * time.Millisecond,
	}); err != nil {
		t.Fatalf("StartK8sReconciler: %v", err)
	}

	deadline := time.After(5 * time.Second)
	for {
		st := lbMgr.State()
		if len(st.VIPs) == 1 && len(st.VIPs[0].Backends) == 1 && st.VIPs[0].Backends[0].Address == "10.244.0.5" && st.VIPs[0].Backends[0].TargetPort == 8443 {
			break
		}
		select {
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatalf("timed out waiting for K8s reconciler -> LB backend sync; state=%+v", lbMgr.State())
		}
	}

	// Assert compiled policy overlay and rendered stanzas reached policy applier.
	select {
	case overlay := <-applierCh:
		if overlay == nil || len(overlay.Policies) != 1 || overlay.Policies[0].Action != config.PolicyDeny {
			t.Fatalf("unexpected compiled K8sPolicyOverlay: %+v", overlay)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for K8sPolicyApplier invocation")
	}
	compiledState, stanzas := d.K8sCompiledPolicies()
	if compiledState == nil || !strings.Contains(stanzas, "pod-policy 10.244.0.5") || !strings.Contains(stanzas, "ingress default-action deny") {
		t.Fatalf("unexpected K8sCompiledPolicies stanzas: %q", stanzas)
	}

	// Emit Service DELETED watch event and verify previously-owned VIP backends are withdrawn (Seat 2 F10)!
	deleteSvc.Store(true)
	svcWatchCh <- struct{}{}
	withdrawDeadline := time.After(5 * time.Second)
	for {
		st := lbMgr.State()
		if len(st.VIPs) == 1 && len(st.VIPs[0].Backends) == 0 {
			break
		}
		select {
		case <-time.After(20 * time.Millisecond):
		case <-withdrawDeadline:
			t.Fatalf("timed out waiting for deleted Service LB backend withdrawal; state=%+v", lbMgr.State())
		}
	}

	d.cancelK8sReconcilerNonBlocking()
	d.stopK8sReconciler()
	if d.K8sReconciler() != nil {
		t.Fatal("expected nil K8sReconciler after stopK8sReconciler")
	}
}

type daemonFakeNicOps struct {
	mu       sync.Mutex
	restored []string
}

func (f *daemonFakeNicOps) Ifindex(name string) (int, error) {
	if name == "eth0" {
		return 5, nil
	}
	return 0, errors.New("missing")
}
func (f *daemonFakeNicOps) ProcStartTime(pid int) (uint64, error) {
	if pid == os.Getpid() {
		return 9001, nil
	}
	return 0, errors.New("dead pid")
}
func (f *daemonFakeNicOps) RestoreChannels(ifname string, _ nicjournal.ChannelState) error {
	f.mu.Lock()
	f.restored = append(f.restored, ifname+":channels")
	f.mu.Unlock()
	return nil
}
func (f *daemonFakeNicOps) RestoreRings(string, nicjournal.RingState) error { return nil }
func (f *daemonFakeNicOps) RestoreFeatures(string, []string) error          { return nil }
func (f *daemonFakeNicOps) RestorePromisc(string, bool) error               { return nil }
func (f *daemonFakeNicOps) DetachXDP(ifname string) error {
	f.mu.Lock()
	f.restored = append(f.restored, ifname+":xdp")
	f.mu.Unlock()
	return nil
}

func TestDaemonNICJournalStartupRecoveryAndHitlessHandoff19808(t *testing.T) {
	dir := t.TempDir()
	jPath := filepath.Join(dir, "nic-journal.json")

	// 1. Departing daemon records eth0 via live journal attach and performs planned
	// hitless shutdown -> writes handoff marker WITHOUT detaching XDP or restoring channels.
	opsDeparting := &daemonFakeNicOps{}
	dDeparting := &Daemon{
		nicJournalOpts: dpuserspace.NICJournalOptions{
			JournalPath: jPath,
			NicOps:      opsDeparting,
		},
	}
	ctrl, err := dpuserspace.NewNICJournalController(dDeparting.nicJournalOpts)
	if err != nil {
		t.Fatalf("NewNICJournalController: %v", err)
	}
	if _, err := ctrl.BeforeAttach("eth0", "native", nicjournal.NicSnapshot{
		Ifname:      "eth0",
		Channels:    &nicjournal.ChannelState{Combined: 4},
		XDPAttached: true,
	}); err != nil {
		t.Fatalf("BeforeAttach eth0: %v", err)
	}
	dDeparting.nicJournal = ctrl
	dDeparting.finishNICJournalOnShutdown(context.Background(), true)
	if len(opsDeparting.restored) != 0 {
		t.Fatalf("hitless shutdown must not restore/detach NICs, got %v", opsDeparting.restored)
	}

	// 2. Restarted daemon boots: consumes hitless marker and adopts journal entries
	// WITHOUT calling DetachXDP or RestoreChannels!
	opsHitless := &daemonFakeNicOps{}
	dHitless := &Daemon{
		nicJournalOpts: dpuserspace.NICJournalOptions{
			JournalPath: jPath,
			NicOps:      opsHitless,
		},
	}
	if reps := dHitless.initAndRecoverNICJournal(); len(reps) != 0 {
		t.Fatalf("hitless restart should adopt without restoring NICs, got %+v", reps)
	}
	if len(opsHitless.restored) != 0 {
		t.Fatalf("hitless restart mutated NICs: %v", opsHitless.restored)
	}

	// 3. Non-hitless shutdown restores adopted entries cleanly.
	dHitless.finishNICJournalOnShutdown(context.Background(), false)
	if len(opsHitless.restored) != 2 {
		t.Fatalf("non-hitless shutdown should restore xdp+channels, got %v", opsHitless.restored)
	}

	// 4. Unexpected crash (stale journal with NO hitless marker) restores eth0 on startup.
	stale := `{"version":1,"entries":{"eth0":{"ifname":"eth0","ifindex":5,"pid":888888,"pid_start":123,"channels":{"combined":4},"xdp_attached":true}}}`
	if err := os.WriteFile(jPath, []byte(stale), 0o600); err != nil {
		t.Fatal(err)
	}
	opsCrash := &daemonFakeNicOps{}
	dCrash := &Daemon{
		nicJournalOpts: dpuserspace.NICJournalOptions{
			JournalPath: jPath,
			NicOps:      opsCrash,
		},
	}
	reps := dCrash.initAndRecoverNICJournal()
	if len(reps) != 1 || reps[0].Action != nicjournal.ActionRestored {
		t.Fatalf("crash recovery reports = %+v, want 1 restored", reps)
	}
	if len(opsCrash.restored) != 2 {
		t.Fatalf("expected xdp + channels restore, got %v", opsCrash.restored)
	}
}

func TestDaemonCNIPortManagerLifecycleHitlessAndShutdown19808(t *testing.T) {
	var (
		mu       sync.Mutex
		attached []string
		detached []string
	)
	d := &Daemon{}
	d.cniMgrOnce.Do(func() {
		d.cniMgr = newDaemonCNIPortManager(d, &stubCNIPlumber{
			onAttach: func(req api.CNIAttachRequest) error {
				mu.Lock()
				attached = append(attached, req.HostIf)
				mu.Unlock()
				return nil
			},
			onDetach: func(hostIf string) error {
				mu.Lock()
				detached = append(detached, hostIf)
				mu.Unlock()
				return nil
			},
		})
	})

	mgr := d.CNIManager()
	if _, err := mgr.AttachPort(context.Background(), api.CNIAttachRequest{
		HostIf:  "xpfpod1",
		Mode:    "veth",
		PodIP:   "10.244.0.10",
		Gateway: "169.254.1.1",
	}); err != nil {
		t.Fatalf("AttachPort: %v", err)
	}
	if len(mgr.ListPorts()) != 1 {
		t.Fatalf("expected 1 attached port")
	}

	// Hitless shutdown preserves live pod ports/routes (Seat 2 F3).
	d.stopCNIPorts(true)
	if len(mgr.ListPorts()) != 1 {
		t.Fatalf("hitless stopCNIPorts(true) must preserve attached ports, got %d", len(mgr.ListPorts()))
	}
	mu.Lock()
	detachedAfterHitless := len(detached)
	mu.Unlock()
	if detachedAfterHitless != 0 {
		t.Fatalf("hitless stopCNIPorts(true) must not detach pod ports, got %v", detached)
	}

	// Non-hitless shutdown rejects new attaches and detaches remaining ports cleanly.
	d.beginCNIShutdown()
	if _, err := mgr.AttachPort(context.Background(), api.CNIAttachRequest{
		HostIf:  "xpfpod2",
		Mode:    "veth",
		PodIP:   "10.244.0.11",
		Gateway: "169.254.1.1",
	}); !errors.Is(err, api.ErrCNIShuttingDown) {
		t.Fatalf("expected ErrCNIShuttingDown after Tier 0, got %v", err)
	}

	d.stopCNIPorts(false)
	if len(mgr.ListPorts()) != 0 {
		t.Fatalf("expected 0 ports after non-hitless stopCNIPorts(false)")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(attached) != 1 || len(detached) != 1 || detached[0] != "xpfpod1" {
		t.Fatalf("unexpected plumber calls: attached=%v detached=%v", attached, detached)
	}
}

type stubCNIPlumber struct {
	onAttach func(api.CNIAttachRequest) error
	onDetach func(string) error
}

func (s *stubCNIPlumber) AttachCNIPort(_ context.Context, req api.CNIAttachRequest) error {
	return s.onAttach(req)
}

func (s *stubCNIPlumber) DetachCNIPort(_ context.Context, hostIf string) error {
	return s.onDetach(hostIf)
}
