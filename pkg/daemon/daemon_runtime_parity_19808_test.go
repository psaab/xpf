package daemon

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	"github.com/psaab/xpf/pkg/lcp"
	"github.com/psaab/xpf/pkg/nicjournal"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type daemonFakeTap struct {
	mu      sync.Mutex
	name    string
	rxCh    chan []byte
	written [][]byte
	closed  bool
	up      bool
	carrier []bool
}

func newDaemonFakeTap(name string) *daemonFakeTap {
	return &daemonFakeTap{name: name, rxCh: make(chan []byte, 8)}
}

func (f *daemonFakeTap) Name() string         { return f.name }
func (f *daemonFakeTap) SetMAC([6]byte) error { return nil }
func (f *daemonFakeTap) SetMTU(int) error     { return nil }
func (f *daemonFakeTap) Up() error            { f.mu.Lock(); f.up = true; f.mu.Unlock(); return nil }
func (f *daemonFakeTap) SetCarrier(up bool) error {
	f.mu.Lock()
	f.carrier = append(f.carrier, up)
	f.mu.Unlock()
	return nil
}
func (f *daemonFakeTap) AddAddr(netip.Prefix) error { return nil }
func (f *daemonFakeTap) DelAddr(netip.Prefix) error { return nil }
func (f *daemonFakeTap) EnsureVLANSubif(uint16, int, []netip.Prefix) error {
	return nil
}
func (f *daemonFakeTap) Read(p []byte) (int, error) {
	b, ok := <-f.rxCh
	if !ok {
		return 0, lcp.ErrShutdown
	}
	return copy(p, b), nil
}
func (f *daemonFakeTap) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, lcp.ErrShutdown
	}
	cp := append([]byte(nil), p...)
	f.written = append(f.written, cp)
	return len(p), nil
}
func (f *daemonFakeTap) Shutdown() {
	f.mu.Lock()
	if !f.closed {
		f.closed = true
		close(f.rxCh)
	}
	f.mu.Unlock()
}
func (f *daemonFakeTap) Close() error {
	f.Shutdown()
	return nil
}

func shortUnixTempDir19808(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "xpf-19808-*")
	if err != nil {
		return t.TempDir()
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestDaemonLCPMirrorApplyPuntRealSocketInjectCarrierAndUpdate19808(t *testing.T) {
	// Exercise the REAL production daemonLCPRawTxSink -> userspace.Manager.InjectLCPRawFrame
	// over a real Unix control socket proving exact Ethernet frame bytes arrive via
	// pktio_inject_l2 (no fake sink bypass!), PLUS carrier transitions & spec update/removal.
	sockPath := filepath.Join(shortUnixTempDir19808(t), "dp-ctrl.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	injectedCh := make(chan dpuserspace.PktIOInjectL2Request, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadBytes('\n')
				if err != nil {
					return
				}
				var req dpuserspace.ControlRequest
				if err := json.Unmarshal(line, &req); err != nil {
					return
				}
				if req.Type == "pktio_inject_l2" && req.PktIOInjectL2 != nil {
					injectedCh <- *req.PktIOInjectL2
				}
				out, _ := json.Marshal(dpuserspace.ControlResponse{OK: true})
				_, _ = c.Write(append(out, '\n'))
			}(conn)
		}
	}()

	usMgr := dpuserspace.NewPktIOControlSocketManagerForTest(sockPath)

	var tapMu sync.Mutex
	taps := map[string]*daemonFakeTap{}
	d := &Daemon{
		// Leave lcpSink nil so production daemonLCPRawTxSink is exercised!
		lcpOpener: func(name string) (lcp.TapDevice, error) {
			tap := newDaemonFakeTap(name)
			tapMu.Lock()
			taps[name] = tap
			tapMu.Unlock()
			return tap, nil
		},
	}
	d.setDataplane(usMgr)

	// Empty spec is a zero-overhead no-op.
	if err := d.ApplyLCPMirrors(nil); err != nil {
		t.Fatalf("ApplyLCPMirrors(nil): %v", err)
	}
	if d.LCPManager() != nil {
		t.Fatal("expected nil LCPManager when unconfigured")
	}

	spec1 := lcp.PortSpec{PortID: 1, IfID: 10, Name: "eth0", TapName: "lcp-eth0", MTU: 1500}
	spec2 := lcp.PortSpec{PortID: 2, IfID: 20, Name: "eth1", TapName: "lcp-eth1", MTU: 1500}
	if err := d.ApplyLCPMirrors([]lcp.PortSpec{spec1, spec2}); err != nil {
		t.Fatalf("ApplyLCPMirrors: %v", err)
	}
	if d.LCPManager() == nil {
		t.Fatal("expected non-nil LCPManager after ApplyLCPMirrors")
	}

	// Punt a control-plane frame from dataplane -> TAP via Daemon.PuntLCPFrame.
	ethFrame := make([]byte, 64)
	ethFrame[0], ethFrame[1], ethFrame[2], ethFrame[3], ethFrame[4], ethFrame[5] = 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
	ethFrame[12], ethFrame[13] = 0x08, 0x06 // ARP
	ethFrame[14], ethFrame[15] = 0xde, 0xad
	if err := d.PuntLCPFrame(10, ethFrame); err != nil {
		t.Fatalf("PuntLCPFrame: %v", err)
	}
	tapMu.Lock()
	tap0 := taps["lcp-eth0"]
	tapMu.Unlock()
	tap0.mu.Lock()
	writtenCount := len(tap0.written)
	tap0.mu.Unlock()
	if writtenCount != 1 {
		t.Fatalf("expected 1 punted frame on TAP, got %d", writtenCount)
	}

	// Inject from TAP -> daemonLCPRawTxSink -> Unix control socket -> verify exact hex bytes!
	tap0.rxCh <- ethFrame
	select {
	case got := <-injectedCh:
		if got.PortID != 1 || got.FrameHex != hex.EncodeToString(ethFrame) {
			t.Fatalf("unexpected pktio_inject_l2 frame: port=%d len=%d", got.PortID, len(got.FrameHex))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for verbatim pktio_inject_l2 frame over Unix socket")
	}

	// RTNL link update propagates carrier transitions to mirrored TAP.
	d.updateLCPCarrierFromLinkUpdate(netlink.LinkUpdate{
		Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link: &netlink.Device{LinkAttrs: netlink.LinkAttrs{
			Name:      "eth0",
			OperState: netlink.OperUp,
			RawFlags:  unix.IFF_LOWER_UP,
		}},
	})
	d.updateLCPCarrierFromLinkUpdate(netlink.LinkUpdate{
		Header: unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:   &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}},
	})
	tap0.mu.Lock()
	carriers := append([]bool(nil), tap0.carrier...)
	tap0.mu.Unlock()
	if len(carriers) < 2 || !carriers[len(carriers)-2] || carriers[len(carriers)-1] {
		t.Fatalf("expected [..., true, false] carrier transitions on lcp-eth0, got %v", carriers)
	}

	// Update spec1 MTU and remove spec2 cleanly.
	spec1Updated := spec1
	spec1Updated.MTU = 9000
	if err := d.ApplyLCPMirrors([]lcp.PortSpec{spec1Updated}); err != nil {
		t.Fatalf("ApplyLCPMirrors update/remove: %v", err)
	}
	// Empty slice releases d.lcpMu before Close() and clears manager cleanly.
	if err := d.ApplyLCPMirrors(nil); err != nil {
		t.Fatalf("ApplyLCPMirrors(nil) close: %v", err)
	}
	if d.LCPManager() != nil {
		t.Fatal("expected nil LCPManager after ApplyLCPMirrors(nil)")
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
