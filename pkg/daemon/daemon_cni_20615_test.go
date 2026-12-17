package daemon

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/osident"
)

type unloadedCNIDataplane20615 struct {
	dataplane.RuntimeDataPlane
	loaded bool
}

func (u *unloadedCNIDataplane20615) IsLoaded() bool { return u.loaded }

func shortUnixSocketDir20615(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "xpf-20615-*")
	if err != nil {
		return t.TempDir()
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func newUnixHTTPClient20615(sockPath string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}
}

func TestCNIRejectsAttachWithoutDataplaneOverStandaloneUnixSocket20615(t *testing.T) {
	sockDir := shortUnixSocketDir20615(t)
	sockPath := filepath.Join(sockDir, "cni.sock")

	var store *configstore.Store
	if myUID := os.Getuid(); myUID != 0 {
		id := osident.ForUID(myUID)
		if !id.Resolved() {
			t.Fatalf("osident.ForUID(%d) unresolved: %v", myUID, id.Reason)
		}
		var err error
		store, err = configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		text := "system {\n    login {\n        user " + id.Name + " {\n            class super-user;\n        }\n    }\n}\n"
		if err := store.LoadOverride(text); err != nil {
			t.Fatalf("LoadOverride: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		store.ExitConfigure()
	}

	d := &Daemon{
		opts: Options{
			NoDataplane: true,
			CNISocket:   sockPath,
		},
		store: store,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		d.stopCNI()
	}()
	d.startStandaloneCNIUnixSocketIfConfigured(ctx, nil, nil)

	// Wait briefly for the listener socket to accept connections.
	hc := newUnixHTTPClient20615(sockPath)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("standalone CNI unix socket %q did not appear", sockPath)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Valid veth ADD against a config-only (NoDataplane) daemon must fail closed
	// with non-success HTTP status and leave port inventory empty.
	addBody := `{"host_if":"xpfpod20615","mode":"veth","pod_ip":"10.244.9.10","gateway":"169.254.1.1","zone":"pods","vrf":"default"}`
	resp, err := hc.Post("http://xpf/api/v1/cni/attach", "application/json", strings.NewReader(addBody))
	if err != nil {
		t.Fatalf("POST /api/v1/cni/attach: %v", err)
	}
	var addEnv struct {
		Success bool   `json:"success"`
		Error   string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&addEnv); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode attach response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 500 || addEnv.Success {
		t.Fatalf("no-dataplane CNI attach unexpectedly succeeded: status=%d body=%+v", resp.StatusCode, addEnv)
	}
	if !strings.Contains(addEnv.Error, "dataplane not loaded") {
		t.Fatalf("no-dataplane CNI attach error = %q, want dataplane-not-loaded reason", addEnv.Error)
	}

	// Inventory must remain empty both via HTTP and via the daemon manager.
	if got := d.CNIManager().ListPorts(); len(got) != 0 {
		t.Fatalf("no-dataplane attach leaked port into manager inventory: %+v", got)
	}
	portsResp, err := hc.Get("http://xpf/api/v1/cni/ports")
	if err != nil {
		t.Fatalf("GET /api/v1/cni/ports: %v", err)
	}
	var portsEnv struct {
		Success bool              `json:"success"`
		Data    []api.CNIPortInfo `json:"data"`
	}
	if err := json.NewDecoder(portsResp.Body).Decode(&portsEnv); err != nil {
		_ = portsResp.Body.Close()
		t.Fatalf("decode ports response: %v", err)
	}
	_ = portsResp.Body.Close()
	if portsResp.StatusCode != http.StatusOK || !portsEnv.Success || len(portsEnv.Data) != 0 {
		t.Fatalf("GET /api/v1/cni/ports = status %d %+v, want empty inventory", portsResp.StatusCode, portsEnv)
	}

	// DEL must remain idempotent even with no dataplane loaded.
	delResp, err := hc.Post("http://xpf/api/v1/cni/detach", "application/json", strings.NewReader(`{"host_if":"xpfpod20615"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/cni/detach: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("no-dataplane CNI detach status = %d, want 200 idempotent success", delResp.StatusCode)
	}
}

func TestCNIPlumbAttachFailClosedAndCapabilitiesParity20615(t *testing.T) {
	req := api.CNIAttachRequest{
		HostIf:  "xpfpod20615b",
		Mode:    "veth",
		PodIP:   "10.244.9.11",
		Gateway: "169.254.1.1",
		Zone:    "pods",
		VRF:     "default",
	}

	t.Run("nil_daemon_fails_closed_attach_and_allows_detach", func(t *testing.T) {
		mgr := newDaemonCNIPortManager(nil, nil)
		if _, err := mgr.AttachPort(context.Background(), req); err == nil || !strings.Contains(err.Error(), "dataplane not initialized") {
			t.Fatalf("AttachPort(nil daemon) = %v, want dataplane-not-initialized error", err)
		}
		if len(mgr.ListPorts()) != 0 {
			t.Fatalf("nil-daemon attach leaked port: %+v", mgr.ListPorts())
		}
		if existed, err := mgr.DetachPort(context.Background(), req.HostIf); err != nil || existed {
			t.Fatalf("DetachPort(nil daemon) = (%v, %v), want (false, nil)", existed, err)
		}
	})

	t.Run("unloaded_dataplane_fails_closed", func(t *testing.T) {
		d := &Daemon{}
		d.setDataplane(&unloadedCNIDataplane20615{loaded: false})
		mgr := newDaemonCNIPortManager(d, nil)
		if _, err := mgr.AttachPort(context.Background(), req); err == nil || !strings.Contains(err.Error(), "dataplane not loaded") {
			t.Fatalf("AttachPort(unloaded dp) = %v, want dataplane-not-loaded error", err)
		}
		if len(mgr.ListPorts()) != 0 {
			t.Fatalf("unloaded-dp attach leaked port: %+v", mgr.ListPorts())
		}
	})

	t.Run("injected_plumber_succeeds_without_dataplane", func(t *testing.T) {
		var attached []string
		var detached []string
		mgr := NewCNIManagerWithPlumber(&Daemon{}, &stubCNIPlumber{
			onAttach: func(r api.CNIAttachRequest) error {
				attached = append(attached, r.HostIf)
				return nil
			},
			onDetach: func(hostIf string) error {
				detached = append(detached, hostIf)
				return nil
			},
		})
		info, err := mgr.AttachPort(context.Background(), req)
		if err != nil {
			t.Fatalf("AttachPort with injected plumber failed: %v", err)
		}
		if info.HostIf != req.HostIf || len(attached) != 1 || len(mgr.ListPorts()) != 1 {
			t.Fatalf("unexpected injected-plumber attach state: info=%+v attached=%v ports=%+v", info, attached, mgr.ListPorts())
		}
		existed, err := mgr.DetachPort(context.Background(), req.HostIf)
		if err != nil || !existed || len(detached) != 1 || len(mgr.ListPorts()) != 0 {
			t.Fatalf("unexpected injected-plumber detach state: existed=%v err=%v detached=%v ports=%+v", existed, err, detached, mgr.ListPorts())
		}
	})

	t.Run("userspace_refusal_intact", func(t *testing.T) {
		d := &Daemon{}
		d.setDataplane(&dpuserspace.Manager{})
		mgr := newDaemonCNIPortManager(d, nil)
		if _, err := mgr.AttachPort(context.Background(), req); err == nil || !strings.Contains(err.Error(), "19980") {
			t.Fatalf("AttachPort(userspace) = %v, want #19980 refusal", err)
		}
		if len(mgr.ListPorts()) != 0 {
			t.Fatalf("userspace attach leaked port: %+v", mgr.ListPorts())
		}
	})
}
