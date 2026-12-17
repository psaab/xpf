package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/authz"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type capableCNIPlumber20622 struct {
	mu       sync.Mutex
	attached map[string]api.CNIAttachRequest
	detached []string
}

func (p *capableCNIPlumber20622) AttachCNIPort(_ context.Context, req api.CNIAttachRequest) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.attached == nil {
		p.attached = map[string]api.CNIAttachRequest{}
	}
	p.attached[req.HostIf] = req
	return nil
}

func (p *capableCNIPlumber20622) DetachCNIPort(_ context.Context, hostIf string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.detached = append(p.detached, hostIf)
	delete(p.attached, hostIf)
	return nil
}

func extractDaemonSetBlockScript20622(t *testing.T, manifest, anchor string) string {
	t.Helper()
	lines := strings.Split(manifest, "\n")
	inAnchor := false
	inScript := false
	scriptIndent := 0
	var out []string
	for _, line := range lines {
		if !inAnchor {
			if strings.Contains(line, anchor) {
				inAnchor = true
			}
			continue
		}
		if !inScript {
			if strings.TrimSpace(line) == "- |" {
				inScript = true
			}
			continue
		}
		if strings.TrimSpace(line) == "" {
			out = append(out, "")
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if scriptIndent == 0 {
			scriptIndent = indent
		}
		if indent < scriptIndent {
			break
		}
		out = append(out, line[scriptIndent:])
	}
	if len(out) == 0 {
		t.Fatalf("failed to extract shell script anchored at %q from deploy/k8s/xpf-daemonset.yaml", anchor)
	}
	return strings.Join(out, "\n") + "\n"
}

func startCNIUnixServer20622(t *testing.T, mgr api.CNIManager) (string, *http.Client) {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "a.sock")
	srv := api.NewServer(api.Config{
		CNIMgrFn: func() api.CNIManager { return mgr },
		PeerLookupFn: func(_, _ net.Addr) authz.PeerIdentity {
			return authz.PeerIdentity{OK: true, Local: true, UID: 0}
		},
	})
	ln, err := api.ListenUnix(sockPath)
	if err != nil {
		t.Fatalf("ListenUnix(%q): %v", sockPath, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.ServeUnixListener(ctx, ln, sockPath)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})

	hc := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}
	return sockPath, hc
}

// TestCNICapabilityGate20622 verifies that:
//   - install-cni stages 10-xpf.conflist without touching active host CNI config;
//   - against an incapable userspace daemon (#19980), readiness fails closed
//     reporting unavailability while leaving existing host CNI config untouched;
//   - against a capable daemon advertising veth, readiness publishes the staged
//     conflist atomically, succeeds, and ADD/DEL succeed over the Unix socket;
//   - docs/architecture.md no longer claims cmd/xpf-cni wires veth/memif (#20622).
func TestCNICapabilityGate20622(t *testing.T) {
	dsPath := filepath.Join("..", "..", "deploy", "k8s", "xpf-daemonset.yaml")
	tmplPath := filepath.Join("..", "..", "deploy", "k8s", "10-xpf.conflist")
	archPath := filepath.Join("..", "..", "docs", "architecture.md")

	dsRaw, err := os.ReadFile(dsPath)
	if err != nil {
		t.Fatalf("read %s: %v", dsPath, err)
	}
	dsText := string(dsRaw)

	archRaw, err := os.ReadFile(archPath)
	if err != nil {
		t.Fatalf("read %s: %v", archPath, err)
	}
	if strings.Contains(string(archRaw), "wiring `veth`/`memif` pod interfaces") {
		t.Fatalf("%s still falsely claims cmd/xpf-cni wires veth/memif pod interfaces", archPath)
	}

	installScript := extractDaemonSetBlockScript20622(t, dsText, "- name: install-cni")
	readyScript := extractDaemonSetBlockScript20622(t, dsText, "readinessProbe:")

	// Verify install-cni defaults to staging outside /host/etc/cni/net.d.
	if strings.Contains(installScript, `CNI_CONF_DST="${XPF_CNI_CONF_DST:-/host/etc/cni/net.d}"`) {
		t.Fatal("install-cni still defaults to publishing directly into /host/etc/cni/net.d")
	}

	fakeBin := filepath.Join(t.TempDir(), "xpf-cni")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	binDst := t.TempDir()
	stagedDir := t.TempDir()
	installCmd := exec.Command("/bin/sh", "-eu", "-c", installScript)
	installCmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"XPF_NODE_POD_CIDR=10.42.9.0/24",
		"XPF_CNI_BIN_SRC=" + fakeBin,
		"XPF_CNI_BIN_DST=" + binDst,
		"XPF_CNI_CONF_TMPL=" + tmplPath,
		"XPF_CNI_CONF_DST=" + stagedDir,
	}
	if out, err := installCmd.CombinedOutput(); err != nil {
		t.Fatalf("install-cni staging failed: %v\n%s", err, out)
	}
	stagedPath := filepath.Join(stagedDir, "10-xpf.conflist")
	stagedBytes, err := os.ReadFile(stagedPath)
	if err != nil {
		t.Fatalf("read staged conflist: %v", err)
	}

	t.Run("incapable", func(t *testing.T) {
		d := &Daemon{}
		d.setDataplane(&dpuserspace.Manager{})
		mgr := newDaemonCNIPortManager(d, nil)
		sockPath, hc := startCNIUnixServer20622(t, mgr)

		// Verify GET /api/v1/cni/capabilities advertises unavailable veth.
		resp, err := hc.Get("http://xpf/api/v1/cni/capabilities")
		if err != nil {
			t.Fatalf("GET /api/v1/cni/capabilities: %v", err)
		}
		var env struct {
			Success bool                `json:"success"`
			Data    api.CNICapabilities `json:"data"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
			_ = resp.Body.Close()
			t.Fatalf("decode capabilities: %v", err)
		}
		_ = resp.Body.Close()
		if !env.Success || env.Data.Ready || len(env.Data.SupportedModes) != 0 || !strings.Contains(env.Data.Reason, "19980") {
			t.Fatalf("incapable capabilities = %+v, want ready=false supported_modes=[] reason(#19980)", env.Data)
		}

		// Seed an existing host CNI config and run the readiness probe.
		activeDir := t.TempDir()
		existingPath := filepath.Join(activeDir, "05-existing.conflist")
		existingBody := []byte(`{"cniVersion":"1.0.0","name":"existing","plugins":[]}`)
		if err := os.WriteFile(existingPath, existingBody, 0o644); err != nil {
			t.Fatal(err)
		}

		probeCmd := exec.Command("/bin/sh", "-eu", "-c", readyScript)
		probeCmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"XPF_CNI_SOCKET=" + sockPath,
			"XPF_CNI_STAGED_CONF=" + stagedPath,
			"XPF_CNI_ACTIVE_DIR=" + activeDir,
		}
		out, err := probeCmd.CombinedOutput()
		if err == nil {
			t.Fatalf("readinessProbe unexpectedly succeeded against incapable daemon; out=%s", out)
		}
		if !strings.Contains(string(out), "19980") {
			t.Fatalf("readinessProbe output did not report #19980 unavailability: %s", out)
		}
		if _, statErr := os.Stat(filepath.Join(activeDir, "10-xpf.conflist")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("10-xpf.conflist must not be published for incapable daemon (stat=%v)", statErr)
		}
		gotExisting, err := os.ReadFile(existingPath)
		if err != nil || !bytes.Equal(gotExisting, existingBody) {
			t.Fatalf("existing host CNI config was modified: err=%v body=%q", err, gotExisting)
		}
	})

	t.Run("capable", func(t *testing.T) {
		plumber := &capableCNIPlumber20622{}
		mgr := newDaemonCNIPortManager(&Daemon{}, plumber)
		sockPath, hc := startCNIUnixServer20622(t, mgr)

		activeDir := t.TempDir()
		probeCmd := exec.Command("/bin/sh", "-eu", "-c", readyScript)
		probeCmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"XPF_CNI_SOCKET=" + sockPath,
			"XPF_CNI_STAGED_CONF=" + stagedPath,
			"XPF_CNI_ACTIVE_DIR=" + activeDir,
		}
		if out, err := probeCmd.CombinedOutput(); err != nil {
			t.Fatalf("readinessProbe failed against capable daemon: %v\n%s", err, out)
		}
		published, err := os.ReadFile(filepath.Join(activeDir, "10-xpf.conflist"))
		if err != nil {
			t.Fatalf("read published 10-xpf.conflist: %v", err)
		}
		if !bytes.Equal(published, stagedBytes) {
			t.Fatalf("published conflist differs from staged template")
		}

		// Exercise ADD + DEL against the capable daemon over the Unix socket.
		addBody := `{"host_if":"xpfpod20622","mode":"veth","pod_ip":"10.42.9.2","gateway":"169.254.1.1","zone":"k8s-pods"}`
		addResp, err := hc.Post("http://xpf/api/v1/cni/attach", "application/json", strings.NewReader(addBody))
		if err != nil {
			t.Fatalf("POST /api/v1/cni/attach: %v", err)
		}
		_ = addResp.Body.Close()
		if addResp.StatusCode != http.StatusOK {
			t.Fatalf("ADD status = %d, want 200", addResp.StatusCode)
		}

		delResp, err := hc.Post("http://xpf/api/v1/cni/detach", "application/json", strings.NewReader(`{"host_if":"xpfpod20622"}`))
		if err != nil {
			t.Fatalf("POST /api/v1/cni/detach: %v", err)
		}
		_ = delResp.Body.Close()
		if delResp.StatusCode != http.StatusOK {
			t.Fatalf("DEL status = %d, want 200", delResp.StatusCode)
		}
	})
}
