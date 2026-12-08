//go:build charon_integration

package ipsec

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func runCmd(t *testing.T, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s failed: %v\n%s", name, strings.Join(args, " "), err, string(out))
	}
	return string(out)
}

func findCharonBinary(t *testing.T) string {
	t.Helper()
	for _, candidate := range []string{
		"/usr/sbin/charon-systemd",
		"/usr/lib/ipsec/charon",
		"/usr/libexec/ipsec/charon",
	} {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	t.Fatal("charon binary not found; charon_integration test requires strongSwan")
	return ""
}

func writeCharonStrongswanConf(t *testing.T, path string) {
	t.Helper()
	body := `charon {
  load_modular = yes
  retransmit_timeout = 1.0
  retransmit_base = 1.0
  retransmit_tries = 5
  plugins {
    include /etc/strongswan.d/charon/*.conf
  }
}
charon-systemd {
  load_modular = yes
  retransmit_timeout = 1.0
  retransmit_base = 1.0
  retransmit_tries = 5
  plugins {
    include /etc/strongswan.d/charon/*.conf
  }
  journal {
    default = -1
  }
}
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write strongswan.conf: %v", err)
	}
}

// startIsolatedCharon launches charon inside netns with a private mount
// namespace binding peerDir/etc-swanctl -> /etc/swanctl,
// peerDir/strongswan.conf -> /etc/strongswan.conf, and peerDir/run -> /run.
// This satisfies strongSwan's enforced AppArmor profiles (/etc/swanctl/**,
// /etc/strongswan.conf, /run/charon.vici) without mutating the VM filesystem.
// Returns the running charon PID so callers can enter its exact mount+netns
// via nsenter.
func startIsolatedCharon(t *testing.T, ns, charonBin, peerDir string) int {
	t.Helper()
	etcSwanctl := filepath.Join(peerDir, "etc-swanctl")
	confD := filepath.Join(etcSwanctl, "conf.d")
	runDir := filepath.Join(peerDir, "run")
	ssConf := filepath.Join(peerDir, "strongswan.conf")
	for _, d := range []string{etcSwanctl, confD, runDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.WriteFile(filepath.Join(etcSwanctl, "swanctl.conf"), []byte("include conf.d/*.conf\n"), 0o600); err != nil {
		t.Fatalf("write swanctl.conf: %v", err)
	}
	writeCharonStrongswanConf(t, ssConf)

	script := fmt.Sprintf(
		"mount --make-rprivate / && mount --bind %q /etc/swanctl && mount --bind %q /etc/strongswan.conf && mount --bind %q /run && exec %q",
		etcSwanctl, ssConf, runDir, charonBin,
	)
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", ns, "unshare", "-m", "--", "bash", "-c", script)
	var stderr lockedBuffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start isolated charon in %s: %v", ns, err)
	}
	var stopOnce sync.Once
	stopCharon := func() {
		stopOnce.Do(func() {
			cancel()
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
	}
	t.Cleanup(stopCharon)

	pid := cmd.Process.Pid
	viciHostPath := filepath.Join(runDir, "charon.vici")
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(viciHostPath); err == nil {
			out, err := exec.Command("nsenter",
				fmt.Sprintf("--mount=/proc/%d/ns/mnt", pid),
				fmt.Sprintf("--net=/proc/%d/ns/net", pid),
				"--", "swanctl", "--version").CombinedOutput()
			if err == nil && len(out) > 0 {
				return pid
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	stopCharon()
	t.Fatalf("charon in %s (pid %d) did not expose %s in time (stderr=%s)", ns, pid, viciHostPath, stderr.String())
	return 0
}

func execInPeerNS(pid int, name string, args ...string) (stdout, stderr []byte, err error) {
	full := []string{
		fmt.Sprintf("--mount=/proc/%d/ns/mnt", pid),
		fmt.Sprintf("--net=/proc/%d/ns/net", pid),
		"--", name,
	}
	full = append(full, args...)
	cmd := exec.Command("nsenter", full...)
	var outB, errB bytes.Buffer
	cmd.Stdout = &outB
	cmd.Stderr = &errB
	err = cmd.Run()
	return outB.Bytes(), errB.Bytes(), err
}

// TestMultiAddrPeerFailoverRealCharonNetns19368 proves #19368 against two real
// strongSwan charon daemons in isolated Linux network+mount namespaces:
//
//  1. RED baseline (without failover rotation): gateway configured with
//     address [ 10.200.0.1 10.200.0.2 ] where 10.200.0.1 is blackholed and
//     10.200.0.2 runs a responder-only charon sends IKE_SA_INIT exclusively to
//     10.200.0.1 and zero packets to 10.200.0.2.
//  2. GREEN with #19368 ReconcilePeerFailover: initiator rotates remote_addrs
//     to 10.200.0.2,10.200.0.1, reloads charon, terminates the stuck
//     CONNECTING SA, and establishes a real IKEv2 + ESP CHILD_SA with
//     10.200.0.2 (verified via initiator+responder swanctl --list-sas and
//     kernel XFRM state), then stays pinned on 10.200.0.2 with zero flap.
func TestMultiAddrPeerFailoverRealCharonNetns19368(t *testing.T) {
	charonBin := findCharonBinary(t)
	if _, err := exec.LookPath("swanctl"); err != nil {
		t.Fatalf("swanctl not found: %v", err)
	}
	if _, err := exec.LookPath("tcpdump"); err != nil {
		t.Fatalf("tcpdump not found: %v", err)
	}

	tmpDir := t.TempDir()
	initDir := filepath.Join(tmpDir, "init")
	respDir := filepath.Join(tmpDir, "resp")

	suffix := fmt.Sprintf("%d", os.Getpid())
	nsInit := "xpf19368-init-" + suffix
	nsResp := "xpf19368-resp-" + suffix
	vethInit := "vi" + suffix
	vethResp := "vr" + suffix
	if len(vethInit) > 15 {
		vethInit = vethInit[:15]
	}
	if len(vethResp) > 15 {
		vethResp = vethResp[:15]
	}

	runCmd(t, "ip", "netns", "add", nsInit)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", nsInit).Run() })
	runCmd(t, "ip", "netns", "add", nsResp)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", nsResp).Run() })

	runCmd(t, "ip", "link", "add", vethInit, "type", "veth", "peer", "name", vethResp)
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", vethInit).Run() })
	runCmd(t, "ip", "link", "set", vethInit, "netns", nsInit)
	runCmd(t, "ip", "link", "set", vethResp, "netns", nsResp)

	runCmd(t, "ip", "netns", "exec", nsInit, "ip", "link", "set", "lo", "up")
	runCmd(t, "ip", "netns", "exec", nsInit, "ip", "link", "set", vethInit, "up")
	runCmd(t, "ip", "netns", "exec", nsInit, "ip", "addr", "add", "10.200.0.10/24", "dev", vethInit)
	// Permanent neighbor for blackholed primary 10.200.0.1 so initiator emits
	// real IKE_SA_INIT UDP/500 datagrams onto vethInit while 10.200.0.1 never replies.
	runCmd(t, "ip", "netns", "exec", nsInit, "ip", "neigh", "replace", "10.200.0.1", "lladdr", "02:00:00:00:00:99", "dev", vethInit, "nud", "permanent")

	ifID := xfrmiIfID("st0.0")
	runCmd(t, "ip", "netns", "exec", nsInit, "ip", "link", "add", "st0", "type", "xfrm", "dev", vethInit, "if_id", fmt.Sprintf("%d", ifID))
	runCmd(t, "ip", "netns", "exec", nsInit, "ip", "link", "set", "st0", "up")

	runCmd(t, "ip", "netns", "exec", nsResp, "ip", "link", "set", "lo", "up")
	runCmd(t, "ip", "netns", "exec", nsResp, "ip", "link", "set", vethResp, "up")
	runCmd(t, "ip", "netns", "exec", nsResp, "ip", "addr", "add", "10.200.0.2/24", "dev", vethResp)
	runCmd(t, "ip", "netns", "exec", nsResp, "ip", "link", "add", "st0", "type", "xfrm", "dev", vethResp, "if_id", "99")
	runCmd(t, "ip", "netns", "exec", nsResp, "ip", "link", "set", "st0", "up")

	initPID := startIsolatedCharon(t, nsInit, charonBin, initDir)
	respPID := startIsolatedCharon(t, nsResp, charonBin, respDir)

	// Load responder-only config on backup peer 10.200.0.2 (no start_action).
	respConf := filepath.Join(respDir, "etc-swanctl", "conf.d", "backup.conf")
	respBody := `connections {
  backup-resp {
    version = 2
    local_addrs = 10.200.0.2
    remote_addrs = %any
    local {
      auth = psk
      id = "@backup-gw.example"
    }
    remote {
      auth = psk
      id = "10.200.0.10"
    }
    proposals = aes256-sha256-modp2048
    children {
      vpn1 {
        local_ts = 0.0.0.0/0
        remote_ts = 0.0.0.0/0
        esp_proposals = aes256-sha256
        if_id_in = 99
        if_id_out = 99
      }
    }
  }
}
secrets {
  ike-backup {
    secret = "failover-lab-secret-19368"
    id-1 = "10.200.0.10"
  }
}
`
	if err := os.WriteFile(respConf, []byte(respBody), 0o600); err != nil {
		t.Fatalf("write responder backup.conf: %v", err)
	}
	if out, errOut, err := execInPeerNS(respPID, "swanctl", "--load-all", "--noprompt"); err != nil {
		t.Fatalf("responder swanctl --load-all failed: %v\nstdout=%s\nstderr=%s", err, string(out), string(errOut))
	}

	initConfD := filepath.Join(initDir, "etc-swanctl", "conf.d")
	m := NewWithConfigDir(initConfD)
	now := time.Now()
	m.ConfigurePeerFailover(PeerFailoverConfig{
		Timeout:    2 * time.Second,
		MaxBackoff: 10 * time.Second,
		Now:        func() time.Time { return now },
	})

	runInitSwanctl := func(args ...string) (stdout, stderr []byte, err error) {
		return execInPeerNS(initPID, "swanctl", args...)
	}
	m.swanctlSplit = runInitSwanctl
	m.swanctl = func(args ...string) ([]byte, error) {
		out, errOut, err := runInitSwanctl(args...)
		return append(out, errOut...), err
	}

	cfg := &config.IPsecConfig{
		IKEProposals: map[string]*config.IKEProposal{
			"p1": {
				Name:          "p1",
				AuthMethod:    "pre-shared-keys",
				EncryptionAlg: "aes-256-cbc",
				AuthAlg:       "sha-256",
				DHGroup:       14,
			},
		},
		IKEPolicies: map[string]*config.IKEPolicy{
			"pol1": {
				Name:      "pol1",
				Proposals: []string{"p1"},
				PSK:       config.NewSecret("failover-lab-secret-19368"),
			},
		},
		Proposals: map[string]*config.IPsecProposal{
			"esp1": {
				Name:          "esp1",
				Protocol:      "esp",
				EncryptionAlg: "aes-256-cbc",
				AuthAlg:       "hmac-sha-256-128",
			},
		},
		Policies: map[string]*config.IPsecPolicyDef{
			"epol1": {
				Name:      "epol1",
				Proposals: []string{"esp1"},
			},
		},
		Gateways: map[string]*config.IPsecGateway{
			"gw1": {
				Name:          "gw1",
				Address:       "10.200.0.1,10.200.0.2",
				Addresses:     []string{"10.200.0.1", "10.200.0.2"},
				LocalAddress:  "10.200.0.10",
				RemoteIDType:  "hostname",
				RemoteIDValue: "backup-gw.example",
				IKEPolicy:     "pol1",
				Version:       "v2-only",
			},
		},
		VPNs: map[string]*config.IPsecVPN{
			"vpn1": {
				Name:             "vpn1",
				Gateway:          "gw1",
				GatewayRef:       "gw1",
				BindInterface:    "st0.0",
				IPsecPolicy:      "epol1",
				EstablishTunnels: "immediately",
			},
		},
	}

	// Phase 1 (RED baseline — without failover rotation): start packet capture
	// on vethInit, poll until tcpdump is listening, apply remote_addrs =
	// 10.200.0.1,10.200.0.2, poll until >= 2 IKE_SA_INIT packets are observed
	// to 10.200.0.1:500, and prove ZERO packets reach 10.200.0.2:500.
	tcpdumpCtx, tcpdumpCancel := context.WithCancel(context.Background())
	tcpdumpCmd := exec.CommandContext(tcpdumpCtx, "ip", "netns", "exec", nsInit,
		"tcpdump", "-nn", "-l", "-i", vethInit, "udp port 500 or udp port 4500")
	var capOut lockedBuffer
	tcpdumpCmd.Stdout = &capOut
	tcpdumpCmd.Stderr = &capOut
	if err := tcpdumpCmd.Start(); err != nil {
		tcpdumpCancel()
		t.Fatalf("start tcpdump: %v", err)
	}
	var stopTcpdumpOnce sync.Once
	stopTcpdump := func() {
		stopTcpdumpOnce.Do(func() {
			tcpdumpCancel()
			_ = tcpdumpCmd.Wait()
		})
	}
	defer stopTcpdump()

	readyDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(readyDeadline) {
		if strings.Contains(capOut.String(), "listening on") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	if err := m.Apply(cfg); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}

	// Poll until at least two IKE_SA_INIT retransmissions hit primary .1:500.
	capDeadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(capDeadline) {
		if strings.Count(capOut.String(), "> 10.200.0.1.500") >= 2 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	stopTcpdump()

	capText := capOut.String()
	toPrimary := strings.Count(capText, "> 10.200.0.1.500")
	toBackup := strings.Count(capText, "> 10.200.0.2.500")
	t.Logf("RED baseline capture: packets to primary 10.200.0.1:500 = %d, to backup 10.200.0.2:500 = %d", toPrimary, toBackup)
	if toPrimary < 2 {
		t.Fatalf("RED baseline expected >=2 IKE_SA_INIT packets to 10.200.0.1:500, got %d\ncapture:\n%s", toPrimary, capText)
	}
	if toBackup != 0 {
		t.Fatalf("RED baseline expected 0 packets to backup 10.200.0.2:500 before failover, got %d\ncapture:\n%s", toBackup, capText)
	}

	sasBefore, err := m.listSAsForTerminate()
	if err != nil {
		t.Fatalf("listSAs before failover: %v", err)
	}
	for _, sa := range sasBefore {
		if isActiveSAState(sa.State) {
			t.Fatalf("RED baseline unexpectedly established SA before failover: %+v", sa)
		}
	}

	// Phase 2 (GREEN — #19368 ReconcilePeerFailover): observe CONNECTING on
	// primary 10.200.0.1, advance past failover timeout, rotate to 10.200.0.2,
	// and verify real IKEv2 + ESP CHILD_SA establishment with backup responder.
	d1, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	if err != nil {
		t.Fatalf("failover tick 1: %v", err)
	}
	if len(d1) != 0 {
		t.Fatalf("failover tick 1 rotated early: %+v", d1)
	}

	now = now.Add(3 * time.Second)
	d2, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	if err != nil {
		t.Fatalf("failover tick 2: %v", err)
	}
	if len(d2) != 1 || d2[0].FromPeer != "10.200.0.1" || d2[0].ToPeer != "10.200.0.2" {
		t.Fatalf("failover tick 2 decisions = %+v, want 10.200.0.1 -> 10.200.0.2", d2)
	}

	// Wait for real IKEv2 + ESP CHILD_SA to establish with 10.200.0.2.
	var establishedSA *SAStatus
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		sas, err := m.listSAsForTerminate()
		if err == nil {
			for i := range sas {
				if sas[i].Name == "vpn1" && sas[i].State == "INSTALLED" && sas[i].RemoteAddr == "10.200.0.2" {
					establishedSA = &sas[i]
					break
				}
			}
		}
		if establishedSA != nil {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if establishedSA == nil {
		rawSAS, _, _ := runInitSwanctl("--list-sas")
		rawConns, _, _ := runInitSwanctl("--list-conns")
		t.Fatalf("tunnel did not establish with backup peer 10.200.0.2\nlist-sas:\n%s\nlist-conns:\n%s",
			string(rawSAS), string(rawConns))
	}
	t.Logf("GREEN established SA on initiator: %+v", *establishedSA)

	// Confirm responder charon also reports INSTALLED SA from 10.200.0.10.
	respSAS, respErrOut, err := execInPeerNS(respPID, "swanctl", "--list-sas")
	if err != nil {
		t.Fatalf("responder --list-sas failed: %v\n%s", err, string(respErrOut))
	}
	if !strings.Contains(string(respSAS), "INSTALLED") || !strings.Contains(string(respSAS), "10.200.0.10") {
		t.Fatalf("responder did not report INSTALLED SA from 10.200.0.10:\n%s", string(respSAS))
	}
	t.Logf("GREEN responder --list-sas:\n%s", string(respSAS))

	// Confirm kernel XFRM state installed for 10.200.0.10 <-> 10.200.0.2 with if_id.
	xfrmOut := runCmd(t, "ip", "netns", "exec", nsInit, "ip", "xfrm", "state")
	if !strings.Contains(xfrmOut, "10.200.0.2") || !strings.Contains(xfrmOut, "proto esp") {
		t.Fatalf("expected kernel XFRM ESP state to 10.200.0.2, got:\n%s", xfrmOut)
	}

	// Confirm subsequent healthy ticks never rotate or disrupt the active backup SA.
	spiInBefore := establishedSA.SPIIn
	now = now.Add(60 * time.Second)
	d3, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	if err != nil {
		t.Fatalf("healthy post-failover tick: %v", err)
	}
	if len(d3) != 0 {
		t.Fatalf("healthy backup SA rotated prematurely: %+v", d3)
	}
	sasAfter, err := m.listSAsForTerminate()
	if err != nil {
		t.Fatalf("listSAs after healthy tick: %v", err)
	}
	foundSameSPI := false
	for _, sa := range sasAfter {
		if sa.Name == "vpn1" && sa.State == "INSTALLED" && sa.RemoteAddr == "10.200.0.2" && sa.SPIIn == spiInBefore {
			foundSameSPI = true
		}
	}
	if !foundSameSPI {
		t.Fatalf("healthy backup SA SPI changed or disappeared after healthy tick: before=%s after=%+v", spiInBefore, sasAfter)
	}
}
