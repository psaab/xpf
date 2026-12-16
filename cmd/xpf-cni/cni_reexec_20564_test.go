package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"testing"

	"github.com/psaab/xpf/internal/testguard"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const cniCheckRealNetnsTestName = "TestCNICheckRealNetnsIPv4AndIPv619676"

// runCNICheckRealNetnsChild20564 executes cniCheckRealNetnsTestName inside an
// isolated user+net namespace via testguard.ReexecCommand and judges the child
// strictly through testguard.RequireChildPass so a child SKIP or zero-match
// -test.run can never pass the parent (#20564).
func runCNICheckRealNetnsChild20564(t *testing.T) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := testguard.ReexecCommand(t, "unshare", append(testguard.UnshareFlags("-Urn"), self,
		"-test.run", "^"+cniCheckRealNetnsTestName+"$",
		"-test.count=1",
		"-test.v",
	)...)
	cmd.Env = append(os.Environ(), "XPF_CNI_IN_NETNS=1")
	out, err := cmd.CombinedOutput()
	t.Logf("unshare -Urn output:\n%s", out)
	testguard.RequireChildPass(t, cniCheckRealNetnsTestName, out, err)
}

// TestCNICheckRealNetnsIPv4AndIPv619676 runs the real-kernel CNI CHECK netns
// verification as a top-level test so testguard.RequireChildPass observes an
// exact column-0 `--- PASS:`/`--- SKIP:`/`--- FAIL:` verdict (#19676, #20564).
func TestCNICheckRealNetnsIPv4AndIPv619676(t *testing.T) {
	if os.Getenv("XPF_CNI_IN_NETNS") == "" {
		runCNICheckRealNetnsChild20564(t)
		return
	}
	for _, tc := range []struct {
		name    string
		subnet  string
		gateway string
	}{
		{"ipv4", "10.203.0.0/24", "169.254.1.1"},
		{"ipv6", "fd00:203::/64", "fe80::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			origNS, err := netns.Get()
			if err != nil {
				t.Fatalf("netns.Get: %v", err)
			}
			defer func() {
				_ = netns.Set(origNS)
				_ = origNS.Close()
			}()

			podNS, err := netns.New()
			if err != nil {
				t.Fatalf("netns.New inside isolated unshare -Urn: %v", err)
			}
			// netns.New switches the current thread into podNS; immediately return to origNS.
			if err := netns.Set(origNS); err != nil {
				_ = podNS.Close()
				t.Fatalf("restore origNS: %v", err)
			}
			defer func() { _ = podNS.Close() }()

			nsPath := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), int(podNS))
			b := NewLinuxBackend()
			ipamDir := t.TempDir()
			b.DefaultIPAMDir = ipamDir
			gwAddr := netip.MustParseAddr(tc.gateway)
			args := CmdArgs{ContainerID: "cid-" + tc.name, Netns: nsPath, IfName: "eth0"}
			conf := &NetConf{
				CNIVersion: "1.0.0",
				Name:       "nschk-" + tc.name,
				Mode:       "veth",
				Gateway:    tc.gateway,
				MTU:        1500,
				IPAM: IPAMConfig{
					Type:    "host-local",
					Subnet:  tc.subnet,
					DataDir: ipamDir,
				},
			}
			allocIP, _, err := b.AllocateIP(conf, args)
			if err != nil {
				t.Fatalf("AllocateIP: %v", err)
			}
			installed := installedPodPrefix(allocIP)
			hostIf := HostIfName(conf.Name, args.ContainerID, args.IfName)
			podIdx := 1
			prevRes := &CNIResult{
				CNIVersion: "1.0.0",
				Interfaces: []CNIInterface{
					{Name: hostIf},
					{Name: "eth0", Sandbox: nsPath},
				},
				IPs:    []CNIIPConfig{{Interface: &podIdx, Address: installed.String(), Gateway: tc.gateway}},
				Routes: installedPodRoutes(installed.Addr(), gwAddr),
			}
			conf.PrevResult = prevRes

			if _, err := b.WirePod(conf, args, allocIP); err != nil {
				t.Fatalf("WirePod: %v", err)
			}
			defer func() { _ = b.TeardownPod(conf, args) }()

			// 1. Intact pod interface passes CHECK both with prevResult and
			// with prevResult == nil (exercising b.lookupLease).
			if err := b.CheckPod(conf, args); err != nil {
				t.Fatalf("CheckPod(prevResult) failed on intact %s pod: %v", tc.name, err)
			}
			conf.PrevResult = nil
			if err := b.CheckPod(conf, args); err != nil {
				t.Fatalf("CheckPod(lease fallback) failed on intact %s pod: %v", tc.name, err)
			}
			conf.PrevResult = prevRes

			// 2. Host veth brought DOWN -> CHECK must fail; bring back UP -> passes.
			hl, err := netlink.LinkByName(hostIf)
			if err != nil {
				t.Fatalf("LinkByName host veth %q: %v", hostIf, err)
			}
			if err := netlink.LinkSetDown(hl); err != nil {
				t.Fatalf("LinkSetDown host veth: %v", err)
			}
			if err := b.CheckPod(conf, args); err == nil {
				t.Fatalf("CheckPod passed while host veth %q was DOWN (%s)", hostIf, tc.name)
			}
			if err := netlink.LinkSetUp(hl); err != nil {
				t.Fatalf("LinkSetUp host veth: %v", err)
			}

			inPodNS := func(fn func(pl netlink.Link) error) {
				t.Helper()
				if err := netns.Set(podNS); err != nil {
					t.Fatalf("enter podNS: %v", err)
				}
				defer func() { _ = netns.Set(origNS) }()
				pl, err := netlink.LinkByName("eth0")
				if err != nil {
					t.Fatalf("LinkByName eth0: %v", err)
				}
				if err := fn(pl); err != nil {
					t.Fatalf("mutate podNS: %v", err)
				}
			}

			// 3. Remove default route (interface stays UP) -> CHECK must fail.
			inPodNS(func(pl netlink.Link) error {
				_, defR := podLinkNetlinkRoutes(pl.Attrs().Index, gwAddr)
				return netlink.RouteDel(defR)
			})
			if err := b.CheckPod(conf, args); err == nil {
				t.Fatalf("CheckPod passed after removing default route (%s)", tc.name)
			}
			inPodNS(func(pl netlink.Link) error {
				_, defR := podLinkNetlinkRoutes(pl.Attrs().Index, gwAddr)
				return netlink.RouteAdd(defR)
			})

			// 4. Remove on-link gateway route (interface stays UP) -> CHECK must fail.
			inPodNS(func(pl netlink.Link) error {
				gwR, defR := podLinkNetlinkRoutes(pl.Attrs().Index, gwAddr)
				_ = netlink.RouteDel(defR)
				return netlink.RouteDel(gwR)
			})
			if err := b.CheckPod(conf, args); err == nil {
				t.Fatalf("CheckPod passed after removing on-link gateway route (%s)", tc.name)
			}
			inPodNS(func(pl netlink.Link) error {
				gwR, defR := podLinkNetlinkRoutes(pl.Attrs().Index, gwAddr)
				if err := netlink.RouteAdd(gwR); err != nil {
					return err
				}
				return netlink.RouteAdd(defR)
			})

			// 5. Remove pod IP address (interface stays UP) -> CHECK must fail.
			inPodNS(func(pl netlink.Link) error {
				return netlink.AddrDel(pl, podLinkNetlinkAddr(allocIP))
			})
			if err := b.CheckPod(conf, args); err == nil {
				t.Fatalf("CheckPod passed after removing pod IP address (%s)", tc.name)
			}
			// Restore address & routes -> CHECK must pass again.
			inPodNS(func(pl netlink.Link) error {
				if err := netlink.AddrAdd(pl, podLinkNetlinkAddr(allocIP)); err != nil {
					return err
				}
				gwR, defR := podLinkNetlinkRoutes(pl.Attrs().Index, gwAddr)
				if err := netlink.RouteAdd(gwR); err != nil && !errors.Is(err, unix.EEXIST) {
					return err
				}
				if err := netlink.RouteAdd(defR); err != nil && !errors.Is(err, unix.EEXIST) {
					return err
				}
				return nil
			})
			if err := b.CheckPod(conf, args); err != nil {
				t.Fatalf("CheckPod failed after restoring %s pod state: %v", tc.name, err)
			}

			// 6. Drop IPAM lease from state file -> CHECK must fail even with prevResult.
			if err := b.ReleaseIP(conf, args); err != nil {
				t.Fatalf("ReleaseIP: %v", err)
			}
			if err := b.CheckPod(conf, args); err == nil {
				t.Fatalf("CheckPod passed after IPAM lease was dropped (%s)", tc.name)
			}
		})
	}
}

// TestCNICheckReexecChildVerdictRejectsSkipAndNoMatch20564 verifies that
// CNI netns re-exec refuses child SKIPs and zero-match -test.run patterns
// instead of passing on zero exit status (#20564).
func TestCNICheckReexecChildVerdictRejectsSkipAndNoMatch20564(t *testing.T) {
	skipOut := []byte("=== RUN   " + cniCheckRealNetnsTestName + "\n    cni_reexec_20564_test.go:1: skipped\n--- SKIP: " + cniCheckRealNetnsTestName + " (0.00s)\nPASS\n")
	if v, _ := testguard.JudgeChild(cniCheckRealNetnsTestName, skipOut, nil); v != testguard.ChildSkipped {
		t.Fatalf("JudgeChild(child SKIP, err=nil) = %v, want ChildSkipped", v)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	noMatchOut, noMatchErr := exec.Command(self, "-test.run", "^TestNoSuchCNICell20564$", "-test.count=1", "-test.v").CombinedOutput()
	if noMatchErr != nil {
		t.Fatalf("expected zero-match CNI subprocess to exit 0, got %v: %s", noMatchErr, noMatchOut)
	}
	if v, _ := testguard.JudgeChild(cniCheckRealNetnsTestName, noMatchOut, noMatchErr); v != testguard.ChildFailed {
		t.Fatalf("JudgeChild(real no-match child, err=nil) = %v, want ChildFailed (out=%s)", v, noMatchOut)
	}
	passOut := []byte("=== RUN   " + cniCheckRealNetnsTestName + "\n--- PASS: " + cniCheckRealNetnsTestName + " (0.01s)\nPASS\n")
	if v, _ := testguard.JudgeChild(cniCheckRealNetnsTestName, passOut, nil); v != testguard.ChildPassed {
		t.Fatalf("JudgeChild(child PASS, err=nil) = %v, want ChildPassed", v)
	}
}
