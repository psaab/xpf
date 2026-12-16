package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDaemonSetManifestEnvRBACAndIPv6Conflist20039(t *testing.T) {
	dsPath := filepath.Join("..", "..", "deploy", "k8s", "xpf-daemonset.yaml")
	tmplPath := filepath.Join("..", "..", "deploy", "k8s", "10-xpf.conflist")
	rawDS, err := os.ReadFile(dsPath)
	if err != nil {
		t.Fatalf("read %s: %v", dsPath, err)
	}
	dsText := string(rawDS)

	// 1. DaemonSet xpfd env must enable the CNI socket and K8s reconciler with
	// real daemon-read variables and must not set dead XPF_PKTIO_DRIVER.
	if strings.Contains(dsText, "XPF_PKTIO_DRIVER") {
		t.Fatal("xpf-daemonset.yaml still sets unread XPF_PKTIO_DRIVER")
	}
	for _, want := range []string{
		"name: XPF_CNI_SOCKET",
		"value: /run/xpf/api.sock",
		"name: XPF_K8S_ENABLED",
		`value: "1"`,
		"name: XPF_K8S_NODE_NAME",
		`"services"`,
		`apiGroups: ["discovery.k8s.io"]`,
		`resources: ["endpointslices"]`,
	} {
		if !strings.Contains(dsText, want) {
			t.Fatalf("xpf-daemonset.yaml missing required entry %q", want)
		}
	}

	// 2. install-cni must render family-matched gateways for both IPv4 and IPv6
	// podCIDRs, passing LoadNetConf and CNI ADD/DEL cleanly.
	script := extractInstallCNIScript(t, dsText)
	fakeBin := filepath.Join(t.TempDir(), "xpf-cni")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		podCIDR string
		wantGW  string
		wantV6  bool
	}{
		{name: "ipv4", podCIDR: "10.42.9.0/24", wantGW: "169.254.1.1", wantV6: false},
		{name: "ipv6", podCIDR: "fd00:42::/64", wantGW: "fe80::1", wantV6: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			binDst := t.TempDir()
			confDst := t.TempDir()
			cmd := exec.Command("/bin/sh", "-eu", "-c", script)
			cmd.Env = []string{
				"PATH=" + os.Getenv("PATH"),
				"XPF_NODE_POD_CIDR=" + tc.podCIDR,
				"XPF_CNI_BIN_SRC=" + fakeBin,
				"XPF_CNI_BIN_DST=" + binDst,
				"XPF_CNI_CONF_TMPL=" + tmplPath,
				"XPF_CNI_CONF_DST=" + confDst,
			}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("install-cni failed for %s: %v\n%s", tc.podCIDR, err, out)
			}
			renderedPath := filepath.Join(confDst, "10-xpf.conflist")
			raw, err := os.ReadFile(renderedPath)
			if err != nil {
				t.Fatalf("read rendered conflist: %v", err)
			}
			if strings.Contains(string(raw), "__XPF_NODE_POD_CIDR__") || strings.Contains(string(raw), "__XPF_NODE_GATEWAY__") {
				t.Fatalf("rendered conflist has unresolved placeholder: %s", raw)
			}

			var list struct {
				CNIVersion string            `json:"cniVersion"`
				Name       string            `json:"name"`
				Plugins    []json.RawMessage `json:"plugins"`
			}
			if err := json.Unmarshal(raw, &list); err != nil {
				t.Fatalf("decode conflist: %v", err)
			}
			var plug map[string]any
			if err := json.Unmarshal(list.Plugins[0], &plug); err != nil {
				t.Fatalf("decode plugin: %v", err)
			}
			plug["cniVersion"] = list.CNIVersion
			plug["name"] = list.Name
			plugBytes, err := json.Marshal(plug)
			if err != nil {
				t.Fatal(err)
			}

			conf, err := LoadNetConf(plugBytes)
			if err != nil {
				t.Fatalf("LoadNetConf failed for %s: %v", tc.podCIDR, err)
			}
			if conf.Gateway != tc.wantGW {
				t.Fatalf("gateway = %q, want %q", conf.Gateway, tc.wantGW)
			}

			// Run full CNI ADD + DEL dispatch against fake backend.
			ipamDir := t.TempDir()
			fb := newFakeCNIBackend()
			fb.ipamBackend = &LinuxBackend{DefaultIPAMDir: ipamDir}
			if ipamMap, ok := plug["ipam"].(map[string]any); ok {
				ipamMap["dataDir"] = ipamDir
			}
			plugBytes, err = json.Marshal(plug)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			args := CmdArgs{
				Command:     "ADD",
				ContainerID: "pod-" + tc.name,
				Netns:       "/var/run/netns/pod-" + tc.name,
				IfName:      "eth0",
			}
			if err := Dispatch(args, bytes.NewReader(plugBytes), &out, fb); err != nil {
				t.Fatalf("CNI ADD failed for %s: %v", tc.podCIDR, err)
			}
			var res CNIResult
			if err := json.Unmarshal(out.Bytes(), &res); err != nil {
				t.Fatalf("decode ADD result: %v", err)
			}
			if len(res.IPs) != 1 {
				t.Fatalf("expected 1 allocated IP, got %+v", res.IPs)
			}
			pfx, err := netip.ParsePrefix(res.IPs[0].Address)
			if err != nil {
				t.Fatalf("parse allocated IP %q: %v", res.IPs[0].Address, err)
			}
			if pfx.Addr().Is6() != tc.wantV6 || res.IPs[0].Gateway != tc.wantGW {
				t.Fatalf("unexpected ADD IP/GW: addr=%s gw=%s wantV6=%v wantGW=%s", pfx, res.IPs[0].Gateway, tc.wantV6, tc.wantGW)
			}

			args.Command = "DEL"
			out.Reset()
			if err := Dispatch(args, bytes.NewReader(plugBytes), &out, fb); err != nil {
				t.Fatalf("CNI DEL failed for %s: %v", tc.podCIDR, err)
			}
		})
	}
}
