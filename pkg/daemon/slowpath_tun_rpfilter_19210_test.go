package daemon

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	xnft "github.com/psaab/xpf/pkg/nftables"
)

type slowpathSysctlEntry19210 struct {
	ignoreErrors bool
	key          string
	value        string
}

func parseSlowpathTunSysctlDropin19210(raw string) ([]slowpathSysctlEntry19210, error) {
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b > 0x7f {
			return nil, fmt.Errorf("non-ASCII byte 0x%02x at offset %d", b, i)
		}
		if b == '\r' {
			return nil, fmt.Errorf("carriage return byte not allowed at offset %d", i)
		}
		if b < 0x20 && b != '\n' && b != '\t' {
			return nil, fmt.Errorf("control byte 0x%02x at offset %d", b, i)
		}
	}
	var out []slowpathSysctlEntry19210
	for idx, line := range strings.Split(raw, "\n") {
		s := strings.Trim(line, " \t")
		if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") {
			continue
		}
		ignore := false
		if strings.HasPrefix(s, "-") {
			ignore = true
			s = strings.Trim(s[1:], " \t")
		}
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: missing '=' in sysctl directive %q", idx+1, line)
		}
		key := strings.Trim(k, " \t")
		val := strings.Trim(v, " \t")
		if key == "" || val == "" {
			return nil, fmt.Errorf("line %d: empty key or value in %q", idx+1, line)
		}
		out = append(out, slowpathSysctlEntry19210{
			ignoreErrors: ignore,
			key:          key,
			value:        val,
		})
	}
	return out, nil
}

func verifySlowpathTunSysctlDropin19210(raw string, wantIfnames []string) []string {
	entries, err := parseSlowpathTunSysctlDropin19210(raw)
	if err != nil {
		return []string{err.Error()}
	}
	wantKeys := make(map[string]bool, len(wantIfnames))
	for _, ifname := range wantIfnames {
		wantKeys["net.ipv4.conf."+ifname+".rp_filter"] = false
	}
	var errs []string
	for _, e := range entries {
		seen, ok := wantKeys[e.key]
		if !ok {
			errs = append(errs, "unexpected sysctl key "+e.key+" (must only target xpf slow-path TUN devices; #10733/#16455)")
			continue
		}
		if seen {
			errs = append(errs, "duplicate sysctl key "+e.key)
		}
		if !e.ignoreErrors {
			errs = append(errs, "key "+e.key+" must carry leading '-' so boot/install ignores ENOENT when TUN does not exist")
		}
		if e.value != "0" {
			errs = append(errs, "key "+e.key+" value = "+e.value+", want 0")
		}
		wantKeys[e.key] = true
	}
	for k, seen := range wantKeys {
		if !seen {
			errs = append(errs, "missing required sysctl assignment for "+k)
		}
	}
	return errs
}

// TestSlowpathTunRPFilterSysctlDropin19210 pins the #19210 sysctl.d drop-in
// against the canonical slow-path TUN interface names (HostInboundReinjectIfname
// and HostInboundDelegatedIfname), ensuring:
//   - the drop-in filename sorts lexicographically after 50-default.conf and
//     before standard operator 90-*.conf overrides;
//   - both slow-path TUNs are explicitly overridden with leading '-' and value 0;
//   - no host-global, wildcard, hugepage, CR, or non-ASCII entries appear in
//     the drop-in (preserving #10733/#16455 foreign-host zero mutation);
//   - the validator itself fails on revert / mutation (non-tautology);
//   - real systemd-sysctl --strict accepts the drop-in on both the bare boot
//     path and the per-TUN --prefix udev/postinst path.
func TestSlowpathTunRPFilterSysctlDropin19210(t *testing.T) {
	const dropinName = "60-xpf-slowpath-tun.conf"
	if !(dropinName > "50-default.conf" && dropinName < "90-operator.conf") {
		t.Fatalf("drop-in %q must sort after 50-default.conf and before 90-*.conf operator overrides", dropinName)
	}
	dropinPath := filepath.Join("..", "..", "etc", "sysctl.d", dropinName)
	rawBytes, err := os.ReadFile(dropinPath)
	if err != nil {
		t.Fatalf("read %s: %v", dropinPath, err)
	}
	wantIfnames := []string{
		xnft.HostInboundReinjectIfname,
		xnft.HostInboundDelegatedIfname,
		xnft.HostInboundReplyIfname,
	}
	if errs := verifySlowpathTunSysctlDropin19210(string(rawBytes), wantIfnames); len(errs) > 0 {
		t.Fatalf("%s contract violation:\n- %s", dropinPath, strings.Join(errs, "\n- "))
	}

	// Non-tautology / fail-on-revert checks on the parser/validator.
	for _, tc := range []struct {
		name string
		body string
	}{
		{
			name: "missing-reinject-tun",
			body: "-net.ipv4.conf." + xnft.HostInboundDelegatedIfname + ".rp_filter = 0\n",
		},
		{
			name: "missing-delegated-tun",
			body: "-net.ipv4.conf." + xnft.HostInboundReinjectIfname + ".rp_filter = 0\n",
		},
		{
			name: "missing-leading-minus",
			body: "net.ipv4.conf." + xnft.HostInboundReinjectIfname + ".rp_filter = 0\n" +
				"-net.ipv4.conf." + xnft.HostInboundDelegatedIfname + ".rp_filter = 0\n",
		},
		{
			name: "nonzero-rp-filter",
			body: "-net.ipv4.conf." + xnft.HostInboundReinjectIfname + ".rp_filter = 2\n" +
				"-net.ipv4.conf." + xnft.HostInboundDelegatedIfname + ".rp_filter = 0\n",
		},
		{
			name: "host-global-key-rejected",
			body: "-net.ipv4.conf." + xnft.HostInboundReinjectIfname + ".rp_filter = 0\n" +
				"-net.ipv4.conf." + xnft.HostInboundDelegatedIfname + ".rp_filter = 0\n" +
				"net.ipv4.conf.all.rp_filter = 0\n",
		},
		{
			name: "missing-equals-rejected",
			body: "-net.ipv4.conf." + xnft.HostInboundReinjectIfname + ".rp_filter\n" +
				"-net.ipv4.conf." + xnft.HostInboundDelegatedIfname + ".rp_filter = 0\n",
		},
		{
			name: "bare-cr-rejected",
			body: "-net.ipv4.conf." + xnft.HostInboundReinjectIfname + ".rp_filter = 0\r" +
				"-net.ipv4.conf." + xnft.HostInboundDelegatedIfname + ".rp_filter = 0\n",
		},
		{
			name: "non-ascii-rejected",
			body: "\u00a0-net.ipv4.conf." + xnft.HostInboundReinjectIfname + ".rp_filter = 0\n" +
				"-net.ipv4.conf." + xnft.HostInboundDelegatedIfname + ".rp_filter = 0\n",
		},
	} {
		t.Run("rejects/"+tc.name, func(t *testing.T) {
			if errs := verifySlowpathTunSysctlDropin19210(tc.body, wantIfnames); len(errs) == 0 {
				t.Fatalf("expected validator to reject %s, but it passed", tc.name)
			}
		})
	}

	// Verify real systemd-sysctl parses the drop-in cleanly on both the bare
	// boot/systemd-sysctl.service path and the prefixed udev/postinst path.
	var systemdSysctl string
	for _, cand := range []string{"/usr/lib/systemd/systemd-sysctl", "/lib/systemd/systemd-sysctl"} {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			systemdSysctl = cand
			break
		}
	}
	if systemdSysctl == "" {
		if runtime.GOOS == "linux" {
			t.Fatalf("neither /usr/lib/systemd/systemd-sysctl nor /lib/systemd/systemd-sysctl exists on Linux")
		}
		return
	}

	bareCmd := exec.Command(systemdSysctl, "--strict", dropinPath)
	if out, err := bareCmd.CombinedOutput(); err != nil {
		t.Fatalf("%s --strict %s failed: %v\noutput: %s", systemdSysctl, dropinPath, err, string(out))
	}

	prefixedCmd := exec.Command(
		systemdSysctl,
		"--strict",
		"--prefix=/net/ipv4/conf/"+xnft.HostInboundReinjectIfname,
		"--prefix=/net/ipv4/conf/"+xnft.HostInboundDelegatedIfname,
		"--prefix=/net/ipv4/conf/"+xnft.HostInboundReplyIfname,
		dropinPath,
	)
	if out, err := prefixedCmd.CombinedOutput(); err != nil {
		t.Fatalf("%s --strict --prefix=... rejected %s: %v\noutput: %s", systemdSysctl, dropinPath, err, string(out))
	}
}

// TestSlowpathTunRPFilterPackaging19210 pins that:
//   - debian/rules stages etc/sysctl.d/60-xpf-slowpath-tun.conf into vendor-owned
//     /usr/lib/sysctl.d/60-xpf-slowpath-tun.conf with exact `install -m 0644`
//     command, source, and destination (and stages no other sysctl.d file);
//   - debian/xpf.postinst guards on $XPF_SYSTEMD_RUN_DIR (/run/systemd/system)
//     and applies systemd-sysctl for both slow-path TUN prefixes on configure
//     when either TUN already exists, best-effort (|| true).
func TestSlowpathTunRPFilterPackaging19210(t *testing.T) {
	rulesPath := filepath.Join("..", "..", "debian", "rules")
	rulesRaw, err := os.ReadFile(rulesPath)
	if err != nil {
		t.Fatalf("read %s: %v", rulesPath, err)
	}
	logical := strings.ReplaceAll(strings.ReplaceAll(string(rulesRaw), "\\\r\n", " "), "\\\n", " ")
	wantDir := []string{"install", "-d", "debian/xpf/usr/lib/sysctl.d"}
	wantInstall := []string{
		"install", "-m", "0644",
		"etc/sysctl.d/60-xpf-slowpath-tun.conf",
		"debian/xpf/usr/lib/sysctl.d/60-xpf-slowpath-tun.conf",
	}
	var foundDir, foundInstall bool
	for _, line := range strings.Split(logical, "\n") {
		trimmed := strings.Trim(line, " \t\r")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "@#") {
			continue
		}
		if !strings.Contains(trimmed, "sysctl.d") {
			continue
		}
		fields := strings.Fields(trimmed)
		switch {
		case slices.Equal(fields, wantDir):
			foundDir = true
		case slices.Equal(fields, wantInstall):
			foundInstall = true
		default:
			t.Errorf("unexpected sysctl.d command in debian/rules: %q", trimmed)
		}
	}
	if !foundDir {
		t.Errorf("debian/rules missing exact command: %s", strings.Join(wantDir, " "))
	}
	if !foundInstall {
		t.Errorf("debian/rules missing exact command: %s", strings.Join(wantInstall, " "))
	}

	postinstPath := filepath.Join("..", "..", "debian", "xpf.postinst")
	postinstRaw, err := os.ReadFile(postinstPath)
	if err != nil {
		t.Fatalf("read %s: %v", postinstPath, err)
	}
	postinst := string(postinstRaw)
	for _, needle := range []string{
		`XPF_SYSTEMD_RUN_DIR=/run/systemd/system`,
		`[ -d "$XPF_SYSTEMD_RUN_DIR" ]`,
		`"$XPF_PROC_DIR/sys/net/ipv4/conf/` + xnft.HostInboundReinjectIfname + `/rp_filter"`,
		`"$XPF_PROC_DIR/sys/net/ipv4/conf/` + xnft.HostInboundDelegatedIfname + `/rp_filter"`,
		`"$XPF_PROC_DIR/sys/net/ipv4/conf/` + xnft.HostInboundReplyIfname + `/rp_filter"`,
		`--prefix=/net/ipv4/conf/` + xnft.HostInboundReinjectIfname,
		`--prefix=/net/ipv4/conf/` + xnft.HostInboundDelegatedIfname,
		`--prefix=/net/ipv4/conf/` + xnft.HostInboundReplyIfname,
	} {
		if !strings.Contains(postinst, needle) {
			t.Errorf("debian/xpf.postinst missing %q", needle)
		}
	}
}

// TestSlowpathTunRPFilterPostinstExecution19210 executes the real
// debian/xpf.postinst `configure` path in an isolated temp root to prove:
//   - when booted under systemd ($XPF_SYSTEMD_RUN_DIR exists) and xpf-usp0 or
//     xpf-usp1 exists under $XPF_PROC_DIR, systemd-sysctl is invoked with both
//     per-TUN --prefix arguments (one per argv slot);
//   - when neither TUN exists (foreign never-committed host), systemd-sysctl
//     is never invoked;
//   - when $XPF_SYSTEMD_RUN_DIR is absent (chroot/bake bind-mounting host
//     /proc), systemd-sysctl is never invoked even if a TUN path exists in proc;
//   - a non-zero exit from systemd-sysctl never fails dpkg configure.
func TestSlowpathTunRPFilterPostinstExecution19210(t *testing.T) {
	postinstSrc, err := os.ReadFile(filepath.Join("..", "..", "debian", "xpf.postinst"))
	if err != nil {
		t.Fatalf("read debian/xpf.postinst: %v", err)
	}
	wantArgs := "--prefix=/net/ipv4/conf/" + xnft.HostInboundReinjectIfname + "\n" +
		"--prefix=/net/ipv4/conf/" + xnft.HostInboundDelegatedIfname + "\n" +
		"--prefix=/net/ipv4/conf/" + xnft.HostInboundReplyIfname + "\n"

	for _, tc := range []struct {
		name          string
		tunPresent    string
		systemdBooted bool
		useFallback   bool
		sysctlExit    string
		wantCalled    bool
	}{
		{
			name:          "usp0-present-applies-prefixes",
			tunPresent:    xnft.HostInboundReinjectIfname,
			systemdBooted: true,
			sysctlExit:    "0",
			wantCalled:    true,
		},
		{
			name:          "usp1-present-uses-fallback-path",
			tunPresent:    xnft.HostInboundDelegatedIfname,
			systemdBooted: true,
			useFallback:   true,
			sysctlExit:    "0",
			wantCalled:    true,
		},
		{
			name:          "usp2-present-applies-prefixes",
			tunPresent:    xnft.HostInboundReplyIfname,
			systemdBooted: true,
			sysctlExit:    "0",
			wantCalled:    true,
		},
		{
			name:          "absent-tuns-noop",
			tunPresent:    "",
			systemdBooted: true,
			sysctlExit:    "0",
			wantCalled:    false,
		},
		{
			name:          "chroot-without-systemd-run-dir-noop",
			tunPresent:    xnft.HostInboundReinjectIfname,
			systemdBooted: false,
			sysctlExit:    "0",
			wantCalled:    false,
		},
		{
			name:          "sysctl-failure-best-effort",
			tunPresent:    xnft.HostInboundReinjectIfname,
			systemdBooted: true,
			sysctlExit:    "1",
			wantCalled:    true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			staged := filepath.Join(root, "usr/local/share/xpf/staged")
			sbin := filepath.Join(root, "usr/local/sbin")
			versions := filepath.Join(root, "var/lib/xpf/versions")
			verDir := filepath.Join(versions, "1.0.0")
			etcXpf := filepath.Join(root, "etc/xpf")
			for _, d := range []string{staged, sbin, verDir, etcXpf} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatalf("mkdir %s: %v", d, err)
				}
			}
			if tc.systemdBooted {
				if err := os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755); err != nil {
					t.Fatalf("mkdir run/systemd/system: %v", err)
				}
			}
			// Clustered marker keeps postinst upgrade stage-only so only the
			// upgrade layout + #19210 sysctl hook execute.
			if err := os.WriteFile(filepath.Join(etcXpf, "node-id"), nil, 0o644); err != nil {
				t.Fatalf("write node-id: %v", err)
			}
			stubXpfd := "#!/bin/sh\ncase \"$1\" in\n  publish-generation) exit 0 ;;\n  version) echo 'xpfd 1.0.0'; exit 0 ;;\n  *) exit 0 ;;\nesac\n"
			if err := os.WriteFile(filepath.Join(staged, "xpfd"), []byte(stubXpfd), 0o755); err != nil {
				t.Fatalf("write stub xpfd: %v", err)
			}
			for _, bin := range []string{"xpfd", "cli", "xpf-userspace-dp", "xpf-day0-config"} {
				if bin != "xpfd" {
					if err := os.WriteFile(filepath.Join(staged, bin), []byte("#!/bin/sh\n"), 0o755); err != nil {
						t.Fatalf("write staged %s: %v", bin, err)
					}
				}
				if err := os.WriteFile(filepath.Join(verDir, bin), []byte("#!/bin/sh\n"), 0o755); err != nil {
					t.Fatalf("write version %s: %v", bin, err)
				}
				if err := os.Symlink(filepath.Join(versions, "current", bin), filepath.Join(sbin, bin)); err != nil {
					t.Fatalf("symlink sbin %s: %v", bin, err)
				}
			}
			if err := os.Symlink("1.0.0", filepath.Join(versions, "current")); err != nil {
				t.Fatalf("symlink current: %v", err)
			}

			if tc.tunPresent != "" {
				tunProcDir := filepath.Join(root, "proc/sys/net/ipv4/conf", tc.tunPresent)
				if err := os.MkdirAll(tunProcDir, 0o755); err != nil {
					t.Fatalf("mkdir %s: %v", tunProcDir, err)
				}
				if err := os.WriteFile(filepath.Join(tunProcDir, "rp_filter"), []byte("2\n"), 0o644); err != nil {
					t.Fatalf("write rp_filter: %v", err)
				}
			}

			argsLog := filepath.Join(root, "systemd-sysctl.args")
			sysctlBin := filepath.Join(root, "usr/lib/systemd/systemd-sysctl")
			if tc.useFallback {
				sysctlBin = filepath.Join(root, "lib/systemd/systemd-sysctl")
			}
			if err := os.MkdirAll(filepath.Dir(sysctlBin), 0o755); err != nil {
				t.Fatalf("mkdir sysctl bin dir: %v", err)
			}
			stubSysctl := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argsLog + "'\nexit " + tc.sysctlExit + "\n"
			if err := os.WriteFile(sysctlBin, []byte(stubSysctl), 0o755); err != nil {
				t.Fatalf("write stub systemd-sysctl: %v", err)
			}

			// Rewrite only the top-level layout variables, mirroring postinst-test.sh.
			patched := string(postinstSrc)
			if !strings.Contains(patched, "\nXPF_SYSTEMD_RUN_DIR=/run/systemd/system\n") {
				t.Fatalf("postinst missing XPF_SYSTEMD_RUN_DIR=/run/systemd/system assignment")
			}
			for _, rep := range [][2]string{
				{"\nSTAGED=\"${DPKG_ROOT:-}/usr/local/share/xpf/staged\"\n", "\nSTAGED=" + staged + "\n"},
				{"\nSBIN=\"${DPKG_ROOT:-}/usr/local/sbin\"\n", "\nSBIN=" + sbin + "\n"},
				{"\nXPF_RUN_DIR=\"${DPKG_ROOT:-}/run/xpf\"\n", "\nXPF_RUN_DIR=" + filepath.Join(root, "run/xpf") + "\n"},
				{"\nXPF_NODE_ID_FILE=\"${DPKG_ROOT:-}/etc/xpf/node-id\"\n", "\nXPF_NODE_ID_FILE=" + filepath.Join(etcXpf, "node-id") + "\n"},
				{"\nXPF_CONFIGDB_DIR=\"${DPKG_ROOT:-}/etc/xpf/.configdb\"\n", "\nXPF_CONFIGDB_DIR=" + filepath.Join(etcXpf, ".configdb") + "\n"},
				{"\nXPF_VERSIONS_DIR=\"${DPKG_ROOT:-}/var/lib/xpf/versions\"\n", "\nXPF_VERSIONS_DIR=" + versions + "\n"},
				{"\nXPF_UPGRADE_STATUS=\"${DPKG_ROOT:-}/var/lib/xpf/upgrade-deferred\"\n", "\nXPF_UPGRADE_STATUS=" + filepath.Join(root, "var/lib/xpf/upgrade-deferred") + "\n"},
				{"\nXPF_UPGRADE_STATUS_UNREADABLE=\"${DPKG_ROOT:-}/var/lib/xpf-state/upgrade-deferred-unreadable\"\n", "\nXPF_UPGRADE_STATUS_UNREADABLE=" + filepath.Join(root, "var/lib/xpf-state/upgrade-deferred-unreadable") + "\n"},
				{"\nXPF_RC_REINSTALL_MARKER=\"${DPKG_ROOT:-}/var/lib/xpf/.rc-reinstall\"\n", "\nXPF_RC_REINSTALL_MARKER=" + filepath.Join(root, "var/lib/xpf/.rc-reinstall") + "\n"},
				{"\nAPT_FLOOR_CHECK_SRC=\"${DPKG_ROOT:-}/usr/local/lib/xpf/apt-binary-floor-check\"\n", "\nAPT_FLOOR_CHECK_SRC=" + filepath.Join(root, "usr/local/lib/xpf/apt-binary-floor-check") + "\n"},
				{"\nAPT_FLOOR_CHECK_PERSIST=\"${DPKG_ROOT:-}/var/lib/xpf/apt-binary-floor-check\"\n", "\nAPT_FLOOR_CHECK_PERSIST=" + filepath.Join(root, "var/lib/xpf/apt-binary-floor-check") + "\n"},
				{"\nSYSTEMD_ETC_DIR=\"${DPKG_ROOT:-}/etc/systemd/system\"\n", "\nSYSTEMD_ETC_DIR=" + filepath.Join(root, "etc/systemd/system") + "\n"},
				{"\nDSH_ENABLED_DIR=\"${DPKG_ROOT:-}/var/lib/systemd/deb-systemd-helper-enabled\"\n", "\nDSH_ENABLED_DIR=" + filepath.Join(root, "var/lib/systemd/deb-systemd-helper-enabled") + "\n"},
				{"\nDSH_MASKED_DIR=\"${DPKG_ROOT:-}/var/lib/systemd/deb-systemd-helper-masked\"\n", "\nDSH_MASKED_DIR=" + filepath.Join(root, "var/lib/systemd/deb-systemd-helper-masked") + "\n"},
				{"\nXPF_PROC_DIR=/proc\n", "\nXPF_PROC_DIR=" + filepath.Join(root, "proc") + "\n"},
				{"\nXPF_SYSTEMD_SYSCTL=/usr/lib/systemd/systemd-sysctl\n", "\nXPF_SYSTEMD_SYSCTL=" + filepath.Join(root, "usr/lib/systemd/systemd-sysctl") + "\n"},
				{"\nXPF_SYSTEMD_SYSCTL_FALLBACK=/lib/systemd/systemd-sysctl\n", "\nXPF_SYSTEMD_SYSCTL_FALLBACK=" + filepath.Join(root, "lib/systemd/systemd-sysctl") + "\n"},
				{"CURRENT_DIR=\"$XPF_VERSIONS_DIR/current\"", "CURRENT_DIR=" + filepath.Join(versions, "current")},
				{"/run/systemd/system", filepath.Join(root, "run/systemd/system")},
			} {
				if !strings.Contains(patched, rep[0]) {
					t.Fatalf("postinst rewrite anchor %q not found", rep[0])
				}
				patched = strings.ReplaceAll(patched, rep[0], rep[1])
			}
			wantRunDirAssign := "\nXPF_SYSTEMD_RUN_DIR=" + filepath.Join(root, "run/systemd/system") + "\n"
			if !strings.Contains(patched, wantRunDirAssign) {
				t.Fatalf("postinst XPF_SYSTEMD_RUN_DIR rewrite failed (missing %q)", wantRunDirAssign)
			}
			patchedPath := filepath.Join(root, "postinst")
			if err := os.WriteFile(patchedPath, []byte(patched), 0o755); err != nil {
				t.Fatalf("write patched postinst: %v", err)
			}

			cmd := exec.Command("sh", patchedPath, "configure", "0.9.0")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("postinst configure 0.9.0 failed: %v\noutput: %s", err, string(out))
			}

			rawArgs, readErr := os.ReadFile(argsLog)
			if tc.wantCalled {
				if readErr != nil {
					t.Fatalf("expected systemd-sysctl invocation, but log missing: %v", readErr)
				}
				if got := string(rawArgs); got != wantArgs {
					t.Fatalf("systemd-sysctl args = %q, want %q", got, wantArgs)
				}
			} else if readErr == nil {
				t.Fatalf("unexpected systemd-sysctl invocation: %q", string(rawArgs))
			}
		})
	}
}
