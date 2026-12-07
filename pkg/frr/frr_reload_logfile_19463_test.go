package frr

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestFrrReloadPyHardenedArgs19463 is the RED-on-revert guard for #19463
// (H64-R3-F2 + G38-R1-F3): every frr-reload.py invocation must pass
// --logfile /dev/null and --log-level error, and --reload must additionally
// pass a per-invocation 0700 --rundir that is removed after FrrReloadPy
// returns (including on error and context cancellation).
func TestFrrReloadPyHardenedArgs19463(t *testing.T) {
	tmp := t.TempDir()
	confPath := filepath.Join(tmp, "frr.conf")
	if err := os.WriteFile(confPath, []byte("! empty\n"), 0o640); err != nil {
		t.Fatalf("write conf: %v", err)
	}
	argsLog := filepath.Join(tmp, "argv.log")

	scriptPath := filepath.Join(tmp, "record-frr-reload.sh")
	scriptBody := `#!/bin/sh
{
  printf 'CALL\n'
  rundir=""
  prev=""
  for a in "$@"; do
    printf 'ARG:%s\n' "$a"
    if [ "$prev" = "--rundir" ]; then
      rundir="$a"
    fi
    prev="$a"
  done
  if [ -n "$rundir" ]; then
    perm=$(stat -c '%a' "$rundir" 2>/dev/null || echo missing)
    printf 'RUNDIR_PERM:%s\n' "$perm"
    printf 'neighbor 192.0.2.1 password CleartextTemp19463\n' > "$rundir/reload-ABCDEF.txt"
  fi
} >> "` + argsLog + `"
exit 0
`
	if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}

	prev := frrReloadScript
	frrReloadScript = scriptPath
	t.Cleanup(func() { frrReloadScript = prev })

	var ex realExecutor
	ctx := context.Background()

	if err := ex.FrrReloadPy(ctx, confPath); err != nil {
		t.Fatalf("FrrReloadPy: %v", err)
	}
	if err := ex.FrrReloadPyTest(ctx, confPath); err != nil {
		t.Fatalf("FrrReloadPyTest: %v", err)
	}
	if _, err := ex.FrrReloadPyTestOutput(ctx, confPath); err != nil {
		t.Fatalf("FrrReloadPyTestOutput: %v", err)
	}

	raw, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("read recorded argv: %v", err)
	}
	var calls [][]string
	var rundirPerms []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "CALL" {
			calls = append(calls, nil)
			continue
		}
		if arg, ok := strings.CutPrefix(line, "ARG:"); ok && len(calls) > 0 {
			calls[len(calls)-1] = append(calls[len(calls)-1], arg)
			continue
		}
		if perm, ok := strings.CutPrefix(line, "RUNDIR_PERM:"); ok {
			rundirPerms = append(rundirPerms, perm)
		}
	}

	if len(calls) != 3 {
		t.Fatalf("recorded %d calls, want 3: %q", len(calls), calls)
	}

	// Call 0: FrrReloadPy must pass --reload --logfile /dev/null --log-level error --rundir <0700-tmp> <conf>.
	reloadArgs := calls[0]
	if len(reloadArgs) != 8 {
		t.Fatalf("FrrReloadPy args len = %d (%q), want 8", len(reloadArgs), reloadArgs)
	}
	wantPrefix := []string{"--reload", "--logfile", os.DevNull, "--log-level", "error", "--rundir"}
	if !reflect.DeepEqual(reloadArgs[:6], wantPrefix) || reloadArgs[7] != confPath {
		t.Fatalf("FrrReloadPy args = %q, want %q + <runDir> + %q", reloadArgs, wantPrefix, confPath)
	}
	runDir := reloadArgs[6]
	if runDir == "" || runDir == "/var/run/frr" || strings.HasPrefix(runDir, "/var/run/frr/") {
		t.Fatalf("FrrReloadPy --rundir = %q, must be a private per-invocation directory", runDir)
	}
	if len(rundirPerms) != 1 || rundirPerms[0] != "700" {
		t.Fatalf("FrrReloadPy --rundir permissions while running = %q, want [\"700\"]", rundirPerms)
	}
	if _, statErr := os.Lstat(runDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("FrrReloadPy --rundir %q was not removed after return: %v", runDir, statErr)
	}

	// Calls 1 & 2: FrrReloadPyTest and FrrReloadPyTestOutput.
	wantTest := []string{"--test", "--stdout", "--logfile", os.DevNull, "--log-level", "error", confPath}
	if !reflect.DeepEqual(calls[1], wantTest) {
		t.Fatalf("FrrReloadPyTest args:\n got: %q\nwant: %q", calls[1], wantTest)
	}
	if !reflect.DeepEqual(calls[2], wantTest) {
		t.Fatalf("FrrReloadPyTestOutput args:\n got: %q\nwant: %q", calls[2], wantTest)
	}
}

// TestFrrReloadPyRunDirCleanedOnErrorAndCancel19463 pins that the private 0700
// --rundir (and any reload-XXXXXX.txt stranded inside it) is removed even when
// frr-reload.py exits non-zero or is SIGKILLed on context timeout/cancel.
func TestFrrReloadPyRunDirCleanedOnErrorAndCancel19463(t *testing.T) {
	tmp := t.TempDir()
	confPath := filepath.Join(tmp, "frr.conf")
	if err := os.WriteFile(confPath, []byte("! empty\n"), 0o640); err != nil {
		t.Fatalf("write conf: %v", err)
	}

	for _, tc := range []struct {
		name      string
		body      string
		useCancel bool
	}{
		{
			name: "error-exit",
			body: `#!/bin/sh
prev=""
for a in "$@"; do
  if [ "$prev" = "--rundir" ]; then
    printf '%s\n' "$a" > "$OUT_FILE"
    printf 'secret\n' > "$a/reload-ERR123.txt"
  fi
  prev="$a"
done
echo "simulated reload error"
exit 1
`,
		},
		{
			name:      "cancel-sigkill",
			useCancel: true,
			body: `#!/bin/sh
prev=""
for a in "$@"; do
  if [ "$prev" = "--rundir" ]; then
    printf '%s\n' "$a" > "$OUT_FILE"
    printf 'secret\n' > "$a/reload-KILL99.txt"
  fi
  prev="$a"
done
sleep 30
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outFile := filepath.Join(tmp, tc.name+".rundir")
			scriptPath := filepath.Join(tmp, tc.name+".sh")
			body := strings.ReplaceAll(tc.body, "$OUT_FILE", outFile)
			if err := os.WriteFile(scriptPath, []byte(body), 0o755); err != nil {
				t.Fatalf("write script: %v", err)
			}
			prev := frrReloadScript
			frrReloadScript = scriptPath
			t.Cleanup(func() { frrReloadScript = prev })

			ctx := context.Background()
			if tc.useCancel {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 150*time.Millisecond)
				defer cancel()
			}

			var ex realExecutor
			if err := ex.FrrReloadPy(ctx, confPath); err == nil {
				t.Fatal("FrrReloadPy returned nil, want error")
			}
			raw, err := os.ReadFile(outFile)
			if err != nil {
				t.Fatalf("read captured rundir: %v", err)
			}
			runDir := strings.TrimSpace(string(raw))
			if runDir == "" {
				t.Fatal("captured rundir was empty")
			}
			if _, statErr := os.Lstat(runDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("rundir %q survived %s: %v", runDir, tc.name, statErr)
			}
		})
	}
}

// TestFrrReloadPyErrorDiagnosticsScrubbed19463 verifies that with the hardened
// --logfile /dev/null --log-level error --rundir <0700-tmp> flags, reload
// failure diagnostics still propagate to callers with every cleartext
// routing-auth secret scrubbed.
func TestFrrReloadPyErrorDiagnosticsScrubbed19463(t *testing.T) {
	tmp := t.TempDir()
	const (
		bgpPass  = "BgpSecret19463Key!"
		ospfPass = "OspfKey19463!"
		isisPass = "IsisArea19463!"
		ripPass  = "RipAuth19463!"
	)
	confPath := filepath.Join(tmp, "frr.conf")
	confBody := strings.Join([]string{
		"router bgp 65001",
		" neighbor 192.0.2.1 password " + bgpPass,
		"interface ge-0-0-1",
		" ip ospf authentication-key " + ospfPass,
		" ip rip authentication string " + ripPass,
		"router isis xpf",
		" area-password clear " + isisPass,
		"",
	}, "\n")
	if err := os.WriteFile(confPath, []byte(confBody), 0o640); err != nil {
		t.Fatalf("write conf: %v", err)
	}

	scriptPath := filepath.Join(tmp, "fail-frr-reload.sh")
	scriptBody := `#!/bin/sh
saw_logfile=0
saw_level=0
saw_rundir=0
while [ $# -gt 0 ]; do
  case "$1" in
    --logfile)
      if [ "$2" = "/dev/null" ]; then saw_logfile=1; fi
      shift 2
      ;;
    --log-level)
      if [ "$2" = "error" ]; then saw_level=1; fi
      shift 2
      ;;
    --rundir)
      if [ -d "$2" ] && [ "$(stat -c '%a' "$2")" = "700" ]; then saw_rundir=1; fi
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done
if [ "$saw_logfile" -ne 1 ] || [ "$saw_level" -ne 1 ] || [ "$saw_rundir" -ne 1 ]; then
  echo "MISSING_HARDENED_FLAGS"
  exit 2
fi
cat <<'EOF'
vtysh failed to process new configuration: line 2
Failed to execute no neighbor 192.0.2.1 password ` + bgpPass + `
Failed to execute no ip ospf authentication-key ` + ospfPass + `
Failed to execute no area-password clear ` + isisPass + `
Failed to execute no ip rip authentication string ` + ripPass + `
EOF
exit 1
`
	if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}

	prev := frrReloadScript
	frrReloadScript = scriptPath
	t.Cleanup(func() { frrReloadScript = prev })

	var ex realExecutor
	err := ex.FrrReloadPy(context.Background(), confPath)
	if err == nil {
		t.Fatal("FrrReloadPy returned nil, want error")
	}
	msg := err.Error()
	if strings.Contains(msg, "MISSING_HARDENED_FLAGS") {
		t.Fatalf("FrrReloadPy omitted hardened flags: %s", msg)
	}
	if !strings.Contains(msg, "vtysh failed to process new configuration") {
		t.Errorf("FrrReloadPy lost non-secret diagnostic: %s", msg)
	}
	for _, sec := range []string{bgpPass, ospfPass, isisPass, ripPass} {
		if strings.Contains(msg, sec) {
			t.Errorf("FrrReloadPy leaked cleartext secret %q in error:\n%s", sec, msg)
		}
	}
	if !strings.Contains(msg, config.SecretRedacted) {
		t.Errorf("FrrReloadPy error missing %q placeholder:\n%s", config.SecretRedacted, msg)
	}
}

// TestRealFrrReloadPyAcceptsHardenedFlags19463 runs against the installed
// /usr/lib/frr/frr-reload.py when present to pin that the upstream argparse CLI
// accepts --logfile /dev/null --log-level error --rundir <0700-tmp>, suppresses
// INFO chatter, surfaces ERROR diagnostics on stdout, and still prints
// Lines To Add / Lines To Delete under --test --stdout --log-level error.
func TestRealFrrReloadPyAcceptsHardenedFlags19463(t *testing.T) {
	if _, err := os.Stat(frrReloadScript); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skip("FRR frr-reload.py is not installed; live CLI flag validation unavailable")
		}
		t.Fatalf("stat %s: %v", frrReloadScript, err)
	}
	tmp := t.TempDir()
	missingConf := filepath.Join(tmp, "nonexistent-19463.conf")
	var ex realExecutor
	ctx := context.Background()

	err := ex.FrrReloadPy(ctx, missingConf)
	if err == nil {
		t.Fatal("real FrrReloadPy on missing file returned nil, want error")
	}
	msg := err.Error()
	if strings.Contains(msg, "unrecognized arguments") || strings.Contains(msg, "invalid choice") {
		t.Fatalf("real frr-reload.py rejected hardened flags: %s", msg)
	}
	if strings.Contains(msg, "INFO:") {
		t.Fatalf("real frr-reload.py emitted INFO log under --log-level error: %s", msg)
	}
	if !strings.Contains(msg, "does not exist") {
		t.Fatalf("real frr-reload.py did not surface missing-file ERROR diagnostic on stdout: %s", msg)
	}

	testErr := ex.FrrReloadPyTest(ctx, missingConf)
	if testErr == nil {
		t.Fatal("real FrrReloadPyTest on missing file returned nil, want error")
	}
	testMsg := testErr.Error()
	if strings.Contains(testMsg, "unrecognized arguments") || strings.Contains(testMsg, "invalid choice") {
		t.Fatalf("real frr-reload.py --test rejected hardened flags: %s", testMsg)
	}
	if strings.Contains(testMsg, "INFO:") {
		t.Fatalf("real frr-reload.py --test emitted INFO log under --log-level error: %s", testMsg)
	}
	if !strings.Contains(testMsg, "does not exist") {
		t.Fatalf("real frr-reload.py --test did not surface ERROR diagnostic: %s", testMsg)
	}

	outBytes, outErr := ex.FrrReloadPyTestOutput(ctx, missingConf)
	if outErr == nil {
		t.Fatal("real FrrReloadPyTestOutput on missing file returned nil, want error")
	}
	outStr := string(outBytes)
	if strings.Contains(outStr, "unrecognized arguments") || strings.Contains(outStr, "invalid choice") {
		t.Fatalf("real frr-reload.py --test output rejected hardened flags: %s", outStr)
	}
	if strings.Contains(outStr, "INFO:") {
		t.Fatalf("real frr-reload.py --test output emitted INFO log under --log-level error: %s", outStr)
	}
	if !strings.Contains(outStr, "does not exist") {
		t.Fatalf("real frr-reload.py --test output did not surface ERROR diagnostic: %s", outStr)
	}

	// Offline diff check when /usr/bin/vtysh is installed: confirm --test
	// --stdout --logfile /dev/null --log-level error still prints Lines To Add
	// and Lines To Delete (parsed by reloadTestHasDiff15203) while suppressing
	// INFO: Called via / Loading Config chatter.
	if _, vErr := os.Stat("/usr/bin/vtysh"); vErr == nil {
		baseConf := filepath.Join(tmp, "base.conf")
		newConf := filepath.Join(tmp, "new.conf")
		if err := os.WriteFile(baseConf, []byte("!\nhostname old-host\n!\n"), 0o640); err != nil {
			t.Fatalf("write base conf: %v", err)
		}
		if err := os.WriteFile(newConf, []byte("!\nhostname new-host\nip route 198.51.100.0/24 192.0.2.1\n!\n"), 0o640); err != nil {
			t.Fatalf("write new conf: %v", err)
		}
		cmd := exec.CommandContext(ctx, frrReloadScript,
			"--test", "--stdout",
			"--logfile", frrReloadLogfile,
			"--log-level", frrReloadLogLevel,
			"--input", baseConf,
			newConf,
		)
		diffOut, diffErr := cmd.CombinedOutput()
		if diffErr != nil {
			t.Fatalf("offline frr-reload.py --test --input failed: %v\n%s", diffErr, diffOut)
		}
		if strings.Contains(string(diffOut), "INFO:") {
			t.Fatalf("offline --test --log-level error emitted INFO lines:\n%s", diffOut)
		}
		if !reloadTestHasDiff15203(diffOut) {
			t.Fatalf("reloadTestHasDiff15203 returned false for offline diff:\n%s", diffOut)
		}
	}
}
