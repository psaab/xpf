// Command sunpath-canary runs the executed AF_UNIX sun_path canary tests
// under the caller's real Go toolchain, TMPDIR, and GOTMPDIR (#16494, #19552).
//
// Do NOT hand-model testing.T.TempDir() path construction here: Go 1.24.9
// (go.mod / runners / CI) roots t.TempDir() in TMPDIR with uncapped test names
// (ignoring GOTMPDIR), while Go >=1.26 reads GOTMPDIR and caps names at 64
// bytes. Executing `go test` on this package measures the active toolchain's
// real t.TempDir() path and binds control.sock against the kernel 107-octet
// AF_UNIX sun_path limit.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func resolveGoBinary() (string, error) {
	if goroot := runtime.GOROOT(); goroot != "" {
		cand := filepath.Join(goroot, "bin", "go")
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, nil
		}
	}
	return exec.LookPath("go")
}

func resolvePackageDir() (string, error) {
	if _, self, _, ok := runtime.Caller(0); ok && filepath.IsAbs(self) {
		dir := filepath.Dir(self)
		if info, err := os.Stat(filepath.Join(dir, "canary_test.go")); err == nil && !info.IsDir() {
			return dir, nil
		}
	}
	for _, cand := range []string{".", filepath.Join("scripts", "sunpath-canary")} {
		if info, err := os.Stat(filepath.Join(cand, "canary_test.go")); err == nil && !info.IsDir() {
			return filepath.Abs(cand)
		}
	}
	return "", errors.New("cannot locate scripts/sunpath-canary package directory")
}

func main() {
	pkgDir, err := resolvePackageDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "sunpath-canary: %v\n", err)
		os.Exit(2)
	}
	goBin, err := resolveGoBinary()
	if err != nil {
		fmt.Fprintf(os.Stderr, "sunpath-canary: resolve go binary: %v\n", err)
		os.Exit(2)
	}
	var out bytes.Buffer
	cmd := exec.Command(
		goBin,
		"test",
		"-json=false",
		"-count=1",
		"-v",
		"-skip=",
		"-run", "^TestSunpathCanaryBindsControlSockUnderPinnedGoTmp16494XXXXXXXXXX$",
		".",
	)
	cmd.Dir = pkgDir
	cmd.Stdout = &out
	cmd.Stderr = &out
	err = cmd.Run()
	if err != nil {
		os.Stderr.Write(out.Bytes())
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "sunpath-canary: exec %s test: %v\n", goBin, err)
		os.Exit(2)
	}
	os.Stdout.Write(out.Bytes())
	if !strings.Contains(out.String(), "sunpath-canary: bound ") {
		fmt.Fprintln(os.Stderr, "sunpath-canary: go test exited 0 without binding control.sock (was the canary skipped?)")
		os.Exit(1)
	}
}
