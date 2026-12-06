package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

const (
	// maxSunPath is Linux sockaddr_un.sun_path capacity minus the NUL terminator.
	maxSunPath = 107
	// maxMkdirTempRandDigits is the maximum decimal width of os.MkdirTemp's
	// uint32 random suffix (nextRandom in stdlib os/tempfile.go).
	maxMkdirTempRandDigits = 10
	// go126TempDirNameCap is the test-name truncation cap added to
	// testing.(*common).TempDir in Go 1.26. Go 1.24.9 does not cap names.
	go126TempDirNameCap = 64
	// canarySocketName matches the repo's active t.TempDir()/control.sock sites.
	canarySocketName = "control.sock"
)

func kernelMaxSunPath() int {
	var raw syscall.RawSockaddrUnix
	return len(raw.Path) - 1
}

// worstCaseSunPathLen inspects a real testing.T.TempDir() path
// (<effectiveRoot>/<sanitizedName><randDigits>/<seq>) and returns the actual
// socket path length, the worst-case length if MkdirTemp drew a full 10-digit
// uint32 random suffix, and the effective root directory chosen by the active
// Go toolchain (TMPDIR on Go <1.26, GOTMPDIR-else-TMPDIR on Go >=1.26).
func worstCaseSunPathLen(dir, testName, sockName string) (actualLen, worstLen int, effectiveRoot string, err error) {
	parent := filepath.Dir(dir)
	effectiveRoot = filepath.Dir(parent)
	baseDir := filepath.Base(parent)
	if effectiveRoot == "" || parent == dir || baseDir == "" || baseDir == "." || baseDir == string(filepath.Separator) {
		return 0, 0, "", fmt.Errorf("unexpected t.TempDir() layout %q", dir)
	}

	prefix := testName
	if !strings.HasPrefix(baseDir, prefix) && len(prefix) > go126TempDirNameCap {
		prefix = prefix[:go126TempDirNameCap]
	}
	if !strings.HasPrefix(baseDir, prefix) {
		return 0, 0, effectiveRoot, fmt.Errorf("t.TempDir() dir %q does not start with test prefix %q", baseDir, prefix)
	}
	randSuffix := strings.TrimPrefix(baseDir, prefix)
	if len(randSuffix) == 0 {
		return 0, 0, effectiveRoot, fmt.Errorf("t.TempDir() dir %q has empty random suffix after %q", baseDir, prefix)
	}
	for i := 0; i < len(randSuffix); i++ {
		if randSuffix[i] < '0' || randSuffix[i] > '9' {
			return 0, 0, effectiveRoot, fmt.Errorf("t.TempDir() random suffix %q in %q is not decimal", randSuffix, baseDir)
		}
	}

	sock := filepath.Join(dir, sockName)
	actualLen = len(sock)
	pad := 0
	if len(randSuffix) < maxMkdirTempRandDigits {
		pad = maxMkdirTempRandDigits - len(randSuffix)
	}
	worstLen = actualLen + pad
	return actualLen, worstLen, effectiveRoot, nil
}

// TestSunpathCanaryBindsControlSockUnderPinnedGoTmp16494XXXXXXXXXX is the
// executed AF_UNIX sun_path canary (#16494, #19552). Its exact 64-byte test
// name exercises the active Go toolchain's REAL testing.T.TempDir() under the
// caller's effective TMPDIR and GOTMPDIR:
//   - Go 1.24.9 (go.mod / runners / CI): t.TempDir() roots in TMPDIR (ignoring
//     GOTMPDIR) with uncapped names.
//   - Go >=1.26: t.TempDir() roots in GOTMPDIR (falling back to TMPDIR) and
//     caps names at 64 bytes.
//
// Both the deterministic worst-case 10-digit length and an actual kernel
// net.Listen("unix", ...) bind must stay within the 107-octet sun_path limit.
func TestSunpathCanaryBindsControlSockUnderPinnedGoTmp16494XXXXXXXXXX(t *testing.T) {
	if got := kernelMaxSunPath(); got != maxSunPath {
		t.Fatalf("sunpath-canary: kernel sockaddr_un.sun_path limit = %d, want %d", got, maxSunPath)
	}
	if got := len(t.Name()); got != go126TempDirNameCap {
		t.Fatalf("sunpath-canary: test name %q is %d bytes, want exact %d bytes", t.Name(), got, go126TempDirNameCap)
	}

	dir := t.TempDir()
	actualLen, worstLen, effectiveRoot, err := worstCaseSunPathLen(dir, t.Name(), canarySocketName)
	if err != nil {
		t.Fatalf("sunpath-canary: inspect t.TempDir() %q: %v", dir, err)
	}
	sock := filepath.Join(dir, canarySocketName)
	if actualLen > maxSunPath || worstLen > maxSunPath {
		t.Fatalf(
			"sunpath-canary: socket path %q is %d octets (worst-case 10-digit random %d), over the %d-octet AF_UNIX sun_path limit (go=%s root=%q TMPDIR=%q GOTMPDIR=%q)",
			sock, actualLen, worstLen, maxSunPath, runtime.Version(), effectiveRoot, os.Getenv("TMPDIR"), os.Getenv("GOTMPDIR"),
		)
	}

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf(
			"sunpath-canary: bind %q (%d octets, worst-case %d/%d, go=%s root=%q TMPDIR=%q GOTMPDIR=%q): %v",
			sock, actualLen, worstLen, maxSunPath, runtime.Version(), effectiveRoot, os.Getenv("TMPDIR"), os.Getenv("GOTMPDIR"), err,
		)
	}
	defer ln.Close()
	t.Logf(
		"sunpath-canary: bound %q (%d octets, worst-case %d/%d, go=%s root=%q TMPDIR=%q GOTMPDIR=%q)",
		sock, actualLen, worstLen, maxSunPath, runtime.Version(), effectiveRoot, os.Getenv("TMPDIR"), os.Getenv("GOTMPDIR"),
	)
}

func exactLenSocketPath(dir string, targetLen int, fill byte) string {
	need := targetLen - len(dir) - 1 // -1 for filepath.Separator
	if need >= 6 {
		return filepath.Join(dir, strings.Repeat(string(fill), need-5)+".sock")
	}
	return filepath.Join(dir, strings.Repeat(string(fill), need))
}

func TestSunpathCanaryKernelRejectsOver107Octets19552(t *testing.T) {
	if got := kernelMaxSunPath(); got != maxSunPath {
		t.Fatalf("kernel sockaddr_un.sun_path limit = %d, want %d", got, maxSunPath)
	}
	dir := t.TempDir()

	// Tight positive boundary: an exact 107-octet socket path must bind when
	// dir leaves room for at least a 1-byte filename.
	if len(dir)+2 <= maxSunPath {
		sock107 := exactLenSocketPath(dir, maxSunPath, 'a')
		if len(sock107) != maxSunPath {
			t.Fatalf("constructed 107-octet path %q has len %d, want %d", sock107, len(sock107), maxSunPath)
		}
		ln, err := net.Listen("unix", sock107)
		if err != nil {
			t.Fatalf("kernel failed to bind exact %d-octet AF_UNIX path %q: %v", maxSunPath, sock107, err)
		}
		ln.Close()
	}

	// Tight negative boundary: an exact 108-octet socket path (or >=108 if dir
	// itself already exceeds 106) must fail with EINVAL.
	var sock108 string
	if len(dir)+2 <= maxSunPath+1 {
		sock108 = exactLenSocketPath(dir, maxSunPath+1, 'b')
		if len(sock108) != maxSunPath+1 {
			t.Fatalf("constructed 108-octet path %q has len %d, want %d", sock108, len(sock108), maxSunPath+1)
		}
	} else {
		sock108 = filepath.Join(dir, "b.sock")
	}
	ln, err := net.Listen("unix", sock108)
	if err == nil {
		ln.Close()
		t.Fatalf("kernel unexpectedly bound %d-octet AF_UNIX path %q (limit %d)", len(sock108), sock108, maxSunPath)
	}
	if !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("expected EINVAL binding %d-octet AF_UNIX path %q, got %v", len(sock108), sock108, err)
	}
}

func TestSunpathCanaryWorstCaseLengthMath19552(t *testing.T) {
	name64 := "TestSunpathCanaryBindsControlSockUnderPinnedGoTmp16494XXXXXXXXXX"
	name72 := name64 + "YYYYYYYY"

	tests := []struct {
		name       string
		dir        string
		testName   string
		wantActual int
		wantWorst  int
		wantRoot   string
		wantErr    bool
	}{
		{
			name:       "10-digit random under /wtgt",
			dir:        "/wtgt/" + name64 + "3191902123/001",
			testName:   name64,
			wantActual: 97,
			wantWorst:  97,
			wantRoot:   "/wtgt",
		},
		{
			name:       "9-digit random adds 1-byte worst-case pad",
			dir:        "/work/lane-12345/tmp/" + name64 + "123456789/001",
			testName:   name64,
			wantActual: 111,
			wantWorst:  112,
			wantRoot:   "/work/lane-12345/tmp",
		},
		{
			name:       "Go 1.24 uncapped >64-char name",
			dir:        "/wtgt/" + name72 + "1234567890/001",
			testName:   name72,
			wantActual: 105,
			wantWorst:  105,
			wantRoot:   "/wtgt",
		},
		{
			name:       "Go 1.26 64-byte capped >64-char name",
			dir:        "/wtgt/" + name64 + "123456789/001",
			testName:   name72,
			wantActual: 96,
			wantWorst:  97,
			wantRoot:   "/wtgt",
		},
		{
			name:     "non-decimal suffix fails closed",
			dir:      "/wtgt/" + name64 + "notdigits/001",
			testName: name64,
			wantErr:  true,
		},
		{
			name:     "mismatched prefix fails closed",
			dir:      "/wtgt/OtherTest1234567890/001",
			testName: name64,
			wantErr:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			actual, worst, root, err := worstCaseSunPathLen(tc.dir, tc.testName, canarySocketName)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for dir %q, got actual=%d worst=%d root=%q", tc.dir, actual, worst, root)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for dir %q: %v", tc.dir, err)
			}
			if actual != tc.wantActual || worst != tc.wantWorst || root != tc.wantRoot {
				t.Fatalf("got (actual=%d, worst=%d, root=%q), want (actual=%d, worst=%d, root=%q)",
					actual, worst, root, tc.wantActual, tc.wantWorst, tc.wantRoot)
			}
		})
	}
}
