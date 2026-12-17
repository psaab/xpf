package upgrade

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestAptGetWithContextBoundsVerboseOutput20926 verifies #20926:
// a verbose apt-get purge stub writing many times the output cap across both
// stdout and stderr before failing must have its retained diagnostic capped,
// report omitted byte counts, preserve the final sentinel and exit cause, while
// small output remains complete.
func TestAptGetWithContextBoundsVerboseOutput20926(t *testing.T) {
	dir := t.TempDir()
	origBin := kernelAptGetBin
	origLimit := kernelAptPurgeOutputLimit
	t.Cleanup(func() {
		kernelAptGetBin = origBin
		kernelAptPurgeOutputLimit = origLimit
	})

	const testLimit = 1024
	kernelAptPurgeOutputLimit = testLimit

	verboseStub := filepath.Join(dir, "apt-verbose.sh")
	script := `#!/bin/sh
i=0
while [ $i -lt 200 ]; do
  printf 'STDOUT-NOISE-LINE-%04d-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n' "$i"
  printf 'STDERR-NOISE-LINE-%04d-yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy\n' "$i" >&2
  i=$((i + 1))
done
echo "FINAL-SENTINEL-20926-ERR" >&2
exit 17
`
	if err := os.WriteFile(verboseStub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	kernelAptGetBin = verboseStub

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := aptGetWithContext(ctx, 2*time.Second, "purge", "-y", "linux-image-test")
	if err == nil {
		t.Fatal("expected non-zero exit error from verbose stub")
	}
	msg := err.Error()
	if !strings.Contains(msg, "exit status 17") {
		t.Fatalf("error missing original exit cause: %q", msg)
	}
	if !strings.Contains(msg, "FINAL-SENTINEL-20926-ERR") {
		t.Fatalf("error missing final sentinel: %q", msg)
	}
	if !strings.Contains(msg, "bytes omitted") {
		t.Fatalf("error missing omitted-bytes indicator: %q", msg)
	}
	if len(msg) > testLimit+512 {
		t.Fatalf("error length = %d, exceeds bounded cap (~%d)", len(msg), testLimit)
	}

	// Small diagnostic output must remain complete with zero omission marker.
	smallStub := filepath.Join(dir, "apt-small.sh")
	if err := os.WriteFile(smallStub, []byte("#!/bin/sh\necho 'SMALL-DIAG-20926' >&2\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	kernelAptGetBin = smallStub
	err = aptGetWithContext(ctx, 2*time.Second, "purge", "-y", "linux-image-small")
	if err == nil {
		t.Fatal("expected non-zero exit error from small stub")
	}
	if !strings.Contains(err.Error(), "SMALL-DIAG-20926") || strings.Contains(err.Error(), "bytes omitted") {
		t.Fatalf("small diagnostic unexpectedly truncated or missing: %q", err.Error())
	}
}
