package logging

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
)

// TestScreenDefaultSessionLimitLockstepWithRust_19317 pins the cross-language
// contract for #19317: Rust event_emit.rs emits SCREEN_DEFAULT_SESSION_LIMIT_SRC
// = 1 << 21 for "default-session-limit-src", distinct from configured screen
// SCREEN_SESSION_LIMIT_SRC = 1 << 15 ("session-limit-src").
func TestScreenDefaultSessionLimitLockstepWithRust_19317(t *testing.T) {
	src := filepath.Join("..", "..", "userspace-dp", "src", "afxdp", "event_emit.rs")
	body, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	re := regexp.MustCompile(`(?m)const\s+SCREEN_DEFAULT_SESSION_LIMIT_SRC\s*:\s*u32\s*=\s*1\s*<<\s*([0-9]+)\s*;`)
	m := re.FindSubmatch(body)
	if m == nil {
		t.Fatalf("could not find SCREEN_DEFAULT_SESSION_LIMIT_SRC in %s", src)
	}
	shift, err := strconv.Atoi(string(m[1]))
	if err != nil {
		t.Fatalf("invalid SCREEN_DEFAULT_SESSION_LIMIT_SRC shift %q: %v", string(m[1]), err)
	}
	if shift != 21 {
		t.Fatalf("Rust SCREEN_DEFAULT_SESSION_LIMIT_SRC shift = %d, want 21", shift)
	}
	rustBit := uint32(1) << uint(shift)
	if rustBit == dataplane.ScreenSessionLimitSrc {
		t.Fatalf("default source session quota bit must not alias ScreenSessionLimitSrc")
	}
	if !strings.Contains(string(body), `"default-session-limit-src" => SCREEN_DEFAULT_SESSION_LIMIT_SRC`) {
		t.Fatalf("%s must map \"default-session-limit-src\" => SCREEN_DEFAULT_SESSION_LIMIT_SRC", src)
	}

	const wantName = "default source session quota"
	if got := screenFlagNames[rustBit]; got != wantName {
		t.Errorf("logging screenFlagNames[1<<21] = %q, want %q", got, wantName)
	}
	if got := dataplane.ScreenFlagNames[rustBit]; got != wantName {
		t.Errorf("dataplane.ScreenFlagNames[1<<21] = %q, want %q", got, wantName)
	}
	if got := screenFlagName(rustBit); got != wantName {
		t.Errorf("screenFlagName(1<<21) = %q, want %q", got, wantName)
	}
	if screenFlagName(rustBit) == screenFlagName(dataplane.ScreenSessionLimitSrc) {
		t.Errorf("default source session quota display name must differ from configured screen session limit")
	}
}
