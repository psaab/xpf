//go:build linux

package nicstats

import (
	"testing"
	"unsafe"
)

func TestCStringAndIfreqLayout_19588(t *testing.T) {
	// Embedded NUL followed by stale non-zero bytes must truncate at first NUL.
	raw := []byte("mlx5_core\x00garbage\x00\x00")
	if got := cString(raw); got != "mlx5_core" {
		t.Fatalf("cString = %q, want %q", got, "mlx5_core")
	}
	if got := cString([]byte("exact32byteswithoutanynullbytes!")); got != "exact32byteswithoutanynullbytes!" {
		t.Fatalf("cString without NUL = %q", got)
	}
	var ifr ifreqEthtool
	if unsafe.Offsetof(ifr.data) != 16 {
		t.Fatalf("ifreqEthtool.data offset = %d, want 16", unsafe.Offsetof(ifr.data))
	}
	if unsafe.Sizeof(ifr) < 40 {
		t.Fatalf("ifreqEthtool size = %d, want >= 40", unsafe.Sizeof(ifr))
	}
}
