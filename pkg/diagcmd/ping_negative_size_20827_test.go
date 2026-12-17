package diagcmd

import (
	"math"
	"strconv"
	"testing"
)

func TestParsePingOptionsRejectsNegativeSizes20827(t *testing.T) {
	// Negative values including -4294967295 (which narrows to int32(1) on
	// 64-bit) and MinInt32-1 must be rejected before narrowing.
	for _, bad := range []string{
		"-4294967295",
		strconv.FormatInt(int64(math.MinInt32)-1, 10),
		"-1",
		"-64",
	} {
		if got, err := ParsePingOptions([]string{"192.0.2.1", "size", bad}); err == nil {
			t.Fatalf("ParsePingOptions(size %s) succeeded (%+v), want error", bad, got)
		}
	}

	// Explicit zero control: preserved with SizeSet=true.
	p0, err := ParsePingOptions([]string{"192.0.2.1", "size", "0"})
	if err != nil || !p0.SizeSet || p0.Size != 0 {
		t.Fatalf("explicit size 0 = (%+v, %v), want Size=0 SizeSet=true", p0, err)
	}

	// Small positive and positive max-clamp controls.
	p64, err := ParsePingOptions([]string{"192.0.2.1", "size", "64"})
	if err != nil || !p64.SizeSet || p64.Size != 64 {
		t.Fatalf("size 64 = (%+v, %v), want Size=64 SizeSet=true", p64, err)
	}
	pMax, err := ParsePingOptions([]string{"192.0.2.1", "size", "999999"})
	if err != nil || !pMax.SizeSet || pMax.Size != MaxPingSize {
		t.Fatalf("size 999999 = (%+v, %v), want Size=%d SizeSet=true", pMax, err, MaxPingSize)
	}
}
