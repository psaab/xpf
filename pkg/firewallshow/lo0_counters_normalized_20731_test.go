package firewallshow

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	xnft "github.com/psaab/xpf/pkg/nftables"
)

// TestWriteLo0KernelCountersJoinsNormalizedNamesAndMergesCollisions20731
// verifies #20731: raw filter rendering must join authored `then count` names
// through the producer's nftables encoder/parser so normalized names (like
// `colon:c` -> `colon_c`) are displayed rather than dropped, bare-safe names
// remain byte-unchanged, unrelated kernel counters are skipped, and colliding
// authored names sharing one normalized kernel object render once clearly.
func TestWriteLo0KernelCountersJoinsNormalizedNamesAndMergesCollisions20731(t *testing.T) {
	parsedCount := func(authored string, pkts, bytes uint64) xnft.Lo0Count {
		t.Helper()
		norm, ok := xnft.ParseLo0CounterName(xnft.Lo0CounterName(authored))
		if !ok {
			t.Fatalf("ParseLo0CounterName(Lo0CounterName(%q)) returned ok=false", authored)
		}
		return xnft.Lo0Count{Counter: norm, Packets: pkts, Bytes: bytes}
	}

	t.Run("normalized_colon_name_bare_name_and_unrelated_control", func(t *testing.T) {
		filter := &config.FirewallFilter{
			Name: "protect-re",
			Terms: []*config.FirewallFilterTerm{
				{Name: "t-colon", Count: "colon:c"},
				{Name: "t-bare", Count: "ssh-deny"},
			},
		}
		counts := []xnft.Lo0Count{
			parsedCount("colon:c", 11, 1100),
			parsedCount("ssh-deny", 22, 2200),
			parsedCount("unrelated-other", 99, 9900),
		}
		var buf strings.Builder
		WriteLo0KernelCounters(&buf, filter, counts)
		out := buf.String()

		if !strings.Contains(out, "Kernel lo0 counter colon:c (nft object colon_c): 11 packets, 1100 bytes") {
			t.Fatalf("normalized counter colon:c missing or mislabelled:\n%s", out)
		}
		if !strings.Contains(out, "Kernel lo0 counter ssh-deny: 22 packets, 2200 bytes") {
			t.Fatalf("bare-safe counter ssh-deny altered:\n%s", out)
		}
		if strings.Contains(out, "unrelated-other") {
			t.Fatalf("unrelated counter leaked into filter output:\n%s", out)
		}
	})

	t.Run("colliding_authored_names_render_one_shared_aggregate", func(t *testing.T) {
		filter := &config.FirewallFilter{
			Name: "protect-re",
			Terms: []*config.FirewallFilterTerm{
				{Name: "t1", Count: "colon:c"},
				{Name: "t2", Count: "colon/c"},
			},
		}
		counts := []xnft.Lo0Count{
			parsedCount("colon:c", 42, 4200),
		}
		var buf strings.Builder
		WriteLo0KernelCounters(&buf, filter, counts)
		out := buf.String()

		if got := strings.Count(out, "Kernel lo0 counter "); got != 1 {
			t.Fatalf("expected 1 merged counter row, got %d:\n%s", got, out)
		}
		if !strings.Contains(out, "Kernel lo0 counter colon_c (shared by colon:c, colon/c): 42 packets, 4200 bytes") {
			t.Fatalf("colliding pair label unexpected:\n%s", out)
		}
	})
}
