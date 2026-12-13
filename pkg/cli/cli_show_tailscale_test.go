package cli

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/tailscale"
)

func TestShowTailscaleStatusCLI(t *testing.T) {
	c := &CLI{}
	c.SetTailscaleStatusFn(func() tailscale.Status {
		return tailscale.Status{
			Enabled:           true,
			State:             "running",
			Interface:         "ts0",
			Hostname:          "edge-gw",
			ListenPort:        41641,
			DataplaneClaimed:  true,
			HAActive:          true,
			DirectPeers:       1,
			FastPathRxPackets: 42,
			FastPathTxPackets: 40,
			DiscoAdmitted:     3,
		}
	})

	capture := func(fn func() error) string {
		old := os.Stdout
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = w
		callErr := fn()
		_ = w.Close()
		os.Stdout = old
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		_ = r.Close()
		if callErr != nil {
			t.Fatalf("command failed: %v", callErr)
		}
		return buf.String()
	}

	out1 := capture(func() error { return c.handleShowServices([]string{"tailscale", "status"}) })
	out2 := capture(func() error { return c.handleShowTailscale([]string{"status"}) })
	for i, out := range []string{out1, out2} {
		for _, want := range []string{"Tailscale status (ts0):", "State:              running", "port 41641", "rx=42 pkts"} {
			if !strings.Contains(out, want) {
				t.Fatalf("output[%d] missing %q:\n%s", i, want, out)
			}
		}
	}
}
