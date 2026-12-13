package cli

import (
	"bytes"
	"io"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/pcp"
)

func captureStdout19582(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(&buf, r)
		close(done)
	}()
	runErr := fn()
	_ = w.Close()
	os.Stdout = orig
	<-done
	_ = r.Close()
	return buf.String(), runErr
}

func TestShowAndClearSecurityNATPCP19582(t *testing.T) {
	store, err := configstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	c := New(store, nil, nil, nil, nil, nil, nil, nil, nil, nil)

	var clearedAddr netip.Addr
	clearCalls := 0
	c.SetPCPCallbacks(
		func() *pcp.Stats {
			var st pcp.Stats
			st.Requests = 4
			st.Map = 3
			st.Announce = 1
			st.Responses[pcp.ResultSuccess] = 4
			st.Created = 2
			st.Active = 1
			st.Epoch = 90
			return &st
		},
		func() []pcp.LeaseInfo {
			return []pcp.LeaseInfo{{
				Opcode:   pcp.OpMap,
				Proto:    17,
				VRF:      101,
				Pool:     "pool1",
				Internal: netip.MustParseAddrPort("100.64.0.10:5060"),
				External: netip.MustParseAddrPort("203.0.113.10:45000"),
				Client:   netip.MustParseAddr("100.64.0.10"),
				Expires:  time.Now().Add(2 * time.Minute),
			}}
		},
		func(inside netip.Addr) int {
			clearCalls++
			clearedAddr = inside
			return 1
		},
	)

	out, err := captureStdout19582(t, func() error { return c.handleShowNAT([]string{"pcp"}) })
	if err != nil {
		t.Fatalf("show security nat pcp: %v", err)
	}
	for _, want := range []string{
		"PCP Statistics (Epoch: 90s, Active mappings: 1):",
		"Requests: total=4 announce=1 map=3 peer=0",
		"100.64.0.10:5060",
		"203.0.113.10:45000",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("show security nat pcp output missing %q:\n%s", want, out)
		}
	}

	out, err = captureStdout19582(t, func() error { return c.handleShowNAT([]string{"pcp", "mappings"}) })
	if err != nil {
		t.Fatalf("show security nat pcp mappings: %v", err)
	}
	if !strings.Contains(out, "Active PCP Mappings (1):") || !strings.Contains(out, "101") {
		t.Errorf("mappings output missing expected row:\n%s", out)
	}

	out, err = captureStdout19582(t, func() error { return c.handleShowNAT([]string{"pcp", "statistics"}) })
	if err != nil {
		t.Fatalf("show security nat pcp statistics: %v", err)
	}
	if !strings.Contains(out, "SUCCESS=4") || !strings.Contains(out, "created=2") {
		t.Errorf("statistics output missing counters:\n%s", out)
	}

	if err := c.handleShowNAT([]string{"pcp", "bogus"}); err == nil {
		t.Fatal("expected usage error on unknown subcommand")
	}

	out, err = captureStdout19582(t, func() error { return c.handleClearSecurity([]string{"nat", "pcp"}) })
	if err != nil {
		t.Fatalf("clear security nat pcp: %v", err)
	}
	if clearCalls != 1 || clearedAddr.IsValid() || !strings.Contains(out, "Cleared 1 PCP mapping(s)") {
		t.Fatalf("clear all: calls=%d addr=%v out=%q", clearCalls, clearedAddr, out)
	}

	out, err = captureStdout19582(t, func() error { return c.handleClearSecurity([]string{"nat", "pcp", "address", "100.64.0.10"}) })
	if err != nil {
		t.Fatalf("clear security nat pcp address: %v", err)
	}
	if clearCalls != 2 || clearedAddr != netip.MustParseAddr("100.64.0.10") || !strings.Contains(out, "for 100.64.0.10") {
		t.Fatalf("clear address: calls=%d addr=%v out=%q", clearCalls, clearedAddr, out)
	}

	if err := c.handleClearSecurity([]string{"nat", "pcp", "address", "not-an-ip"}); err == nil {
		t.Fatal("expected error on invalid IP address")
	}
}
