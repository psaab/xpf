package grpcapi

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/pcp"
)

func TestShowNATPCPListenerTruthfulness20193(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			NAT: config.NATConfig{
				PCP: &config.PCPConfig{
					Enabled:          true,
					ListenPort:       5351,
					ListenInterfaces: []string{"ge-0/0/1.0"},
				},
			},
		},
	}

	// Zero active sockets must render NOT LISTENING, never a healthy enabled banner.
	var downBuf strings.Builder
	sDown := &Server{
		pcpStatsFn: func() *pcp.Stats {
			return &pcp.Stats{
				ListenerStateKnown: true,
				BindingsDesired:    1,
				BindingsActive:     0,
				BindingsFailed:     1,
				ListenerRetrying:   true,
			}
		},
	}
	sDown.showNATPCP(cfg, &downBuf, "summary")
	if !strings.Contains(downBuf.String(), "NOT LISTENING") {
		t.Fatalf("zero-active showNATPCP must mark NOT LISTENING, got:\n%s", downBuf.String())
	}

	// Partial binding must render DEGRADED.
	var degBuf strings.Builder
	sDeg := &Server{
		pcpStatsFn: func() *pcp.Stats {
			return &pcp.Stats{
				ListenerStateKnown: true,
				BindingsDesired:    2,
				BindingsActive:     1,
				BindingsFailed:     1,
				ListenerRetrying:   true,
			}
		},
	}
	sDeg.showNATPCP(cfg, &degBuf, "summary")
	if !strings.Contains(degBuf.String(), "DEGRADED") {
		t.Fatalf("partial-active showNATPCP must mark DEGRADED, got:\n%s", degBuf.String())
	}

	// Healthy listener renders cleanly without NOT LISTENING / DEGRADED.
	var okBuf strings.Builder
	sOK := &Server{
		pcpStatsFn: func() *pcp.Stats {
			return &pcp.Stats{
				ListenerStateKnown: true,
				BindingsDesired:    1,
				BindingsActive:     1,
			}
		},
	}
	sOK.showNATPCP(cfg, &okBuf, "summary")
	if strings.Contains(okBuf.String(), "NOT LISTENING") || strings.Contains(okBuf.String(), "DEGRADED") {
		t.Fatalf("healthy showNATPCP must not claim down/degraded, got:\n%s", okBuf.String())
	}
}
