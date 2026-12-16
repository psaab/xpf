package frr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestBGPUnreadableAuthKeyFileExcludesNeighborFailClosed20004 verifies that
// when a BGP neighbor configures authentication-key-file and the file is
// missing, unreadable, or rejected on a tolerant boot/HA-sync compile,
// AuthPasswordUnresolved is stamped and FRR rendering fails closed by omitting
// the entire neighbor (declaration, AF activation, route-reflector-client,
// and BFD), while valid key-file and unauthenticated neighbors render normally
// (#20004).
func TestBGPUnreadableAuthKeyFileExcludesNeighborFailClosed20004(t *testing.T) {
	dir := t.TempDir()
	validKeyPath := filepath.Join(dir, "valid.key")
	if err := os.WriteFile(validKeyPath, []byte("ValidMd5Secret20004\n"), 0o600); err != nil {
		t.Fatalf("write valid key file: %v", err)
	}
	missingKeyPath := filepath.Join(dir, "missing.key")

	cfgText := `routing-options {
    autonomous-system 65001;
}
protocols {
    bgp {
        group external {
            type external;
            neighbor 10.0.0.1 {
                peer-as 65002;
                authentication-key-file "` + missingKeyPath + `";
                family inet { unicast; }
                bfd-liveness-detection { minimum-interval 300; multiplier 3; }
            }
            neighbor 10.0.0.2 {
                peer-as 65003;
                authentication-key-file "` + validKeyPath + `";
                family inet { unicast; }
                bfd-liveness-detection { minimum-interval 300; multiplier 3; }
            }
            neighbor 10.0.0.3 {
                peer-as 65004;
                family inet { unicast; }
            }
        }
    }
}
`
	tree, errs := config.NewParser(cfgText).Parse()
	if len(errs) != 0 {
		t.Fatalf("parse: %v", errs)
	}

	// Strict compile must still reject the missing key file.
	if _, err := config.CompileConfig(tree); err == nil {
		t.Fatal("strict CompileConfig unexpectedly accepted missing authentication-key-file")
	}

	// Tolerant boot/HA-sync compile must succeed with a warning and mark the
	// unresolved neighbor.
	compiled, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	foundWarn := false
	for _, w := range compiled.Warnings {
		if strings.Contains(w, "10.0.0.1") && strings.Contains(w, "authentication-key-file") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("expected lenient warning naming 10.0.0.1 authentication-key-file, got warnings=%v", compiled.Warnings)
	}

	var n1 *config.BGPNeighbor
	for _, n := range compiled.Protocols.BGP.Neighbors {
		if n.Address == "10.0.0.1" {
			n1 = n
			break
		}
	}
	if n1 == nil || !n1.AuthPasswordUnresolved || n1.AuthPassword.Reveal() != "" {
		t.Fatalf("neighbor 10.0.0.1 = %+v, want AuthPasswordUnresolved=true and empty AuthPassword", n1)
	}

	logs := captureLogs19296(t)
	m := New()
	got := m.generateProtocols(nil, nil, compiled.Protocols.BGP, nil, nil, "", 0, nil, nil)

	// Unresolved neighbor must be completely absent (no remote-as, no activate, no BFD peer).
	if strings.Contains(got, "10.0.0.1") {
		t.Fatalf("unresolved-key-file BGP neighbor 10.0.0.1 leaked into rendered FRR config:\n%s", got)
	}
	// Valid key-file neighbor must render with TCP-MD5 password, activation, and BFD.
	for _, want := range []string{
		" neighbor 10.0.0.2 remote-as 65003\n",
		" neighbor 10.0.0.2 password ValidMd5Secret20004\n",
		"  neighbor 10.0.0.2 activate\n",
		" peer 10.0.0.2",
		" neighbor 10.0.0.3 remote-as 65004\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("healthy BGP neighbor missing %q:\n%s", want, got)
		}
	}
	if !strings.Contains(logs.String(), "20004") || !strings.Contains(logs.String(), "10.0.0.1") {
		t.Errorf("expected #20004 warning naming 10.0.0.1 in logs, got %q", logs.String())
	}

	// Direct renderBGP16125 belt must also exclude AuthPasswordUnresolved peers
	// (including route-reflector-client and BFD).
	var direct strings.Builder
	bfd := &bfdSection{}
	m.renderBGP16125(&direct, &config.BGPConfig{LocalAS: 65001}, []*config.BGPNeighbor{
		{
			Address:                "10.0.0.9",
			PeerAS:                 65001,
			FamilyInet:             true,
			RouteReflectorClient:   true,
			BFD:                    true,
			AuthPasswordUnresolved: true,
		},
	}, "", "", 0, nil, nil, nil, nil, nil, false, bfd)
	if strings.Contains(direct.String(), "10.0.0.9") {
		t.Fatalf("direct renderBGP16125 leaked unresolved-key-file neighbor 10.0.0.9:\n%s", direct.String())
	}
	if len(bfd.peers) != 0 {
		t.Fatalf("direct renderBGP16125 emitted BFD peer for unresolved neighbor: %+v", bfd.peers)
	}
}
