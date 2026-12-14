package daemon

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/routing"
)

type stubEVPNLocalExportDP19809 struct {
	dataplane.RuntimeDataPlane
	mu   sync.Mutex
	rows []dpuserspace.EvpnLocalMacExportStatus
}

func (s *stubEVPNLocalExportDP19809) ExportLocalBridgeMACs(_ string, _ uint32) ([]dpuserspace.EvpnLocalMacExportStatus, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]dpuserspace.EvpnLocalMacExportStatus(nil), s.rows...), false, nil
}

type stubEVPNLocalBackend19809 struct {
	mu         sync.Mutex
	programmed map[[6]byte]bool
}

func (b *stubEVPNLocalBackend19809) ResolveTargets(_ context.Context, domains []routing.EVPNLocalExportDomain) (map[uint32]routing.EVPNLocalFDBTarget, error) {
	out := make(map[uint32]routing.EVPNLocalFDBTarget, len(domains))
	for _, d := range domains {
		out[d.VNI] = routing.EVPNLocalFDBTarget{
			VNI:           d.VNI,
			BridgeDomain:  d.BridgeDomain,
			BridgeIfindex: 100,
			VxlanIfindex:  101,
			LocalIfindex:  102,
			LocalPortName: "bdl10100",
		}
	}
	return out, nil
}

func (b *stubEVPNLocalBackend19809) ListBridgeFDB(_ context.Context) ([]routing.EVPNLocalFDBEntry, error) {
	return nil, nil
}

func (b *stubEVPNLocalBackend19809) ProgramLocalMAC(_ context.Context, _ routing.EVPNLocalFDBTarget, mac [6]byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.programmed == nil {
		b.programmed = make(map[[6]byte]bool)
	}
	b.programmed[mac] = true
	return nil
}

func (b *stubEVPNLocalBackend19809) WithdrawLocalMAC(_ context.Context, _ routing.EVPNLocalFDBTarget, mac [6]byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.programmed, mac)
	return nil
}

func TestDaemonEVPNLocalExportLifecycle19809(t *testing.T) {
	dp := &stubEVPNLocalExportDP19809{
		rows: []dpuserspace.EvpnLocalMacExportStatus{
			{BridgeDomain: "bd100", VNI: 10100, MAC: "02:aa:bb:cc:dd:01", Interface: "ge-0/0/1.0"},
		},
	}
	d := &Daemon{daemonCtx: context.Background()}
	d.setDataplane(dp)
	d.initEVPNMirror()
	if d.evpnExporter == nil {
		t.Fatalf("initEVPNMirror must initialize d.evpnExporter")
	}

	// Replace exporter backend with in-memory stub so no host netlink is touched.
	backend := &stubEVPNLocalBackend19809{}
	d.evpnExporter = routing.NewEVPNLocalMACExporter(
		daemonEVPNLocalMACSourceAdapter19809{d: d},
		backend,
		20*time.Millisecond,
		d.evpnLocalExportActive,
		d.evpnMirror.SetExportedLocalMACs,
	)
	defer d.evpnExporter.Stop()
	defer d.evpnMirror.Stop()

	// Unconfigured: stays completely idle.
	d.reconcileEVPNMirror(&config.Config{})
	if d.evpnExporter.Running() {
		t.Fatalf("evpnExporter must remain idle when EVPN is unconfigured")
	}

	// Standalone mode: evpnLocalExportActive returns true.
	if !d.evpnLocalExportActive(0) || !d.evpnLocalExportActive(1) {
		t.Fatalf("standalone daemon must permit local EVPN MAC export")
	}

	// Enable EVPN bridge domain -> starts exporter and exports local MAC.
	cfg := &config.Config{
		Protocols: config.ProtocolsConfig{
			EVPN: &config.EVPNConfig{Encapsulation: "vxlan", ExtendedVNIAll: true},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				Name: "bd100",
				VXLAN: &config.BridgeVXLANConfig{
					VNI:           10100,
					SourceAddress: "10.255.0.1",
				},
			},
		},
	}
	d.reconcileEVPNMirror(cfg)
	if !d.evpnExporter.Running() {
		t.Fatalf("evpnExporter should be running after EVPN commit")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := d.evpnExporter.ExportedSnapshot()
		if len(snap[10100]) == 1 && snap[10100][0] == "02:aa:bb:cc:dd:01" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if snap := d.evpnExporter.ExportedSnapshot(); len(snap[10100]) != 1 {
		t.Fatalf("expected exported local MAC in daemon snapshot, got %+v", snap)
	}
	backend.mu.Lock()
	progCount := len(backend.programmed)
	backend.mu.Unlock()
	if progCount != 1 {
		t.Fatalf("expected 1 MAC programmed on backend, got %d", progCount)
	}

	// Remove EVPN config -> stops exporter and retires exported MAC from backend.
	d.reconcileEVPNMirror(&config.Config{})
	if d.evpnExporter.Running() {
		t.Fatalf("evpnExporter must stop when EVPN config is removed")
	}
	if snap := d.evpnExporter.ExportedSnapshot(); len(snap) != 0 {
		t.Fatalf("expected all exported local MACs retired on EVPN disable, got %+v", snap)
	}
	backend.mu.Lock()
	progAfter := len(backend.programmed)
	backend.mu.Unlock()
	if progAfter != 0 {
		t.Fatalf("expected backend programmed MACs retired on EVPN disable, got %d", progAfter)
	}
}
