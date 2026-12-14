package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestBuildDPIConfigSnapshotTransportOnly19632(t *testing.T) {
	cfg := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				CustomApps: map[string]*config.AppIDCustomApp{
					"tcp-only": {Name: "tcp-only", Protocol: "tcp"},
					"udp-only": {Name: "udp-only", Protocol: "udp"},
				},
			},
		},
	}
	snap := buildDPIConfigSnapshot(cfg)
	if snap == nil || len(snap.CustomSignatures) != 2 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	byName := make(map[string]DpiCustomSignatureSnapshot, 2)
	for _, s := range snap.CustomSignatures {
		byName[s.Name] = s
	}
	if byName["tcp-only"].IPProto != 6 || byName["tcp-only"].BaseProtocol != "" {
		t.Fatalf("tcp-only lowered to %+v, want IPProto=6 BaseProtocol=\"\"", byName["tcp-only"])
	}
	if byName["udp-only"].IPProto != 17 || byName["udp-only"].BaseProtocol != "" {
		t.Fatalf("udp-only lowered to %+v, want IPProto=17 BaseProtocol=\"\"", byName["udp-only"])
	}
}
