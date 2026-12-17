package appid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestRenderStatusAndStatisticsFileOnlyCustomSignatures20805(t *testing.T) {
	dir := t.TempDir()
	protoFile := filepath.Join(dir, "custom.protos")
	content := "host:\"alpha.example.com\",host:\"beta.example.com\"@CorpApp:enterprise\n"
	if err := os.WriteFile(protoFile, []byte(content), 0o600); err != nil {
		t.Fatalf("write protocols file: %v", err)
	}

	fileOnlyCfg := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				ProtocolsFile: protoFile,
			},
		},
	}

	var statusBuf, statsNoRuntimeBuf, statsUnavailRuntimeBuf, statsZeroRuntimeBuf strings.Builder
	RenderStatus(&statusBuf, fileOnlyCfg)
	RenderStatistics(&statsNoRuntimeBuf, fileOnlyCfg, nil)
	RenderStatistics(&statsUnavailRuntimeBuf, fileOnlyCfg, &DPIStats{Enabled: true})
	RenderStatistics(&statsZeroRuntimeBuf, fileOnlyCfg, &DPIStats{
		Enabled:             true,
		HasCustomSignatures: true,
		CustomSignatures:    0,
	})

	statusOut := statusBuf.String()
	if !strings.Contains(statusOut, "Custom L7 signatures:         2 configured") {
		t.Fatalf("RenderStatus did not report 2 configured file atoms:\n%s", statusOut)
	}
	if !strings.Contains(statusOut, "Custom L7 DPI signatures:    2") {
		t.Fatalf("RenderStatus catalog summary did not report 2:\n%s", statusOut)
	}

	statsNilOut := statsNoRuntimeBuf.String()
	if !strings.Contains(statsNilOut, "Custom L7 signatures:        2 configured") {
		t.Fatalf("RenderStatistics(nil) did not report 2 configured file atoms:\n%s", statsNilOut)
	}
	if !strings.Contains(statsNilOut, "(dataplane telemetry unavailable)") {
		t.Fatalf("RenderStatistics(nil) must report unavailable telemetry:\n%s", statsNilOut)
	}

	statsUnavailOut := statsUnavailRuntimeBuf.String()
	if !strings.Contains(statsUnavailOut, "Custom L7 signatures:        2 configured") ||
		!strings.Contains(statsUnavailOut, "Custom signatures loaded:    unavailable") {
		t.Fatalf("RenderStatistics(unpopulated runtime count) must keep configured=2 and runtime=unavailable:\n%s", statsUnavailOut)
	}

	statsZeroOut := statsZeroRuntimeBuf.String()
	if !strings.Contains(statsZeroOut, "Custom L7 signatures:        2 configured") ||
		!strings.Contains(statsZeroOut, "Custom signatures loaded:    0") {
		t.Fatalf("RenderStatistics(explicit runtime 0) must distinguish actual 0 from unavailable:\n%s", statsZeroOut)
	}

	// Single inline app control.
	inlineCfg := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				CustomApps: map[string]*config.AppIDCustomApp{
					"my-inline": {Name: "my-inline", Hostnames: []string{"inline.example.com"}},
				},
			},
		},
	}
	var inlineStatus, inlineStats strings.Builder
	RenderStatus(&inlineStatus, inlineCfg)
	RenderStatistics(&inlineStats, inlineCfg, nil)
	if !strings.Contains(inlineStatus.String(), "Custom L7 signatures:         1 configured") {
		t.Fatalf("inline control status expected 1 configured:\n%s", inlineStatus.String())
	}
	if !strings.Contains(inlineStats.String(), "Custom L7 signatures:        1 configured") {
		t.Fatalf("inline control statistics expected 1 configured:\n%s", inlineStats.String())
	}
}

func TestResolveSessionNameWithIndexCachesProtocolsFile20872(t *testing.T) {
	dir := t.TempDir()
	protoFile := filepath.Join(dir, "custom.protos")
	if err := os.WriteFile(protoFile, []byte("host:\"svc.example.com\"@FileApp:enterprise\n"), 0o600); err != nil {
		t.Fatalf("write protocols file: %v", err)
	}

	orig := loadProtocolsFileFn
	loads := 0
	loadProtocolsFileFn = func(path string) ([]ProtocolsFileRule, error) {
		loads++
		return orig(path)
	}
	t.Cleanup(func() { loadProtocolsFileFn = orig })

	cfg := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				ProtocolsFile: protoFile,
			},
		},
	}

	// Control: builtin-only rows perform zero file reads.
	builtinIdx := NewFallbackIndex(cfg)
	for i := 0; i < 20; i++ {
		if got := ResolveSessionNameWithIndex(nil, cfg, builtinIdx, 6, 40000, 443, 60001); got != "junos:TLS" {
			t.Fatalf("builtin row %d = %q, want junos:TLS", i, got)
		}
	}
	if loads != 0 {
		t.Fatalf("builtin-only rows triggered %d protocols-file loads, want 0", loads)
	}

	// 100 repeated file-ID rows load at most once per request and return identical names.
	fileAppID := config.CustomL7CandidateID("FileApp")
	reqIdx := NewFallbackIndex(cfg)
	for i := 0; i < 100; i++ {
		if got := ResolveSessionNameWithIndex(nil, cfg, reqIdx, 6, 40000, 443, fileAppID); got != "FileApp" {
			t.Fatalf("file-ID row %d = %q, want FileApp", i, got)
		}
	}
	if loads != 1 {
		t.Fatalf("100 repeated file-ID rows triggered %d protocols-file loads, want 1", loads)
	}
}
