package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCompileServicesAppIDProtocolsFileAndExpandedProtos_19812(t *testing.T) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "protocols.txt")
	if err := os.WriteFile(pf, []byte("tcp:8443@CorpPortal:corp-cat\n"), 0o600); err != nil {
		t.Fatalf("write protocols file: %v", err)
	}

	tree := buildTree(t, []string{
		"set services application-identification protocols-file " + pf,
		"set services application-identification application corp-iot protocol mqtt",
		"set services application-identification application corp-rpc protocol grpc",
		"set services application-identification application corp-doh protocol doh",
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security policies from-zone trust to-zone untrust policy allow-pf match source-address any destination-address any application any dynamic-application CorpPortal",
		"set security policies from-zone trust to-zone untrust policy allow-pf then permit",
	})

	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig valid AppID protocols-file config failed: %v", err)
	}
	if !cfg.Services.ApplicationIdentification || cfg.Services.AppID == nil {
		t.Fatalf("expected AppID config populated")
	}
	if cfg.Services.AppID.ProtocolsFile != pf {
		t.Fatalf("ProtocolsFile = %q, want %q", cfg.Services.AppID.ProtocolsFile, pf)
	}
	if len(cfg.Services.AppID.CustomApps) != 3 {
		t.Fatalf("CustomApps len = %d, want 3", len(cfg.Services.AppID.CustomApps))
	}

	for _, bad := range []string{
		"/etc/../secret",
		"relative/protocols.txt",
	} {
		badTree := buildTree(t, []string{
			"set services application-identification protocols-file " + bad,
		})
		if _, err := CompileConfig(badTree); err == nil {
			t.Fatalf("expected protocols-file %q to fail strict CompileConfig", bad)
		}
	}

	// Symlink protocols-file must fail strict CompileConfig via O_NOFOLLOW.
	linkPath := filepath.Join(dir, "link.txt")
	if err := os.Symlink(pf, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	linkTree := buildTree(t, []string{
		"set services application-identification protocols-file " + linkPath,
	})
	if _, err := CompileConfig(linkTree); err == nil {
		t.Fatalf("expected symlink protocols-file to fail strict CompileConfig")
	}
}
