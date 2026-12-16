package appid

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestParseAndLoadProtocolsFile_19812(t *testing.T) {
	sample := `
# nDPI-compatible custom protocols file
tcp:8443,tcp:8444-8450@CorpPortal:internal
udp:5500-5510@VoiceRelay:voip
host:"*.corp.example.com"@CorpWeb:internal
sni:"api.partner.example"@PartnerApi:partner
ip:10.77.0.0/16@InternalNet:corp
ip:[2001:db8:cafe::/48]:9443@V6Vault:security
hex:deadbeef@BinaryProto:custom
prefix:"XPF\x01"@XpfControl:infra
`
	rules, err := ParseProtocolsFile(sample)
	if err != nil {
		t.Fatalf("ParseProtocolsFile failed: %v", err)
	}
	if len(rules) != 9 {
		t.Fatalf("got %d rules, want 9", len(rules))
	}
	if rules[0].AppName != "CorpPortal" || rules[0].IPProto != 6 || rules[0].DstPortLow != 8443 || rules[0].DstPortHigh != 8443 {
		t.Fatalf("unexpected rule[0]: %+v", rules[0])
	}
	if rules[1].DstPortLow != 8444 || rules[1].DstPortHigh != 8450 || rules[1].Category != "internal" {
		t.Fatalf("unexpected rule[1]: %+v", rules[1])
	}
	if rules[3].Hostnames[0] != "*.corp.example.com" {
		t.Fatalf("unexpected host rule: %+v", rules[3])
	}
	if rules[4].SNIPatterns[0] != "api.partner.example" {
		t.Fatalf("unexpected sni rule: %+v", rules[4])
	}
	if rules[5].DstIPPrefix != "10.77.0.0/16" {
		t.Fatalf("unexpected ipv4 cidr rule: %+v", rules[5])
	}
	if rules[6].DstIPPrefix != "2001:db8:cafe::/48" || rules[6].DstPortLow != 9443 {
		t.Fatalf("unexpected ipv6 cidr+port rule: %+v", rules[6])
	}
	if rules[7].PayloadPrefixHex != "deadbeef" {
		t.Fatalf("unexpected hex rule: %+v", rules[7])
	}
	if rules[8].PayloadPrefixHex != "58504601" {
		t.Fatalf("unexpected escaped prefix hex %q, want 58504601", rules[8].PayloadPrefixHex)
	}
	for _, r := range rules {
		if r.AppID != config.CustomL7CandidateID(r.AppName) {
			t.Fatalf("rule %q appID=%d want %d", r.AppName, r.AppID, config.CustomL7CandidateID(r.AppName))
		}
	}
	// Pin exact Go/Rust FNV-1a ("dpi-custom:") golden AppIDs.
	if got := config.CustomL7CandidateID("CorpPortal"); got != 60326 {
		t.Fatalf("CorpPortal golden AppID = %d, want 60326", got)
	}
	if got := config.CustomL7CandidateID("CorpWeb"); got != 60160 {
		t.Fatalf("CorpWeb golden AppID = %d, want 60160", got)
	}
	if got := config.CustomL7CandidateID("VoiceRelay"); got != 60281 {
		t.Fatalf("VoiceRelay golden AppID = %d, want 60281", got)
	}

	// Round-trip via disk file + symlink/oversize/relative rejection + catalog resolution.
	dir := t.TempDir()
	path := filepath.Join(dir, "protocols.txt")
	if err := os.WriteFile(path, []byte(sample), 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	fromDisk, err := LoadProtocolsFile(path)
	if err != nil {
		t.Fatalf("LoadProtocolsFile failed: %v", err)
	}
	if len(fromDisk) != len(rules) {
		t.Fatalf("disk rule count=%d want %d", len(fromDisk), len(rules))
	}

	// Symlink, relative path, and >256 KiB files must fail closed.
	linkPath := filepath.Join(dir, "protocols-link.txt")
	if err := os.Symlink(path, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := LoadProtocolsFile(linkPath); err == nil {
		t.Fatalf("LoadProtocolsFile must reject symlink via O_NOFOLLOW")
	}
	if _, err := LoadProtocolsFile("relative/protocols.txt"); err == nil {
		t.Fatalf("LoadProtocolsFile must reject relative path")
	}
	bigPath := filepath.Join(dir, "oversize.txt")
	if err := os.WriteFile(bigPath, make([]byte, MaxProtocolsFileBytes+16), 0o600); err != nil {
		t.Fatalf("write big file: %v", err)
	}
	if _, err := LoadProtocolsFile(bigPath); err == nil {
		t.Fatalf("LoadProtocolsFile must reject oversize file")
	}

	// Catalog resolution helpers must resolve protocols-file apps & categories.
	cfg := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				ProtocolsFile: path,
			},
		},
	}
	if id, ok := ResolveAppIDByName(cfg, "CorpPortal"); !ok || id != 60326 {
		t.Fatalf("ResolveAppIDByName(CorpPortal) = (%d, %v), want (60326, true)", id, ok)
	}
	if name := ResolveDPIAppName(cfg, 60326); name != "CorpPortal" {
		t.Fatalf("ResolveDPIAppName(60326) = %q, want CorpPortal", name)
	}
	if cat := CategoryForApp(cfg, "CorpPortal", 60326); cat != "internal" {
		t.Fatalf("CategoryForApp(CorpPortal) = %q, want internal", cat)
	}
}

func TestParseProtocolsFileValidation_19812(t *testing.T) {
	badInputs := []string{
		"tcp:8080",
		"tcp:0@Zero",
		"tcp:9000-8000@Inverted",
		"ip:999.0.0.1/24@BadIP",
		"hex:zz@BadHex",
		"bogus:123@UnknownKind",
		"tcp:80@bad name!",
		`host:"unterminated@Quote`,
		`host:"**"@WildcardOnly`,
		`host:"*."@EmptySuffix`,
		`host:"."@DotOnly`,
		`host:"*"@SingleStar`,
		`host:"foo*bar"@MidStar`,
		`sni:"**"@WildcardSNI`,
		`sni:"* *"@BlankSubstr`,
	}
	for _, bad := range badInputs {
		if _, err := ParseProtocolsFile(bad); err == nil {
			t.Errorf("ParseProtocolsFile(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestValidateHostPatternParity_20269(t *testing.T) {
	for _, valid := range []string{
		"example.com",
		"*.example.com",
		".example.com",
		"*cdn-edge*",
		"api.partner.example.",
	} {
		if err := ValidateHostPattern(valid); err != nil {
			t.Errorf("ValidateHostPattern(%q) failed: %v", valid, err)
		}
	}
	for _, invalid := range []string{
		"", "   ", ".", "...", "*", "**", "* *", "*.", "*...", "foo*bar", "*a*b*",
	} {
		if err := ValidateHostPattern(invalid); err == nil {
			t.Errorf("ValidateHostPattern(%q) unexpectedly succeeded", invalid)
		}
	}
}

func TestBuiltinL7ProtocolsExpanded_19812(t *testing.T) {
	want := map[string]config.AssignedAppID{
		"mqtt":  60014,
		"kafka": 60015,
		"smb":   60016,
		"ldap":  60017,
		"sip":   60018,
		"rtmp":  60019,
		"stun":  60020,
		"snmp":  60021,
		"grpc":  60022,
		"doh":   60023,
	}
	for key, wantID := range want {
		gotID, ok := ResolveAppIDByName(nil, key)
		if !ok || gotID != wantID {
			t.Fatalf("ResolveAppIDByName(%q) = (%d, %v), want (%d, true)", key, gotID, ok, wantID)
		}
		if name := ResolveDPIAppName(nil, wantID); name == "" {
			t.Fatalf("ResolveDPIAppName(%d) returned empty name", wantID)
		}
	}
}
