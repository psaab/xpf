package configstore

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func encodeJunos9ForStoreTest19296(t *testing.T, plain string) string {
	t.Helper()
	alpha := []byte("QzF3n6/9CAtpu0OB1IREhcSyrleKvMW8LXx7N-dVbwsY2g4oaJZGUDjiHkq.mPf5T")
	alphaNum := make([]int, 256)
	for i, b := range alpha {
		alphaNum[b] = i
	}
	encoding := [][]int{{1, 4, 32}, {1, 16, 32}, {1, 8, 32}, {1, 64}, {1, 32}, {1, 4, 16, 128}, {1, 32, 64}}
	out := []byte("$9$i")
	prev := byte('i')
	for idx := 0; idx < len(plain); idx++ {
		dec := encoding[idx%len(encoding)]
		gaps := make([]byte, len(dec))
		rem := int(plain[idx])
		for j := len(dec) - 1; j >= 0; j-- {
			gaps[j] = byte(rem / dec[j])
			rem %= dec[j]
		}
		for _, g := range gaps {
			nb := alpha[(alphaNum[prev]+int(g)+1)%len(alpha)]
			out = append(out, nb)
			prev = nb
		}
	}
	enc := string(out)
	if got, err := config.DecodeJunos9Secret(enc); err != nil || got != plain {
		t.Fatalf("encodeJunos9ForStoreTest19296 roundtrip failed: err=%v gotLen=%d wantLen=%d", err, len(got), len(plain))
	}
	return enc
}

func bgpCheckText19296(level, key string) string {
	switch level {
	case "bgp":
		return `protocols { bgp { local-as 65001; authentication-key "` + key + `"; group G { peer-as 65002; neighbor 10.0.0.2; } } }`
	case "group":
		return `protocols { bgp { local-as 65001; group G { peer-as 65002; authentication-key "` + key + `"; neighbor 10.0.0.2; } } }`
	default:
		return `protocols { bgp { local-as 65001; group G { peer-as 65002; neighbor 10.0.0.2 { authentication-key "` + key + `"; } } } }`
	}
}

func TestCheckTextBGPAndISISKeyLength19296(t *testing.T) {
	key80 := strings.Repeat("k", 80)
	key81 := strings.Repeat("k", 81)
	utf8_80 := strings.Repeat("é", 40)
	utf8_82 := strings.Repeat("é", 41)
	enc80 := encodeJunos9ForStoreTest19296(t, key80)
	enc81 := encodeJunos9ForStoreTest19296(t, key81)
	key254 := strings.Repeat("m", 254)
	key255 := strings.Repeat("m", 255)
	enc254 := encodeJunos9ForStoreTest19296(t, key254)
	enc255 := encodeJunos9ForStoreTest19296(t, key255)

	allSecrets := []string{key81, utf8_82, enc81, key255, enc255}

	cases := []struct {
		name      string
		text      string
		wantError string
	}{
		{"bgp top 80 bytes accepted", bgpCheckText19296("bgp", key80), ""},
		{"bgp top 81 bytes rejected", bgpCheckText19296("bgp", key81), "81 bytes"},
		{"bgp group 80 bytes accepted", bgpCheckText19296("group", key80), ""},
		{"bgp group 81 bytes rejected", bgpCheckText19296("group", key81), "81 bytes"},
		{"bgp neighbor 80 bytes accepted", bgpCheckText19296("neighbor", key80), ""},
		{"bgp neighbor 81 bytes rejected", bgpCheckText19296("neighbor", key81), "81 bytes"},
		{"bgp utf8 82 bytes rejected", bgpCheckText19296("neighbor", utf8_82), "82 bytes"},
		{"bgp utf8 80 bytes accepted", bgpCheckText19296("neighbor", utf8_80), ""},
		{"bgp junos9 80 bytes accepted", bgpCheckText19296("neighbor", enc80), ""},
		{"bgp junos9 81 bytes rejected", bgpCheckText19296("neighbor", enc81), "81 bytes"},
		{"bgp inactive 81 bytes accepted", `protocols { bgp { local-as 65001; group G { peer-as 65002; neighbor 10.0.0.2 { inactive: authentication-key "` + key81 + `"; } } } }`, ""},
		{"bgp routing-instance 81 bytes rejected", `routing-instances { VR1 { instance-type virtual-router; protocols { bgp { local-as 65010; group G { peer-as 65011; neighbor 10.0.0.2 { authentication-key "` + key81 + `"; } } } } } }`, "81 bytes"},
		{"bgp routing-instance 80 bytes accepted", `routing-instances { VR1 { instance-type virtual-router; protocols { bgp { local-as 65010; group G { peer-as 65011; neighbor 10.0.0.2 { authentication-key "` + key80 + `"; } } } } } }`, ""},
		{"isis global 254 bytes accepted", `protocols { isis { authentication-type md5; authentication-key "` + key254 + `"; } }`, ""},
		{"isis global 255 bytes rejected", `protocols { isis { authentication-type md5; authentication-key "` + key255 + `"; } }`, "255 bytes"},
		{"isis global junos9 254 bytes accepted", `protocols { isis { authentication-type md5; authentication-key "` + enc254 + `"; } }`, ""},
		{"isis global junos9 255 bytes rejected", `protocols { isis { authentication-type md5; authentication-key "` + enc255 + `"; } }`, "255 bytes"},
		{"isis inactive 255 bytes accepted", `protocols { isis { inactive: authentication-type md5; inactive: authentication-key "` + key255 + `"; } }`, ""},
		{"isis iface 254 bytes accepted", `protocols { isis { net 49.0001.0100.0000.0001.00; interface ge-0/0/0.0 { authentication-type md5; authentication-key "` + key254 + `"; } } }`, ""},
		{"isis iface 255 bytes rejected", `protocols { isis { net 49.0001.0100.0000.0001.00; interface ge-0/0/0.0 { authentication-type md5; authentication-key "` + key255 + `"; } } }`, "255 bytes"},
		{"isis routing-instance 255 bytes rejected", `routing-instances { VR1 { instance-type virtual-router; protocols { isis { authentication-type md5; authentication-key "` + key255 + `"; } } } }`, "255 bytes"},
		{"isis routing-instance 254 bytes accepted", `routing-instances { VR1 { instance-type virtual-router; protocols { isis { authentication-type md5; authentication-key "` + key254 + `"; } } } }`, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CheckText(tc.text, -1)
			if tc.wantError == "" {
				if err != nil {
					t.Fatalf("CheckText rejected valid key: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantError) || !strings.Contains(err.Error(), "19296") {
				t.Fatalf("CheckText error = %v, want rejection naming %q and #19296", err, tc.wantError)
			}
			for _, secret := range allSecrets {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("CheckText error leaked secret: %v", err)
				}
			}
		})
	}
}
