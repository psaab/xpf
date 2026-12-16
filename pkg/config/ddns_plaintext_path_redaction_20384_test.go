package config

import (
	"strings"
	"testing"
)

func TestDDNSPlaintextGateOmitsPathCredentialSentinel20384(t *testing.T) {
	const sentinel = "S3CR3T_PATH_T0KEN_20384"
	cases := []struct {
		name string
		sets []string
	}{
		{
			name: "generic-url-template-path-token",
			sets: []string{
				"set system services dynamic-dns provider p backend generic",
				`set system services dynamic-dns provider p url-template "http://dyn.example/nic/update/token=` + sentinel + `/%h/%i"`,
			},
		},
		{
			name: "generic-url-template-api-key-path",
			sets: []string{
				"set system services dynamic-dns provider p backend generic",
				`set system services dynamic-dns provider p url-template "http://dyn.example/v1/api_key=` + sentinel + `/%h"`,
			},
		},
		{
			name: "dyndns2-server-path-token",
			sets: []string{
				"set system services dynamic-dns provider p backend dyndns2",
				"set system services dynamic-dns provider p username alice",
				"set system services dynamic-dns provider p password pw",
				`set system services dynamic-dns provider p server "http://dyn.example/nic/update/token=` + sentinel + `"`,
			},
		},
	}

	for _, tc := range cases {
		t.Run("strict-"+tc.name, func(t *testing.T) {
			_, err := CompileConfig(flatTreeFromSets(t, tc.sets...))
			if err == nil {
				t.Fatalf("%s: expected strict compile rejection, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), "https://") || !strings.Contains(err.Error(), `provider "p"`) {
				t.Fatalf("%s: expected https:// provider diagnostic, got %q", tc.name, err.Error())
			}
			if strings.Contains(err.Error(), sentinel) {
				t.Fatalf("%s: strict error leaked literal path credential sentinel %q: %q", tc.name, sentinel, err.Error())
			}
		})
		t.Run("lenient-"+tc.name, func(t *testing.T) {
			cfg, err := CompileConfigLenient(flatTreeFromSets(t, tc.sets...))
			if err != nil {
				t.Fatalf("%s: lenient compile must not brick: %v", tc.name, err)
			}
			if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p"] != nil {
				t.Fatalf("%s: lenient compile must still drop credentialed plaintext provider", tc.name)
			}
			found := false
			for _, w := range cfg.Warnings {
				if strings.Contains(w, sentinel) {
					t.Fatalf("%s: lenient warning leaked literal path credential sentinel %q: %q", tc.name, sentinel, w)
				}
				if strings.Contains(w, "https://") && strings.Contains(w, `provider "p"`) {
					found = true
				}
			}
			if !found {
				t.Fatalf("%s: lenient compile missing https:// warning; warnings=%v", tc.name, cfg.Warnings)
			}
		})
	}
}
