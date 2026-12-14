package cli

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestFormatFlowApplicationLineCategories19637(t *testing.T) {
	cfg := &config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				CustomApps: map[string]*config.AppIDCustomApp{
					"bare-custom": {
						Name: "bare-custom",
						SNIs: []string{"bare.example.com"},
					},
					"tagged-custom": {
						Name:     "tagged-custom",
						Category: "internal",
						SNIs:     []string{"tagged.example.com"},
					},
				},
			},
		},
	}
	bareID := config.CustomL7CandidateID("bare-custom")
	taggedID := config.CustomL7CandidateID("tagged-custom")

	cases := []struct {
		name    string
		appName string
		appID   config.AssignedAppID
		want    string
	}{
		{
			name:    "uncategorized custom app with ID renders runtime custom category",
			appName: "bare-custom",
			appID:   bareID,
			want:    "  Application: bare-custom (Category: custom)\n",
		},
		{
			name:    "uncategorized custom app by name only (peer session path)",
			appName: "bare-custom",
			appID:   0,
			want:    "  Application: bare-custom (Category: custom)\n",
		},
		{
			name:    "explicitly categorized custom app",
			appName: "tagged-custom",
			appID:   taggedID,
			want:    "  Application: tagged-custom (Category: internal)\n",
		},
		{
			name:    "built-in L7 protocol",
			appName: "junos:TLS",
			appID:   60001,
			want:    "  Application: junos:TLS (Category: encrypted)\n",
		},
		{
			name:    "unknown or L4 app omits category",
			appName: "junos-http",
			appID:   0,
			want:    "  Application: junos-http\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatFlowApplicationLine(cfg, tc.appName, tc.appID); got != tc.want {
				t.Fatalf("formatFlowApplicationLine(%q, %d) = %q, want %q", tc.appName, tc.appID, got, tc.want)
			}
		})
	}
}
