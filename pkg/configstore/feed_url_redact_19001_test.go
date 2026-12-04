package configstore

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19001 end-to-end operator check-config / day-0 gate: CheckText must reject
// malformed credentialed feed base URLs and feed paths without echoing raw
// userinfo, query, or missing-'@' credentials through nested parse reasons,
// while continuing to accept valid feed URLs and paths.
func TestCheckTextFeedURLParseReasonRedaction19001(t *testing.T) {
	cases := []struct {
		name   string
		text   string
		secret string
	}{
		{
			name: "malformed base url userinfo secret",
			text: `set security dynamic-address feed-server threat url "https://user:FEEDSECRET19001@%"
set security dynamic-address address-name bad profile feed-name threat
`,
			secret: "FEEDSECRET19001",
		},
		{
			name: "malformed base url query secret",
			text: `set security dynamic-address feed-server threat url "https://feeds.example/%ZZ?token=QUERYSECRET19001"
set security dynamic-address address-name bad profile feed-name threat
`,
			secret: "QUERYSECRET19001",
		},
		{
			name: "malformed base url missing-at credential",
			text: `set security dynamic-address feed-server threat url "https://user:MISSINGATSECRET19001.example/list.txt"
set security dynamic-address address-name bad profile feed-name threat
`,
			secret: "MISSINGATSECRET19001",
		},
		{
			name: "malformed feed path query secret",
			text: `set security dynamic-address feed-server threat url https://feeds.example/base
set security dynamic-address feed-server threat feed-name threat path "/list%ZZ.txt?token=PATHSECRET19001"
set security dynamic-address address-name bad profile feed-name threat
`,
			secret: "PATHSECRET19001",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CheckText(tc.text, -1)
			if err == nil {
				t.Fatalf("CheckText must reject %s", tc.name)
			}
			msg := err.Error()
			if strings.Contains(msg, tc.secret) {
				t.Fatalf("CheckText error leaked secret %q (#19001): %s", tc.secret, msg)
			}
			if !strings.Contains(msg, config.SecretRedacted) {
				t.Fatalf("CheckText error missing redaction sentinel %q: %s", config.SecretRedacted, msg)
			}
		})
	}

	t.Run("valid base url and feed path positive control", func(t *testing.T) {
		good := `set security dynamic-address feed-server threat url "https://user:VALIDSECRET19001@feeds.example/base"
set security dynamic-address feed-server threat feed-name threat path "/list.txt?token=VALIDPATH19001"
set security dynamic-address address-name bad profile feed-name threat
`
		if _, err := CheckText(good, -1); err != nil {
			t.Fatalf("CheckText rejected valid feed url + path control: %v", err)
		}
	})
}
