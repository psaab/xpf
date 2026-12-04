package config

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

// #19001: validateDynamicAddressFeedServerEndpointStrict redacted the displayed
// URL argument with RedactURL, but embedded the raw url.Parse /
// http.NewRequestWithContext error verbatim via feedServerBaseURLUnconstructible
// and FeedEntryPathError. (*url.Error).Error() re-embeds the unredacted URL, and
// net/url's inner cause can quote credential-bearing authority slices (such as
// a missing-'@' typo). Both strict CompileConfig errors and CompileConfigLenient
// warnings must mask every credential-bearing component without breaking valid
// feed definitions or losing clean diagnostics.
func TestFeedServerMalformedURLRedactsParseReason19001(t *testing.T) {
	cases := []struct {
		name   string
		cmd    string
		secret string
	}{
		{
			name:   "base url userinfo secret",
			cmd:    `set security dynamic-address feed-server threat url "https://user:FEEDSECRET19001@%"`,
			secret: "FEEDSECRET19001",
		},
		{
			name:   "base url query secret",
			cmd:    `set security dynamic-address feed-server threat url "https://feeds.example/%ZZ?token=QUERYSECRET19001"`,
			secret: "QUERYSECRET19001",
		},
		{
			name:   "base url missing-at credential in invalid port inner error",
			cmd:    `set security dynamic-address feed-server threat url "https://user:MISSINGATSECRET19001.example/list.txt"`,
			secret: "MISSINGATSECRET19001",
		},
		{
			name:   "base url fragment secret",
			cmd:    `set security dynamic-address feed-server threat url "https://feeds.example/list.txt#token=FRAGSECRET19001%ZZ"`,
			secret: "FRAGSECRET19001",
		},
		{
			name:   "hostname leaf userinfo secret",
			cmd:    `set security dynamic-address feed-server threat hostname "user:HOSTSECRET19001@%"`,
			secret: "HOSTSECRET19001",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := buildTree5183(t, []string{
				tc.cmd,
				"set security dynamic-address address-name bad profile feed-name threat",
			})

			_, err := CompileConfig(tree)
			if err == nil {
				t.Fatalf("CompileConfig must reject malformed feed-server (%s)", tc.name)
			}
			msg := err.Error()
			if strings.Contains(msg, tc.secret) {
				t.Fatalf("CompileConfig error leaked secret %q (#19001): %s", tc.secret, msg)
			}
			if !strings.Contains(msg, "threat") || !strings.Contains(msg, "malformed") {
				t.Fatalf("CompileConfig error lost diagnostic context: %s", msg)
			}
			if !strings.Contains(msg, SecretRedacted) {
				t.Fatalf("CompileConfig error missing redaction sentinel %q: %s", SecretRedacted, msg)
			}

			cfg, lerr := CompileConfigLenient(tree)
			if lerr != nil {
				t.Fatalf("CompileConfigLenient must downgrade malformed feed-server to warning: %v", lerr)
			}
			joinedWarnings := strings.Join(cfg.Warnings, "\n")
			if strings.Contains(joinedWarnings, tc.secret) {
				t.Fatalf("CompileConfigLenient warning leaked secret %q (#19001): %s", tc.secret, joinedWarnings)
			}
			if !strings.Contains(joinedWarnings, "threat") || !strings.Contains(joinedWarnings, "malformed") {
				t.Fatalf("CompileConfigLenient missing malformed feed-server warning: %v", cfg.Warnings)
			}
		})
	}
}

func TestFeedEntryMalformedPathRedactsParseReason19001(t *testing.T) {
	cases := []struct {
		name   string
		path   string
		secret string
	}{
		{
			name:   "query token secret",
			path:   "/list%ZZ.txt?token=PATHSECRET19001",
			secret: "PATHSECRET19001",
		},
		{
			name:   "fragment token secret",
			path:   "/list%ZZ.txt#token=PATHFRAG19001",
			secret: "PATHFRAG19001",
		},
		{
			name:   "scheme-relative userinfo secret",
			path:   "//user:PATHUSER19001@%",
			secret: "PATHUSER19001",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := buildTree5183(t, []string{
				"set security dynamic-address feed-server threat url https://feeds.example/base",
				`set security dynamic-address feed-server threat feed-name threat path "` + tc.path + `"`,
				"set security dynamic-address address-name bad profile feed-name threat",
			})

			_, err := CompileConfig(tree)
			if err == nil {
				t.Fatalf("CompileConfig must reject malformed feed path %q", tc.path)
			}
			msg := err.Error()
			if strings.Contains(msg, tc.secret) {
				t.Fatalf("CompileConfig error leaked feed-path secret %q (#19001): %s", tc.secret, msg)
			}
			if !strings.Contains(msg, "threat") || !strings.Contains(msg, "malformed") {
				t.Fatalf("CompileConfig error lost diagnostic context: %s", msg)
			}
			if !strings.Contains(msg, SecretRedacted) {
				t.Fatalf("CompileConfig error missing redaction sentinel %q: %s", SecretRedacted, msg)
			}

			cfg, lerr := CompileConfigLenient(tree)
			if lerr != nil {
				t.Fatalf("CompileConfigLenient must downgrade malformed feed path to warning: %v", lerr)
			}
			joinedWarnings := strings.Join(cfg.Warnings, "\n")
			if strings.Contains(joinedWarnings, tc.secret) {
				t.Fatalf("CompileConfigLenient warning leaked feed-path secret %q (#19001): %s", tc.secret, joinedWarnings)
			}
			if !strings.Contains(joinedWarnings, "threat") || !strings.Contains(joinedWarnings, "malformed") {
				t.Fatalf("CompileConfigLenient missing malformed feed-path warning: %v", cfg.Warnings)
			}
		})
	}
}

func TestFeedServerValidURLAndPathPositiveControl19001(t *testing.T) {
	tree := buildTree5183(t, []string{
		`set security dynamic-address feed-server threat url "https://user:VALIDSECRET19001@feeds.example/base"`,
		`set security dynamic-address feed-server threat feed-name threat path "/list.txt?token=VALIDPATH19001"`,
		"set security dynamic-address address-name bad profile feed-name threat",
	})
	if _, err := CompileConfig(tree); err != nil {
		t.Fatalf("valid credentialed feed-server url + feed path must compile cleanly, got: %v", err)
	}
}

func TestRedactURLParseErrorEdgeCases19001(t *testing.T) {
	// Clean malformed input preserves full parser diagnostic verbatim.
	cleanReason := FeedEntryPathError("/denylist%ZZ.txt")
	if !strings.Contains(cleanReason, `invalid URL escape "%ZZ"`) {
		t.Fatalf("clean path parse reason lost specific diagnostic: %q", cleanReason)
	}

	// Nested *url.Error chain redacts both outer and inner URLs without leaking.
	nested := &url.Error{
		Op:  "Get",
		URL: "https://user:OUTER19001@feeds.example/a",
		Err: &url.Error{
			Op:  "parse",
			URL: "https://user:INNER19001@%",
			Err: errors.New(`invalid port ":PORT19001" after host`),
		},
	}
	got := redactURLParseError("https://user:RAW19001@feeds.example/a", nested)
	for _, secret := range []string{"OUTER19001", "INNER19001", "PORT19001", "RAW19001"} {
		if strings.Contains(got, secret) {
			t.Fatalf("nested *url.Error leaked %q: %s", secret, got)
		}
	}
	if !strings.Contains(got, SecretRedacted) {
		t.Fatalf("nested *url.Error missing redaction sentinel: %s", got)
	}
}
