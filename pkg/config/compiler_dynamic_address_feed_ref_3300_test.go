package config

import (
	"strings"
	"testing"
)

// TestValidateDynamicAddressFeedReferences covers #3300: a
// `security dynamic-address address-name <addr> profile feed-name <feed>`
// binding whose feed-name resolves to no declared feed must be rejected at
// commit (strict). Before the fix the typo compiled clean and armed a
// silent match-none address book (a feed-backed deny policy then denied
// nothing). Valid references and the tolerant-load downgrade still work.
func TestValidateDynamicAddressFeedReferences(t *testing.T) {
	// The exact reproduction from the issue: a feed-server declaring feed
	// "malware", an address-name binding with the typo "malwrae".
	bogusBinding := []string{
		"set security dynamic-address feed-server threat url https://feeds.example/list.txt",
		"set security dynamic-address feed-server threat feed-name malware path /malware.txt",
		"set security dynamic-address address-name bad-actors profile feed-name malwrae",
	}

	t.Run("commit rejects typo'd feed-name", func(t *testing.T) {
		tree := parseSetCommands(t, bogusBinding...)
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatalf("CompileConfig should reject address-name referencing undefined feed %q", "malwrae")
		}
		if !strings.Contains(err.Error(), "malwrae") {
			t.Fatalf("error should name the undefined feed-name, got: %v", err)
		}
		if !strings.Contains(err.Error(), "bad-actors") {
			t.Fatalf("error should name the offending address-name, got: %v", err)
		}
	})

	t.Run("commit accepts feed entry reference", func(t *testing.T) {
		tree := parseSetCommands(t,
			"set security dynamic-address feed-server threat url https://feeds.example/list.txt",
			"set security dynamic-address feed-server threat feed-name malware path /malware.txt",
			"set security dynamic-address address-name bad-actors profile feed-name malware",
		)
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("correctly-referenced feed-entry should compile, got: %v", err)
		}
	})

	t.Run("commit accepts single-feed reference by feed-name", func(t *testing.T) {
		// Single-feed server (no per-feed entries): the feed is keyed by
		// its FeedName. A binding may reference that name.
		tree := parseSetCommands(t,
			"set security dynamic-address feed-server threat url https://feeds.example/list.txt",
			"set security dynamic-address feed-server threat feed-name solo",
			"set security dynamic-address address-name bad-actors profile feed-name solo",
		)
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("single-feed-name reference should compile, got: %v", err)
		}
	})

	t.Run("commit accepts reference to server name when no feed-name set", func(t *testing.T) {
		// A feed-server with neither per-feed entries nor an explicit
		// feed-name is keyed by the server name (feeds.Manager fallback).
		tree := parseSetCommands(t,
			"set security dynamic-address feed-server threat url https://feeds.example/list.txt",
			"set security dynamic-address address-name bad-actors profile feed-name threat",
		)
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("server-name fallback reference should compile, got: %v", err)
		}
	})

	t.Run("lenient load downgrades typo to warning", func(t *testing.T) {
		tree := parseSetCommands(t, bogusBinding...)
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("lenient compile should not fail on undefined feed-name, got: %v", err)
		}
		found := false
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "malwrae") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("lenient compile should record a warning naming the bad feed, warnings=%v", cfg.Warnings)
		}
	})
}

// TestValidateDynamicAddressFeedServerEndpoint covers the #3300 residual: a
// feed-server with neither url nor hostname is SKIPPED by feeds.Manager.Apply
// (resolveBaseURL == "") and registers no feeds, so an address-name bound to
// it resolves to a match-nothing book. Such a server must be rejected at
// commit (strict); a server with a url or a hostname is accepted; the
// tolerant load path downgrades to a warning.
func TestValidateDynamicAddressFeedServerEndpoint(t *testing.T) {
	t.Run("commit rejects feed-server with no url or hostname", func(t *testing.T) {
		// A feed-server that declares a feed-name but no endpoint: it
		// registers nothing at runtime, so the bound address-name is a
		// silent match-none — the same #3300 fail-open at the server root.
		tree := parseSetCommands(t,
			"set security dynamic-address feed-server threat feed-name malware path /malware.txt",
			"set security dynamic-address address-name bad-actors profile feed-name malware",
		)
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatalf("CompileConfig should reject feed-server with no url/hostname")
		}
		if !strings.Contains(err.Error(), "threat") {
			t.Fatalf("error should name the endpoint-less feed-server, got: %v", err)
		}
	})

	t.Run("commit rejects slash-only url", func(t *testing.T) {
		// resolveBaseURL returns TrimRight(url, "/") == "" for a slash-only
		// url, so Apply skips the server — the bound address-name is a silent
		// match-none. `/` is a valid lexer identifier char and passes the
		// schema (no url-format validation), so this is operator-reachable.
		for _, slash := range []string{"/", "//", "///"} {
			tree := parseSetCommands(t,
				"set security dynamic-address feed-server threat url "+slash,
				"set security dynamic-address feed-server threat feed-name malware path /malware.txt",
				"set security dynamic-address address-name bad-actors profile feed-name malware",
			)
			_, err := CompileConfig(tree)
			if err == nil {
				t.Fatalf("CompileConfig should reject slash-only url %q (resolves to empty endpoint)", slash)
			}
			if !strings.Contains(err.Error(), "threat") {
				t.Fatalf("error should name the feed-server for url %q, got: %v", slash, err)
			}
		}
	})

	t.Run("commit rejects slash-only url even with hostname set", func(t *testing.T) {
		// resolveBaseURL checks url FIRST and returns "" for a slash-only
		// url WITHOUT falling back to hostname, so the server is still
		// skipped despite the hostname. A flat (url=="" && hostname=="")
		// gate would wrongly accept this.
		tree := parseSetCommands(t,
			"set security dynamic-address feed-server threat url /",
			"set security dynamic-address feed-server threat hostname feeds.example.com",
			"set security dynamic-address feed-server threat feed-name malware path /malware.txt",
			"set security dynamic-address address-name bad-actors profile feed-name malware",
		)
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatalf("CompileConfig should reject slash-only url even when hostname is set (url branch wins in resolveBaseURL)")
		}
		if !strings.Contains(err.Error(), "threat") {
			t.Fatalf("error should name the feed-server, got: %v", err)
		}
	})

	t.Run("commit accepts feed-server with url", func(t *testing.T) {
		tree := parseSetCommands(t,
			"set security dynamic-address feed-server threat url https://feeds.example/list.txt",
			"set security dynamic-address feed-server threat feed-name malware path /malware.txt",
			"set security dynamic-address address-name bad-actors profile feed-name malware",
		)
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("feed-server with url should compile, got: %v", err)
		}
	})

	t.Run("commit accepts feed-server with hostname only", func(t *testing.T) {
		tree := parseSetCommands(t,
			"set security dynamic-address feed-server threat hostname feeds.example.com",
			"set security dynamic-address feed-server threat feed-name malware path /malware.txt",
			"set security dynamic-address address-name bad-actors profile feed-name malware",
		)
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("feed-server with hostname should compile, got: %v", err)
		}
	})

	t.Run("lenient load downgrades endpoint-less server to warning", func(t *testing.T) {
		tree := parseSetCommands(t,
			"set security dynamic-address feed-server threat feed-name malware path /malware.txt",
			"set security dynamic-address address-name bad-actors profile feed-name malware",
		)
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("lenient compile should not fail on endpoint-less server, got: %v", err)
		}
		found := false
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "threat") && strings.Contains(w, "feed-server") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("lenient compile should record a feed-server endpoint warning, warnings=%v", cfg.Warnings)
		}
	})
}
