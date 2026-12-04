package config

import "testing"

// #16044: `security flow drop-foreign-session-hits` compiles, and its
// absence leaves the #9519 adjudicate-in-place default untouched.

func TestDropForeignSessionHitsCompiles16044(t *testing.T) {
	cfg := compileSetStrict(t, "set security flow drop-foreign-session-hits")
	if !cfg.Security.Flow.DropForeignSessionHits {
		t.Fatal("drop-foreign-session-hits must compile true")
	}
}

func TestDropForeignSessionHitsDefaultsOff16044(t *testing.T) {
	cfg := compileSetStrict(t, "set security flow allow-dns-reply")
	if cfg.Security.Flow.DropForeignSessionHits {
		t.Fatal("drop-foreign-session-hits must default off (adjudicate-in-place)")
	}
}
