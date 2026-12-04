package configstore

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #18998 end-to-end configstore coverage for all three production-reachable
// surfaces:
//  1. strict pre-walk via CheckText (compiler_prewalk.go:53-54)
//  2. boot / persisted-config sanitization log via Store.Load (store_persist.go:204-207)
//  3. HA peer-sync sanitization log via Store.SyncApply (store.go:1354-1357)
const embeddedControlCharHier18998 = `
event-options {
    policy p-quoted-set {
        events ping_test_failed;
        then {
            change-configuration {
                commands "set security ike policy pol1 pre-shared-key ascii-text STORE-QUOTED-SET-18998\n";
            }
        }
    }
    policy p-quoted-del {
        events ping_test_failed;
        then {
            change-configuration {
                commands "delete security ike policy pol1 pre-shared-key ascii-text STORE-QUOTED-DEL-18998\n";
            }
        }
    }
    policy p-quoted-url {
        events ping_test_failed;
        then {
            change-configuration {
                commands "set security dynamic-address feed-server fs1 url \"https://user:STORE-QUOTED-URL-18998@feeds.example/list\n\"";
            }
        }
    }
    policy p-block-joined {
        events ping_test_failed;
        then {
            change-configuration {
                commands {
                    set security ike policy pol1 pre-shared-key ascii-text "STORE-BLOCK-JOINED-18998\n";
                    delete security dynamic-address feed-server fs1 feed-name f1 path "/list.txt?token=STORE-BLOCK-PATH-18998\n";
                }
            }
        }
    }
}
`

var embeddedControlCharSecrets18998 = []string{
	"STORE-QUOTED-SET-18998",
	"STORE-QUOTED-DEL-18998",
	"STORE-QUOTED-URL-18998",
	"STORE-BLOCK-JOINED-18998",
	"STORE-BLOCK-PATH-18998",
}

type syncLogBuffer18998 struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer18998) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer18998) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureSlog18998(t *testing.T) *syncLogBuffer18998 {
	t.Helper()
	buf := &syncLogBuffer18998{}
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(orig) })
	return buf
}

func TestLoadPersistedControlCharEmbeddedRedactsLogs18998(t *testing.T) {
	tree, errs := config.NewParser(embeddedControlCharHier18998).Parse()
	if len(errs) != 0 {
		t.Fatalf("NewParser: %v", errs)
	}
	// Also add a flat joined set-style embedded command to the persisted tree.
	joinedPath, err := config.ParseSetCommand(`set event-options policy p-flat-joined then change-configuration commands delete security ike policy pol1 pre-shared-key ascii-text "STORE-FLAT-JOINED-18998\n"`)
	if err != nil {
		t.Fatalf("ParseSetCommand: %v", err)
	}
	if err := tree.SetPath(joinedPath); err != nil {
		t.Fatalf("SetPath: %v", err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	s1 := newTestStoreAt(t, path)
	if err := s1.db.WriteActive(tree); err != nil {
		t.Fatalf("WriteActive: %v", err)
	}

	logs := captureSlog18998(t)
	s2 := newTestStoreAt(t, path)
	if err := s2.Load(); err != nil {
		t.Fatalf("Store.Load must boot on persisted control-char embedded commands: %v", err)
	}

	logged := logs.String()
	if !strings.Contains(logged, "sanitized control characters in persisted config value") {
		t.Fatalf("Store.Load did not emit persisted-config sanitize warning; logs:\n%s", logged)
	}
	allSecrets := append(append([]string(nil), embeddedControlCharSecrets18998...), "STORE-FLAT-JOINED-18998")
	for _, sec := range allSecrets {
		if strings.Contains(logged, sec) {
			t.Fatalf("Store.Load log leaked embedded credential %q (#18998):\n%s", sec, logged)
		}
	}
	// Positive control: the active tree was actually scrubbed in place.
	if rem := config.SanitizeTreeControlChars(s2.ActiveTree().Clone()); len(rem) != 0 {
		t.Fatalf("Store.Load left unsanitized control chars in active tree: %v", rem)
	}
}

func TestSyncApplyControlCharEmbeddedRedactsLogs18998(t *testing.T) {
	logs := captureSlog18998(t)
	s := newTestStore(t)
	if _, err := s.SyncApply(embeddedControlCharHier18998, nil); err != nil {
		t.Fatalf("Store.SyncApply must tolerate peer-synced control-char embedded commands: %v", err)
	}

	logged := logs.String()
	if !strings.Contains(logged, "sanitized control characters in peer-synced config value") {
		t.Fatalf("Store.SyncApply did not emit peer-sync sanitize warning; logs:\n%s", logged)
	}
	for _, sec := range embeddedControlCharSecrets18998 {
		if strings.Contains(logged, sec) {
			t.Fatalf("Store.SyncApply log leaked embedded credential %q (#18998):\n%s", sec, logged)
		}
	}
	// Positive control: the synced active tree was actually scrubbed in place.
	if rem := config.SanitizeTreeControlChars(s.ActiveTree().Clone()); len(rem) != 0 {
		t.Fatalf("Store.SyncApply left unsanitized control chars in active tree: %v", rem)
	}
}

func TestCheckTextControlCharEmbeddedRedactsErrors18998(t *testing.T) {
	cases := []struct {
		name   string
		text   string
		secret string
	}{
		{
			name:   "quoted set",
			text:   `set event-options policy p1 then change-configuration commands "set security ike policy pol1 pre-shared-key ascii-text CHECKTEXT-SET-18998\n"`,
			secret: "CHECKTEXT-SET-18998",
		},
		{
			name:   "quoted delete",
			text:   `set event-options policy p1 then change-configuration commands "delete security ike policy pol1 pre-shared-key ascii-text CHECKTEXT-DEL-18998\n"`,
			secret: "CHECKTEXT-DEL-18998",
		},
		{
			name:   "joined set",
			text:   `set event-options policy p1 then change-configuration commands set security ike policy pol1 pre-shared-key ascii-text "CHECKTEXT-JOINED-18998\n"`,
			secret: "CHECKTEXT-JOINED-18998",
		},
		{
			name: "block quoted url",
			text: `
event-options {
    policy p-block-url {
        events ping_test_failed;
        then {
            change-configuration {
                commands {
                    "set security dynamic-address feed-server fs1 url \"https://user:CHECKTEXT-BLOCK-URL-18998@feeds.example/list\n\"";
                }
            }
        }
    }
}
`,
			secret: "CHECKTEXT-BLOCK-URL-18998",
		},
		{
			name: "block joined",
			text: `
event-options {
    policy p-block-joined {
        events ping_test_failed;
        then {
            change-configuration {
                commands {
                    delete security ike policy pol1 pre-shared-key ascii-text "CHECKTEXT-BLOCK-JOINED-18998\n";
                }
            }
        }
    }
}
`,
			secret: "CHECKTEXT-BLOCK-JOINED-18998",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CheckText(tc.text, -1)
			if err == nil {
				t.Fatalf("CheckText must reject control char (%s)", tc.name)
			}
			msg := err.Error()
			if strings.Contains(msg, tc.secret) {
				t.Fatalf("CheckText error leaked embedded credential %q (#18998): %s", tc.secret, msg)
			}
			if !strings.Contains(msg, "control characters") {
				t.Fatalf("CheckText error lost control-char diagnostic (%s): %s", tc.name, msg)
			}
			if !strings.Contains(msg, "change-configuration commands") {
				t.Fatalf("CheckText error lost change-configuration commands location (%s): %s", tc.name, msg)
			}
			if !strings.Contains(msg, config.SecretRedacted) {
				t.Fatalf("CheckText error missing redaction sentinel %q (%s): %s", config.SecretRedacted, tc.name, msg)
			}
		})
	}
}
