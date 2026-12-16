package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
)

// #19258: on-box CLI coverage for fencing `system archival` and
// `security ssh-known-hosts` (and their ancestors) for a [view configure]
// class without PermAll across set/delete/load/group-expanded/commit paths.

func cliStore19258(t *testing.T) *configstore.Store {
	t.Helper()
	s, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("New store: %v", err)
	}
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, line := range []string{
		"system login class limited permissions [ configure view ]",
		"system host-name base-19258",
	} {
		if err := s.SetFromInput(line); err != nil {
			t.Fatalf("seed %q: %v", line, err)
		}
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("seed commit: %v", err)
	}
	s.ExitConfigure()
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("re-enter configure: %v", err)
	}
	return s
}

func TestCLIArchivalAndSSHKnownHostsFenced19258(t *testing.T) {
	store := cliStore19258(t)
	c := New(store, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	c.userClass = "limited"

	denied := []string{
		"set system archival configuration transfer-on-commit",
		`set system archival configuration archive-sites "scp://drop@h/in"`,
		"set security ssh-known-hosts host h ed25519-key AAAAC3NzaC1lZDI1NTE5AAAAITest",
		"delete system archival",
		"delete security ssh-known-hosts",
		"delete system",
		"delete security",
		"deactivate security",
	}
	for _, line := range denied {
		if err := c.checkConfigMutationGates19259(line); err == nil {
			t.Errorf("CLI checkConfigMutationGates19259(%q) ALLOWED for [view configure] (#19258, #20376)", line)
		}
	}

	// Edit cursor under `edit system` and `edit security`.
	store.SetEditPath([]string{"system"})
	if err := c.checkConfigMutationGates19259("set archival configuration transfer-on-commit"); err == nil {
		t.Error("CLI [edit system] set archival ALLOWED (#19258, #20376)")
	}
	store.SetEditPath([]string{"security"})
	if err := c.checkConfigMutationGates19259("set ssh-known-hosts host h ed25519-key AAAAC3NzaC1lZDI1NTE5AAAAITest"); err == nil {
		t.Error("CLI [edit security] set ssh-known-hosts ALLOWED (#19258, #20376)")
	}
	store.SetEditPath(nil)

	// Non-fenced sibling stays allowed.
	if err := c.checkConfigMutationGates19259("set security zones security-zone trust description ok"); err != nil {
		t.Fatalf("CLI non-fenced security zones set refused: %v", err)
	}

	// Load merge carrying archival or known-hosts is refused before touching candidate.
	for name, body := range map[string]string{
		"archival":    "system { archival { configuration { transfer-on-commit; archive-sites { \"scp://drop@h/in\"; } } } }\n",
		"known-hosts": "security { ssh-known-hosts { host h { ed25519-key AAAAC3NzaC1lZDI1NTE5AAAAITest; } } }\n",
	} {
		before := store.ShowCandidate()
		p := filepath.Join(t.TempDir(), name+".conf")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		err := c.handleLoad([]string{"merge", p})
		if err == nil {
			t.Errorf("CLI handleLoad merge (%s) ALLOWED for [view configure] (#19258)", name)
		} else if !strings.Contains(err.Error(), "permission denied") || !strings.Contains(err.Error(), "19258") {
			t.Errorf("CLI handleLoad merge (%s) wrong error provenance: %v", name, err)
		}
		if after := store.ShowCandidate(); after != before {
			t.Errorf("CLI handleLoad merge (%s) mutated candidate despite refusal", name)
		}
	}

	// Group-expanded archival / known-hosts refused at Set-time and Commit-time.
	if err := store.SetFromInput("groups G system archival configuration transfer-on-commit"); err != nil {
		t.Fatalf("seed group: %v", err)
	}
	if err := c.checkConfigMutationGates19259("set apply-groups G"); err == nil {
		t.Error("CLI set apply-groups targeting archival group ALLOWED (#19258, #20376)")
	} else if !strings.Contains(err.Error(), "permission denied") || !strings.Contains(err.Error(), "19258") {
		t.Errorf("CLI set apply-groups wrong error provenance: %v", err)
	}
	if err := store.SetFromInput("apply-groups G"); err != nil {
		t.Fatalf("seed apply-groups: %v", err)
	}
	if err := c.checkExpandedConfigRegex14981(); err == nil {
		t.Error("CLI commit gate allowed group-inherited archival (#19258)")
	} else if !strings.Contains(err.Error(), "permission denied") || !strings.Contains(err.Error(), "19258") {
		t.Errorf("CLI commit gate wrong error provenance: %v", err)
	}
	if err := c.handleCommit(nil); err == nil {
		t.Error("CLI handleCommit allowed group-inherited archival (#19258)")
	} else if !strings.Contains(err.Error(), "permission denied") || !strings.Contains(err.Error(), "19258") {
		t.Errorf("CLI handleCommit wrong error provenance: %v", err)
	}

	// Built-in super-user keeps full access to archival and ssh-known-hosts.
	su := New(store, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	su.userClass = ClassRootDefault
	for _, line := range denied {
		if err := su.checkConfigMutationGates19259(line); err != nil {
			t.Errorf("super-user refused %q: %v", line, err)
		}
	}
	if err := config.AuthorizeConfigLoad(store.ActiveConfig(), ClassRootDefault, "merge", "set system archival configuration transfer-on-commit"); err != nil {
		t.Errorf("super-user load merge archival refused: %v", err)
	}
}
