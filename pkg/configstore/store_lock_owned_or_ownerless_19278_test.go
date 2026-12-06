package configstore

import (
	"path/filepath"
	"strings"
	"testing"
)

func newStore19278(t *testing.T) *Store {
	t.Helper()
	s, err := New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func TestExitConfigureOwnedOrOwnerless19278(t *testing.T) {
	t.Run("owned-dirty-releases-and-reports-dirty", func(t *testing.T) {
		s := newStore19278(t)
		if err := s.EnterConfigureSession("local-cli"); err != nil {
			t.Fatalf("EnterConfigureSession: %v", err)
		}
		if err := s.SetFromInputAs("local-cli", "system host-name own-dirty"); err != nil {
			t.Fatalf("SetFromInputAs: %v", err)
		}
		released, wasDirty := s.ExitConfigureOwnedOrOwnerless("local-cli")
		if !released || !wasDirty {
			t.Fatalf("ExitConfigureOwnedOrOwnerless(local-cli) = (%v, %v), want (true, true)", released, wasDirty)
		}
		if s.InConfigMode() {
			t.Fatal("store still in config mode after owned release")
		}
	})

	t.Run("ownerless-releases", func(t *testing.T) {
		s := newStore19278(t)
		if err := s.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		released, wasDirty := s.ExitConfigureOwnedOrOwnerless("local-cli")
		if !released || wasDirty {
			t.Fatalf("ExitConfigureOwnedOrOwnerless(ownerless) = (%v, %v), want (true, false)", released, wasDirty)
		}
		if s.InConfigMode() {
			t.Fatal("store still in config mode after ownerless release")
		}
	})

	t.Run("foreign-holder-never-released", func(t *testing.T) {
		s := newStore19278(t)
		if err := s.EnterConfigureSession("conn-other"); err != nil {
			t.Fatalf("EnterConfigureSession(foreign): %v", err)
		}
		if err := s.SetFromInputAs("conn-other", "system host-name foreign-wip"); err != nil {
			t.Fatalf("SetFromInputAs: %v", err)
		}
		s.SetEditPath([]string{"security"})

		released, wasDirty := s.ExitConfigureOwnedOrOwnerless("local-cli")
		if released || wasDirty {
			t.Fatalf("ExitConfigureOwnedOrOwnerless(foreign) = (%v, %v), want (false, false)", released, wasDirty)
		}
		if holder, locked := s.ConfigHolder(); !locked || holder != "conn-other" {
			t.Fatalf("foreign lock disturbed: (%q, %v), want (conn-other, true)", holder, locked)
		}
		if got := s.ShowCandidateSet(); !strings.Contains(got, "foreign-wip") {
			t.Fatalf("foreign candidate lost:\n%s", got)
		}
		if got := strings.Join(s.GetEditPath(), " "); got != "security" {
			t.Fatalf("foreign editPath lost: %q", got)
		}
	})

	t.Run("not-in-config-mode-noop", func(t *testing.T) {
		s := newStore19278(t)
		released, wasDirty := s.ExitConfigureOwnedOrOwnerless("local-cli")
		if released || wasDirty {
			t.Fatalf("ExitConfigureOwnedOrOwnerless(unlocked) = (%v, %v), want (false, false)", released, wasDirty)
		}
	})
}

func TestSetEditPathOwnedOrOwnerless19278(t *testing.T) {
	s := newStore19278(t)
	if s.SetEditPathOwnedOrOwnerless("local-cli", []string{"system"}) {
		t.Fatal("SetEditPathOwnedOrOwnerless succeeded when not in config mode")
	}

	// Ownerless fixture: allowed.
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if !s.SetEditPathOwnedOrOwnerless("local-cli", []string{"system"}) {
		t.Fatal("SetEditPathOwnedOrOwnerless failed on ownerless store")
	}
	if got := strings.Join(s.GetEditPath(), " "); got != "system" {
		t.Fatalf("editPath = %q, want system", got)
	}
	s.ExitConfigure()

	// Owned session: allowed.
	if err := s.EnterConfigureSession("local-cli"); err != nil {
		t.Fatalf("EnterConfigureSession(local): %v", err)
	}
	if !s.SetEditPathOwnedOrOwnerless("local-cli", []string{"interfaces"}) {
		t.Fatal("SetEditPathOwnedOrOwnerless failed on own session")
	}
	if got := strings.Join(s.GetEditPath(), " "); got != "interfaces" {
		t.Fatalf("editPath = %q, want interfaces", got)
	}
	s.ExitConfigureSession("local-cli")

	// Foreign holder: refused, foreign cursor preserved.
	if err := s.EnterConfigureSession("conn-other"); err != nil {
		t.Fatalf("EnterConfigureSession(foreign): %v", err)
	}
	s.SetEditPath([]string{"security", "zones"})
	if s.SetEditPathOwnedOrOwnerless("local-cli", []string{"system"}) {
		t.Fatal("SetEditPathOwnedOrOwnerless mutated foreign session editPath")
	}
	if got := strings.Join(s.GetEditPath(), " "); got != "security zones" {
		t.Fatalf("foreign editPath = %q, want security zones", got)
	}
	if s.SetEditPathOwnedOrOwnerless("", []string{"system"}) {
		t.Fatal("SetEditPathOwnedOrOwnerless allowed empty sessionID")
	}
}
