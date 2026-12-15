package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIShowApplicationsFilteredShadowedPredefinedSet19922(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.SetFromInput("applications application-set junos-cifs application junos-ssh"); err != nil {
		t.Fatalf("SetFromInput: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	c := &CLI{store: store}
	out := captureStdout(t, func() {
		if err := c.showApplications([]string{"junos-cifs"}); err != nil {
			t.Fatalf("showApplications(junos-cifs): %v", err)
		}
	})

	shadowHdr := "Predefined application set (shadowed by user definition; not in effect):"
	idx := strings.Index(out, shadowHdr)
	if idx < 0 {
		t.Fatalf("missing shadowed predefined header:\n%s", out)
	}
	userPart := out[:idx]
	prePart := out[idx:]

	if !strings.Contains(userPart, "junos-ssh") {
		t.Fatalf("active user override missing junos-ssh:\n%s", userPart)
	}
	if !strings.Contains(prePart, "    Members: junos-netbios-session, junos-smb-session\n") {
		t.Fatalf("shadowed predefined set lost built-in Members line:\n%s", prePart)
	}
	if strings.Contains(prePart, "junos-ssh") {
		t.Fatalf("shadowed predefined set borrowed user member junos-ssh:\n%s", prePart)
	}
}
