package config

import "testing"

func TestPredefinedAppSetShadowRetainsBuiltinMembers19922(t *testing.T) {
	cfg := &Config{
		Applications: ApplicationsConfig{
			ApplicationSets: map[string]*ApplicationSet{
				"junos-cifs": {
					Name:         "junos-cifs",
					Applications: []string{"junos-ssh"},
				},
				"nested-user": {
					Name:         "nested-user",
					Applications: []string{"junos-cifs", "junos-http"},
				},
			},
		},
	}

	// Effective resolution still honors user-first override.
	if got := ApplicationSetExpandedMembers(cfg, cfg.Applications.ApplicationSets["junos-cifs"]); got != "junos-ssh" {
		t.Fatalf("user override members = %q, want junos-ssh", got)
	}
	if got := ApplicationSetExpandedMembers(cfg, cfg.Applications.ApplicationSets["nested-user"]); got != "junos-ssh, junos-http" {
		t.Fatalf("nested user set members = %q, want junos-ssh, junos-http", got)
	}

	// Built-in predefined definition must retain its declared built-in members.
	pre := PredefinedApplicationSets["junos-cifs"]
	if pre == nil {
		t.Fatal("premise: PredefinedApplicationSets[junos-cifs] must exist")
	}
	want := "junos-netbios-session, junos-smb-session"
	if got := PredefinedApplicationSetExpandedMembers(pre); got != want {
		t.Fatalf("PredefinedApplicationSetExpandedMembers(junos-cifs) = %q, want %q", got, want)
	}
	if got := ApplicationSetExpandedMembers(cfg, pre); got != want {
		t.Fatalf("ApplicationSetExpandedMembers(cfg, predefined junos-cifs) = %q, want %q", got, want)
	}
}
