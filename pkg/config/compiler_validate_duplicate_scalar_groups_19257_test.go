package config

import (
	"fmt"
	"strings"
	"testing"
)

// #19257 (#14448 residual): api-auth duplicate class/expires authored inside
// an applied group body must be rejected fail-closed at strict commit and
// resolve last-wins with a warning on the tolerant path — never dropped to
// first-wins during apply-groups merge.

func prehashedAPIAuthFixtures19257(t *testing.T) (pwHash, secretHash string) {
	t.Helper()
	var err error
	pwHash, err = HashAPIAuthSecret("correct-horse-battery")
	if err != nil {
		t.Fatalf("HashAPIAuthSecret(password): %v", err)
	}
	secretHash, err = HashAPIAuthSecret("machine-generated-key-for-api-auth")
	if err != nil {
		t.Fatalf("HashAPIAuthSecret(secret): %v", err)
	}
	return pwHash, secretHash
}

func TestAPIAuthDuplicateScalarAppliedGroupStrictAndLenient19257(t *testing.T) {
	pwHash, secretHash := prehashedAPIAuthFixtures19257(t)
	alice := fmt.Sprintf(`user alice { password %q; }`, pwHash)
	bob := fmt.Sprintf(`user bob { password %q; }`, pwHash)
	key1 := fmt.Sprintf(`key k1 { secret %q; }`, secretHash)

	getDefaultClass := func(c *Config) (string, bool) {
		if c.System.Services == nil || c.System.Services.WebManagement == nil || c.System.Services.WebManagement.APIAuth == nil {
			return "", false
		}
		return c.System.Services.WebManagement.APIAuth.DefaultClass, true
	}
	getDefaultExpires := func(c *Config) (string, bool) {
		if c.System.Services == nil || c.System.Services.WebManagement == nil || c.System.Services.WebManagement.APIAuth == nil {
			return "", false
		}
		return c.System.Services.WebManagement.APIAuth.DefaultExpiresAt.Format("2006-01-02"), true
	}
	getUserClass := func(name string) func(*Config) (string, bool) {
		return func(c *Config) (string, bool) {
			if c.System.Services == nil || c.System.Services.WebManagement == nil || c.System.Services.WebManagement.APIAuth == nil {
				return "", false
			}
			for _, u := range c.System.Services.WebManagement.APIAuth.Users {
				if u.Username == name {
					return u.Class, true
				}
			}
			return "", false
		}
	}
	getUserExpires := func(name string) func(*Config) (string, bool) {
		return func(c *Config) (string, bool) {
			if c.System.Services == nil || c.System.Services.WebManagement == nil || c.System.Services.WebManagement.APIAuth == nil {
				return "", false
			}
			for _, u := range c.System.Services.WebManagement.APIAuth.Users {
				if u.Username == name {
					return u.ExpiresAt.Format("2006-01-02"), true
				}
			}
			return "", false
		}
	}
	getKeyClass := func(name string) func(*Config) (string, bool) {
		return func(c *Config) (string, bool) {
			if c.System.Services == nil || c.System.Services.WebManagement == nil || c.System.Services.WebManagement.APIAuth == nil {
				return "", false
			}
			for _, k := range c.System.Services.WebManagement.APIAuth.Keys {
				if k.Name == name {
					return k.Class, true
				}
			}
			return "", false
		}
	}
	getKeyExpires := func(name string) func(*Config) (string, bool) {
		return func(c *Config) (string, bool) {
			if c.System.Services == nil || c.System.Services.WebManagement == nil || c.System.Services.WebManagement.APIAuth == nil {
				return "", false
			}
			for _, k := range c.System.Services.WebManagement.APIAuth.Keys {
				if k.Name == name {
					return k.ExpiresAt.Format("2006-01-02"), true
				}
			}
			return "", false
		}
	}

	cases := []struct {
		name    string
		text    string
		leaf    string
		first   string
		last    string
		wantVal string
		get     func(*Config) (string, bool)
	}{
		{
			name: "root apply-groups default class with inline api-auth (first-wins inversion)",
			text: `groups { G { system { services { web-management { api-auth { class super-user; class read-only; } } } } } }
system { services { web-management { api-auth { ` + alice + ` } } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "root apply-groups default expires with inline api-auth (first-wins inversion)",
			text: `groups { G { system { services { web-management { api-auth { expires 2099-01-01; expires 2020-01-01; } } } } } }
system { services { web-management { api-auth { ` + alice + ` } } } }
apply-groups G;`,
			leaf: "expires", first: "2099-01-01", last: "2020-01-01", wantVal: "2020-01-02",
			get: getDefaultExpires,
		},
		{
			name: "root apply-groups default class wholesale without inline api-auth",
			text: `groups { G { system { services { web-management { api-auth { class super-user; class read-only; ` + alice + ` } } } } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "system-level apply-groups default class",
			text: `groups { G { system { services { web-management { api-auth { class super-user; class read-only; } } } } } }
system { apply-groups G; services { web-management { api-auth { ` + alice + ` } } } }`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "services-level apply-groups default expires",
			text: `groups { G { system { services { web-management { api-auth { expires 2099-01-01; expires 2020-01-01; } } } } } }
system { services { apply-groups G; web-management { api-auth { ` + alice + ` } } } }`,
			leaf: "expires", first: "2099-01-01", last: "2020-01-01", wantVal: "2020-01-02",
			get: getDefaultExpires,
		},
		{
			name: "web-management-level apply-groups default class",
			text: `groups { G { system { services { web-management { api-auth { class super-user; class read-only; } } } } } }
system { services { web-management { apply-groups G; api-auth { ` + alice + ` } } } }`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "api-auth-level apply-groups default class",
			text: `groups { G { system { services { web-management { api-auth { class super-user; class read-only; } } } } } }
system { services { web-management { api-auth { apply-groups G; ` + alice + ` } } } }`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "per-user apply-groups at user level",
			text: fmt.Sprintf(`groups { G { system { services { web-management { api-auth { user bob { class super-user; class read-only; } } } } } } }
system { services { web-management { api-auth { user bob { apply-groups G; password %q; } } } } }`, pwHash),
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getUserClass("bob"),
		},
		{
			name: "per-key apply-groups at key level",
			text: fmt.Sprintf(`groups { G { system { services { web-management { api-auth { key k1 { expires 2099-01-01; expires 2020-01-01; } } } } } } }
system { services { web-management { api-auth { key k1 { apply-groups G; secret %q; } } } } }`, secretHash),
			leaf: "expires", first: "2099-01-01", last: "2020-01-01", wantVal: "2020-01-02",
			get: getKeyExpires("k1"),
		},
		{
			name: "per-user nested block spelling in group",
			text: fmt.Sprintf(`groups { G { system { services { web-management { api-auth { user { bob { class super-user; class read-only; } } } } } } } }
system { services { web-management { api-auth { user { bob { password %q; } } } } } }
apply-groups G;`, pwHash),
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getUserClass("bob"),
		},
		{
			name: "per-user wildcard <*> duplicate class",
			text: `groups { G { system { services { web-management { api-auth { user <*> { class super-user; class read-only; } } } } } } }
system { services { web-management { api-auth { ` + bob + ` } } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getUserClass("bob"),
		},
		{
			name: "per-user wildcard <*> duplicate expires",
			text: `groups { G { system { services { web-management { api-auth { user <*> { expires 2099-01-01; expires 2020-01-01; } } } } } } }
system { services { web-management { api-auth { ` + bob + ` } } } }
apply-groups G;`,
			leaf: "expires", first: "2099-01-01", last: "2020-01-01", wantVal: "2020-01-02",
			get: getUserExpires("bob"),
		},
		{
			name: "per-key wildcard <*> duplicate class",
			text: `groups { G { system { services { web-management { api-auth { key <*> { class super-user; class read-only; } } } } } } }
system { services { web-management { api-auth { ` + key1 + ` } } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getKeyClass("k1"),
		},
		{
			name: "per-key wildcard <*> duplicate expires",
			text: `groups { G { system { services { web-management { api-auth { key <*> { expires 2099-01-01; expires 2020-01-01; } } } } } } }
system { services { web-management { api-auth { ` + key1 + ` } } } }
apply-groups G;`,
			leaf: "expires", first: "2099-01-01", last: "2020-01-01", wantVal: "2020-01-02",
			get: getKeyExpires("k1"),
		},
		{
			name: "two sibling api-auth blocks in same group with inline api-auth",
			text: `groups { G { system { services { web-management { api-auth { class super-user; } api-auth { class read-only; } } } } } }
system { services { web-management { api-auth { ` + alice + ` } } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "two sibling api-auth blocks in same group without inline api-auth",
			text: `groups { G { system { services { web-management { api-auth { class super-user; ` + alice + ` } api-auth { class read-only; } } } } } }
system { services { web-management { http; } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "two sibling user blocks in same group",
			text: `groups { G { system { services { web-management { api-auth { user bob { class super-user; } user bob { class read-only; } } } } } } }
system { services { web-management { api-auth { ` + bob + ` } } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getUserClass("bob"),
		},
		{
			name: "packed api-auth leaves in group with inline api-auth",
			text: `groups { G { system { services { web-management { api-auth class super-user; api-auth class read-only; } } } } }
system { services { web-management { api-auth { ` + alice + ` } } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "packed api-auth leaves in group without inline api-auth",
			text: `groups { G { system { services { web-management { api-auth class super-user; api-auth class read-only; } } } } }
system { services { web-management { http; } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "single-line packed api-auth duplicate in group with inline api-auth",
			text: `groups { G { system { services { web-management { api-auth class super-user class read-only; } } } } }
system { services { web-management { api-auth { ` + alice + ` } } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "two-level packed web-management api-auth leaves in group",
			text: `groups { G { system { services { web-management api-auth class super-user; web-management api-auth class read-only; } } } }
system { services { web-management { api-auth { ` + alice + ` } } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "braced plus packed api-auth in same group",
			text: `groups { G { system { services { web-management { api-auth { class super-user; ` + alice + ` } api-auth class read-only; } } } } }
system { services { web-management { http; } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "packed plus braced api-auth in same group",
			text: `groups { G { system { services { web-management { api-auth class super-user; api-auth { class read-only; ` + alice + ` } } } } } }
system { services { web-management { http; } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "root-packed system services web-management api-auth leaves in group",
			text: `groups { G { system services web-management api-auth class super-user; system services web-management api-auth class read-only; } }
system { services { web-management { api-auth { ` + alice + ` } } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "packed api-auth expires leaves in group",
			text: `groups { G { system { services { web-management { api-auth expires 2099-01-01; api-auth expires 2020-01-01; } } } } }
system { services { web-management { api-auth { ` + alice + ` } } } }
apply-groups G;`,
			leaf: "expires", first: "2099-01-01", last: "2020-01-01", wantVal: "2020-01-02",
			get: getDefaultExpires,
		},
		{
			name: "nested apply-groups outer references inner with duplicate",
			text: `groups {
    G_inner { system { services { web-management { api-auth { class super-user; class read-only; } } } } }
    G_outer { apply-groups G_inner; }
}
system { services { web-management { api-auth { ` + alice + ` } } } }
apply-groups G_outer;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "nested apply-groups inside group api-auth container",
			text: `groups {
    G_inner { system { services { web-management { api-auth { expires 2099-01-01; expires 2020-01-01; } } } } }
    G_outer { system { services { web-management { api-auth { apply-groups G_inner; } } } } }
}
system { services { web-management { api-auth { ` + alice + ` } } } }
apply-groups G_outer;`,
			leaf: "expires", first: "2099-01-01", last: "2020-01-01", wantVal: "2020-01-02",
			get: getDefaultExpires,
		},
		{
			name: "deeper apply-groups duplicate overrides shallower single group",
			text: `groups {
    G1 { system { services { web-management { api-auth { class operator; } } } } }
    G2 { system { services { web-management { api-auth { class super-user; class read-only; } } } } }
}
system { services { web-management { api-auth { apply-groups G2; ` + alice + ` } } } }
apply-groups G1;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "packed user duplicate leaves in group with inline user",
			text: `groups { G { system { services { web-management { api-auth { user bob class super-user; user bob class read-only; } } } } } }
system { services { web-management { api-auth { ` + bob + ` } } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getUserClass("bob"),
		},
		{
			name: "packed key duplicate leaves in group with inline key",
			text: `groups { G { system { services { web-management { api-auth { key k1 expires 2099-01-01; key k1 expires 2020-01-01; } } } } } }
system { services { web-management { api-auth { ` + key1 + ` } } } }
apply-groups G;`,
			leaf: "expires", first: "2099-01-01", last: "2020-01-01", wantVal: "2020-01-02",
			get: getKeyExpires("k1"),
		},
		{
			name: "packed-then-braced user duplicate in group (containerLeafPeer14418)",
			text: fmt.Sprintf(`groups { G { system { services { web-management { api-auth { user bob class super-user; user bob { class read-only; password %q; } } } } } } }
system { services { web-management { api-auth { `+alice+` } } } }
apply-groups G;`, pwHash),
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getUserClass("bob"),
		},
		{
			name: "packed-then-braced key duplicate in group (containerLeafPeer14418)",
			text: fmt.Sprintf(`groups { G { system { services { web-management { api-auth { key k1 expires 2099-01-01; key k1 { expires 2020-01-01; secret %q; } } } } } } }
system { services { web-management { api-auth { `+alice+` } } } }
apply-groups G;`, secretHash),
			leaf: "expires", first: "2099-01-01", last: "2020-01-01", wantVal: "2020-01-02",
			get: getKeyExpires("k1"),
		},
		{
			name: "same-group sibling wildcard user <*> duplicate",
			text: `groups { G { system { services { web-management { api-auth { user <*> { class super-user; } user <*> { class read-only; } } } } } } }
system { services { web-management { api-auth { ` + bob + ` } } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getUserClass("bob"),
		},
		{
			name: "same-group packed wildcard user <*> duplicate",
			text: `groups { G { system { services { web-management { api-auth { user <*> class super-user; user <*> class read-only; } } } } } }
system { services { web-management { api-auth { ` + bob + ` } } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getUserClass("bob"),
		},
		{
			name: "same-group packed api-auth user <*> duplicate",
			text: `groups { G { system { services { web-management { api-auth user <*> class super-user; api-auth user <*> class read-only; } } } } }
system { services { web-management { api-auth { ` + bob + ` } } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getUserClass("bob"),
		},
		{
			name: "header-packed system services ancestor duplicate",
			text: `groups { G { system services { web-management { api-auth { class super-user; class read-only; } } } } }
system services { web-management { api-auth { ` + alice + ` } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
		{
			name: "header-packed services web-management ancestor duplicate",
			text: `groups { G { system { services web-management { api-auth { expires 2099-01-01; expires 2020-01-01; } } } } }
system { services web-management { api-auth { ` + alice + ` } } }
apply-groups G;`,
			leaf: "expires", first: "2099-01-01", last: "2020-01-01", wantVal: "2020-01-02",
			get: getDefaultExpires,
		},
		{
			name: "header-packed web-management api-auth ancestor duplicate",
			text: `groups { G { system { services { web-management api-auth { class super-user; class read-only; } } } } }
system { services { web-management api-auth { ` + alice + ` } } }
apply-groups G;`,
			leaf: "class", first: "super-user", last: "read-only", wantVal: "read-only",
			get: getDefaultClass,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name+"/strict", func(t *testing.T) {
			_, err := CompileConfig(parseHierText(t, tc.text))
			if err == nil {
				t.Fatalf("CompileConfig accepted conflicting duplicate %q (%q then %q) in applied group", tc.leaf, tc.first, tc.last)
			}
			for _, want := range []string{tc.leaf, tc.first, tc.last, "#14448"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error %q missing %q", err.Error(), want)
				}
			}
		})
		t.Run(tc.name+"/lenient", func(t *testing.T) {
			cfg, err := CompileConfigLenient(parseHierText(t, tc.text))
			if err != nil {
				t.Fatalf("CompileConfigLenient rejected: %v", err)
			}
			matches := 0
			for _, w := range cfg.Warnings {
				if strings.Contains(w, tc.leaf) && strings.Contains(w, tc.first) && strings.Contains(w, tc.last) && strings.Contains(w, "#14448") {
					matches++
				}
			}
			if matches != 1 {
				t.Fatalf("lenient warnings matched %d times (want 1) for %q %q/%q: %v", matches, tc.leaf, tc.first, tc.last, cfg.Warnings)
			}
			got, ok := tc.get(cfg)
			if !ok {
				t.Fatalf("lenient compile did not install api-auth value")
			}
			if got != tc.wantVal {
				t.Fatalf("lenient installed %q = %q, want last-wins %q (first-wins inversion would give %q)", tc.leaf, got, tc.wantVal, tc.first)
			}
		})
	}
}

func TestAPIAuthDuplicateScalarHANodeGroupSymmetry19257(t *testing.T) {
	pwHash, _ := prehashedAPIAuthFixtures19257(t)
	text := fmt.Sprintf(`groups {
    node0 { system { host-name fw0; } }
    node1 {
        system {
            services {
                web-management {
                    api-auth {
                        class super-user;
                        class read-only;
                        user alice { password %q; }
                    }
                }
            }
        }
    }
}
system { services { web-management { api-auth { user bob { password %q; } } } } }
apply-groups "${node}";`, pwHash, pwHash)

	for _, tc := range []struct {
		name string
		run  func(*ConfigTree) (*Config, error)
	}{
		{"generic strict", CompileConfig},
		{"node0 strict", func(tr *ConfigTree) (*Config, error) { return CompileConfigForNode(tr, 0) }},
		{"node1 strict", func(tr *ConfigTree) (*Config, error) { return CompileConfigForNode(tr, 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.run(parseHierText(t, text))
			if err == nil {
				t.Fatalf("%s accepted conflicting duplicate in peer node1 group", tc.name)
			}
			for _, want := range []string{"class", "super-user", "read-only", "#14448"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error %q missing %q", err.Error(), want)
				}
			}
		})
	}

	t.Run("node1 lenient warns and last wins", func(t *testing.T) {
		cfg, err := CompileConfigForNodeLenient(parseHierText(t, text), 1)
		if err != nil {
			t.Fatalf("CompileConfigForNodeLenient: %v", err)
		}
		if got := cfg.System.Services.WebManagement.APIAuth.DefaultClass; got != "read-only" {
			t.Fatalf("DefaultClass = %q, want read-only", got)
		}
		found := false
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "class") && strings.Contains(w, "super-user") && strings.Contains(w, "read-only") && strings.Contains(w, "#14448") {
				found = true
			}
		}
		if !found {
			t.Fatalf("lenient warnings missing conflict diagnostic: %v", cfg.Warnings)
		}
	})

	t.Run("explicit non-0/1 nodeID strict rejects", func(t *testing.T) {
		node2Text := fmt.Sprintf(`groups {
    node2 {
        system {
            services {
                web-management {
                    api-auth {
                        class super-user;
                        class read-only;
                        user alice { password %q; }
                    }
                }
            }
        }
    }
}
apply-groups "${node}";`, pwHash)
		_, err := CompileConfigForNode(parseHierText(t, node2Text), 2)
		if err == nil {
			t.Fatalf("CompileConfigForNode(2) accepted conflicting duplicate in node2 group")
		}
		for _, want := range []string{"class", "super-user", "read-only", "#14448"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q missing %q", err.Error(), want)
			}
		}
	})

	t.Run("literal ${node} group alongside node0 strict rejects on generic compile", func(t *testing.T) {
		litText := fmt.Sprintf(`groups {
    node0 { system { host-name fw0; } }
    "${node}" {
        system {
            services {
                web-management {
                    api-auth {
                        class super-user;
                        class read-only;
                        user alice { password %q; }
                    }
                }
            }
        }
    }
}
apply-groups "${node}";`, pwHash)
		_, err := CompileConfig(parseHierText(t, litText))
		if err == nil {
			t.Fatalf("CompileConfig accepted conflicting duplicate in literal ${node} group alongside node0")
		}
		for _, want := range []string{"class", "super-user", "read-only", "#14448"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q missing %q", err.Error(), want)
			}
		}
	})

	t.Run("HA distinct valid per-node classes commit cleanly", func(t *testing.T) {
		validHA := fmt.Sprintf(`groups {
    node0 { system { services { web-management { api-auth { class read-only; } } } } }
    node1 { system { services { web-management { api-auth { class operator; } } } } }
}
system { services { web-management { api-auth { user alice { password %q; expires 2030-06-15; } } } } }
apply-groups "${node}";`, pwHash)
		if _, err := CompileConfig(parseHierText(t, validHA)); err != nil {
			t.Fatalf("generic strict rejected distinct valid HA per-node classes: %v", err)
		}
		cfg0, err := CompileConfigForNode(parseHierText(t, validHA), 0)
		if err != nil {
			t.Fatalf("node0 strict rejected: %v", err)
		}
		if got := cfg0.System.Services.WebManagement.APIAuth.DefaultClass; got != "read-only" {
			t.Fatalf("node0 DefaultClass = %q, want read-only", got)
		}
		cfg1, err := CompileConfigForNode(parseHierText(t, validHA), 1)
		if err != nil {
			t.Fatalf("node1 strict rejected: %v", err)
		}
		if got := cfg1.System.Services.WebManagement.APIAuth.DefaultClass; got != "operator" {
			t.Fatalf("node1 DefaultClass = %q, want operator", got)
		}
	})
}

func TestAPIAuthDuplicateScalarAppliedGroupControls19257(t *testing.T) {
	pwHash, secretHash := prehashedAPIAuthFixtures19257(t)
	alice := fmt.Sprintf(`user alice { password %q; expires 2030-06-15; }`, pwHash)
	aliceNoExp := fmt.Sprintf(`user alice { password %q; }`, pwHash)

	t.Run("concrete inline overrides group scalar (default, user, key)", func(t *testing.T) {
		text := fmt.Sprintf(`groups {
    G {
        system {
            services {
                web-management {
                    api-auth {
                        class super-user;
                        expires 2099-01-01;
                        user bob { class super-user; expires 2099-01-01; }
                        key k1 { class super-user; expires 2099-01-01; }
                    }
                }
            }
        }
    }
}
system {
    services {
        web-management {
            api-auth {
                class read-only;
                expires 2030-06-15;
                user bob { password %q; class operator; expires 2031-01-01; }
                key k1 { secret %q; class read-only; expires 2032-01-01; }
            }
        }
    }
}
apply-groups G;`, pwHash, secretHash)
		cfg, err := CompileConfig(parseHierText(t, text))
		if err != nil {
			t.Fatalf("concrete override of group scalar rejected: %v", err)
		}
		auth := cfg.System.Services.WebManagement.APIAuth
		if auth.DefaultClass != "read-only" {
			t.Fatalf("DefaultClass = %q, want read-only", auth.DefaultClass)
		}
		if got := auth.DefaultExpiresAt.Format("2006-01-02"); got != "2030-06-16" {
			t.Fatalf("DefaultExpiresAt = %q, want 2030-06-16", got)
		}
		if len(auth.Users) != 1 || auth.Users[0].Class != "operator" || auth.Users[0].ExpiresAt.Format("2006-01-02") != "2031-01-02" {
			t.Fatalf("users = %+v", auth.Users)
		}
		if len(auth.Keys) != 1 || auth.Keys[0].Class != "read-only" || auth.Keys[0].ExpiresAt.Format("2006-01-02") != "2032-01-02" {
			t.Fatalf("keys = %+v", auth.Keys)
		}
	})

	t.Run("concrete inline overrides packed group leaf", func(t *testing.T) {
		text := `groups { G { system { services { web-management { api-auth class super-user; } } } } }
system { services { web-management { api-auth { class read-only; ` + alice + ` } } } }
apply-groups G;`
		cfg, err := CompileConfig(parseHierText(t, text))
		if err != nil {
			t.Fatalf("concrete override of packed group leaf rejected: %v", err)
		}
		if got := cfg.System.Services.WebManagement.APIAuth.DefaultClass; got != "read-only" {
			t.Fatalf("DefaultClass = %q, want read-only", got)
		}
	})

	t.Run("inline packed api-auth overrides braced group api-auth", func(t *testing.T) {
		text := `groups { G { system { services { web-management { api-auth { class super-user; ` + alice + ` } } } } } }
system { services { web-management { api-auth class read-only; } } }
apply-groups G;`
		cfg, err := CompileConfig(parseHierText(t, text))
		if err != nil {
			t.Fatalf("inline packed override of braced group rejected: %v", err)
		}
		if got := cfg.System.Services.WebManagement.APIAuth.DefaultClass; got != "read-only" {
			t.Fatalf("DefaultClass = %q, want read-only", got)
		}
		if len(cfg.System.Services.WebManagement.APIAuth.Users) != 1 || cfg.System.Services.WebManagement.APIAuth.Users[0].Username != "alice" {
			t.Fatalf("expected user alice inherited from group, got %+v", cfg.System.Services.WebManagement.APIAuth.Users)
		}
	})

	t.Run("mixed packed G1 plus braced G2 distinct groups (G1 wins)", func(t *testing.T) {
		text := `groups {
    G1 { system { services { web-management { api-auth class read-only; } } } }
    G2 { system { services { web-management { api-auth { class super-user; ` + alice + ` } } } } }
}
apply-groups [ G1 G2 ];`
		cfg, err := CompileConfig(parseHierText(t, text))
		if err != nil {
			t.Fatalf("mixed packed G1 + braced G2 rejected: %v", err)
		}
		if got := cfg.System.Services.WebManagement.APIAuth.DefaultClass; got != "read-only" {
			t.Fatalf("DefaultClass = %q, want read-only (G1 wins)", got)
		}
		if len(cfg.System.Services.WebManagement.APIAuth.Users) != 1 {
			t.Fatalf("expected user alice inherited from G2, got %+v", cfg.System.Services.WebManagement.APIAuth.Users)
		}
	})

	t.Run("nested packed G_outer overrides braced G_inner", func(t *testing.T) {
		text := `groups {
    G_inner { system { services { web-management { api-auth { class super-user; ` + alice + ` } } } } }
    G_outer {
        apply-groups G_inner;
        system { services { web-management { api-auth class read-only; } } }
    }
}
apply-groups G_outer;`
		cfg, err := CompileConfig(parseHierText(t, text))
		if err != nil {
			t.Fatalf("nested packed G_outer over braced G_inner rejected: %v", err)
		}
		if got := cfg.System.Services.WebManagement.APIAuth.DefaultClass; got != "read-only" {
			t.Fatalf("DefaultClass = %q, want read-only (G_outer wins)", got)
		}
	})

	t.Run("split inline api-auth siblings override group braced or packed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			text string
		}{
			{
				name: "braced user + braced class inline vs braced group",
				text: `groups { G { system { services { web-management { api-auth { class super-user; } } } } } }
system { services { web-management { api-auth { ` + alice + ` } api-auth { class read-only; } } } }
apply-groups G;`,
			},
			{
				name: "braced user + braced class inline vs packed group",
				text: `groups { G { system { services { web-management { api-auth class super-user; } } } } }
system { services { web-management { api-auth { ` + alice + ` } api-auth { class read-only; } } } }
apply-groups G;`,
			},
			{
				name: "packed class + braced user inline vs braced group",
				text: `groups { G { system { services { web-management { api-auth { class super-user; } } } } } }
system { services { web-management { api-auth class read-only; api-auth { ` + alice + ` } } } }
apply-groups G;`,
			},
			{
				name: "packed class + braced user inline vs packed group",
				text: `groups { G { system { services { web-management { api-auth class super-user; } } } } }
system { services { web-management { api-auth class read-only; api-auth { ` + alice + ` } } } }
apply-groups G;`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg, err := CompileConfig(parseHierText(t, tc.text))
				if err != nil {
					t.Fatalf("split inline api-auth override rejected: %v", err)
				}
				if got := cfg.System.Services.WebManagement.APIAuth.DefaultClass; got != "read-only" {
					t.Fatalf("DefaultClass = %q, want read-only", got)
				}
			})
		}
	})

	t.Run("deeper #15033 packed class override preserves shallower expires and user", func(t *testing.T) {
		text := fmt.Sprintf(`groups {
    G_shallow {
        system {
            services {
                web-management {
                    api-auth class super-user;
                    api-auth expires 2030-06-15;
                    api-auth { user alice { password %q; } }
                }
            }
        }
    }
    G_deep {
        system {
            services {
                web-management {
                    api-auth class operator;
                }
            }
        }
    }
}
system { services { web-management { apply-groups G_deep; } } }
apply-groups G_shallow;`, pwHash)
		cfg, err := CompileConfig(parseHierText(t, text))
		if err != nil {
			t.Fatalf("deeper packed override rejected: %v", err)
		}
		auth := cfg.System.Services.WebManagement.APIAuth
		if auth.DefaultClass != "operator" {
			t.Fatalf("DefaultClass = %q, want operator", auth.DefaultClass)
		}
		if got := auth.DefaultExpiresAt.Format("2006-01-02"); got != "2030-06-16" {
			t.Fatalf("DefaultExpiresAt = %q, want 2030-06-16 (preserved from shallower group)", got)
		}
		if len(auth.Users) != 1 || auth.Users[0].Username != "alice" {
			t.Fatalf("users = %+v, want user alice preserved from shallower group", auth.Users)
		}
	})

	t.Run("nested G_outer wildcard overrides G_inner wildcard", func(t *testing.T) {
		text := fmt.Sprintf(`groups {
    G_inner { system { services { web-management { api-auth { user <*> { class super-user; expires 2030-06-15; } } } } } }
    G_outer {
        apply-groups G_inner;
        system { services { web-management { api-auth { user <*> { class read-only; } } } } }
    }
}
system { services { web-management { api-auth { user bob { password %q; } } } } }
apply-groups G_outer;`, pwHash)
		cfg, err := CompileConfig(parseHierText(t, text))
		if err != nil {
			t.Fatalf("nested G_outer wildcard over G_inner wildcard rejected: %v", err)
		}
		auth := cfg.System.Services.WebManagement.APIAuth
		if len(auth.Users) != 1 || auth.Users[0].Class != "read-only" || auth.Users[0].ExpiresAt.Format("2006-01-02") != "2030-06-16" {
			t.Fatalf("users = %+v, want bob read-only / 2030-06-16", auth.Users)
		}
	})

	t.Run("two different applied groups each with single scalar (first group wins)", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			text string
		}{
			{
				name: "bracket list with inline api-auth",
				text: `groups {
    G1 { system { services { web-management { api-auth { class read-only; expires 2030-06-15; } } } } }
    G2 { system { services { web-management { api-auth { class super-user; expires 2099-01-01; } } } } }
}
system { services { web-management { api-auth { ` + aliceNoExp + ` } } } }
apply-groups [ G1 G2 ];`,
			},
			{
				name: "separate apply-groups statements without inline api-auth",
				text: `groups {
    G1 { system { services { web-management { api-auth { class read-only; expires 2030-06-15; ` + aliceNoExp + ` } } } } }
    G2 { system { services { web-management { api-auth { class super-user; expires 2099-01-01; } } } } }
}
apply-groups G1;
apply-groups G2;`,
			},
			{
				name: "packed leaves across two different groups",
				text: `groups {
    G1 { system { services { web-management { api-auth class read-only; api-auth expires 2030-06-15; } } } }
    G2 { system { services { web-management { api-auth class super-user; api-auth expires 2099-01-01; } } } }
}
system { services { web-management { api-auth { ` + aliceNoExp + ` } } } }
apply-groups [ G1 G2 ];`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg, err := CompileConfig(parseHierText(t, tc.text))
				if err != nil {
					t.Fatalf("distinct-group override rejected: %v", err)
				}
				auth := cfg.System.Services.WebManagement.APIAuth
				if auth.DefaultClass != "read-only" {
					t.Fatalf("DefaultClass = %q, want read-only (G1 wins)", auth.DefaultClass)
				}
				if got := auth.DefaultExpiresAt.Format("2006-01-02"); got != "2030-06-16" {
					t.Fatalf("DefaultExpiresAt = %q, want 2030-06-16 (G1 wins)", got)
				}
			})
		}
	})

	t.Run("concrete user plus wildcard user default in same group", func(t *testing.T) {
		text := fmt.Sprintf(`groups {
    G {
        system {
            services {
                web-management {
                    api-auth {
                        user admin { class super-user; }
                        user <*> { class read-only; expires 2030-06-15; }
                    }
                }
            }
        }
    }
}
system {
    services {
        web-management {
            api-auth {
                user admin { password %q; }
                user viewer { password %q; }
            }
        }
    }
}
apply-groups G;`, pwHash, pwHash)
		cfg, err := CompileConfig(parseHierText(t, text))
		if err != nil {
			t.Fatalf("concrete + wildcard default in same group rejected: %v", err)
		}
		byUser := map[string]*APIAuthUser{}
		for _, u := range cfg.System.Services.WebManagement.APIAuth.Users {
			byUser[u.Username] = u
		}
		if byUser["admin"] == nil || byUser["admin"].Class != "super-user" || byUser["admin"].ExpiresAt.Format("2006-01-02") != "2030-06-16" {
			t.Fatalf("admin = %+v, want super-user / 2030-06-16", byUser["admin"])
		}
		if byUser["viewer"] == nil || byUser["viewer"].Class != "read-only" || byUser["viewer"].ExpiresAt.Format("2006-01-02") != "2030-06-16" {
			t.Fatalf("viewer = %+v, want read-only / 2030-06-16", byUser["viewer"])
		}
	})

	t.Run("deeper apply-groups overrides shallower group including identical repeats", func(t *testing.T) {
		text := `groups {
    G1 { system { services { web-management { api-auth { class read-only; class read-only; } } } } }
    G2 { system { services { web-management { api-auth { class operator; } } } } }
}
system { services { web-management { api-auth { apply-groups G2; ` + alice + ` } } } }
apply-groups G1;`
		cfg, err := CompileConfig(parseHierText(t, text))
		if err != nil {
			t.Fatalf("deeper apply-groups override rejected: %v", err)
		}
		if got := cfg.System.Services.WebManagement.APIAuth.DefaultClass; got != "operator" {
			t.Fatalf("DefaultClass = %q, want operator", got)
		}
	})

	t.Run("nested outer group overrides inner group scalar", func(t *testing.T) {
		text := `groups {
    G_inner { system { services { web-management { api-auth { class super-user; } } } } }
    G_outer {
        apply-groups G_inner;
        system { services { web-management { api-auth { class read-only; } } } }
    }
}
system { services { web-management { api-auth { ` + alice + ` } } } }
apply-groups G_outer;`
		cfg, err := CompileConfig(parseHierText(t, text))
		if err != nil {
			t.Fatalf("nested group override rejected: %v", err)
		}
		if got := cfg.System.Services.WebManagement.APIAuth.DefaultClass; got != "read-only" {
			t.Fatalf("DefaultClass = %q, want read-only", got)
		}
	})

	t.Run("identical repeats inside applied group commit cleanly", func(t *testing.T) {
		text := `groups { G { system { services { web-management { api-auth { class read-only; class read-only; expires 2030-06-15; expires 2030-06-15; } } } } } }
system { services { web-management { api-auth { ` + aliceNoExp + ` } } } }
apply-groups G;`
		cfg, err := CompileConfig(parseHierText(t, text))
		if err != nil {
			t.Fatalf("identical repeats in group rejected: %v", err)
		}
		if got := cfg.System.Services.WebManagement.APIAuth.DefaultClass; got != "read-only" {
			t.Fatalf("DefaultClass = %q, want read-only", got)
		}
		if got := cfg.System.Services.WebManagement.APIAuth.DefaultExpiresAt.Format("2006-01-02"); got != "2030-06-16" {
			t.Fatalf("DefaultExpiresAt = %q, want 2030-06-16", got)
		}
	})

	t.Run("deactivated duplicate in applied group commits cleanly", func(t *testing.T) {
		text := `groups { G { system { services { web-management { api-auth { inactive: class super-user; class read-only; inactive: expires 2099-01-01; expires 2030-06-15; } } } } } }
system { services { web-management { api-auth { ` + aliceNoExp + ` } } } }
apply-groups G;`
		cfg, err := CompileConfig(parseHierText(t, text))
		if err != nil {
			t.Fatalf("deactivated duplicate in group rejected: %v", err)
		}
		if got := cfg.System.Services.WebManagement.APIAuth.DefaultClass; got != "read-only" {
			t.Fatalf("DefaultClass = %q, want read-only", got)
		}
		if got := cfg.System.Services.WebManagement.APIAuth.DefaultExpiresAt.Format("2006-01-02"); got != "2030-06-16" {
			t.Fatalf("DefaultExpiresAt = %q, want 2030-06-16", got)
		}
	})

	t.Run("apply-groups-except excludes duplicate group cleanly", func(t *testing.T) {
		text := `groups { G { system { services { web-management { api-auth { class super-user; class read-only; } } } } } }
system { services { web-management { api-auth { apply-groups-except G; ` + alice + ` } } } }
apply-groups G;`
		cfg, err := CompileConfig(parseHierText(t, text))
		if err != nil {
			t.Fatalf("apply-groups-except rejected: %v", err)
		}
		if got := cfg.System.Services.WebManagement.APIAuth.DefaultClass; got != "read-only" {
			t.Fatalf("DefaultClass = %q, want default read-only", got)
		}
	})

	t.Run("unapplied group with duplicate stays inert", func(t *testing.T) {
		text := `groups {
    UNUSED { system { services { web-management { api-auth { class super-user; class read-only; expires 2099-01-01; expires 2020-01-01; } } } } }
    USED { system { host-name fw0; } }
}
system { services { web-management { api-auth { ` + alice + ` } } } }
apply-groups USED;`
		if _, err := CompileConfig(parseHierText(t, text)); err != nil {
			t.Fatalf("unapplied group rejected: %v", err)
		}
	})

	t.Run("unmatched wildcard in applied group stays inert", func(t *testing.T) {
		text := fmt.Sprintf(`groups { G { system { services { web-management { api-auth { user <*> { class super-user; class read-only; } } } } } } }
system { services { web-management { api-auth { key k1 { secret %q; expires 2030-06-15; } } } } }
apply-groups G;`, secretHash)
		if _, err := CompileConfig(parseHierText(t, text)); err != nil {
			t.Fatalf("unmatched wildcard in applied group rejected: %v", err)
		}
	})
}
