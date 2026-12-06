package config

import (
	"strings"
	"testing"
)

// #19274: AuthorizeExpandedConfigShowSystemPathRendered prices both inline
// and apply-groups-expanded descendants of a compiled system subtree
// (ShowText login/root-authentication/internet-options, GetSystemInfo users),
// keeps #17158 fail-closed on empty tree slices, keeps #19053 captured
// absence ([nil]), and preserves anchored operational denials (#14707/#14987).
func TestAuthorizeExpandedConfigShowSystemPathRendered14707_19274(t *testing.T) {
	groupText := `
groups {
    G {
        system {
            login {
                user alice { class read-only; }
            }
            root-authentication {
                encrypted-password "$6$GRP19274$ROOTHASH000000000000000000000000000000000000000000000000000000000000000000000000000000";
            }
            internet-options {
                no-ipv6-reject-zero-hop-limit;
            }
        }
    }
}
apply-groups G;
system {
    host-name expanded-sys-19274;
    login {
        class deny-alice {
            permissions [ view ];
            deny-configuration "^system login user alice$";
        }
        class deny-root-pw {
            permissions [ view ];
            deny-configuration "^system root-authentication encrypted-password";
        }
        class deny-inet-leaf {
            permissions [ view ];
            deny-configuration "^system internet-options no-ipv6-reject-zero-hop-limit";
        }
        class deny-showcfg {
            permissions [ view ];
            deny-commands "^show configuration$";
        }
        class allow-system {
            permissions [ view ];
            allow-configuration "^system";
        }
        class open-view {
            permissions [ view ];
        }
        user viewer { class deny-alice; }
    }
}
`
	tree, errs := NewParser(groupText).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse: %v", errs)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Group-materialized denied descendants must refuse on the expanded gate
	// even though the raw tree keeps them under `groups G`.
	if err := AuthorizeExpandedConfigShowSystemPathRendered(cfg, "deny-alice",
		[]string{"system", "login"}, "show system login", -1, []*ConfigTree{tree}); err == nil {
		t.Error("expanded system login ALLOWED though apply-groups G materializes denied user alice (#19274)")
	}
	if err := AuthorizeExpandedConfigShowSystemPathRendered(cfg, "deny-alice",
		[]string{"system", "login"}, "show system users", -1, []*ConfigTree{tree}); err == nil {
		t.Error("expanded system users ALLOWED though apply-groups G materializes denied user alice (#19274)")
	}
	if err := AuthorizeExpandedConfigShowSystemPathRendered(cfg, "deny-root-pw",
		[]string{"system", "root-authentication"}, "show system root-authentication", -1, []*ConfigTree{tree}); err == nil {
		t.Error("expanded system root-authentication ALLOWED though apply-groups G materializes denied encrypted-password (#19274)")
	}
	if err := AuthorizeExpandedConfigShowSystemPathRendered(cfg, "deny-inet-leaf",
		[]string{"system", "internet-options"}, "show system internet-options", -1, []*ConfigTree{tree}); err == nil {
		t.Error("expanded system internet-options ALLOWED though apply-groups G materializes denied no-ipv6-reject-zero-hop-limit (#19274)")
	}

	// Sibling subtrees untouched by each deny remain admitted.
	if err := AuthorizeExpandedConfigShowSystemPathRendered(cfg, "deny-alice",
		[]string{"system", "internet-options"}, "show system internet-options", -1, []*ConfigTree{tree}); err != nil {
		t.Errorf("unrelated internet-options refused for deny-alice: %v", err)
	}
	if err := AuthorizeExpandedConfigShowSystemPathRendered(cfg, "deny-root-pw",
		[]string{"system", "login"}, "show system login", -1, []*ConfigTree{tree}); err != nil {
		t.Errorf("unrelated login refused for deny-root-pw: %v", err)
	}
	if err := AuthorizeExpandedConfigShowSystemPathRendered(cfg, "allow-system",
		[]string{"system", "login"}, "show system login", -1, []*ConfigTree{tree}); err != nil {
		t.Errorf("allow-system refused for system login: %v", err)
	}
	if err := AuthorizeExpandedConfigShowSystemPathRendered(cfg, "open-view",
		[]string{"system", "login"}, "show system login", -1, []*ConfigTree{tree}); err != nil {
		t.Errorf("open-view refused for system login: %v", err)
	}
	if err := AuthorizeExpandedConfigShowSystemPathRendered(cfg, "",
		[]string{"system", "login"}, "show system login", -1, nil); err != nil {
		t.Errorf("empty class refused: %v", err)
	}

	// Anchored `^show configuration$` deny bites all system config reads.
	if err := AuthorizeExpandedConfigShowSystemPathRendered(cfg, "deny-showcfg",
		[]string{"system", "login"}, "show system login", -1, []*ConfigTree{tree}); err == nil {
		t.Error("system login ALLOWED under deny-commands ^show configuration$")
	}
	if err := AuthorizeConfigShowRescue(cfg, "deny-showcfg"); err == nil {
		t.Error("rescue ALLOWED under deny-commands ^show configuration$")
	}

	// #19053 captured absence ([nil]) admits allowed path and still refuses
	// denied path; #17158 empty slice (nil) fails closed for restricted class.
	if err := AuthorizeExpandedConfigShowSystemPathRendered(cfg, "deny-alice",
		[]string{"system", "login"}, "show system login", -1, []*ConfigTree{nil}); err != nil {
		t.Errorf("captured absence [nil] refused allowed path: %v", err)
	}
	if err := AuthorizeExpandedConfigShowSystemPathRendered(cfg, "deny-alice",
		[]string{"system", "login"}, "show system login", -1, nil); err == nil || !strings.Contains(err.Error(), "#17158") {
		t.Errorf("uncaptured empty slice err = %v, want #17158 fail-closed refusal", err)
	}
}

func TestAuthorizeConfigShowSystemAllowCommandsAndPrecedence19274(t *testing.T) {
	cfgText := `
system {
    login {
        class allow-users {
            permissions [ view ];
            allow-commands "^show system users$";
        }
        class allow-login {
            permissions [ view ];
            allow-commands "^show system login$";
        }
        class allow-system {
            permissions [ view ];
            allow-commands "^show system";
        }
        class allow-rescue {
            permissions [ view ];
            allow-commands "^show system configuration rescue$";
        }
        class allow-sys-deny-cfg {
            permissions [ view ];
            allow-commands "^show system.*";
            deny-commands "^show configuration$";
        }
        class allow-sys-deny-login {
            permissions [ view ];
            allow-commands "^show system";
            deny-commands "^show system login$";
        }
        class tier1-identical-login {
            permissions [ view ];
            allow-commands "^show system login$";
            deny-commands "^show system login$";
        }
        class tier3-tie-deny-login {
            permissions [ view ];
            allow-commands "^show system.*";
            deny-commands "^show system login$";
        }
        class deny-cfg-except-login {
            permissions [ view ];
            deny-commands "^show configuration$";
            allow-commands "^show configuration system login$";
        }
    }
}
`
	tree, errs := NewParser(cfgText).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse: %v", errs)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Pure allow-commands naming the invoked system command must ADMIT.
	if err := AuthorizeConfigShowSystemPath(cfg, "allow-users", []string{"system", "login"}, "show system users"); err != nil {
		t.Errorf("allow-commands ^show system users$ refused show system users: %v", err)
	}
	if err := AuthorizeConfigShowSystemPath(cfg, "allow-users", []string{"system", "login"}, "show system login"); err == nil {
		t.Error("allow-commands ^show system users$ ADMITTED show system login")
	}
	if err := AuthorizeConfigShowSystemPath(cfg, "allow-login", []string{"system", "login"}, "show system login"); err != nil {
		t.Errorf("allow-commands ^show system login$ refused show system login: %v", err)
	}
	if err := AuthorizeConfigShowSystemPath(cfg, "allow-login", []string{"system", "login"}, "show system users"); err == nil {
		t.Error("allow-commands ^show system login$ ADMITTED show system users")
	}
	for _, tc := range []struct {
		path []string
		cmd  string
	}{
		{[]string{"system", "login"}, "show system login"},
		{[]string{"system", "login"}, "show system users"},
		{[]string{"system", "root-authentication"}, "show system root-authentication"},
		{[]string{"system", "internet-options"}, "show system internet-options"},
	} {
		if err := AuthorizeConfigShowSystemPath(cfg, "allow-system", tc.path, tc.cmd); err != nil {
			t.Errorf("allow-commands ^show system refused %q: %v", tc.cmd, err)
		}
	}
	if err := AuthorizeConfigShowRescue(cfg, "allow-rescue"); err != nil {
		t.Errorf("allow-commands ^show system configuration rescue$ refused rescue: %v", err)
	}
	if err := AuthorizeConfigShowRescue(cfg, "allow-system"); err != nil {
		t.Errorf("allow-commands ^show system refused rescue: %v", err)
	}

	// Wildcard `allow-commands "^show system.*"` MUST NOT bypass explicit
	// `deny-commands "^show configuration$"` via EvaluateForms isCoreException.
	for _, tc := range []struct {
		path []string
		cmd  string
	}{
		{[]string{"system", "login"}, "show system login"},
		{[]string{"system", "login"}, "show system users"},
		{[]string{"system", "root-authentication"}, "show system root-authentication"},
		{[]string{"system", "internet-options"}, "show system internet-options"},
	} {
		if err := AuthorizeConfigShowSystemPath(cfg, "allow-sys-deny-cfg", tc.path, tc.cmd); err == nil {
			t.Errorf("allow ^show system.* bypassed deny ^show configuration$ on %q", tc.cmd)
		}
	}
	if err := AuthorizeConfigShowRescue(cfg, "allow-sys-deny-cfg"); err == nil {
		t.Error("allow ^show system.* bypassed deny ^show configuration$ on rescue")
	}

	// Allow+deny precedence on invoked command and tie-to-deny.
	if err := AuthorizeConfigShowSystemPath(cfg, "allow-sys-deny-login", []string{"system", "login"}, "show system login"); err == nil {
		t.Error("deny ^show system login$ bypassed by shorter allow ^show system")
	}
	if err := AuthorizeConfigShowSystemPath(cfg, "allow-sys-deny-login", []string{"system", "login"}, "show system users"); err != nil {
		t.Errorf("allow ^show system with deny ^show system login$ refused show system users: %v", err)
	}
	if err := AuthorizeConfigShowSystemPath(cfg, "tier1-identical-login", []string{"system", "login"}, "show system login"); err != nil {
		t.Errorf("tier-1 identical-pattern allow/deny must allow (Junos parity): %v", err)
	}
	if err := AuthorizeConfigShowSystemPath(cfg, "tier3-tie-deny-login", []string{"system", "login"}, "show system login"); err == nil {
		t.Error("tier-3 equal-length distinct patterns must tie-to-deny on show system login")
	}

	// Config-side exception (`deny ^show configuration$` + `allow ^show configuration system login$`).
	if err := AuthorizeConfigShowSystemPath(cfg, "deny-cfg-except-login", []string{"system", "login"}, "show system login"); err != nil {
		t.Errorf("config-side exception refused show system login: %v", err)
	}
	if err := AuthorizeConfigShowSystemPath(cfg, "deny-cfg-except-login", []string{"system", "root-authentication"}, "show system root-authentication"); err == nil {
		t.Error("config-side login exception admitted show system root-authentication")
	}
	if err := AuthorizeConfigShowRescue(cfg, "deny-cfg-except-login"); err == nil {
		t.Error("config-side login exception admitted rescue")
	}
}

func TestAuthorizeExpandedConfigShowSystemAdvancedGroups19274(t *testing.T) {
	// 1. Wildcard <*> group materializing denied leaf onto user alice.
	wildcardText := `
groups {
    WILDCARD {
        system {
            login {
                user <*> {
                    uid 2222;
                }
            }
        }
    }
}
apply-groups WILDCARD;
system {
    login {
        class deny-alice-uid {
            permissions [ view ];
            deny-configuration "^system login user alice uid";
        }
        user alice { class read-only; }
    }
}
`
	wTree, errs := NewParser(wildcardText).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse wildcard: %v", errs)
	}
	wCfg, err := CompileConfig(wTree)
	if err != nil {
		t.Fatalf("compile wildcard: %v", err)
	}
	if err := AuthorizeExpandedConfigShowSystemPathRendered(wCfg, "deny-alice-uid",
		[]string{"system", "login"}, "show system login", -1, []*ConfigTree{wTree}); err == nil {
		t.Error("wildcard <*> group materialized denied `system login user alice uid` yet read was ALLOWED")
	}

	// 2. Cluster ${node} group: node0 carries denied alice, node1 carries only bob.
	nodeText := `
groups {
    node0 {
        system {
            login {
                user alice { class read-only; }
            }
        }
    }
    node1 {
        system {
            login {
                user bob { class read-only; }
            }
        }
    }
}
apply-groups "${node}";
system {
    login {
        class deny-alice {
            permissions [ view ];
            deny-configuration "^system login user alice$";
        }
        user viewer { class deny-alice; }
    }
}
`
	nTree, errs := NewParser(nodeText).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse node: %v", errs)
	}
	nCfg0, err := CompileConfigForNode(nTree, 0)
	if err != nil {
		t.Fatalf("compile node0: %v", err)
	}
	nCfg1, err := CompileConfigForNode(nTree, 1)
	if err != nil {
		t.Fatalf("compile node1: %v", err)
	}
	if err := AuthorizeExpandedConfigShowSystemPathRendered(nCfg0, "deny-alice",
		[]string{"system", "login"}, "show system login", 0, []*ConfigTree{nTree}); err == nil {
		t.Error("node0 ${node} group materialized denied alice yet read was ALLOWED")
	}
	if err := AuthorizeExpandedConfigShowSystemPathRendered(nCfg1, "deny-alice",
		[]string{"system", "login"}, "show system login", 1, []*ConfigTree{nTree}); err != nil {
		t.Errorf("node1 ${node} group without alice was refused: %v", err)
	}

	// 3. apply-groups-except G suppresses G at system login, so alice is NOT materialized.
	exceptText := `
groups {
    G {
        system {
            login {
                user alice { class read-only; }
            }
        }
    }
}
apply-groups G;
system {
    login {
        apply-groups-except G;
        class deny-alice {
            permissions [ view ];
            deny-configuration "^system login user alice$";
        }
        user viewer { class deny-alice; }
    }
}
`
	eTree, errs := NewParser(exceptText).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse except: %v", errs)
	}
	eCfg, err := CompileConfig(eTree)
	if err != nil {
		t.Fatalf("compile except: %v", err)
	}
	if err := AuthorizeExpandedConfigShowSystemPathRendered(eCfg, "deny-alice",
		[]string{"system", "login"}, "show system login", -1, []*ConfigTree{eTree}); err != nil {
		t.Errorf("apply-groups-except G suppressed denied alice yet read was refused: %v", err)
	}

	// 4. inactive: node in inline system login stays fail-closed on raw walk.
	inactiveText := `
system {
    login {
        class deny-alice {
            permissions [ view ];
            deny-configuration "^system login user alice$";
        }
        inactive: user alice { class read-only; }
        user viewer { class deny-alice; }
    }
}
`
	iTree, errs := NewParser(inactiveText).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse inactive: %v", errs)
	}
	iCfg, err := CompileConfig(iTree)
	if err != nil {
		t.Fatalf("compile inactive: %v", err)
	}
	if err := AuthorizeExpandedConfigShowSystemPathRendered(iCfg, "deny-alice",
		[]string{"system", "login"}, "show system login", -1, []*ConfigTree{iTree}); err == nil {
		t.Error("inactive denied user alice was ALLOWED on raw+expanded walk")
	}
}
