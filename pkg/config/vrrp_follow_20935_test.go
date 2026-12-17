package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestVRRPFollowCompileAndResolve20935(t *testing.T) {
	cases := []struct {
		name string
		cfg  string
	}{
		{
			name: "hierarchical",
			cfg: `
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.0.2/24 {
                    vrrp-group 10 {
                        virtual-address 10.0.0.1;
                        priority 200;
                    }
                }
            }
        }
    }
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 192.0.2.2/24 {
                    vrrp-group 20 {
                        virtual-address 192.0.2.1/24;
                        follow {
                            interface ge-0/0/0.0 {
                                vrrp-group 10;
                            }
                        }
                    }
                }
            }
        }
    }
}
`,
		},
		{
			name: "flat-set",
			cfg: `
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/24 vrrp-group 10 virtual-address 10.0.0.1
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/24 vrrp-group 10 priority 200
set interfaces ge-0/0/1 unit 0 family inet address 192.0.2.2/24 vrrp-group 20 virtual-address 192.0.2.1/24
set interfaces ge-0/0/1 unit 0 family inet address 192.0.2.2/24 vrrp-group 20 follow interface ge-0/0/0.0 vrrp-group 10
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := parseAutoTestConfig20935(tc.cfg)
			if err != nil {
				t.Fatalf("parse failed: %v", err)
			}
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig failed: %v", err)
			}
			u := cfg.Interfaces.Interfaces["ge-0/0/1"].Units[0]
			vg := u.VRRPGroups["192.0.2.2/24_grp20"]
			if vg == nil || vg.Follow == nil {
				t.Fatalf("expected follower config, got %+v", vg)
			}
			if vg.Follow.Interface != "ge-0/0/0.0" || vg.Follow.GroupID != 10 {
				t.Fatalf("unexpected follow target: %+v", vg.Follow)
			}
			lif, lunit, lfam, lg, ok := cfg.ResolveVRRPFollowLeader("inet", vg.Follow)
			if !ok || lif != "ge-0/0/0" || lunit != 0 || lfam != "inet" || lg == nil || lg.ID != 10 {
				t.Fatalf("ResolveVRRPFollowLeader failed: ok=%v lif=%q lunit=%d lfam=%q lg=%+v", ok, lif, lunit, lfam, lg)
			}
		})
	}

	// Same-unit IPv6 group following IPv4 group with the same VRID is valid (distinct family).
	sameUnitDualStack := `
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.0.2/24 {
                    vrrp-group 10 {
                        virtual-address 10.0.0.1;
                        priority 200;
                    }
                }
            }
            family inet6 {
                address 2001:db8::2/64 {
                    vrrp-inet6-group 10 {
                        virtual-inet6-address 2001:db8::1/64;
                        follow {
                            interface ge-0/0/0.0 {
                                vrrp-group 10;
                            }
                        }
                    }
                }
            }
        }
    }
}
`
	treeDS, err := parseAutoTestConfig20935(sameUnitDualStack)
	if err != nil {
		t.Fatalf("parse dual-stack same-unit follow failed: %v", err)
	}
	cfgDS, err := CompileConfig(treeDS)
	if err != nil {
		t.Fatalf("same-unit IPv6 following IPv4 with same VRID must compile cleanly, got: %v", err)
	}
	vgV6 := cfgDS.Interfaces.Interfaces["ge-0/0/0"].Units[0].VRRPGroups["2001:db8::2/64_grp10"]
	if vgV6 == nil || vgV6.Follow == nil {
		t.Fatalf("expected IPv6 follower group, got %+v", vgV6)
	}
}

func TestVRRPFollowRejectInvalidConfigs20935(t *testing.T) {
	baseLeader := `
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.0.2/24 {
                    vrrp-group 10 {
                        virtual-address 10.0.0.1;
                        priority 200;
                    }
                }
            }
        }
    }
`
	cases := []struct {
		name    string
		cfg     string
		wantErr string
	}{
		{
			name: "missing leader",
			cfg: `interfaces {
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 192.0.2.2/24 {
                    vrrp-group 20 {
                        virtual-address 192.0.2.1/24;
                        follow { interface ge-0/0/9.0 { vrrp-group 99; } }
                    }
                }
            }
        }
    }
}`,
			wantErr: "not found or disabled",
		},
		{
			name: "self follow",
			cfg: `interfaces {
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 192.0.2.2/24 {
                    vrrp-group 20 {
                        virtual-address 192.0.2.1/24;
                        follow { interface ge-0/0/1.0 { vrrp-group 20; } }
                    }
                }
            }
        }
    }
}`,
			wantErr: "cannot follow itself",
		},
		{
			name: "chained follow",
			cfg: `interfaces {` + baseLeader + `
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 192.0.2.2/24 {
                    vrrp-group 20 {
                        virtual-address 192.0.2.1/24;
                        follow { interface ge-0/0/0.0 { vrrp-group 10; } }
                    }
                }
            }
        }
    }
    ge-0/0/2 {
        unit 0 {
            family inet {
                address 198.51.100.2/24 {
                    vrrp-group 30 {
                        virtual-address 198.51.100.1/24;
                        follow { interface ge-0/0/1.0 { vrrp-group 20; } }
                    }
                }
            }
        }
    }
}`,
			wantErr: "itself a follower",
		},
		{
			name: "follower with priority",
			cfg: `interfaces {` + baseLeader + `
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 192.0.2.2/24 {
                    vrrp-group 20 {
                        virtual-address 192.0.2.1/24;
                        priority 100;
                        follow { interface ge-0/0/0.0 { vrrp-group 10; } }
                    }
                }
            }
        }
    }
}`,
			wantErr: "follower cannot set priority",
		},
		{
			name: "follower with no-preempt",
			cfg: `interfaces {` + baseLeader + `
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 192.0.2.2/24 {
                    vrrp-group 20 {
                        virtual-address 192.0.2.1/24;
                        no-preempt;
                        follow { interface ge-0/0/0.0 { vrrp-group 10; } }
                    }
                }
            }
        }
    }
}`,
			wantErr: "follower cannot set preempt",
		},
		{
			name: "follower with advertise-interval",
			cfg: `interfaces {` + baseLeader + `
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 192.0.2.2/24 {
                    vrrp-group 20 {
                        virtual-address 192.0.2.1/24;
                        advertise-interval 2;
                        follow { interface ge-0/0/0.0 { vrrp-group 10; } }
                    }
                }
            }
        }
    }
}`,
			wantErr: "follower cannot set advertisement intervals",
		},
		{
			name: "follower with track",
			cfg: `interfaces {` + baseLeader + `
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 192.0.2.2/24 {
                    vrrp-group 20 {
                        virtual-address 192.0.2.1/24;
                        track { interface ge-0/0/0 { decrement 20; } }
                        follow { interface ge-0/0/0.0 { vrrp-group 10; } }
                    }
                }
            }
        }
    }
}`,
			wantErr: "follower cannot configure track",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := parseAutoTestConfig20935(tc.cfg)
			if err != nil {
				t.Fatalf("parse failed: %v", err)
			}
			_, err = CompileConfig(tree)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func parseAutoTestConfig20935(text string) (*ConfigTree, error) {
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "set ") {
		tree := &ConfigTree{}
		for _, line := range strings.Split(trimmed, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if err := tree.SetPath(strings.Fields(line)[1:]); err != nil {
				return nil, err
			}
		}
		return tree, nil
	}
	tree, errs := NewParser(text).Parse()
	if len(errs) > 0 {
		return nil, fmt.Errorf("parse errors: %v", errs)
	}
	return tree, nil
}
