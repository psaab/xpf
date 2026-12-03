package config

import (
	"strings"
	"testing"
)

// #19195: verify every newly armed leaf-complete instance-name container
// (routing-options generate route global & RI, system ntp authentication-key,
// system syslog time-format) plus the validator-closed BGP multihop (×6) and
// prefix-limit teardown (×8) containers reject unknown keywords at
// SchemaValidate while accepting every valid Junos spelling.

func parseConfig19195(t *testing.T, text string) *ConfigTree {
	t.Helper()
	if strings.HasPrefix(strings.TrimSpace(text), "set ") {
		tr := &ConfigTree{}
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			p, err := ParseSetCommand(line)
			if err != nil {
				t.Fatalf("ParseSetCommand(%q): %v", line, err)
			}
			if err := tr.SetPath(p); err != nil {
				t.Fatalf("SetPath(%q): %v", line, err)
			}
		}
		return tr
	}
	p := NewParser(text)
	tr, errs := p.Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse(%q): %v", text, errs)
	}
	return tr
}

func TestGenerateRouteClosedWorld19195(t *testing.T) {
	valid := []struct {
		name string
		cfg  string
	}{
		{"global braced discard", `routing-options { generate { route 10.0.0.0/8 { discard; } } }`},
		{"global braced discard+policy", `routing-options { generate { route 10.0.0.0/8 { discard; policy P; } } }`},
		{"global inline discard", `routing-options { generate { route 10.0.0.0/8 discard; } }`},
		{"global inline discard+policy", `routing-options { generate { route 10.0.0.0/8 discard policy P; } }`},
		{"global peeled braced", `routing-options { generate { route { 10.0.0.0/8 { discard; } } } }`},
		{"global set discard", `set routing-options generate route 10.0.0.0/8 discard`},
		{"global set packed run", `set routing-options generate route 10.0.0.0/8 discard policy P`},
		{"ri braced discard", `routing-instances { V { instance-type virtual-router; routing-options { generate { route 10.0.0.0/8 { discard; } } } } }`},
		{"ri set packed run", "set routing-instances V instance-type virtual-router\nset routing-instances V routing-options generate route 10.0.0.0/8 discard policy P"},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := SchemaValidate(parseConfig19195(t, tc.cfg)); err != nil {
				t.Fatalf("SchemaValidate rejected valid config: %v", err)
			}
		})
	}

	invalid := []struct {
		name string
		cfg  string
	}{
		{"global braced unknown", `routing-options { generate { route 10.0.0.0/8 { discard; xpfbogus 5; } } }`},
		{"global peeled unknown", `routing-options { generate { route { 10.0.0.0/8 { discard; xpfbogus 5; } } } }`},
		{"global inline unknown", `routing-options { generate { route 10.0.0.0/8 xpfbogus 5; } }`},
		{"global set unknown", `set routing-options generate route 10.0.0.0/8 xpfbogus 5`},
		{"global set chained unknown", `set routing-options generate route 10.0.0.0/8 discard xpfbogus 5`},
		{"ri braced unknown", `routing-instances { V { instance-type virtual-router; routing-options { generate { route 10.0.0.0/8 { discard; xpfbogus 5; } } } } }`},
		{"ri set unknown", "set routing-instances V instance-type virtual-router\nset routing-instances V routing-options generate route 10.0.0.0/8 xpfbogus 5"},
		{"ri set chained unknown", "set routing-instances V instance-type virtual-router\nset routing-instances V routing-options generate route 10.0.0.0/8 discard xpfbogus 5"},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			err := SchemaValidate(parseConfig19195(t, tc.cfg))
			if err == nil {
				t.Fatalf("SchemaValidate ACCEPTED unknown keyword in %s", tc.name)
			}
			if !strings.Contains(err.Error(), "xpfbogus") {
				t.Fatalf("rejection error must name xpfbogus, got: %v", err)
			}
		})
	}
}

func TestNTPAuthKeyClosedWorld19195(t *testing.T) {
	valid := []struct {
		name string
		cfg  string
	}{
		{"braced", `system { ntp { authentication-key 5 { type md5; value NTPSECRET19195; } } }`},
		{"peeled braced", `system { ntp { authentication-key { 5 { type md5; value NTPSECRET19195; } } } }`},
		{"hier one-line", `system { ntp { authentication-key 5 type md5 value NTPSECRET19195; } }`},
		{"set one-line", `set system ntp authentication-key 5 type md5 value NTPSECRET19195`},
		{"set two-line", "set system ntp authentication-key 5 type md5\nset system ntp authentication-key 5 value NTPSECRET19195"},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := SchemaValidate(parseConfig19195(t, tc.cfg)); err != nil {
				t.Fatalf("SchemaValidate rejected valid NTP authentication-key: %v", err)
			}
		})
	}

	invalid := []struct {
		name string
		cfg  string
	}{
		{"braced unknown", `system { ntp { authentication-key 5 { type md5; value NTPSECRET19195; xpfbogus 5; } } }`},
		{"peeled unknown", `system { ntp { authentication-key { 5 { type md5; xpfbogus 5; } } } }`},
		{"hier one-line unknown", `system { ntp { authentication-key 5 type md5 xpfbogus 5; } }`},
		{"set unknown", `set system ntp authentication-key 5 xpfbogus 5`},
		{"set chained unknown", `set system ntp authentication-key 5 type md5 xpfbogus 5`},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			err := SchemaValidate(parseConfig19195(t, tc.cfg))
			if err == nil {
				t.Fatalf("SchemaValidate ACCEPTED unknown keyword in %s", tc.name)
			}
			// Under `authentication-key`, schemaErrorf redacts path/keyword
			// tokens so credential material can never leak (#8258/#16731).
			if !strings.Contains(err.Error(), "unknown configuration keyword") {
				t.Fatalf("rejection error must report unknown configuration keyword, got: %v", err)
			}
			if strings.Contains(err.Error(), "NTPSECRET19195") {
				t.Fatalf("rejection error leaked secret: %v", err)
			}
		})
	}
}

func TestSyslogTimeFormatClosedWorld19195(t *testing.T) {
	valid := []struct {
		name string
		cfg  string
	}{
		{"set year", `set system syslog time-format year`},
		{"set millisecond", `set system syslog time-format millisecond`},
		{"set year millisecond", `set system syslog time-format year millisecond`},
		{"hier inline year", `system { syslog { time-format year; } }`},
		{"hier inline millisecond", `system { syslog { time-format millisecond; } }`},
		{"hier inline both", `system { syslog { time-format year millisecond; } }`},
		{"hier braced both", `system { syslog { time-format { year; millisecond; } } }`},
		{"hier mixed", `system { syslog { time-format year { millisecond; } } }`},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := SchemaValidate(parseConfig19195(t, tc.cfg)); err != nil {
				t.Fatalf("SchemaValidate rejected valid syslog time-format: %v", err)
			}
		})
	}

	invalid := []struct {
		name string
		cfg  string
	}{
		{"braced unknown", `system { syslog { time-format { year; xpfbogus 5; } } }`},
		{"mixed braced unknown", `system { syslog { time-format year { xpfbogus 5; } } }`},
		{"hier inline unknown", `system { syslog { time-format xpfbogus 5; } }`},
		{"hier inline trailing unknown", `system { syslog { time-format year xpfbogus 5; } }`},
		{"set unknown", `set system syslog time-format xpfbogus 5`},
		{"set trailing unknown", `set system syslog time-format year xpfbogus 5`},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			err := SchemaValidate(parseConfig19195(t, tc.cfg))
			if err == nil {
				t.Fatalf("SchemaValidate ACCEPTED unknown keyword in %s", tc.name)
			}
			if !strings.Contains(err.Error(), "xpfbogus") {
				t.Fatalf("rejection error must name xpfbogus, got: %v", err)
			}
		})
	}
}

func TestBGPMultihopAndTeardownRejectUnknown19195(t *testing.T) {
	wrapGlobal := func(bgpBody string) string {
		return "protocols { bgp { " + bgpBody + " } }"
	}
	wrapRI := func(bgpBody string) string {
		return "routing-instances { V { instance-type virtual-router; protocols { bgp { " + bgpBody + " } } } }"
	}

	scopes := []struct {
		name string
		wrap func(string) string
	}{
		{"global", wrapGlobal},
		{"ri", wrapRI},
	}

	for _, sc := range scopes {
		// Multihop at top, group, neighbor (6 paths total).
		mhValid := []struct {
			name string
			body string
		}{
			{"top/ttl", `multihop { ttl 2; }`},
			{"group/ttl", `group g1 { type external; peer-as 65002; multihop { ttl 2; } neighbor 192.0.2.1; }`},
			{"neighbor/ttl", `group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { multihop { ttl 2; } } }`},
		}
		for _, tc := range mhValid {
			t.Run(sc.name+"/multihop/valid/"+tc.name, func(t *testing.T) {
				if err := SchemaValidate(parseConfig19195(t, sc.wrap(tc.body))); err != nil {
					t.Fatalf("SchemaValidate rejected valid multihop: %v", err)
				}
			})
		}

		mhInvalid := []struct {
			name string
			body string
			want string
		}{
			{"top/tll", `multihop { tll 2; }`, "tll"},
			{"top/xpfbogus", `multihop { ttl 2; xpfbogus 5; }`, "xpfbogus"},
			{"group/tll", `group g1 { type external; peer-as 65002; multihop { tll 2; } neighbor 192.0.2.1; }`, "tll"},
			{"group/xpfbogus", `group g1 { type external; peer-as 65002; multihop { ttl 2; xpfbogus 5; } neighbor 192.0.2.1; }`, "xpfbogus"},
			{"neighbor/tll", `group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { multihop { tll 2; } } }`, "tll"},
			{"neighbor/xpfbogus", `group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { multihop { ttl 2; xpfbogus 5; } } }`, "xpfbogus"},
		}
		for _, tc := range mhInvalid {
			t.Run(sc.name+"/multihop/invalid/"+tc.name, func(t *testing.T) {
				err := SchemaValidate(parseConfig19195(t, sc.wrap(tc.body)))
				if err == nil {
					t.Fatalf("SchemaValidate ACCEPTED unknown keyword in %s/%s", sc.name, tc.name)
				}
				if !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("error must name %q, got: %v", tc.want, err)
				}
			})
		}

		// Teardown at group & neighbor × inet & inet6 (8 paths total).
		for _, fam := range []string{"inet", "inet6"} {
			tdValid := []struct {
				name string
				body string
			}{
				{"group", `group g1 { type external; peer-as 65002; family ` + fam + ` { unicast { prefix-limit { maximum 100; teardown 75 idle-timeout 30; } } } neighbor 192.0.2.1; }`},
				{"neighbor", `group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { family ` + fam + ` { unicast { prefix-limit { maximum 100; teardown 75 idle-timeout 30; } } } } }`},
			}
			for _, tc := range tdValid {
				t.Run(sc.name+"/teardown/"+fam+"/valid/"+tc.name, func(t *testing.T) {
					if err := SchemaValidate(parseConfig19195(t, sc.wrap(tc.body))); err != nil {
						t.Fatalf("SchemaValidate rejected valid teardown: %v", err)
					}
				})
			}

			tdInvalid := []struct {
				name string
				body string
			}{
				{"group/braced", `group g1 { type external; peer-as 65002; family ` + fam + ` { unicast { prefix-limit { maximum 100; teardown { idle-timeout 30; xpfbogus 5; } } } } neighbor 192.0.2.1; }`},
				{"group/packed", `group g1 { type external; peer-as 65002; family ` + fam + ` { unicast { prefix-limit { maximum 100; teardown 75 xpfbogus 5; } } } neighbor 192.0.2.1; }`},
				{"neighbor/braced", `group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { family ` + fam + ` { unicast { prefix-limit { maximum 100; teardown { idle-timeout 30; xpfbogus 5; } } } } } }`},
				{"neighbor/packed", `group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { family ` + fam + ` { unicast { prefix-limit { maximum 100; teardown 75 xpfbogus 5; } } } } }`},
			}
			for _, tc := range tdInvalid {
				t.Run(sc.name+"/teardown/"+fam+"/invalid/"+tc.name, func(t *testing.T) {
					err := SchemaValidate(parseConfig19195(t, sc.wrap(tc.body)))
					if err == nil {
						t.Fatalf("SchemaValidate ACCEPTED unknown keyword in %s/%s/%s", sc.name, fam, tc.name)
					}
					if !strings.Contains(err.Error(), "xpfbogus") {
						t.Fatalf("error must name xpfbogus, got: %v", err)
					}
				})
			}
		}
	}
}
