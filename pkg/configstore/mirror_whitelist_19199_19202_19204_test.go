package configstore

import (
	"reflect"
	"strings"
	"testing"
)

// End-to-end configstore.CheckText tests for #19199, #19202, and #19204.
func TestCheckTextMirrorAndWhiteList19199_19202_19204(t *testing.T) {
	t.Run("19199_port_mirroring_block_keeps_both_ingress", func(t *testing.T) {
		cfg, err := CheckText(`
interfaces {
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
    ge-0/0/9 { unit 0 { family inet { address 10.0.9.1/24; } } }
}
forwarding-options {
    port-mirroring {
        instance pm1 {
            input { ingress { interface { ge-0/0/1.0; ge-0/0/2.0; } } }
            output { interface ge-0/0/9.0; }
        }
    }
}
`, -1)
		if err != nil {
			t.Fatalf("CheckText rejected valid block ingress: %v", err)
		}
		got := cfg.ForwardingOptions.PortMirroring.Instances["pm1"].Input
		want := []string{"ge-0/0/1.0", "ge-0/0/2.0"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("Input = %v, want %v", got, want)
		}
	})

	t.Run("19199_zone_whitelist_block_keeps_both_entries", func(t *testing.T) {
		cfg, err := CheckText(`
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 192.0.2.1/24; } } }
}
security {
    address-book {
        global {
            address w1 192.0.2.10/32;
            address w2 192.0.2.20/32;
        }
    }
    zones {
        security-zone trust {
            interfaces { ge-0/0/0.0; }
            white-list { w1; w2; }
        }
    }
}
`, -1)
		if err != nil {
			t.Fatalf("CheckText rejected valid block white-list: %v", err)
		}
		got := cfg.Security.Zones["trust"].WhiteList
		want := []string{"w1", "w2"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("WhiteList = %v, want %v", got, want)
		}
	})

	t.Run("19202_undefined_whitelist_rejected_at_CheckText", func(t *testing.T) {
		_, err := CheckText(`
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 192.0.2.1/24; } } }
}
security {
    zones {
        security-zone trust {
            interfaces { ge-0/0/0.0; }
            white-list nosuchaddr;
        }
    }
}
`, -1)
		if err == nil || !strings.Contains(err.Error(), "nosuchaddr") || !strings.Contains(err.Error(), "is not a defined") {
			t.Fatalf("err = %v, want rejection for undefined white-list nosuchaddr", err)
		}
	})

	t.Run("19202_cross_zone_synthetic_whitelist_rejected_at_CheckText", func(t *testing.T) {
		_, err := CheckText(`
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 192.0.2.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 192.0.2.2/24; } } }
}
security {
    zones {
        security-zone untrust {
            interfaces { ge-0/0/1.0; }
            address-book { address only_untrust 10.1.0.1/32; }
        }
        security-zone trust {
            interfaces { ge-0/0/0.0; }
            white-list zone-local/untrust/only_untrust;
        }
    }
}
`, -1)
		if err == nil || !strings.Contains(err.Error(), "zone-local/untrust/only_untrust") {
			t.Fatalf("err = %v, want rejection for synthetic zone-local/ cross-zone smuggling", err)
		}
	})

	t.Run("19199_malformed_blocks_rejected_at_CheckText", func(t *testing.T) {
		cases := []struct {
			name string
			text string
		}{
			{
				name: "mirror_nested_option",
				text: `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } } ge-0/0/9 { unit 0 { family inet { address 10.0.9.1/24; } } } }
forwarding-options { port-mirroring { instance pm1 { input { ingress { interface { ge-0/0/1.0 { bogus-option; } } } } output { interface ge-0/0/9.0; } } } }`,
			},
			{
				name: "mirror_nested_empty_block",
				text: `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } } ge-0/0/9 { unit 0 { family inet { address 10.0.9.1/24; } } } }
forwarding-options { port-mirroring { instance pm1 { input { ingress { interface { ge-0/0/1.0 { } } } } output { interface ge-0/0/9.0; } } } }`,
			},
			{
				name: "mirror_multi_token_block_child",
				text: `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } } ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } } ge-0/0/9 { unit 0 { family inet { address 10.0.9.1/24; } } } }
forwarding-options { port-mirroring { instance pm1 { input { ingress { interface { ge-0/0/1.0 ge-0/0/2.0; } } } } output { interface ge-0/0/9.0; } } } }`,
			},
			{
				name: "whitelist_nested_empty_block",
				text: `interfaces { ge-0/0/0 { unit 0 { family inet { address 192.0.2.1/24; } } } }
security { address-book { global { address w1 192.0.2.10/32; } } zones { security-zone trust { interfaces { ge-0/0/0.0; } white-list { w1 { } } } } }`,
			},
			{
				name: "whitelist_multi_token_block_child",
				text: `interfaces { ge-0/0/0 { unit 0 { family inet { address 192.0.2.1/24; } } } }
security { address-book { global { address w1 192.0.2.10/32; address w2 192.0.2.20/32; } } zones { security-zone trust { interfaces { ge-0/0/0.0; } white-list { w1 w2; } } } }`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := CheckText(tc.text, -1)
				if err == nil {
					t.Fatalf("CheckText accepted malformed %s", tc.name)
				}
				if strings.Contains(err.Error(), "output interface") {
					t.Fatalf("CheckText(%s) failed on output interface instead of #19199 malformed block: %v", tc.name, err)
				}
			})
		}
	})

	t.Run("19202_undefined_mirror_ingress_rejected_at_CheckText", func(t *testing.T) {
		_, err := CheckText(`
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
}
forwarding-options {
    port-mirroring {
        instance pm1 {
            input { ingress { interface ge-9/9/9.0; } }
            output { interface ge-0/0/1.0; }
        }
    }
}
`, -1)
		if err == nil || !strings.Contains(err.Error(), "ge-9/9/9.0") || !strings.Contains(err.Error(), "is not defined") {
			t.Fatalf("err = %v, want rejection for undefined ingress interface ge-9/9/9.0", err)
		}
	})

	t.Run("19204_elided_port_mirroring_chain_commits_clean", func(t *testing.T) {
		cfg, err := CheckText(`
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
}
forwarding-options {
    port-mirroring instance V input ingress interface ge-0/0/0.0;
    port-mirroring instance V output interface ge-0/0/1.0;
}
`, -1)
		if err != nil {
			t.Fatalf("CheckText rejected valid elided port-mirroring chain: %v", err)
		}
		inst := cfg.ForwardingOptions.PortMirroring.Instances["V"]
		if inst == nil || !reflect.DeepEqual(inst.Input, []string{"ge-0/0/0.0"}) || inst.Output != "ge-0/0/1.0" {
			t.Fatalf("instance V = %+v", inst)
		}
	})
}
