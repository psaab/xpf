package frr

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestBareV4MappedPrefixListRendersIPv6Host128_20328(t *testing.T) {
	src := `policy-options {
  prefix-list PL-MAPPED {
    ::ffff:192.0.2.1;
  }
  policy-statement P {
    term t1 {
      from {
        prefix-list PL-MAPPED;
      }
      then reject;
    }
  }
}`
	tree, parseErrs := config.NewParser(src).Parse()
	if len(parseErrs) != 0 {
		t.Fatalf("parse: %v", parseErrs)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	got := New().generatePolicyOptions(&cfg.PolicyOptions)
	want := "ipv6 prefix-list PL-MAPPED seq 5 permit ::ffff:192.0.2.1/128\n"
	if !strings.Contains(got, want) {
		t.Fatalf("expected %q in rendered policy-options:\n%s", want, got)
	}
	if strings.Contains(got, "::ffff:192.0.2.1/32") {
		t.Fatalf("unexpected malformed /32 v4-mapped IPv6 prefix-list entry:\n%s", got)
	}
}
