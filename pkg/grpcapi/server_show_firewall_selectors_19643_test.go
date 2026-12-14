package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19643 (PM06): gRPC ShowText (`firewall` and `firewall:<name>`) must render
// packet-length, dynamic-application/category, and GeoIP/ASN selectors on both
// inet and inet6 so constrained terms never render as unconditional actions.
func TestShowFirewallSingleConditionSelectors19643(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	cmds := []string{
		"services application-identification enable",
		"firewall family inet filter f4 term pktlen from packet-length 64-128",
		"firewall family inet filter f4 term pktlen then discard",
		"firewall family inet filter f4 term app from dynamic-application junos:TLS",
		"firewall family inet filter f4 term app then discard",
		"firewall family inet filter f4 term cat from application-category web",
		"firewall family inet filter f4 term cat then discard",
		"firewall family inet filter f4 term geo from source-country RU",
		"firewall family inet filter f4 term geo then discard",
		"firewall family inet filter f4 term asn from source-asn 64512",
		"firewall family inet filter f4 term asn then discard",
		"firewall family inet filter f4 term uncond then discard",
		"firewall family inet6 filter f6 term pktlen6 from packet-length 1280-1500",
		"firewall family inet6 filter f6 term pktlen6 then discard",
		"firewall family inet6 filter f6 term geo6 from destination-country-except US",
		"firewall family inet6 filter f6 term geo6 then discard",
		"firewall family inet6 filter f6 term uncond6 then discard",
	}
	for _, cmd := range cmds {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	srv := &Server{store: store}
	extractTerm := func(t *testing.T, out, name string) string {
		t.Helper()
		marker := "  Term: " + name + "\n"
		start := strings.Index(out, marker)
		if start < 0 {
			t.Fatalf("term %q missing in:\n%s", name, out)
		}
		rest := out[start+len(marker):]
		if idx := strings.Index(rest, "\n  Term: "); idx >= 0 {
			rest = rest[:idx+1]
		}
		if idx := strings.Index(rest, "\n  Implicit discard"); idx >= 0 {
			rest = rest[:idx+1]
		}
		return rest
	}

	for _, topic := range []string{"firewall", "firewall-filter:f4:inet", "firewall-filter:f6:inet6"} {
		resp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: topic})
		if err != nil {
			t.Fatalf("ShowText(%q): %v", topic, err)
		}
		out := resp.Output
		if topic == "firewall" || topic == "firewall-filter:f4:inet" {
			ctrl := extractTerm(t, out, "uncond")
			for term, want := range map[string]string{
				"pktlen": "    from packet-length 64-128\n",
				"app":    "    from dynamic-application junos:TLS\n",
				"cat":    "    from application-category web\n",
				"geo":    "    from source-country RU\n",
				"asn":    "    from source-asn 64512\n",
			} {
				blk := extractTerm(t, out, term)
				if blk == ctrl {
					t.Fatalf("topic %q term %q identical to unconditional control:\n%s", topic, term, blk)
				}
				if !strings.Contains(blk, want) {
					t.Fatalf("topic %q term %q missing %q:\n%s", topic, term, want, blk)
				}
			}
		}
		if topic == "firewall" || topic == "firewall-filter:f6:inet6" {
			ctrl6 := extractTerm(t, out, "uncond6")
			for term, want := range map[string]string{
				"pktlen6": "    from packet-length 1280-1500\n",
				"geo6":    "    from destination-country-except US\n",
			} {
				blk := extractTerm(t, out, term)
				if blk == ctrl6 {
					t.Fatalf("topic %q term %q identical to unconditional control:\n%s", topic, term, blk)
				}
				if !strings.Contains(blk, want) {
					t.Fatalf("topic %q term %q missing %q:\n%s", topic, term, want, blk)
				}
			}
		}
	}
}
