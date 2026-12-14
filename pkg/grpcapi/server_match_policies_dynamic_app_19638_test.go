package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/policymatch"
)

// #19638 (PM01): gRPC MatchPolicies and ShowText (`test-policy:`) must return
// indeterminate for unclassified tuples hitting L7 dynamic-app/category rules
// and distinguish two classified outcomes for the same 5-tuple.
func TestMatchPoliciesDynamicApp19638(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	cmds := []string{
		"services application-identification enable",
		"security zones security-zone trust",
		"security zones security-zone untrust",
		"security policies from-zone trust to-zone untrust policy allow-tls match source-address any",
		"security policies from-zone trust to-zone untrust policy allow-tls match destination-address any",
		"security policies from-zone trust to-zone untrust policy allow-tls match application any",
		"security policies from-zone trust to-zone untrust policy allow-tls match dynamic-application junos:TLS",
		"security policies from-zone trust to-zone untrust policy allow-tls then permit",
		"security policies from-zone trust to-zone untrust policy deny-quic match source-address any",
		"security policies from-zone trust to-zone untrust policy deny-quic match destination-address any",
		"security policies from-zone trust to-zone untrust policy deny-quic match application any",
		"security policies from-zone trust to-zone untrust policy deny-quic match dynamic-application junos:QUIC",
		"security policies from-zone trust to-zone untrust policy deny-quic then deny",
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
	port443 := int32(443)

	// Unclassified -> indeterminate, NOT matched, NOT default.
	unclass, err := srv.MatchPolicies(context.Background(), &pb.MatchPoliciesRequest{
		FromZone: "trust", ToZone: "untrust",
		SourceIp: "10.0.1.1", DestinationIp: "198.51.100.1",
		Protocol: "tcp", DestinationPort: &port443,
	})
	if err != nil {
		t.Fatalf("MatchPolicies(unclassified): %v", err)
	}
	if unclass.Matched || unclass.DefaultUsed || !unclass.DynamicAppIndeterminate {
		t.Fatalf("unclassified = %+v, want dynamic_app_indeterminate without definite verdict", unclass)
	}
	if !strings.HasPrefix(unclass.Action, policymatch.DynamicAppNotePrefix) {
		t.Fatalf("unclassified action = %q", unclass.Action)
	}

	// Classified TLS -> permit allow-tls.
	tlsResp, err := srv.MatchPolicies(context.Background(), &pb.MatchPoliciesRequest{
		FromZone: "trust", ToZone: "untrust",
		SourceIp: "10.0.1.1", DestinationIp: "198.51.100.1",
		Protocol: "tcp", DestinationPort: &port443,
		DynamicApplication: "junos:TLS",
	})
	if err != nil {
		t.Fatalf("MatchPolicies(TLS): %v", err)
	}
	if !tlsResp.Matched || tlsResp.DynamicAppIndeterminate || tlsResp.PolicyName != "allow-tls" || tlsResp.Action != "permit" {
		t.Fatalf("TLS resp = %+v", tlsResp)
	}

	// Classified QUIC -> deny deny-quic.
	quicResp, err := srv.MatchPolicies(context.Background(), &pb.MatchPoliciesRequest{
		FromZone: "trust", ToZone: "untrust",
		SourceIp: "10.0.1.1", DestinationIp: "198.51.100.1",
		Protocol: "tcp", DestinationPort: &port443,
		DynamicApplication: "junos:QUIC",
	})
	if err != nil {
		t.Fatalf("MatchPolicies(QUIC): %v", err)
	}
	if !quicResp.Matched || quicResp.DynamicAppIndeterminate || quicResp.PolicyName != "deny-quic" || quicResp.Action != "deny" {
		t.Fatalf("QUIC resp = %+v", quicResp)
	}

	// ShowText test-policy surface parity.
	txtUnclass, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{
		Topic: "test-policy:from=trust,to=untrust,src=10.0.1.1,dst=198.51.100.1,proto=tcp,port=443",
	})
	if err != nil {
		t.Fatalf("ShowText(unclassified): %v", err)
	}
	if !strings.Contains(txtUnclass.Output, policymatch.DynamicAppNotePrefix) {
		t.Fatalf("ShowText unclassified missing indeterminate note:\n%s", txtUnclass.Output)
	}
	txtQuic, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{
		Topic: "test-policy:from=trust,to=untrust,src=10.0.1.1,dst=198.51.100.1,proto=tcp,port=443,dynapp=junos:QUIC",
	})
	if err != nil {
		t.Fatalf("ShowText(QUIC): %v", err)
	}
	if !strings.Contains(txtQuic.Output, "deny-quic") {
		t.Fatalf("ShowText QUIC expected deny-quic:\n%s", txtQuic.Output)
	}

	// Alias duplicate-selector rejection (dynapp + dynamic-application; appcat + application-category).
	for _, dupTopic := range []string{
		"test-policy:from=trust,to=untrust,dynapp=junos:TLS,dynamic-application=junos:QUIC",
		"test-policy:from=trust,to=untrust,appcat=web,application-category=mail",
	} {
		dupResp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: dupTopic})
		if err != nil {
			t.Fatalf("ShowText(%q): %v", dupTopic, err)
		}
		if !strings.Contains(dupResp.Output, "specified more than once") {
			t.Fatalf("ShowText(%q) must reject alias duplicate, got:\n%s", dupTopic, dupResp.Output)
		}
	}
}
