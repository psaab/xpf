package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/policymatch"
)

func captureCmdCLIStdout19638(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()
	fn()
	_ = w.Close()
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	return buf.String()
}

// #19638 / #19639: remote CLI (`cmd/cli`) must forward dynamic-application and
// application-category over MatchPolicies RPC and test-policy ShowText topics,
// reject delimiter characters in testPolicy, and render DynamicAppIndeterminate
// and GeoipUnresolved verdicts without fabricating "No matching policy found".
func TestRemoteCLIMatchPoliciesAndTestPolicyL7AndGeo19638(t *testing.T) {
	t.Run("showMatchPolicies-forwards-L7-and-renders-indeterminate", func(t *testing.T) {
		fc := &fakeBpfrxClient{
			matchPoliciesResp: &pb.MatchPoliciesResponse{
				Action:                  policymatch.DynamicAppNotePrefix + " rule(s) allow-tls match L3/L4",
				DynamicAppIndeterminate: true,
				DynamicAppCandidates:    []string{"allow-tls"},
				DynamicAppNote:          policymatch.DynamicAppNotePrefix + " rule(s) allow-tls match L3/L4",
			},
		}
		c := &ctl{client: fc}
		out := captureCmdCLIStdout19638(t, func() {
			err := c.showMatchPolicies([]string{
				"from-zone", "trust", "to-zone", "untrust",
				"protocol", "tcp", "destination-port", "443",
				"dynamic-application", "junos:TLS",
				"application-category", "web",
			})
			if err != nil {
				t.Fatalf("showMatchPolicies: %v", err)
			}
		})
		if fc.matchPoliciesReq == nil ||
			fc.matchPoliciesReq.GetDynamicApplication() != "junos:TLS" ||
			fc.matchPoliciesReq.GetApplicationCategory() != "web" {
			t.Fatalf("MatchPoliciesRequest dropped L7 selectors: %+v", fc.matchPoliciesReq)
		}
		if !strings.Contains(out, policymatch.DynamicAppNotePrefix) {
			t.Fatalf("expected DynamicAppNote in output:\n%s", out)
		}
		if strings.Contains(out, "No matching policy found") {
			t.Fatalf("must not print default fallback on DynamicAppIndeterminate:\n%s", out)
		}
	})

	t.Run("showMatchPolicies-renders-geoip-unresolved", func(t *testing.T) {
		fc := &fakeBpfrxClient{
			matchPoliciesResp: &pb.MatchPoliciesResponse{
				Action:                  policymatch.GeoIPUnresolvedNotePrefix + " rule(s) deny-ru",
				GeoipUnresolved:         true,
				GeoipUnresolvedPolicies: []string{"deny-ru"},
				GeoipUnresolvedNote:     policymatch.GeoIPUnresolvedNotePrefix + " rule(s) deny-ru",
			},
		}
		c := &ctl{client: fc}
		out := captureCmdCLIStdout19638(t, func() {
			err := c.showMatchPolicies([]string{
				"from-zone", "trust", "to-zone", "untrust",
				"source-ip", "203.0.113.1", "destination-ip", "198.51.100.1",
			})
			if err != nil {
				t.Fatalf("showMatchPolicies(geo): %v", err)
			}
		})
		if !strings.Contains(out, policymatch.GeoIPUnresolvedNotePrefix) {
			t.Fatalf("expected GeoIPUnresolvedNote in output:\n%s", out)
		}
		if strings.Contains(out, "No matching policy found") {
			t.Fatalf("must not print default fallback on GeoipUnresolved:\n%s", out)
		}
	})

	t.Run("testPolicy-forwards-L7-and-rejects-delimiters", func(t *testing.T) {
		fc := &fakeBpfrxClient{showTextOutput: "ok\n"}
		c := &ctl{client: fc}
		_ = captureCmdCLIStdout19638(t, func() {
			err := c.testPolicy([]string{
				"from-zone", "trust", "to-zone", "untrust",
				"protocol", "tcp", "destination-port", "443",
				"dynamic-application", "junos:TLS",
				"application-category", "web",
			})
			if err != nil {
				t.Fatalf("testPolicy: %v", err)
			}
		})
		if !strings.Contains(fc.showTextTopic, ",dynapp=junos:TLS") || !strings.Contains(fc.showTextTopic, ",appcat=web") {
			t.Fatalf("test-policy topic dropped L7 selectors: %q", fc.showTextTopic)
		}

		for _, bad := range [][]string{
			{"from-zone", "trust", "to-zone", "untrust", "dynamic-application", "a,b"},
			{"from-zone", "trust", "to-zone", "untrust", "application-category", "a=b"},
		} {
			if err := c.testPolicy(bad); err == nil {
				t.Fatalf("expected delimiter rejection for %v", bad)
			}
		}
	})
}
