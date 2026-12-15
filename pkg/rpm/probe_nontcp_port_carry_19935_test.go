package rpm

import (
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestNonTCPPortEditsPreserveIdentityAndVerdict_19935 reproduces #19935:
// editing the inert destination-port leaf on icmp-ping or http-get tests does
// not change the measured endpoint or path, so measurement identity must remain
// unchanged and carryProbeVerdict must preserve a held FAIL verdict. By
// contrast, editing destination-port on tcp-ping or editing the URL port on
// http-get DOES change the measured endpoint and MUST invalidate the verdict.
func TestNonTCPPortEditsPreserveIdentityAndVerdict_19935(t *testing.T) {
	t.Run("icmp-ping-port-edit-carries-verdict", func(t *testing.T) {
		before := &config.RPMTest{Name: "t", ProbeType: "icmp-ping", Target: "198.51.100.1", DestPort: 0}
		after := &config.RPMTest{Name: "t", ProbeType: "icmp-ping", Target: "198.51.100.1", DestPort: 443}
		after2 := &config.RPMTest{Name: "t", ProbeType: "icmp-ping", Target: "198.51.100.1", DestPort: 8443}

		idBefore := ProbeMeasurementIdentity(before, nil, nil)
		idAfter := ProbeMeasurementIdentity(after, nil, nil)
		idAfter2 := ProbeMeasurementIdentity(after2, nil, nil)
		if idBefore != idAfter || idAfter != idAfter2 {
			t.Fatalf("icmp-ping identity changed on inert destination-port edit: %q vs %q vs %q (#19935)", idBefore, idAfter, idAfter2)
		}

		prev := newProbeResult("WAN", before, nil, nil, nil)
		prev.LastStatus = "fail"
		prev.SuccFail = 3
		prev.TotalSent = 5
		prev.LastProbeAt = time.Now()

		next := newProbeResult("WAN", after, nil, nil, nil)
		carryProbeVerdict(next, prev)
		if next.LastStatus != "fail" || next.SuccFail != 3 || next.TotalSent != 5 {
			t.Fatalf("icmp-ping verdict dropped on inert port edit: got %+v", next)
		}
	})

	t.Run("http-get-inert-port-edit-carries-verdict-but-url-port-resets", func(t *testing.T) {
		before := &config.RPMTest{Name: "t", ProbeType: "http-get", Target: "http://198.51.100.1:8080/health", DestPort: 0}
		inertPort := &config.RPMTest{Name: "t", ProbeType: "http-get", Target: "http://198.51.100.1:8080/health", DestPort: 9999}
		urlPortChanged := &config.RPMTest{Name: "t", ProbeType: "http-get", Target: "http://198.51.100.1:9090/health", DestPort: 0}

		if got, want := ProbeMeasurementIdentity(inertPort, nil, nil), ProbeMeasurementIdentity(before, nil, nil); got != want {
			t.Fatalf("http-get identity changed on inert destination-port edit: %q != %q (#19935)", got, want)
		}
		if got, want := ProbeMeasurementIdentity(urlPortChanged, nil, nil), ProbeMeasurementIdentity(before, nil, nil); got == want {
			t.Fatalf("http-get URL port edit must change measurement identity (%q)", got)
		}

		prev := newProbeResult("WAN", before, nil, nil, nil)
		prev.LastStatus = "fail"
		nextInert := newProbeResult("WAN", inertPort, nil, nil, nil)
		carryProbeVerdict(nextInert, prev)
		if nextInert.LastStatus != "fail" {
			t.Fatalf("http-get verdict dropped on inert port edit: got %q", nextInert.LastStatus)
		}

		nextURL := newProbeResult("WAN", urlPortChanged, nil, nil, nil)
		carryProbeVerdict(nextURL, prev)
		if nextURL.LastStatus != "unknown" {
			t.Fatalf("http-get verdict must reset when URL port changes: got %q", nextURL.LastStatus)
		}
	})

	t.Run("tcp-ping-port-edit-still-resets-verdict", func(t *testing.T) {
		before := &config.RPMTest{Name: "t", ProbeType: "tcp-ping", Target: "198.51.100.1", DestPort: 80}
		changed := &config.RPMTest{Name: "t", ProbeType: "tcp-ping", Target: "198.51.100.1", DestPort: 443}
		implicitDefault := &config.RPMTest{Name: "t", ProbeType: "tcp-ping", Target: "198.51.100.1", DestPort: 0}

		if ProbeMeasurementIdentity(before, nil, nil) == ProbeMeasurementIdentity(changed, nil, nil) {
			t.Fatal("tcp-ping destination-port edit must change measurement identity")
		}
		if ProbeMeasurementIdentity(before, nil, nil) != ProbeMeasurementIdentity(implicitDefault, nil, nil) {
			t.Fatal("tcp-ping explicit default port 80 must equal implicit default 0")
		}

		prev := newProbeResult("WAN", before, nil, nil, nil)
		prev.LastStatus = "fail"
		next := newProbeResult("WAN", changed, nil, nil, nil)
		carryProbeVerdict(next, prev)
		if next.LastStatus != "unknown" {
			t.Fatalf("tcp-ping verdict must reset when port changes: got %q", next.LastStatus)
		}
	})
}
