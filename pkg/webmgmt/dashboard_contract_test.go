package webmgmt

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func readEmbeddedWebUI(t *testing.T, name string) string {
	t.Helper()
	b, err := webuiFS.ReadFile("webui/" + name)
	if err != nil {
		t.Fatalf("read embedded webui/%s: %v", name, err)
	}
	return string(b)
}

func TestDashboardStrictCSPSafety(t *testing.T) {
	html := readEmbeddedWebUI(t, "index.html")
	js := readEmbeddedWebUI(t, "app.js")
	css := readEmbeddedWebUI(t, "style.css")

	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"} {
		if strings.Contains(js, bad) {
			t.Errorf("app.js must not use CSP/XSS-unsafe sink %q", bad)
		}
	}
	for _, bad := range []string{"<style", "onclick=", "onload=", "onerror=", "javascript:"} {
		if strings.Contains(strings.ToLower(html), bad) {
			t.Errorf("index.html must not contain inline handler/style %q", bad)
		}
	}
	for _, bad := range []string{"https://", "http://cdn", "url(http"} {
		if strings.Contains(strings.ToLower(css), bad) {
			t.Errorf("style.css must not reference external URL %q", bad)
		}
	}

	// Verify every $('...') DOM lookup in app.js maps to an actual id in index.html.
	idRe := regexp.MustCompile(`\bid="([^"]+)"`)
	declared := make(map[string]bool)
	for _, m := range idRe.FindAllStringSubmatch(html, -1) {
		declared[m[1]] = true
	}
	refRe := regexp.MustCompile(`\$\('([^']+)'\)`)
	for _, m := range refRe.FindAllStringSubmatch(js, -1) {
		if !declared[m[1]] {
			t.Errorf("app.js references DOM id %q not declared in index.html", m[1])
		}
	}
}

func TestDashboardDOMBehavioralFixtures(t *testing.T) {
	scriptPath := filepath.Join("testdata", "dashboard_dom_test.mjs")
	raw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("missing committed DOM behavioral test %s: %v", scriptPath, err)
	}
	for _, issue := range []string{"#19765", "#19766", "#19767", "#19768", "#19769", "#19770", "#19772", "#19773", "#19775", "#19776", "#20135", "#20194", "#20360", "#20620", "#20627", "#20632", "#20704", "#20716", "#20851"} {
		if !strings.Contains(string(raw), issue) {
			t.Errorf("%s missing behavioral test coverage for %s", scriptPath, issue)
		}
	}

	// Execute the real Node.js DOM harness whenever node is available (no t.Skip
	// when absent on minimal testrunner images; the Go structural contracts
	// below also run unconditionally).
	if nodeBin, err := exec.LookPath("node"); err == nil {
		cmd := exec.Command(nodeBin, scriptPath)
		out, runErr := cmd.CombinedOutput()
		if runErr != nil {
			t.Fatalf("node %s failed: %v\n%s", scriptPath, runErr, string(out))
		}
	} else {
		t.Log("node binary not present in PATH; running unconditional Go contract assertions")
	}
}

func TestDashboardHealthDegradation503Contract_19765(t *testing.T) {
	js := readEmbeddedWebUI(t, "app.js")

	if strings.Contains(js, "apiGet('/health')") {
		t.Fatalf("pollFast still uses apiGet('/health'), which rejects HTTP 503 degraded payloads before JSON parsing (#19765)")
	}
	for _, want := range []string{
		"async function fetchHealth()",
		"r.status === 503",
		"data.status.length > 0",
		"r.status === 503 && data.status === 'ok'",
		"else if (health.status !== 'ok')",
		"Health status: unavailable",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing #19765 health degradation contract fragment %q", want)
		}
	}
}

func TestDashboardHAVRRPResponseObjectContract_19766(t *testing.T) {
	js := readEmbeddedWebUI(t, "app.js")

	for _, bad := range []string{
		"Array.isArray(vrrp)",
		"redundancy_groups",
		"cluster_rgs",
		"standalone mode (no HA redundancy groups or VRRP active)",
	} {
		if strings.Contains(js, bad) {
			t.Errorf("app.js must not contain stale #19766 HA pattern %q", bad)
		}
	}
	for _, want := range []string{
		"Array.isArray(vrrp.instances)",
		"vrrp.instances",
		"no active VRRP instances",
		"VRRP status unavailable",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing #19766 VRRP object contract fragment %q", want)
		}
	}
}

func TestDashboardNATPoolOccupancyGatingContract_19767(t *testing.T) {
	js := readEmbeddedWebUI(t, "app.js")

	for _, want := range []string{
		"p.not_installed",
		"p.not_installed_reason",
		"p.utilization === 'NOT APPLICABLE'",
		"p.used_ports_known !== true",
		"not installed",
		"not applicable",
		"NAT pool data unavailable",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing #19767 NAT occupancy contract fragment %q", want)
		}
	}
}

func TestDashboardSessionsForwardOnlyContract_19768(t *testing.T) {
	js := readEmbeddedWebUI(t, "app.js")

	if strings.Contains(js, "['total active', count(sess.total_entries") {
		t.Fatalf("app.js still uses sess.total_entries as total active sessions (#19768)")
	}
	for _, want := range []string{
		"sess.forward_only !== undefined",
		"['total active', count(active)]",
		"['table entries', count(sess.total_entries)]",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing #19768 forward_only session contract fragment %q", want)
		}
	}
}

func TestDashboardRoutingStaticLabelContract_19769(t *testing.T) {
	js := readEmbeddedWebUI(t, "app.js")

	if strings.Contains(js, "Total RIB entries") {
		t.Fatalf("app.js must not label static /api/v1/routes rows as Total RIB entries (#19769)")
	}
	for _, want := range []string{
		"Configured static route entries:",
		"Configured static route summary unavailable",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing #19769 static route label fragment %q", want)
		}
	}
}

func TestDashboardInterfaceUnavailableCountersContract_19770(t *testing.T) {
	js := readEmbeddedWebUI(t, "app.js")

	for _, want := range []string{
		"Boolean(i.unavailable)",
		"['rx packets', unavailable ? 'unavailable' : count(i.rx_packets)",
		"['rx bytes', unavailable ? 'unavailable' : count(i.rx_bytes)",
		"['tx packets', unavailable ? 'unavailable' : count(i.tx_packets)",
		"['tx bytes', unavailable ? 'unavailable' : count(i.tx_bytes)",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing #19770 unavailable interface counter contract fragment %q", want)
		}
	}
}

func TestDashboardRatesStalenessPartialAndUnavailableContract_19772_19776(t *testing.T) {
	js := readEmbeddedWebUI(t, "app.js")

	if strings.Contains(js, "'RX (total' + partialTag") {
		t.Fatalf("app.js still formats nested parentheses in partial total label")
	}
	for _, want := range []string{
		"function isRateFresh(",
		"ratesData.unavailable_interfaces",
		"tot.active_sessions_unavailable ? 'unavailable'",
		"ratesData.partial_total ? 'total, partial' : 'total'",
		"ratesData.omitted_interfaces > 0",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing rate observability contract fragment %q", want)
		}
	}
}

func TestDashboardCorrectnessContracts_20620_20851(t *testing.T) {
	appJS := readEmbeddedWebUI(t, "app.js")
	featuresJS := readEmbeddedWebUI(t, "features.js")
	html := readEmbeddedWebUI(t, "index.html")

	for _, want := range []string{
		"function effectiveRatesAsOf()",
		"session summary unavailable",
		"c.build_failed",
		"Promise.race([r.json(), timeoutPromise])",
		"function ratePlotGeometry(",
	} {
		if !strings.Contains(appJS, want) {
			t.Errorf("app.js missing contract fragment %q", want)
		}
	}
	for _, want := range []string{
		"dataplane_stats_ok",
		"b.stats_unavailable",
		"stats unavailable",
		"m.share_pct6",
	} {
		if !strings.Contains(featuresJS, want) {
			t.Errorf("features.js missing contract fragment %q", want)
		}
	}
	if !strings.Contains(html, "weight / share (v4 / v6)") {
		t.Errorf("index.html missing explicit IPv4/IPv6 forwarding share column label (#20632)")
	}
}
