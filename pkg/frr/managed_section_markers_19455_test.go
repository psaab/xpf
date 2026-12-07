package frr

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func countWholeMarkerLines19455(content, marker string) int {
	count := 0
	for from := 0; from < len(content); {
		_, end, ok := findMarkerLine(content, from, marker)
		if !ok {
			break
		}
		count++
		from = end
	}
	return count
}

func TestStripManagedSectionWholeLine19455(t *testing.T) {
	const (
		secretLine = " neighbor 192.0.2.1 password bgp-secret-tail-19455\n"
		footer     = "! operator footer\nhostname r1\n"
	)

	cases := []struct {
		name        string
		in          string
		want        string
		wantChanged bool
	}{
		{
			name: "markerEnd embedded in BGP neighbor description",
			in: "log syslog informational\n" +
				markerBegin + "\n" +
				"router bgp 65000\n" +
				" neighbor 192.0.2.1 remote-as 65001\n" +
				" neighbor 192.0.2.1 description peer " + markerEnd + " tail\n" +
				secretLine +
				"exit\n" +
				markerEnd + "\n" +
				footer,
			want:        "log syslog informational\n" + footer,
			wantChanged: true,
		},
		{
			name: "markerBegin embedded in unmanaged comment and BGP description",
			in: "! note: keep " + markerBegin + " intact\n" +
				"log syslog informational\n" +
				markerBegin + "\n" +
				"router bgp 65000\n" +
				" neighbor 192.0.2.1 description " + markerBegin + "\n" +
				" neighbor 192.0.2.2 description " + markerEnd + "\n" +
				secretLine +
				markerEnd + "\n" +
				footer,
			want: "! note: keep " + markerBegin + " intact\n" +
				"log syslog informational\n" +
				footer,
			wantChanged: true,
		},
		{
			name: "indented and trailing-text/tab decoy marker lines ignored",
			in: " " + markerBegin + "\n" +
				"\t" + markerBegin + "\n" +
				markerBegin + " extra\n" +
				markerBegin + "\t\n" +
				"log syslog informational\n" +
				markerBegin + "\n" +
				" " + markerEnd + "\n" +
				"\t" + markerEnd + "\n" +
				markerEnd + " extra\n" +
				markerEnd + " \n" +
				markerEnd + "\t\n" +
				secretLine +
				markerEnd + "\n" +
				footer,
			want: " " + markerBegin + "\n" +
				"\t" + markerBegin + "\n" +
				markerBegin + " extra\n" +
				markerBegin + "\t\n" +
				"log syslog informational\n" +
				footer,
			wantChanged: true,
		},
		{
			name: "bare CR without LF is not a line boundary",
			in: "log syslog informational\n" +
				markerBegin + "\rbody\n" +
				markerBegin + "\n" +
				"foo\r" + markerEnd + "\n" +
				markerEnd + "\rbar\n" +
				secretLine +
				markerEnd + "\n" +
				footer,
			want: "log syslog informational\n" +
				markerBegin + "\rbody\n" +
				footer,
			wantChanged: true,
		},
		{
			name: "orphaned begin (#1646) with embedded markerEnd (#19455) discards to EOF",
			in: "log syslog informational\n" +
				markerBegin + "\n" +
				"router bgp 65000\n" +
				" neighbor 192.0.2.1 description " + markerEnd + "\n" +
				secretLine,
			want:        "log syslog informational\n",
			wantChanged: true,
		},
		{
			name: "multiple managed blocks stripped in one pass",
			in: "log syslog informational\n" +
				markerBegin + "\n" +
				" neighbor 192.0.2.1 description " + markerEnd + "\n" +
				secretLine +
				markerEnd + "\n" +
				"! operator middle\n" +
				markerBegin + "\n" +
				" neighbor 192.0.2.2 password second-block-secret\n" +
				markerEnd + "\n" +
				footer,
			want: "log syslog informational\n" +
				"! operator middle\n" +
				footer,
			wantChanged: true,
		},
		{
			name: "CRLF markers and body",
			in: "log syslog informational\r\n" +
				markerBegin + "\r\n" +
				"router bgp 65000\r\n" +
				" neighbor 192.0.2.1 description " + markerEnd + "\r\n" +
				" neighbor 192.0.2.1 password crlf-secret\r\n" +
				markerEnd + "\r\n" +
				"hostname r1\r\n",
			want:        "log syslog informational\r\nhostname r1\r\n",
			wantChanged: true,
		},
		{
			name: "markerEnd at EOF without trailing newline",
			in: "log syslog informational\n" +
				markerBegin + "\n" +
				" neighbor 192.0.2.1 description " + markerEnd + "\n" +
				secretLine +
				markerEnd,
			want:        "log syslog informational\n",
			wantChanged: true,
		},
		{
			name: "markerBegin at EOF without trailing newline (orphaned begin)",
			in: "log syslog informational\n" +
				markerBegin,
			want:        "log syslog informational\n",
			wantChanged: true,
		},
		{
			name: "markerBegin at byte 0 with embedded markerEnd",
			in: markerBegin + "\n" +
				" neighbor 192.0.2.1 description " + markerEnd + "\n" +
				secretLine +
				markerEnd + "\n" +
				footer,
			want:        footer,
			wantChanged: true,
		},
		{
			name: "stale whole-line markerEnd before markerBegin (#2908) plus embedded markerEnd",
			in: "log syslog informational\n" +
				markerEnd + "\n" +
				"ip route 203.0.113.0/24 198.51.100.2\n" +
				markerBegin + "\n" +
				" neighbor 192.0.2.1 description " + markerEnd + "\n" +
				secretLine +
				markerEnd + "\n" +
				footer,
			want: "log syslog informational\n" +
				markerEnd + "\n" +
				"ip route 203.0.113.0/24 198.51.100.2\n" +
				footer,
			wantChanged: true,
		},
		{
			name: "only decoy substring markers leaves file untouched",
			in: "! doc: " + markerBegin + "\n" +
				"router bgp 65000\n" +
				" neighbor 192.0.2.1 description " + markerEnd + "\n",
			want: "! doc: " + markerBegin + "\n" +
				"router bgp 65000\n" +
				" neighbor 192.0.2.1 description " + markerEnd + "\n",
			wantChanged: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, changed := stripManagedSection(tc.in)
			if changed != tc.wantChanged {
				t.Fatalf("stripManagedSection changed = %v, want %v", changed, tc.wantChanged)
			}
			if got != tc.want {
				t.Fatalf("stripManagedSection mismatch:\ngot:\n%q\nwant:\n%q", got, tc.want)
			}
			if tc.wantChanged && (strings.Contains(got, "bgp-secret-tail-19455") || strings.Contains(got, "second-block-secret")) {
				t.Fatalf("managed secret leaked after strip:\n%s", got)
			}
		})
	}
}

func TestFindMarkerLineMidLineFromGuard19455(t *testing.T) {
	line := " neighbor 192.0.2.1 description " + markerEnd + "\n"
	midOffset := strings.Index(line, markerEnd)
	if midOffset <= 0 {
		t.Fatalf("unexpected midOffset %d", midOffset)
	}
	// Mid-line from with no following whole-line marker must not match.
	if s, e, ok := findMarkerLine(line, midOffset, markerEnd); ok {
		t.Fatalf("findMarkerLine matched mid-line at [%d:%d] when from=%d", s, e, midOffset)
	}
	// Mid-line from followed by a real whole-line marker must skip the current
	// line and match only the real whole line.
	withReal := line + markerEnd + "\n"
	s, e, ok := findMarkerLine(withReal, midOffset, markerEnd)
	if !ok {
		t.Fatal("findMarkerLine missed real marker line after mid-line from")
	}
	if s != len(line) || e != len(withReal) {
		t.Fatalf("findMarkerLine = [%d:%d], want [%d:%d]", s, e, len(line), len(withReal))
	}
}

func TestWriteManagedSectionIdempotentWithMarkerInDescription19455(t *testing.T) {
	restore := resolveFRRGroup
	resolveFRRGroup = func() (int, bool) { return 0, false }
	t.Cleanup(func() { resolveFRRGroup = restore })

	confPath := filepath.Join(t.TempDir(), "frr.conf")
	const (
		preamble = "! operator note referencing " + markerBegin + "\nlog syslog informational\n"
		footer   = "! operator footer\nhostname r1\n"
		pwAlpha  = "bgp-secret-alpha-19455"
		pwBeta   = "bgp-secret-beta-19455"
	)
	if err := os.WriteFile(confPath, []byte(preamble+footer), 0o640); err != nil {
		t.Fatal(err)
	}

	m := &Manager{frrConf: confPath}
	fc := &FullConfig{
		BGP: &config.BGPConfig{
			LocalAS:  65000,
			RouterID: "192.0.2.1",
			Neighbors: []*config.BGPNeighbor{
				{
					Address:      "192.0.2.2",
					PeerAS:       65001,
					Description:  "uplink " + markerEnd + " peer",
					AuthPassword: config.NewSecret(pwAlpha),
					FamilyInet:   true,
				},
				{
					Address:      "192.0.2.3",
					PeerAS:       65002,
					Description:  markerBegin + "\n" + markerEnd,
					AuthPassword: config.NewSecret(pwBeta),
					FamilyInet:   true,
				},
			},
		},
	}

	section := m.buildManagedSection(fc)
	if !strings.Contains(section, " neighbor 192.0.2.2 description uplink "+markerEnd+" peer\n") {
		t.Fatalf("expected rendered BGP neighbor description to contain markerEnd:\n%s", section)
	}
	if !strings.Contains(section, " neighbor 192.0.2.3 description "+markerBegin+" "+markerEnd+"\n") {
		t.Fatalf("expected embedded newline in BGP neighbor description to collapse to space:\n%s", section)
	}
	if !strings.Contains(section, " neighbor 192.0.2.2 password "+pwAlpha+"\n") ||
		!strings.Contains(section, " neighbor 192.0.2.3 password "+pwBeta+"\n") {
		t.Fatalf("expected rendered BGP passwords in managed section:\n%s", section)
	}

	var first []byte
	for i := 1; i <= 3; i++ {
		if err := m.writeManagedSection(section); err != nil {
			t.Fatalf("writeManagedSection pass %d: %v", i, err)
		}
		got, err := os.ReadFile(confPath)
		if err != nil {
			t.Fatalf("read frr.conf pass %d: %v", i, err)
		}
		if i == 1 {
			first = got
		} else if string(got) != string(first) {
			t.Fatalf("writeManagedSection pass %d drifted from pass 1 (len %d vs %d):\npass 1:\n%s\npass %d:\n%s",
				i, len(got), len(first), string(first), i, string(got))
		}
		text := string(got)
		if n := countWholeMarkerLines19455(text, markerBegin); n != 1 {
			t.Fatalf("pass %d: whole-line markerBegin count = %d, want 1:\n%s", i, n, text)
		}
		if n := countWholeMarkerLines19455(text, markerEnd); n != 1 {
			t.Fatalf("pass %d: whole-line markerEnd count = %d, want 1:\n%s", i, n, text)
		}
		if !strings.HasPrefix(text, preamble+footer) {
			t.Fatalf("pass %d: operator preamble/footer altered:\n%s", i, text)
		}
		// Ensure secrets appear exactly once and strictly inside the managed section.
		if n := strings.Count(text, pwAlpha); n != 1 {
			t.Fatalf("pass %d: pwAlpha occurrences = %d, want 1:\n%s", i, n, text)
		}
		if n := strings.Count(text, pwBeta); n != 1 {
			t.Fatalf("pass %d: pwBeta occurrences = %d, want 1:\n%s", i, n, text)
		}
		stripped, changed := stripManagedSection(text)
		if !changed {
			t.Fatalf("pass %d: stripManagedSection reported unchanged", i)
		}
		if stripped != preamble+footer {
			t.Fatalf("pass %d: stripped unmanaged content = %q, want %q", i, stripped, preamble+footer)
		}
	}
}

func TestWriteManagedSectionFramingGuards19455(t *testing.T) {
	restore := resolveFRRGroup
	resolveFRRGroup = func() (int, bool) { return 0, false }
	t.Cleanup(func() { resolveFRRGroup = restore })

	t.Run("section without trailing newline still puts markerEnd on its own line", func(t *testing.T) {
		confPath := filepath.Join(t.TempDir(), "frr.conf")
		if err := os.WriteFile(confPath, []byte("log syslog informational\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		m := &Manager{frrConf: confPath}
		for i := 1; i <= 3; i++ {
			if err := m.writeManagedSection("router bgp 65000"); err != nil {
				t.Fatalf("pass %d: %v", i, err)
			}
		}
		data, err := os.ReadFile(confPath)
		if err != nil {
			t.Fatal(err)
		}
		got := string(data)
		want := "log syslog informational\n" + markerBegin + "\nrouter bgp 65000\n" + markerEnd + "\n"
		if got != want {
			t.Fatalf("got:\n%q\nwant:\n%q", got, want)
		}
	})

	t.Run("section containing whole-line marker fails closed without modifying disk", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			section string
		}{
			{"begin marker line", "router bgp 65000\n" + markerBegin + "\nexit\n"},
			{"end marker line", "router bgp 65000\n" + markerEnd + "\nexit\n"},
			{"end marker CRLF line", "router bgp 65000\r\n" + markerEnd + "\r\nexit\r\n"},
			{"end marker at EOF without newline", "router bgp 65000\n" + markerEnd},
			{"begin marker at EOF without newline", "router bgp 65000\n" + markerBegin},
		} {
			t.Run(tc.name, func(t *testing.T) {
				confPath := filepath.Join(t.TempDir(), "frr.conf")
				orig := "log syslog informational\n" + markerBegin + "\nip route 10.0.0.0/8 192.0.2.1\n" + markerEnd + "\n"
				if err := os.WriteFile(confPath, []byte(orig), 0o640); err != nil {
					t.Fatal(err)
				}
				m := &Manager{frrConf: confPath}
				if err := m.writeManagedSection(tc.section); err == nil {
					t.Fatalf("writeManagedSection(%q) succeeded; want fail-closed error", tc.name)
				}
				after, err := os.ReadFile(confPath)
				if err != nil {
					t.Fatal(err)
				}
				if string(after) != orig {
					t.Fatalf("frr.conf mutated after fail-closed refusal:\ngot:\n%q\nwant:\n%q", string(after), orig)
				}
			})
		}
	})
}

func TestStripManagedSectionFileZeroizeWithMarkerInDescription19455(t *testing.T) {
	restore := resolveFRRGroup
	resolveFRRGroup = func() (int, bool) { return 0, false }
	t.Cleanup(func() { resolveFRRGroup = restore })

	confPath := filepath.Join(t.TempDir(), "frr.conf")
	const (
		preamble   = "log syslog informational\n! operator comment " + markerBegin + "\n"
		footer     = "hostname operator-kept\n"
		bgpSecret1 = "zeroize-bgp-secret-one-19455"
		bgpSecret2 = "zeroize-bgp-secret-two-19455"
		ospfSimple = "ospf-sim"
		ospfMD5    = "ospf-md5-19455"
		ripSecret  = "rip-md5-19455"
		isisGlobal = "isis-global-secret-19455"
		isisIface  = "isis-iface-secret-19455"
	)
	if err := os.WriteFile(confPath, []byte(preamble+footer), 0o640); err != nil {
		t.Fatal(err)
	}

	m := &Manager{frrConf: confPath}
	section := m.buildManagedSection(&FullConfig{
		BGP: &config.BGPConfig{
			LocalAS:  65000,
			RouterID: "192.0.2.1",
			Neighbors: []*config.BGPNeighbor{
				{
					Address:      "192.0.2.10",
					PeerAS:       65001,
					Description:  markerEnd,
					AuthPassword: config.NewSecret(bgpSecret1),
					FamilyInet:   true,
				},
				{
					Address:      "192.0.2.11",
					PeerAS:       65002,
					Description:  "second " + markerEnd + " peer",
					AuthPassword: config.NewSecret(bgpSecret2),
					FamilyInet:   true,
				},
			},
		},
		OSPF: &config.OSPFConfig{
			RouterID: "192.0.2.1",
			Areas: []*config.OSPFArea{
				{
					ID: "0.0.0.0",
					Interfaces: []*config.OSPFInterface{
						{
							Name:     "ge-0-0-1",
							AuthType: "simple",
							AuthKey:  config.NewSecret(ospfSimple),
						},
						{
							Name:      "ge-0-0-2",
							AuthType:  "md5",
							AuthKey:   config.NewSecret(ospfMD5),
							AuthKeyID: 1,
						},
					},
				},
			},
		},
		ISIS: &config.ISISConfig{
			NET:      "49.0001.0100.0000.0001.00",
			AuthType: "md5",
			AuthKey:  config.NewSecret(isisGlobal),
			Interfaces: []*config.ISISInterface{
				{
					Name:     "ge-0-0-4",
					AuthType: "simple",
					AuthKey:  config.NewSecret(isisIface),
				},
			},
		},
		Instances: []InstanceConfig{
			{
				VRFName: "vrf-rip",
				RIP: &config.RIPConfig{
					AuthType:   "md5",
					AuthKey:    config.NewSecret(ripSecret),
					Interfaces: []string{"ge-0-0-3"},
				},
			},
		},
	})
	allSecrets := []string{bgpSecret1, bgpSecret2, ospfSimple, ospfMD5, ripSecret, isisGlobal, isisIface}
	for _, s := range allSecrets {
		if !strings.Contains(section, s) {
			t.Fatalf("expected secret %q to render in managed section before strip:\n%s", s, section)
		}
	}
	if err := m.writeManagedSection(section); err != nil {
		t.Fatalf("writeManagedSection: %v", err)
	}

	if err := StripManagedSectionFile(confPath); err != nil {
		t.Fatalf("StripManagedSectionFile: %v", err)
	}
	data, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	for _, forbidden := range append(allSecrets, "192.0.2.10", "192.0.2.11", markerEnd) {
		if strings.Contains(got, forbidden) {
			t.Fatalf("secret/managed residual %q survived StripManagedSectionFile:\n%s", forbidden, got)
		}
	}
	if countWholeMarkerLines19455(got, markerBegin) != 0 {
		t.Fatalf("whole-line markerBegin survived StripManagedSectionFile:\n%s", got)
	}
	if got != preamble+footer {
		t.Fatalf("operator content after StripManagedSectionFile = %q, want %q", got, preamble+footer)
	}
}

func TestManagedSectionReadersWholeLine19455(t *testing.T) {
	bindLine := staticNHTBindLines19083(clusterStaticNHTRouteMap19083)[0]

	// Unmanaged preamble contains:
	//  - a comment embedding markerBegin (must NOT start the managed section early)
	//  - an unmanaged static route and QNH route-map (must NOT be returned by readers)
	// Managed section places BGP descriptions and decoy lines containing markerEnd
	// BEFORE the static routes, static NHT bind line, and QNH route-maps so any
	// unanchored strings.Index truncates early and fails every assertion below.
	buildConf := func(nl string) string {
		lines := []string{
			"! operator doc mentioning " + markerBegin,
			"ip route 198.51.100.0/24 192.0.2.254",
			"route-map xpf-qnh-unmanaged permit 5",
			" match ip address prefix-list xpf-qnh-dst-unmanaged",
			" match ip next-hop prefix-list xpf-qnh-nh-unmanaged",
			" set metric 50",
			"exit",
			markerBegin,
			"! xpf managed config - do not edit",
			"router bgp 65000",
			" neighbor 192.0.2.1 remote-as 65001",
			" neighbor 192.0.2.1 description peer " + markerEnd + " decoy",
			" " + markerEnd,
			markerEnd + " trailing-comment",
			"exit",
			"ip route 10.10.0.0/16 192.0.2.1",
			"ipv6 route 2001:db8:10::/48 2001:db8::1",
			bindLine,
			"route-map xpf-qnh-managed permit 10",
			" match ip address prefix-list xpf-qnh-dst-managed",
			" match ip next-hop prefix-list xpf-qnh-nh-managed",
			" set metric 200",
			"exit",
			"route-map xpf-qnh-managed permit 20",
			" match ip address prefix-list xpf-qnh-dst-managed2",
			" match ip next-hop prefix-list xpf-qnh-nh-managed2",
			"exit",
			"route-map xpf-qnh-managed deny 30",
			"exit",
			markerEnd,
			"ip route 203.0.113.0/24 192.0.2.253",
		}
		return strings.Join(lines, nl) + nl
	}

	for _, tc := range []struct {
		name string
		nl   string
	}{
		{name: "LF", nl: "\n"},
		{name: "CRLF", nl: "\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			confText := buildConf(tc.nl)
			confPath := filepath.Join(t.TempDir(), "frr.conf")
			if err := os.WriteFile(confPath, []byte(confText), 0o640); err != nil {
				t.Fatal(err)
			}
			m := &Manager{frrConf: confPath}

			// 1. fast_install_19050.go: writtenStaticLines19050
			gotStatic, err := m.writtenStaticLines19050()
			if err != nil {
				t.Fatalf("writtenStaticLines19050: %v", err)
			}
			wantStatic := []string{
				"ip route 10.10.0.0/16 192.0.2.1",
				"ipv6 route 2001:db8:10::/48 2001:db8::1",
			}
			if !reflect.DeepEqual(gotStatic, wantStatic) {
				t.Fatalf("writtenStaticLines19050 = %#v, want %#v", gotStatic, wantStatic)
			}

			// 2. cluster_static_nht_19083.go: writtenSectionBindsStaticNHT19083
			bound, err := m.writtenSectionBindsStaticNHT19083()
			if err != nil {
				t.Fatalf("writtenSectionBindsStaticNHT19083: %v", err)
			}
			if !bound {
				t.Fatalf("writtenSectionBindsStaticNHT19083 = false, want true for exact managed bind line (%s)", tc.name)
			}

			// 3. qnh_metric_11447.go: qnhMetricRouteMapSequencesFromManagedConfig11447
			wantAllPermit := qnhMetricSequenceSet11447{
				"xpf-qnh-managed": {10: struct{}{}, 20: struct{}{}},
			}
			if got := qnhMetricRouteMapSequencesFromManagedConfig11447(confText); !reflect.DeepEqual(got, wantAllPermit) {
				t.Fatalf("qnhMetricRouteMapSequencesFromManagedConfig11447 = %#v, want %#v", got, wantAllPermit)
			}

			// 4. qnh_metric_11447.go: qnhMetricNonQNHSequencesFromManagedConfig11447
			wantNonQNH := qnhMetricSequenceSet11447{
				"xpf-qnh-managed": {30: struct{}{}},
			}
			if got := qnhMetricNonQNHSequencesFromManagedConfig11447(confText); !reflect.DeepEqual(got, wantNonQNH) {
				t.Fatalf("qnhMetricNonQNHSequencesFromManagedConfig11447 = %#v, want %#v", got, wantNonQNH)
			}

			// 5. qnh_metric_11447.go: qnhMetricSequencesFromManagedConfig11447
			wantQNH := qnhMetricSequenceSet11447{
				"xpf-qnh-managed": {10: struct{}{}, 20: struct{}{}},
			}
			if got := qnhMetricSequencesFromManagedConfig11447(confText); !reflect.DeepEqual(got, wantQNH) {
				t.Fatalf("qnhMetricSequencesFromManagedConfig11447 = %#v, want %#v", got, wantQNH)
			}

			// 6. qnh_metric_11447.go: qnhMetricSequencesWithSetMetricFromManagedConfig11447
			wantWithMetric := qnhMetricSequenceSet11447{
				"xpf-qnh-managed": {10: struct{}{}},
			}
			if got := qnhMetricSequencesWithSetMetricFromManagedConfig11447(confText); !reflect.DeepEqual(got, wantWithMetric) {
				t.Fatalf("qnhMetricSequencesWithSetMetricFromManagedConfig11447 = %#v, want %#v", got, wantWithMetric)
			}

			// Decoy rejection for writtenSectionBindsStaticNHT19083: unmanaged
			// stanza, comment, BGP description, and trailing-text lines must all
			// return false.
			decoyConf := strings.Join([]string{
				bindLine, // unmanaged preamble
				markerBegin,
				"! " + bindLine,
				"router bgp 65000",
				" neighbor 192.0.2.1 description " + bindLine,
				"exit",
				bindLine + " extra",
				" " + bindLine,
				markerEnd,
				bindLine, // unmanaged footer
			}, tc.nl) + tc.nl
			decoyPath := filepath.Join(t.TempDir(), "frr-decoy.conf")
			if err := os.WriteFile(decoyPath, []byte(decoyConf), 0o640); err != nil {
				t.Fatal(err)
			}
			decoyMgr := &Manager{frrConf: decoyPath}
			if gotBound, err := decoyMgr.writtenSectionBindsStaticNHT19083(); err != nil {
				t.Fatalf("writtenSectionBindsStaticNHT19083(decoy): %v", err)
			} else if gotBound {
				t.Fatalf("writtenSectionBindsStaticNHT19083(%s decoy) = true, want false", tc.name)
			}
		})
	}
}

func TestOSPFRenderBeltAreaAndNetworkType19455(t *testing.T) {
	m := New()
	section := m.buildManagedSection(&FullConfig{
		OSPF: &config.OSPFConfig{
			RouterID: "192.0.2.1",
			Areas: []*config.OSPFArea{
				{
					ID:       "0.0.0.1",
					AreaType: "stub\n" + markerEnd,
					Interfaces: []*config.OSPFInterface{
						{
							Name:        "ge-0-0-1",
							NetworkType: "broadcast\n" + markerEnd,
						},
					},
				},
				{
					ID:       "0.0.0.2",
					AreaType: "nssa",
					Interfaces: []*config.OSPFInterface{
						{
							Name:        "ge-0-0-2",
							NetworkType: "point-to-point",
						},
					},
				},
			},
		},
	})
	if strings.Contains(section, markerEnd) {
		t.Fatalf("malformed OSPF AreaType/NetworkType injected markerEnd into managed section:\n%s", section)
	}
	if !strings.Contains(section, " area 0.0.0.2 nssa\n") {
		t.Fatalf("valid OSPF area type dropped:\n%s", section)
	}
	if !strings.Contains(section, " ip ospf network point-to-point\n") {
		t.Fatalf("valid OSPF network type dropped:\n%s", section)
	}
}
