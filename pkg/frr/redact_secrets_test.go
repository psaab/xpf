package frr

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func TestScrubFRRAuthDirectivesAllProtocols(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		secrets     []string
		wantContain []string
		wantExact   string
	}{
		{
			name:        "bgp_ipv4_vtysh_echo",
			input:       "line 42: % Unknown command: neighbor 10.0.0.1 password BGP-V4-SECRET!",
			secrets:     []string{"BGP-V4-SECRET!"},
			wantContain: []string{"line 42: % Unknown command: neighbor 10.0.0.1 password <redacted>"},
			wantExact:   "line 42: % Unknown command: neighbor 10.0.0.1 password <redacted>",
		},
		{
			name:        "bgp_ipv6_incomplete",
			input:       "line 43: % Command incomplete: neighbor 2001:db8::1 password BGP-V6-SECRET",
			secrets:     []string{"BGP-V6-SECRET"},
			wantContain: []string{"neighbor 2001:db8::1 password <redacted>"},
			wantExact:   "line 43: % Command incomplete: neighbor 2001:db8::1 password <redacted>",
		},
		{
			name:      "bgp_peergroup_no_form",
			input:     " no neighbor ebgp-peers password PG-SECRET-99",
			secrets:   []string{"PG-SECRET-99"},
			wantExact: " no neighbor ebgp-peers password <redacted>",
		},
		{
			name:      "bgp_single_char_secret",
			input:     "line 12: % Unknown command: neighbor 10.0.0.1 password x",
			secrets:   []string{"password x"},
			wantExact: "line 12: % Unknown command: neighbor 10.0.0.1 password <redacted>",
		},
		{
			name:      "bgp_multiword_rejected_secret",
			input:     "line 42: % Unknown command: neighbor 10.0.0.1 password my secret phrase",
			secrets:   []string{"my", "secret", "phrase"},
			wantExact: "line 42: % Unknown command: neighbor 10.0.0.1 password <redacted>",
		},
		{
			name:      "ospf_simple_auth_key",
			input:     "line 50: % Unknown command: ip ospf authentication-key OSPF-SIMPLE-SEC",
			secrets:   []string{"OSPF-SIMPLE-SEC"},
			wantExact: "line 50: % Unknown command: ip ospf authentication-key <redacted>",
		},
		{
			name:      "ospf_md5_key",
			input:     "line 51: % Unknown command: ip ospf message-digest-key 1 md5 OSPF-MD5-SEC",
			secrets:   []string{"OSPF-MD5-SEC"},
			wantExact: "line 51: % Unknown command: ip ospf message-digest-key 1 md5 <redacted>",
		},
		{
			name:      "ospf_virtual_link_md5_and_simple",
			input:     "area 0.0.0.0 virtual-link 1.2.3.4 message-digest-key 2 md5 VLINK-MD5-SEC\narea 0.0.0.0 virtual-link 1.2.3.4 authentication-key VLINK-SIMPLE-SEC",
			secrets:   []string{"VLINK-MD5-SEC", "VLINK-SIMPLE-SEC"},
			wantExact: "area 0.0.0.0 virtual-link 1.2.3.4 message-digest-key 2 md5 <redacted>\narea 0.0.0.0 virtual-link 1.2.3.4 authentication-key <redacted>",
		},
		{
			name:      "rip_auth_string",
			input:     "line 60: % Unknown command: ip rip authentication string RIP-SECRET-99",
			secrets:   []string{"RIP-SECRET-99"},
			wantExact: "line 60: % Unknown command: ip rip authentication string <redacted>",
		},
		{
			name:      "isis_interface_clear_and_md5",
			input:     " isis password clear ISIS-IF-CLEAR\n isis password md5 ISIS-IF-MD5",
			secrets:   []string{"ISIS-IF-CLEAR", "ISIS-IF-MD5"},
			wantExact: " isis password clear <redacted>\n isis password md5 <redacted>",
		},
		{
			name:      "isis_area_and_domain_preserve_authenticate_snp",
			input:     " area-password md5 ISIS-AREA-MD5 authenticate snp validate\n domain-password clear ISIS-DOM-CLR authenticate snp send-only",
			secrets:   []string{"ISIS-AREA-MD5", "ISIS-DOM-CLR"},
			wantExact: " area-password md5 <redacted> authenticate snp validate\n domain-password clear <redacted> authenticate snp send-only",
		},
		{
			name:      "isis_secret_named_authenticate",
			input:     " area-password md5 authenticate authenticate snp send-only",
			wantExact: " area-password md5 <redacted> authenticate snp send-only",
		},
		{
			name:      "isis_malformed_without_mode",
			input:     "line 70: % Unknown command: isis password RAW-ISIS-SEC",
			secrets:   []string{"RAW-ISIS-SEC"},
			wantExact: "line 70: % Unknown command: isis password <redacted>",
		},
		{
			name:      "keychain_key_string",
			input:     " key-string KEYCHAIN-SEC-42",
			secrets:   []string{"KEYCHAIN-SEC-42"},
			wantExact: " key-string <redacted>",
		},
		{
			name:      "ospf6_ipsec_spi",
			input:     " ipv6 ospf6 authentication ipsec spi 256 md5 OSPF6-SPI-KEY",
			secrets:   []string{"OSPF6-SPI-KEY"},
			wantExact: " ipv6 ospf6 authentication ipsec spi 256 md5 <redacted>",
		},
		{
			name:      "vty_enable_and_line_password",
			input:     "enable password 8 VTY-ENABLE-HASH\nline 5: % Unknown command: password VTY-LINE-SEC",
			secrets:   []string{"VTY-ENABLE-HASH", "VTY-LINE-SEC"},
			wantExact: "enable password 8 <redacted>\nline 5: % Unknown command: password <redacted>",
		},
		{
			name:      "frr_reload_diff_plus_minus",
			input:     "+ neighbor 10.0.0.1 password PLUS-SEC\n- neighbor 10.0.0.1 password MINUS-SEC",
			secrets:   []string{"PLUS-SEC", "MINUS-SEC"},
			wantExact: "+ neighbor 10.0.0.1 password <redacted>\n- neighbor 10.0.0.1 password <redacted>",
		},
		{
			name:      "frr_reload_failed_to_execute",
			input:     "2026-12-05 10:00:00,123 ERROR: Failed to execute router bgp 65001 no neighbor 10.0.0.1 password EXEC-DEL-SEC",
			secrets:   []string{"EXEC-DEL-SEC"},
			wantExact: "2026-12-05 10:00:00,123 ERROR: Failed to execute router bgp 65001 no neighbor 10.0.0.1 password <redacted>",
		},
		{
			name:      "frr_reload_quoted_remove_failure",
			input:     `2026-12-05 10:00:00,123 ERROR: "router bgp 65001 -- no neighbor 10.0.0.1 password RM-QUOTED-SEC" we failed to remove this command`,
			secrets:   []string{"RM-QUOTED-SEC"},
			wantExact: `2026-12-05 10:00:00,123 ERROR: "router bgp 65001 -- no neighbor 10.0.0.1 password <redacted>" we failed to remove this command`,
		},
		{
			name:      "frr_reload_quoted_remove_failure_with_embedded_quote",
			input:     `2026-12-05 10:00:00,123 ERROR: "router bgp 65001 -- no neighbor 10.0.0.1 password abc"def" we failed to remove this command`,
			secrets:   []string{`abc"def`, "def"},
			wantExact: `2026-12-05 10:00:00,123 ERROR: "router bgp 65001 -- no neighbor 10.0.0.1 password <redacted>" we failed to remove this command`,
		},
		{
			name:      "frr_reload_mark_file_python_bytes_repr_multiline",
			input:     "2026-12-05 10:00:00,123 ERROR: vtysh failed to process new configuration: vtysh (mark file) exited with status 2:\nb'line 42: % Unknown command: neighbor 10.0.0.1 password sec\\'ret\\\\1\\nline 43: % Unknown command: ip ospf message-digest-key 1 md5 OSPF-BYTES-SEC\\n'",
			secrets:   []string{`sec\'ret\\1`, "ret", "OSPF-BYTES-SEC"},
			wantExact: "2026-12-05 10:00:00,123 ERROR: vtysh failed to process new configuration: vtysh (mark file) exited with status 2:\nb'line 42: % Unknown command: neighbor 10.0.0.1 password <redacted>\\nline 43: % Unknown command: ip ospf message-digest-key 1 md5 <redacted>\\n'",
		},
		{
			name:      "frr_reload_pformat_lines_to_configure",
			input:     "['router bgp 65001\\n neighbor 10.0.0.1 password PFORMAT-BGP\\n', 'interface ge-0-0-1\\n ip rip authentication string PFORMAT-RIP\\n']",
			secrets:   []string{"PFORMAT-BGP", "PFORMAT-RIP"},
			wantExact: "['router bgp 65001\\n neighbor 10.0.0.1 password <redacted>\\n', 'interface ge-0-0-1\\n ip rip authentication string <redacted>\\n']",
		},
		{
			name:        "frr_reload_exception_args_tuple",
			input:       `('vtysh (mark file) exited with status 2:\nb\'line 42: % Unknown command: neighbor 10.0.0.1 password TUPLE-SEC\\n\'',)`,
			secrets:     []string{"TUPLE-SEC"},
			wantContain: []string{"neighbor 10.0.0.1 password <redacted>"},
		},
		{
			name:        "frr_reload_exception_args_tuple_double_escaped_newline_short_secret",
			input:       `('vtysh (mark file) exited with status 2:\nb\'line 42: % Unknown command: bad\\narea-password md5 xy\\n\'',)`,
			secrets:     []string{"xy"},
			wantContain: []string{"area-password md5 <redacted>"},
		},
		{
			name:      "vtysh_failure_to_communicate",
			input:     "line 42: Failure to communicate[13] to bgpd, line: neighbor 10.0.0.1 password COMM-SEC",
			secrets:   []string{"COMM-SEC"},
			wantExact: "line 42: Failure to communicate[13] to bgpd, line: neighbor 10.0.0.1 password <redacted>",
		},
		{
			name:      "non_secret_daemon_connect_error_preserved",
			input:     "Exiting: failed to connect to any daemons.\n",
			wantExact: "Exiting: failed to connect to any daemons.\n",
		},
		{
			name:      "non_secret_bgp_remote_as_preserved",
			input:     "line 10: % Unknown command: neighbor 10.0.0.1 remote-as 65001",
			wantExact: "line 10: % Unknown command: neighbor 10.0.0.1 remote-as 65001",
		},
		{
			name:      "non_secret_ospf_and_rip_mode_lines_preserved",
			input:     "line 11: % Unknown command: ip ospf authentication message-digest\nline 12: % Unknown command: ip rip authentication mode md5",
			wantExact: "line 11: % Unknown command: ip ospf authentication message-digest\nline 12: % Unknown command: ip rip authentication mode md5",
		},
		{
			name:      "non_secret_password_prose_preserved",
			input:     "bgpd: password length must be between 1 and 80",
			wantExact: "bgpd: password length must be between 1 and 80",
		},
		{
			name:      "no_auth_without_operand_preserved",
			input:     "no neighbor 10.0.0.1 password\nno area-password md5",
			wantExact: "no neighbor 10.0.0.1 password\nno area-password md5",
		},
		{
			name:      "contraction_before_directive_does_not_open_quote",
			input:     "line 42: can't apply: neighbor 10.0.0.1 password CONTRACTION-SEC",
			secrets:   []string{"CONTRACTION-SEC"},
			wantExact: "line 42: can't apply: neighbor 10.0.0.1 password <redacted>",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := scrubFRRAuthDirectives(tc.input)
			for _, sec := range tc.secrets {
				if strings.Contains(got, sec) {
					t.Errorf("scrubFRRAuthDirectives leaked %q in %q", sec, got)
				}
			}
			for _, want := range tc.wantContain {
				if !strings.Contains(got, want) {
					t.Errorf("scrubFRRAuthDirectives = %q, want substring %q", got, want)
				}
			}
			if tc.wantExact != "" && got != tc.wantExact {
				t.Errorf("scrubFRRAuthDirectives =\n  got:  %q\n  want: %q", got, tc.wantExact)
			}
			// Idempotency: scrubbing twice must produce the exact same string.
			if twice := scrubFRRAuthDirectives(got); twice != got {
				t.Errorf("scrubFRRAuthDirectives is not idempotent:\n  once:  %q\n  twice: %q", got, twice)
			}
		})
	}
}

func TestScrubKnownFRRSecretsLayer2(t *testing.T) {
	secrets := []string{"SuperSecret", "SuperSecretLonger", "sec'ret\\99", "pass", "test", "1"}

	// Novel FRR diagnostic format without any recognized directive keyword.
	novel := `bgpd: rejected token 'SuperSecretLonger' and "SuperSecret" and b'err:\nsec\'ret\\99\n'`
	got := scrubFRROutput(novel, secrets...)
	for _, leaked := range []string{"SuperSecretLonger", "SuperSecret", `sec\'ret\\99`, "ret"} {
		if strings.Contains(got, leaked) {
			t.Errorf("Layer-2 leaked %q in %q", leaked, got)
		}
	}
	wantNovel := `bgpd: rejected token '<redacted>' and "<redacted>" and b'err:\n<redacted>\n'`
	if got != wantNovel {
		t.Errorf("Layer-2 novel =\n  got:  %q\n  want: %q", got, wantNovel)
	}

	// Short/substring secrets must not mangle diagnostic framing words.
	framing := "/usr/lib/frr/frr-reload.py --test /tmp/test-frr.conf: exit status 1: neighbor 10.0.0.1 password <redacted>"
	gotFraming := scrubFRROutput(framing, secrets...)
	if gotFraming != framing {
		t.Errorf("Layer-2 corrupted framing:\n  got:  %q\n  want: %q", gotFraming, framing)
	}
}

func fullAuthConfigForRedactionTest(bgpPass, ospfSimple, ospfMD5, ripKey, isisGlobal, isisIface string) *FullConfig {
	return &FullConfig{
		BGP: &config.BGPConfig{
			LocalAS: 65001,
			Neighbors: []*config.BGPNeighbor{
				{
					Address:      "10.0.0.1",
					PeerAS:       65002,
					AuthPassword: config.NewSecret(bgpPass),
				},
			},
		},
		OSPF: &config.OSPFConfig{
			RouterID: "1.1.1.1",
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
		RIP: &config.RIPConfig{
			AuthType:   "md5",
			AuthKey:    config.NewSecret(ripKey),
			Interfaces: []string{"ge-0-0-3"},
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
	}
}

func assertNoSecretInSlogRecords(t *testing.T, records []capturedLog19137, secrets []string) {
	t.Helper()
	for _, r := range records {
		for _, sec := range secrets {
			if strings.Contains(r.msg, sec) {
				t.Errorf("slog message leaked %q: %q", sec, r.msg)
			}
			for k, v := range r.attrs {
				vs := fmt.Sprint(v)
				if strings.Contains(vs, sec) {
					t.Errorf("slog attr %q on %q leaked %q: %q", k, r.msg, sec, vs)
				}
			}
		}
	}
}

func TestApplyFullScrubsReloadSecretsRecordingExecutor(t *testing.T) {
	const (
		bgpPass    = "BGP-TopSecret-19295"
		ospfSimple = "OspfSimp"
		ospfMD5    = "OSPF-MD5-Secret-19295"
		ripKey     = "RipSecret19295"
		isisGlobal = "ISIS-Global-Secret-19295"
		isisIface  = "ISIS-Iface-Secret-19295"
	)
	allSecrets := []string{bgpPass, ospfSimple, ospfMD5, ripKey, isisGlobal, isisIface}
	fc := fullAuthConfigForRedactionTest(bgpPass, ospfSimple, ospfMD5, ripKey, isisGlobal, isisIface)

	t.Run("hard_failure_scrubs_error_slog_and_episode_lastClass", func(t *testing.T) {
		logs := installLogCapture19137(t)
		rec := &RecordingExecutor{
			ReloadErr: fmt.Errorf(
				"/usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf: exit status 1: "+
					"2026-12-05 10:00:00,123 ERROR: vtysh failed to process new configuration: "+
					"b'line 42: %% Unknown command: neighbor 10.0.0.1 password %s\\n"+
					"line 43: %% Unknown command: ip ospf authentication-key %s\\n"+
					"line 44: %% Unknown command: ip ospf message-digest-key 1 md5 %s\\n"+
					"line 45: %% Unknown command: ip rip authentication string %s\\n"+
					"line 46: %% Unknown command: area-password md5 %s\\n"+
					"line 47: %% Unknown command: isis password clear %s\\n' "+
					"bgpd: rejected auth token '%s'",
				bgpPass, ospfSimple, ospfMD5, ripKey, isisGlobal, isisIface, bgpPass,
			),
			VtyshLoadErr: errors.New("exit status 1"),
			VtyshLoadResp: []byte(fmt.Sprintf(
				"line 42: %% Command incomplete: neighbor 10.0.0.1 password %s\n"+
					"line 43: %% Unknown command: ip ospf authentication-key %s\n"+
					"line 44: %% Unknown command: ip ospf message-digest-key 1 md5 %s\n"+
					"line 45: %% Unknown command: ip rip authentication string %s\n"+
					"line 46: %% Unknown command: domain-password md5 %s\n"+
					"line 47: %% Unknown command: isis password clear %s\n",
				bgpPass, ospfSimple, ospfMD5, ripKey, isisGlobal, isisIface,
			)),
		}
		m := NewForTest(filepath.Join(t.TempDir(), "frr.conf"), rec)
		t.Cleanup(m.Stop)

		err := m.ApplyFull(fc)
		if err == nil {
			t.Fatal("ApplyFull returned nil, want hard reload error")
		}
		errMsg := err.Error()
		for _, sec := range allSecrets {
			if strings.Contains(errMsg, sec) {
				t.Errorf("ApplyFull error leaked secret %q:\n%s", sec, errMsg)
			}
		}
		// Diagnostic context must stay useful.
		for _, diag := range []string{"line 42:", "neighbor 10.0.0.1 password <redacted>", "ip ospf authentication-key <redacted>", "ip ospf message-digest-key 1 md5 <redacted>", "ip rip authentication string <redacted>", "isis password clear <redacted>"} {
			if !strings.Contains(errMsg, diag) {
				t.Errorf("ApplyFull error missing diagnostic %q:\n%s", diag, errMsg)
			}
		}

		// Inspect the wrapped *vtyshReloadHardError19137 fields directly.
		var vh *vtyshReloadHardError19137
		if !errors.As(err, &vh) {
			t.Fatalf("ApplyFull error does not unwrap to *vtyshReloadHardError19137: %v", err)
		}
		for _, sec := range allSecrets {
			if strings.Contains(vh.output, sec) {
				t.Errorf("vtyshReloadHardError19137.output leaked %q: %q", sec, vh.output)
			}
			if strings.Contains(vh.primary.Error(), sec) {
				t.Errorf("vtyshReloadHardError19137.primary leaked %q: %q", sec, vh.primary.Error())
			}
		}

		// Verify episode lastClass carries zero secrets.
		m.reloadMu.Lock()
		lastClass := m.hardReloadFail19137.lastClass
		m.reloadMu.Unlock()
		if lastClass == "" {
			t.Fatal("hardReloadFail19137.lastClass is empty; expected recorded episode")
		}
		for _, sec := range allSecrets {
			if strings.Contains(lastClass, sec) {
				t.Errorf("episode lastClass leaked %q: %q", sec, lastClass)
			}
		}
		if !strings.Contains(lastClass, "neighbor 10.0.0.1 password <redacted>") {
			t.Errorf("episode lastClass = %q, want scrubbed diagnostic line", lastClass)
		}

		// Verify every slog record (Debug/Info/Warn/Error) carries zero secrets
		// and that at least one WARN was actually emitted (non-vacuous).
		records := logs.snapshot()
		if logs.countLevel(slog.LevelWarn) == 0 {
			t.Fatalf("expected at least 1 slog WARN record, got 0 (records=%+v)", records)
		}
		assertNoSecretInSlogRecords(t, records, allSecrets)
	})

	t.Run("degraded_fallback_scrubs_error_and_slog", func(t *testing.T) {
		logs := installLogCapture19137(t)
		rec := &RecordingExecutor{
			ReloadErr: fmt.Errorf(
				"2026-12-05 10:00:00,123 ERROR: Failed to execute router bgp 65001 no neighbor 10.0.0.1 password %s\n"+
					"bgpd: bad secret '%s'",
				bgpPass, isisGlobal,
			),
		}
		m := NewForTest(filepath.Join(t.TempDir(), "frr.conf"), rec)
		t.Cleanup(m.Stop)

		err := m.ApplyFull(fc)
		if !errors.Is(err, ErrFRRReloadDegraded) {
			t.Fatalf("ApplyFull err = %v, want ErrFRRReloadDegraded", err)
		}
		for _, sec := range allSecrets {
			if strings.Contains(err.Error(), sec) {
				t.Errorf("degraded error leaked %q: %s", sec, err.Error())
			}
		}
		if !strings.Contains(err.Error(), "neighbor 10.0.0.1 password <redacted>") {
			t.Errorf("degraded error missing redacted directive: %s", err.Error())
		}
		assertNoSecretInSlogRecords(t, logs.snapshot(), allSecrets)
	})

	t.Run("secret_rotation_and_clear_scrub_prior_and_new_secrets", func(t *testing.T) {
		logs := installLogCapture19137(t)
		const (
			oldSecret = "OldBgpSecret-Gen1"
			newSecret = "NewBgpSecret-Gen2"
		)
		rec := &RecordingExecutor{}
		m := NewForTest(filepath.Join(t.TempDir(), "frr.conf"), rec)
		t.Cleanup(m.Stop)

		fc1 := &FullConfig{
			BGP: &config.BGPConfig{
				LocalAS:   65001,
				Neighbors: []*config.BGPNeighbor{{Address: "10.0.0.1", PeerAS: 65002, AuthPassword: config.NewSecret(oldSecret)}},
			},
		}
		if err := m.ApplyFull(fc1); err != nil {
			t.Fatalf("gen1 ApplyFull unexpected err: %v", err)
		}

		// Rotate to newSecret; fail with novel non-directive echo of BOTH old and new secrets.
		fc2 := &FullConfig{
			BGP: &config.BGPConfig{
				LocalAS:   65001,
				Neighbors: []*config.BGPNeighbor{{Address: "10.0.0.1", PeerAS: 65002, AuthPassword: config.NewSecret(newSecret)}},
			},
		}
		rec.ReloadErr = fmt.Errorf("cannot replace '%s' with '%s'", oldSecret, newSecret)
		rec.VtyshLoadErr = errors.New("exit status 1")
		rec.VtyshLoadResp = []byte(fmt.Sprintf("invalid old='%s' new='%s'\n", oldSecret, newSecret))

		err := m.ApplyFull(fc2)
		if err == nil {
			t.Fatal("gen2 ApplyFull returned nil, want error")
		}
		for _, sec := range []string{oldSecret, newSecret} {
			if strings.Contains(err.Error(), sec) {
				t.Errorf("rotation error leaked %q: %s", sec, err.Error())
			}
		}

		// Clear while degraded: still scrubs prior secrets on failure.
		if err := m.Clear(); err == nil {
			t.Fatal("Clear returned nil, want error")
		} else {
			for _, sec := range []string{oldSecret, newSecret} {
				if strings.Contains(err.Error(), sec) {
					t.Errorf("Clear error leaked %q: %s", sec, err.Error())
				}
			}
		}
		assertNoSecretInSlogRecords(t, logs.snapshot(), []string{oldSecret, newSecret})

		// Converged Clear releases retained secrets from memory.
		rec.ReloadErr = nil
		rec.VtyshLoadErr = nil
		rec.VtyshLoadResp = nil
		if err := m.Clear(); err != nil {
			t.Fatalf("converged Clear unexpected err: %v", err)
		}
		m.reloadMu.Lock()
		retained := len(m.authSecrets)
		m.reloadMu.Unlock()
		if retained != 0 {
			t.Errorf("m.authSecrets after converged Clear has %d entries, want 0", retained)
		}
	})

	t.Run("pytools_missing_unwrap_preserved_when_scrubbed", func(t *testing.T) {
		logs := installLogCapture19137(t)
		rec := &RecordingExecutor{
			ReloadErr: fmt.Errorf("neighbor 10.0.0.1 password %s: %w", bgpPass, os.ErrNotExist),
		}
		m := NewForTest(filepath.Join(t.TempDir(), "frr.conf"), rec)
		t.Cleanup(m.Stop)

		err := m.ApplyFull(fc)
		if !errors.Is(err, ErrFRRReloadDegraded) {
			t.Fatalf("ApplyFull err = %v, want ErrFRRReloadDegraded", err)
		}
		if !IsFRRReloadPyMissing(err) || !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("scrubbing broke IsFRRReloadPyMissing/os.ErrNotExist unwrap on %v", err)
		}
		if strings.Contains(err.Error(), bgpPass) {
			t.Errorf("pytools-missing error leaked %q: %s", bgpPass, err.Error())
		}
		assertNoSecretInSlogRecords(t, logs.snapshot(), []string{bgpPass})
	})

	t.Run("retry_reload_once_scrubs_slog", func(t *testing.T) {
		logs := installLogCapture19137(t)
		rec := &RecordingExecutor{
			ReloadErr: fmt.Errorf("line 42: %% Unknown command: neighbor 10.0.0.1 password %s (raw '%s')", bgpPass, ospfMD5),
		}
		m := NewForTest(filepath.Join(t.TempDir(), "frr.conf"), rec)
		t.Cleanup(m.Stop)

		_ = m.ApplyFull(fc)
		beforeWarns := logs.countLevel(slog.LevelWarn)
		stop, _ := m.retryReloadOnce(context.Background())
		if stop {
			t.Fatal("retryReloadOnce returned stop=true while reload is still failing")
		}
		if got := logs.countLevel(slog.LevelWarn); got <= beforeWarns {
			t.Fatalf("expected retryReloadOnce to emit a WARN log (before=%d, after=%d)", beforeWarns, got)
		}
		assertNoSecretInSlogRecords(t, logs.snapshot(), allSecrets)
	})
}

func TestScrubFRRReloadUnescapedQuotedSpecialSecrets(t *testing.T) {
	specials := []struct {
		name      string
		secret    string
		forbidden []string
	}{
		{name: "quote_comma_tail", secret: `abc",SecretTail`, forbidden: []string{`abc",SecretTail`, "SecretTail", "abc"}},
		{name: "leading_quote_comma_short", secret: `",x`, forbidden: []string{`",x`}},
		{name: "quote_colon_tail", secret: `abc":SecretTail`, forbidden: []string{`abc":SecretTail`, "SecretTail", "abc"}},
		{name: "quote_semicolon_tail", secret: `abc";SecretTail`, forbidden: []string{`abc";SecretTail`, "SecretTail", "abc"}},
		{name: "quote_bracket_tail", secret: `abc"]SecretTail`, forbidden: []string{`abc"]SecretTail`, "SecretTail", "abc"}},
		{name: "literal_backslash_n_tail", secret: `abc\nSecretTail`, forbidden: []string{`abc\nSecretTail`, "SecretTail", "abc"}},
		{name: "leading_backslash_n_short", secret: `\nx`, forbidden: []string{`\nx`}},
		{name: "literal_backslash_r_tail", secret: `abc\rSecretTail`, forbidden: []string{`abc\rSecretTail`, "SecretTail", "abc"}},
	}

	templates := []struct {
		name string
		fmt  string
		want string
	}{
		{
			name: "we_failed_to_remove",
			fmt:  `2026-12-05 10:00:00,123 ERROR: "router bgp 65001 -- no neighbor 10.0.0.1 password %s" we failed to remove this command`,
			want: `2026-12-05 10:00:00,123 ERROR: "router bgp 65001 -- no neighbor 10.0.0.1 password <redacted>" we failed to remove this command`,
		},
		{
			name: "executed_quoted",
			fmt:  `2026-12-05 10:00:00,123 INFO: Executed "router bgp 65001 no neighbor 10.0.0.1 password %s"`,
			want: `2026-12-05 10:00:00,123 INFO: Executed "router bgp 65001 no neighbor 10.0.0.1 password <redacted>"`,
		},
		{
			name: "vtysh_returned_status_command",
			fmt:  `VtyshException: vtysh returned status 1 for command "no neighbor 10.0.0.1 password %s"`,
			want: `VtyshException: vtysh returned status 1 for command "no neighbor 10.0.0.1 password <redacted>"`,
		},
	}

	for _, sp := range specials {
		for _, tmpl := range templates {
			input := fmt.Sprintf(tmpl.fmt, sp.secret)
			t.Run(sp.name+"/"+tmpl.name+"/layer1_only", func(t *testing.T) {
				got := scrubFRROutput(input)
				if got != tmpl.want {
					t.Errorf("scrubFRROutput(layer1) =\n  got:  %q\n  want: %q", got, tmpl.want)
				}
				for _, f := range sp.forbidden {
					if strings.Contains(got, f) {
						t.Errorf("layer1 leaked %q in %q", f, got)
					}
				}
			})
			t.Run(sp.name+"/"+tmpl.name+"/layer1_and_layer2", func(t *testing.T) {
				got := scrubFRROutput(input, sp.secret)
				if got != tmpl.want {
					t.Errorf("scrubFRROutput(layer1+2) =\n  got:  %q\n  want: %q", got, tmpl.want)
				}
				for _, f := range sp.forbidden {
					if strings.Contains(got, f) {
						t.Errorf("layer1+2 leaked %q in %q", f, got)
					}
				}
			})
		}
	}

	// Ensure a password literally equal to "password" does not prevent Layer 1
	// from scrubbing a sibling short (<4-char) neighbor password (Layer 1 runs
	// before Layer 2, so "xy" is scrubbed before Layer 2 replaces "password").
	in := "neighbor 10.0.0.1 password password\nneighbor 10.0.0.2 password xy"
	got := scrubFRROutput(in, "password", "xy")
	if strings.Contains(got, "xy") || strings.Contains(got, "password") {
		t.Errorf("keyword-valued secret case leaked credential: %q", got)
	}
	want := "neighbor 10.0.0.1 <redacted> <redacted>\nneighbor 10.0.0.2 <redacted> <redacted>"
	if got != want {
		t.Errorf("keyword-valued secret case =\n  got:  %q\n  want: %q", got, want)
	}
}

func TestScrubFRRAuthDirectivesLinearTime1MB(t *testing.T) {
	const size = 1 << 20 // 1 MiB
	cases := []struct {
		name  string
		input string
	}{
		{name: "1MB_dashes", input: strings.Repeat("-", size)},
		{name: "1MB_compact_json", input: "{" + strings.Repeat(`"k":"v",`, size/8) + `"z":"0"}`},
		{name: "1MB_repeated_password", input: strings.Repeat("password ", size/9)},
		{name: "1MB_colon_neighbor_spam", input: "neighbor " + strings.Repeat("a:neighbor:", size/11)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			got := scrubFRRAuthDirectives(tc.input)
			elapsed := time.Since(start)
			if got != tc.input {
				t.Fatalf("unexpected mutation on non-secret 1MB input (len got=%d want=%d)", len(got), len(tc.input))
			}
			// Under -race, linear O(N) over 1 MB completes in a few milliseconds;
			// quadratic O(N^2) takes tens of seconds to minutes.
			const budget = 500 * time.Millisecond
			if elapsed > budget {
				t.Fatalf("scrubFRRAuthDirectives(%s) took %v > %v (possible quadratic regression)", tc.name, elapsed, budget)
			}
		})
	}
}

func TestManagerAuthSecretsBoundedCapAndPriority(t *testing.T) {
	confPath := filepath.Join(t.TempDir(), "frr.conf")
	const unmanagedSecret = "UnmanagedOutsideSecret-19295"
	// Seed unmanaged outside-marker FRR auth config before Manager applies.
	if err := os.WriteFile(confPath, []byte("key chain ext\n key 1\n  key-string "+unmanagedSecret+"\n"), 0o640); err != nil {
		t.Fatalf("seed frr.conf: %v", err)
	}

	rec := &RecordingExecutor{
		ReloadErr: errors.New("frr-reload.py: degraded"),
	}
	m := NewForTest(confPath, rec)
	t.Cleanup(m.Stop)

	totalRotations := maxRetainedFRRAuthSecrets + 40
	var firstSecret, latestSecret string
	for i := 0; i < totalRotations; i++ {
		sec := fmt.Sprintf("RotSecret-%04d-19295", i)
		if i == 0 {
			firstSecret = sec
		}
		latestSecret = sec
		fc := &FullConfig{
			BGP: &config.BGPConfig{
				LocalAS:   65001,
				Neighbors: []*config.BGPNeighbor{{Address: "10.0.0.1", PeerAS: 65002, AuthPassword: config.NewSecret(sec)}},
			},
		}
		if err := m.ApplyFull(fc); !errors.Is(err, ErrFRRReloadDegraded) {
			t.Fatalf("rotation %d: err = %v, want ErrFRRReloadDegraded", i, err)
		}
		m.reloadMu.Lock()
		n := len(m.authSecrets)
		m.reloadMu.Unlock()
		if n > maxRetainedFRRAuthSecrets {
			t.Fatalf("rotation %d: retained authSecrets = %d, exceeds cap %d", i, n, maxRetainedFRRAuthSecrets)
		}
	}

	// Current managed secret and unmanaged outside-marker secret must both be
	// prioritized and retained; oldest retired secret past cap must be evicted.
	m.reloadMu.Lock()
	gotScrubbed := m.scrubOutputLocked(fmt.Sprintf("novel latest='%s' unmanaged='%s'", latestSecret, unmanagedSecret))
	hasFirst := false
	for _, s := range m.authSecrets {
		if s == firstSecret {
			hasFirst = true
			break
		}
	}
	m.reloadMu.Unlock()

	if strings.Contains(gotScrubbed, latestSecret) || strings.Contains(gotScrubbed, unmanagedSecret) {
		t.Errorf("active secrets were not prioritized under cap: %q", gotScrubbed)
	}
	if hasFirst {
		t.Errorf("oldest retired secret %q was not evicted past cap %d", firstSecret, maxRetainedFRRAuthSecrets)
	}

	// Converged apply shrinks retained history down to active managed + unmanaged secrets.
	rec.ReloadErr = nil
	finalFC := &FullConfig{
		BGP: &config.BGPConfig{
			LocalAS:   65001,
			Neighbors: []*config.BGPNeighbor{{Address: "10.0.0.1", PeerAS: 65002, AuthPassword: config.NewSecret(latestSecret)}},
		},
	}
	if err := m.ApplyFull(finalFC); err != nil {
		t.Fatalf("converged ApplyFull unexpected err: %v", err)
	}
	m.reloadMu.Lock()
	afterConverge := append([]string(nil), m.authSecrets...)
	m.reloadMu.Unlock()
	if len(afterConverge) != 2 {
		t.Fatalf("authSecrets after convergence = %v (len %d), want 2 (active + unmanaged)", afterConverge, len(afterConverge))
	}
	if afterConverge[0] != latestSecret || afterConverge[1] != unmanagedSecret {
		t.Errorf("authSecrets after convergence = %v, want [%q %q]", afterConverge, latestSecret, unmanagedSecret)
	}
}

func TestVtyshReloadHardErrorAndClassifyBeltAndSuspenders(t *testing.T) {
	const (
		sec1 = "DirectPrimarySecret-19295"
		sec2 = "DirectVtyshSecret-19295"
		sec3 = "DirectOutputSecret-19295"
	)
	vh := &vtyshReloadHardError19137{
		vtyshErr: fmt.Errorf("exit status 1: neighbor 10.0.0.1 password %s", sec2),
		primary:  fmt.Errorf("frr-reload.py: ip ospf message-digest-key 1 md5 %s", sec1),
		output:   fmt.Sprintf("line 99: %% Unknown command: ip rip authentication string %s\n", sec3),
	}

	gotErr := vh.Error()
	for _, sec := range []string{sec1, sec2, sec3} {
		if strings.Contains(gotErr, sec) {
			t.Errorf("vtyshReloadHardError19137.Error() leaked %q: %s", sec, gotErr)
		}
	}
	// Framing between primary and output must remain intact.
	if !strings.Contains(gotErr, "(primary frr-reload.py also failed: frr-reload.py: ip ospf message-digest-key 1 md5 <redacted>): line 99: % Unknown command: ip rip authentication string <redacted>") {
		t.Errorf("vtyshReloadHardError19137.Error() corrupted framing:\n%s", gotErr)
	}

	class := ClassifyReloadFailure19137(vh)
	for _, sec := range []string{sec1, sec2, sec3} {
		if strings.Contains(class, sec) {
			t.Errorf("ClassifyReloadFailure19137 leaked %q: %s", sec, class)
		}
	}
	if !strings.Contains(class, "ip rip authentication string <redacted>") {
		t.Errorf("ClassifyReloadFailure19137 = %q, want scrubbed output line", class)
	}
}

func TestRealExecutorScrubsBeforeTailTruncation(t *testing.T) {
	tmp := t.TempDir()
	confPath := filepath.Join(tmp, "frr.conf")
	const (
		tailSecret  = "TailBoundarySecret-19295"
		novelSecret = "NovelConfSecret-19295"
		testSecret  = "DiffTestSecret-19295"
		vtyshSecret = "VtyshLoadSecret-19295"
		cmdSecret   = "VtyshCmdSecret-19295"
	)
	// tailSecret is deliberately NOT written to confPath so ONLY Layer-1
	// directive scrubbing BEFORE frrReloadOutputTail slicing can catch it.
	// novelSecret IS written to confPath and echoed without a directive prefix
	// so Layer-2 conf-secret scrubbing is verified independently.
	confBody := fmt.Sprintf(
		"router bgp 65001\n neighbor 10.0.0.2 password %s\n"+
			"interface ge-0-0-1\n ip ospf authentication-key %s\n",
		novelSecret, vtyshSecret,
	)
	if err := os.WriteFile(confPath, []byte(confBody), 0o640); err != nil {
		t.Fatalf("write conf: %v", err)
	}

	// Fake frr-reload.py script:
	// - --reload emits >1024 bytes where "neighbor 10.0.0.1 password " lies
	//   BEFORE len(out)-frrReloadOutputTail while tailSecret starts AFTER the
	//   cut point, plus a novel non-directive echo of novelSecret at the end.
	// - --test exits 0 with a "Lines To Add" diff containing testSecret.
	reloadScript := filepath.Join(tmp, "fake-frr-reload.sh")
	tailSuffix := fmt.Sprintf("\nnovel=%s\n", novelSecret)
	paddingLen := frrReloadOutputTail - len(tailSecret) - len(tailSuffix) - 8
	padding := strings.Repeat("x", paddingLen)
	reloadBody := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--reload" ]; then
  cat <<'EOF'
prefix-noise-padding-before-cut: neighbor 10.0.0.1 password %s
%s%sEOF
  exit 1
fi
if [ "$1" = "--test" ]; then
  cat <<'EOF'
Lines To Add
============
router bgp 65001
 neighbor 10.0.0.1 password %s
EOF
  exit 0
fi
exit 1
`, tailSecret, padding, tailSuffix, testSecret)
	if err := os.WriteFile(reloadScript, []byte(reloadBody), 0o755); err != nil {
		t.Fatalf("write fake-frr-reload.sh: %v", err)
	}

	// Fake vtysh script:
	// - -f / -d ... -f fails echoing auth line on stderr.
	// - -c "show ok" succeeds with clean JSON stdout.
	// - -c anything else fails echoing the command on stdout and stderr.
	vtyshScript := filepath.Join(tmp, "fake-vtysh.sh")
	vtyshBody := fmt.Sprintf(`#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "-f" ]; then
    cat >&2 <<'EOF'
line 42: %% Unknown command: ip ospf authentication-key %s
EOF
    exit 1
  fi
  if [ "$arg" = "show ok" ]; then
    printf '{"status":"ok"}\n'
    exit 0
  fi
done
printf '%% Unknown command: %%s\n' "$*"
cat >&2 <<'EOF'
stderr: neighbor 10.0.0.1 password %s
EOF
exit 1
`, vtyshSecret, cmdSecret)
	if err := os.WriteFile(vtyshScript, []byte(vtyshBody), 0o755); err != nil {
		t.Fatalf("write fake-vtysh.sh: %v", err)
	}

	prevReload := frrReloadScript
	prevVtysh := vtyshBinary
	frrReloadScript = reloadScript
	vtyshBinary = vtyshScript
	t.Cleanup(func() {
		frrReloadScript = prevReload
		vtyshBinary = prevVtysh
	})

	var ex realExecutor
	ctx := context.Background()

	// 1. FrrReloadPy must scrub BEFORE slicing to frrReloadOutputTail.
	err := ex.FrrReloadPy(ctx, confPath)
	if err == nil {
		t.Fatal("realExecutor.FrrReloadPy returned nil, want error")
	}
	for _, sec := range []string{tailSecret, novelSecret} {
		if strings.Contains(err.Error(), sec) {
			t.Errorf("realExecutor.FrrReloadPy leaked %q:\n%s", sec, err.Error())
		}
	}
	if !strings.Contains(err.Error(), config.SecretRedacted) {
		t.Errorf("realExecutor.FrrReloadPy error missing %q:\n%s", config.SecretRedacted, err.Error())
	}

	// 2. FrrReloadPyTest diff-remains error must scrub auth lines.
	err = ex.FrrReloadPyTest(ctx, confPath)
	if err == nil {
		t.Fatal("realExecutor.FrrReloadPyTest returned nil, want diff-remains error")
	}
	if strings.Contains(err.Error(), testSecret) {
		t.Errorf("realExecutor.FrrReloadPyTest leaked %q:\n%s", testSecret, err.Error())
	}
	if !strings.Contains(err.Error(), "neighbor 10.0.0.1 password <redacted>") {
		t.Errorf("realExecutor.FrrReloadPyTest missing scrubbed line:\n%s", err.Error())
	}

	// 3. VtyshLoad and VtyshLoadDaemon must scrub CombinedOutput.
	out, err := ex.VtyshLoad(ctx, confPath)
	if err == nil {
		t.Fatal("realExecutor.VtyshLoad returned nil, want error")
	}
	if strings.Contains(string(out), vtyshSecret) {
		t.Errorf("realExecutor.VtyshLoad leaked %q: %q", vtyshSecret, string(out))
	}
	if !strings.Contains(string(out), "ip ospf authentication-key <redacted>") {
		t.Errorf("realExecutor.VtyshLoad missing scrubbed line: %q", string(out))
	}

	out, err = ex.VtyshLoadDaemon(ctx, "ospfd", confPath)
	if err == nil {
		t.Fatal("realExecutor.VtyshLoadDaemon returned nil, want error")
	}
	if strings.Contains(string(out), vtyshSecret) {
		t.Errorf("realExecutor.VtyshLoadDaemon leaked %q: %q", vtyshSecret, string(out))
	}

	// 4. Vtysh success stdout is untouched; Vtysh error scrubs command, stdout, stderr.
	okOut, err := ex.Vtysh(ctx, "show ok")
	if err != nil || strings.TrimSpace(okOut) != `{"status":"ok"}` {
		t.Fatalf("realExecutor.Vtysh success = (%q, %v), want clean JSON", okOut, err)
	}
	_, err = ex.Vtysh(ctx, "neighbor 10.0.0.1 password "+cmdSecret)
	if err == nil {
		t.Fatal("realExecutor.Vtysh error case returned nil, want error")
	}
	if strings.Contains(err.Error(), cmdSecret) {
		t.Errorf("realExecutor.Vtysh error leaked %q:\n%s", cmdSecret, err.Error())
	}
}
