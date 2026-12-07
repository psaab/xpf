package ipsec

import (
	"errors"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19436: on strongSwan 6.0.5 a whole-file syntax/parse error (from candidate
// xpf.conf or a malformed foreign /etc/swanctl/conf.d/*.conf) exits 0 after
// printing "syntax error ... invalid config file" and unloading every loaded
// connection and pool, emitting no partial-load summary line.
//
// RED-on-revert: without #19436 reloadResult returns nil, applyConfig promotes
// the candidate and fires hooks.Loaded, and even naive routing to
// probeReload17882 returns probeLiveIndeterminate17882 on an empty loaded set
// when havePrior==true, leaving the broken candidate on disk.

// TestZeroExitParseFailureRestoresAndReloadsPrior19436 verifies the primary
// acceptance scenario: when a candidate reload exits 0 with strongSwan 6.0.5's
// whole-file parse-failure transcript and unloads all prior connections/pools,
// ApplyGeneration returns an error, skips hooks.Loaded, keeps prevConnNames /
// prevConnHashes unchanged, does NOT fall into probeLiveIndeterminate17882,
// and restores + reloads the prior bytes so disk and charon agree on prior.
func TestZeroExitParseFailureRestoresAndReloadsPrior19436(t *testing.T) {
	m := NewWithConfigDir(t.TempDir())
	oldGen := strings.Repeat("a", 64)
	newGen := strings.Repeat("b", 64)

	m.swanctl = func(args ...string) ([]byte, error) { return nil, nil }
	if err := m.ApplyGeneration(vpnCfg("vpn-old"), oldGen, ApplyHooks{}); err != nil {
		t.Fatalf("FIXTURE: initial ApplyGeneration: %v", err)
	}
	priorBytes, err := os.ReadFile(m.configPath)
	if err != nil {
		t.Fatalf("FIXTURE: read prior config: %v", err)
	}
	priorNames := maps.Clone(m.prevConnNames)
	priorHashes := maps.Clone(m.prevConnHashes)

	loadedConns := map[string]bool{"vpn-old": true}
	loadedGen := oldGen
	var loadCalls [][]byte
	var probeCalls int
	var terminateCalls int

	m.swanctl = func(args ...string) ([]byte, error) {
		if len(args) == 0 {
			return nil, nil
		}
		switch args[0] {
		case "--load-all":
			disk, rerr := os.ReadFile(m.configPath)
			if rerr != nil {
				t.Fatalf("read config during --load-all: %v", rerr)
			}
			loadCalls = append(loadCalls, disk)
			if string(disk) != string(priorBytes) {
				// Candidate reload: strongSwan 6.0.5 exits 0 after a whole-file
				// parse failure and unloads every connection and pool.
				loadedConns = map[string]bool{}
				loadedGen = ""
				return []byte(
					"syntax error, unexpected end of file [/etc/swanctl/conf.d/xpf.conf:12]\n" +
						"invalid config file '/etc/swanctl/swanctl.conf'\n" +
						"no authorities found, 0 unloaded\n" +
						"no pools found, 1 unloaded\n" +
						"no connections found, 1 unloaded\n",
				), nil
			}
			// Rollback reload after prior bytes are restored on disk.
			loadedConns = map[string]bool{"vpn-old": true}
			loadedGen = oldGen
			return []byte(
				"no authorities found, 0 unloaded\n" +
					"loaded pool 'xpf-gen-" + oldGen + "'\n" +
					"successfully loaded 1 pools, 0 unloaded\n" +
					"loaded connection 'vpn-old'\n" +
					"successfully loaded 1 connections, 0 unloaded\n",
			), nil
		case "--list-pools":
			probeCalls++
			if loadedGen == "" {
				return []byte("get-pools reply {}\n"), nil
			}
			return []byte("get-pools reply {xpf-gen-" + loadedGen + " {base=192.0.2.1 size=1 online=0 offline=0}}\n"), nil
		case "--list-conns":
			probeCalls++
			if len(loadedConns) == 0 {
				return []byte("list-conns reply {}\n"), nil
			}
			return listConnsForRendered17882(t, priorBytes), nil
		case "--terminate":
			terminateCalls++
			return nil, nil
		}
		return nil, nil
	}

	writtenCount := 0
	loadedCount := 0
	applyErr := m.ApplyGeneration(vpnCfg("vpn-new"), newGen, ApplyHooks{
		Written: func() { writtenCount++ },
		Loaded:  func() { loadedCount++ },
	})
	if applyErr == nil {
		t.Fatal("ApplyGeneration returned nil on zero-exit whole-file parse failure; want error")
	}
	var parseErr *parseFailureReloadError
	if !errors.As(applyErr, &parseErr) {
		t.Fatalf("ApplyGeneration error = %v, want *parseFailureReloadError", applyErr)
	}
	if writtenCount != 1 {
		t.Fatalf("hooks.Written fired %d times, want 1", writtenCount)
	}
	if loadedCount != 0 {
		t.Fatalf("hooks.Loaded fired %d times on parse failure, want 0", loadedCount)
	}
	if !maps.Equal(m.prevConnNames, priorNames) {
		t.Fatalf("prevConnNames changed to %v, want unchanged prior %v", m.prevConnNames, priorNames)
	}
	if !maps.Equal(m.prevConnHashes, priorHashes) {
		t.Fatalf("prevConnHashes changed to %v, want unchanged prior %v", m.prevConnHashes, priorHashes)
	}
	gotDisk, err := os.ReadFile(m.configPath)
	if err != nil {
		t.Fatalf("read restored config: %v", err)
	}
	if string(gotDisk) != string(priorBytes) {
		t.Fatalf("disk must be restored to prior config (not left with broken candidate):\ngot:\n%s\nwant:\n%s", gotDisk, priorBytes)
	}
	if len(loadCalls) != 2 {
		t.Fatalf("--load-all call count = %d, want 2 (candidate + rollback reload of restored prior)", len(loadCalls))
	}
	if string(loadCalls[1]) != string(priorBytes) {
		t.Fatal("second --load-all (rollback reload) did not observe restored prior bytes on disk")
	}
	if !loadedConns["vpn-old"] || len(loadedConns) != 1 || loadedGen != oldGen {
		t.Fatalf("charon state after rollback = conns:%v gen:%q, want {vpn-old} + %q", loadedConns, loadedGen, oldGen)
	}
	if probeCalls != 0 {
		t.Fatalf("probeReload17882 must not be invoked on whole-file parse failure (got %d probe calls)", probeCalls)
	}
	if terminateCalls != 0 {
		t.Fatalf("prior SAs must not be torn down after rolled-back parse failure (got %d terminate calls)", terminateCalls)
	}
}

// TestZeroExitForeignConfDParseFailureRestoresPriorAndSurfacesError19436
// simulates a malformed foreign /etc/swanctl/conf.d/zz.conf: both the
// candidate --load-all AND the rollback --load-all exit 0 with strongSwan
// 6.0.5's parse-failure transcript and empty charon state. Prior xpf.conf
// must still be restored on disk, Loaded must not fire, prevConnNames /
// prevConnHashes must not promote candidate, both errors must surface loudly,
// and charon's LoadedGeneration / ListLoadedConns remain honest for #9641.
func TestZeroExitForeignConfDParseFailureRestoresPriorAndSurfacesError19436(t *testing.T) {
	m := NewWithConfigDir(t.TempDir())
	oldGen := strings.Repeat("1", 64)
	newGen := strings.Repeat("2", 64)

	m.swanctl = func(args ...string) ([]byte, error) { return nil, nil }
	if err := m.ApplyGeneration(vpnCfg("vpn-old"), oldGen, ApplyHooks{}); err != nil {
		t.Fatalf("FIXTURE: initial ApplyGeneration: %v", err)
	}
	priorBytes, err := os.ReadFile(m.configPath)
	if err != nil {
		t.Fatalf("FIXTURE: read prior config: %v", err)
	}
	priorNames := maps.Clone(m.prevConnNames)
	priorHashes := maps.Clone(m.prevConnHashes)

	loadCount := 0
	m.swanctl = func(args ...string) ([]byte, error) {
		if len(args) == 0 {
			return nil, nil
		}
		switch args[0] {
		case "--load-all":
			loadCount++
			unloaded := "1"
			if loadCount > 1 {
				unloaded = "0"
			}
			// Foreign conf.d/zz.conf breaks every --load-all with exit 0.
			return []byte(
				"syntax error, unexpected NAME, expecting '}' [/etc/swanctl/conf.d/zz.conf:4]\n" +
					"invalid config file '/etc/swanctl/swanctl.conf'\n" +
					"no authorities found, 0 unloaded\n" +
					"no pools found, " + unloaded + " unloaded\n" +
					"no connections found, " + unloaded + " unloaded\n",
			), nil
		case "--list-pools":
			return []byte("get-pools reply {}\n"), nil
		case "--list-conns":
			return []byte("list-conns reply {}\n"), nil
		}
		return nil, nil
	}

	loadedCount := 0
	applyErr := m.ApplyGeneration(vpnCfg("vpn-new"), newGen, ApplyHooks{
		Loaded: func() { loadedCount++ },
	})
	if applyErr == nil {
		t.Fatal("ApplyGeneration returned nil despite foreign conf.d parse failure")
	}
	if !strings.Contains(applyErr.Error(), "config parse failure") {
		t.Fatalf("error = %v, want config parse failure diagnostic", applyErr)
	}
	if !strings.Contains(applyErr.Error(), "rollback reload after config parse failure") {
		t.Fatalf("error = %v, want joined rollback reload failure diagnostic", applyErr)
	}
	if loadCount != 2 {
		t.Fatalf("--load-all count = %d, want 2 (candidate + rollback attempt)", loadCount)
	}
	if loadedCount != 0 {
		t.Fatalf("hooks.Loaded fired %d times on foreign conf.d parse failure, want 0", loadedCount)
	}
	if !maps.Equal(m.prevConnNames, priorNames) {
		t.Fatalf("prevConnNames = %v, want unchanged prior %v", m.prevConnNames, priorNames)
	}
	if !maps.Equal(m.prevConnHashes, priorHashes) {
		t.Fatalf("prevConnHashes = %v, want unchanged prior %v", m.prevConnHashes, priorHashes)
	}
	gotDisk, err := os.ReadFile(m.configPath)
	if err != nil {
		t.Fatalf("read restored config: %v", err)
	}
	if string(gotDisk) != string(priorBytes) {
		t.Fatal("prior xpf.conf must be restored cleanly even when foreign conf.d breaks rollback reload")
	}
	// Verify #9641 queries observe charon's honest unloaded state.
	if _, genErr := m.LoadedGeneration(); !errors.Is(genErr, ErrNoGenerationMarker) {
		t.Fatalf("LoadedGeneration err = %v, want ErrNoGenerationMarker", genErr)
	}
	loaded, lerr := m.ListLoadedConns()
	if lerr != nil || len(loaded) != 0 {
		t.Fatalf("ListLoadedConns = (%v, %v), want empty map and nil err", loaded, lerr)
	}
}

// TestZeroExitParseFailureInitialLoadRemovesCandidate19436 verifies initial
// load (!havePrior) on zero-exit whole-file parse failure: ApplyGeneration
// errors, hooks.Loaded does not fire, prevConnNames stays empty, and the
// broken candidate file is removed from disk.
func TestZeroExitParseFailureInitialLoadRemovesCandidate19436(t *testing.T) {
	for _, tc := range []struct {
		name               string
		foreignAlsoBroken  bool
		wantRollbackJoined bool
	}{
		{name: "candidate-broken-rollback-clean", foreignAlsoBroken: false, wantRollbackJoined: false},
		{name: "foreign-broken-rollback-fails", foreignAlsoBroken: true, wantRollbackJoined: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewWithConfigDir(t.TempDir())
			gen := strings.Repeat("c", 64)
			loadCalls := 0
			m.swanctl = func(args ...string) ([]byte, error) {
				if len(args) > 0 && args[0] == "--load-all" {
					loadCalls++
					_, statErr := os.Stat(m.configPath)
					if statErr == nil || tc.foreignAlsoBroken {
						return []byte(
							"syntax error, unexpected end of file [/etc/swanctl/conf.d/xpf.conf:5]\n" +
								"invalid config file '/etc/swanctl/swanctl.conf'\n" +
								"no authorities found, 0 unloaded\n" +
								"no pools found, 0 unloaded\n" +
								"no connections found, 0 unloaded\n",
						), nil
					}
					return []byte("no authorities found, 0 unloaded\nno pools found, 0 unloaded\nno connections found, 0 unloaded\n"), nil
				}
				return nil, nil
			}

			loadedCount := 0
			err := m.ApplyGeneration(vpnCfg("vpn-init"), gen, ApplyHooks{
				Loaded: func() { loadedCount++ },
			})
			if err == nil {
				t.Fatal("initial ApplyGeneration must fail on zero-exit whole-file parse error")
			}
			if tc.wantRollbackJoined {
				if !strings.Contains(err.Error(), "rollback reload after config parse failure") {
					t.Fatalf("err = %v, want joined rollback reload error", err)
				}
			} else if strings.Contains(err.Error(), "rollback reload after config parse failure") {
				t.Fatalf("err = %v, clean post-removal rollback must NOT join rollback reload error", err)
			}
			if loadedCount != 0 {
				t.Fatalf("hooks.Loaded fired %d times on initial parse failure, want 0", loadedCount)
			}
			if _, statErr := os.Stat(m.configPath); !os.IsNotExist(statErr) {
				t.Fatalf("broken initial candidate must be removed from disk, stat err=%v", statErr)
			}
			if len(m.prevConnNames) != 0 || len(m.prevConnHashes) != 0 {
				t.Fatalf("initial failure must not promote candidate: names=%v hashes=%v", m.prevConnNames, m.prevConnHashes)
			}
			if loadCalls != 2 {
				t.Fatalf("--load-all calls = %d, want 2 (initial + post-removal rollback)", loadCalls)
			}
		})
	}
}

// TestZeroExitUnexpectedEmptyLoadWithoutSyntaxText19436 verifies defense in
// depth: if `swanctl --load-all` exits 0 and explicitly reports "no
// connections found" when connections were rendered (or "no pools found" when
// the generation marker pool was rendered) even without a "syntax error" line,
// applyConfig still fails closed and restores/reloads prior bytes. Conversely,
// when every configured VPN was render-skipped (len(rendered)==0), "no
// connections found" WITH a loaded marker pool still succeeds.
func TestZeroExitUnexpectedEmptyLoadWithoutSyntaxText19436(t *testing.T) {
	t.Run("rendered-conns-missing", func(t *testing.T) {
		m := NewWithConfigDir(t.TempDir())
		oldGen := strings.Repeat("d", 64)
		newGen := strings.Repeat("e", 64)
		m.swanctl = func(args ...string) ([]byte, error) { return nil, nil }
		if err := m.ApplyGeneration(vpnCfg("vpn-old"), oldGen, ApplyHooks{}); err != nil {
			t.Fatalf("FIXTURE: %v", err)
		}
		priorBytes, _ := os.ReadFile(m.configPath)

		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--load-all" {
				disk, _ := os.ReadFile(m.configPath)
				if string(disk) != string(priorBytes) {
					return []byte("no authorities found, 0 unloaded\nno pools found, 1 unloaded\nno connections found, 1 unloaded\n"), nil
				}
				return []byte("loaded pool 'xpf-gen-" + oldGen + "'\nloaded connection 'vpn-old'\nsuccessfully loaded 1 connections, 0 unloaded\n"), nil
			}
			return nil, nil
		}

		loadedCount := 0
		err := m.ApplyGeneration(vpnCfg("vpn-new"), newGen, ApplyHooks{
			Loaded: func() { loadedCount++ },
		})
		if err == nil {
			t.Fatal("expected error when swanctl reports no connections found for rendered config")
		}
		if loadedCount != 0 {
			t.Fatalf("hooks.Loaded fired %d times, want 0", loadedCount)
		}
		gotDisk, _ := os.ReadFile(m.configPath)
		if string(gotDisk) != string(priorBytes) {
			t.Fatal("prior bytes must be restored after unexpected empty load")
		}
		if !m.tracks("vpn-old") || m.tracks("vpn-new") {
			t.Fatalf("prevConnNames = %v, want {vpn-old}", m.prevConnNames)
		}
	})

	t.Run("all-vpns-render-skipped-allows-no-conns-if-pool-loaded", func(t *testing.T) {
		m := NewWithConfigDir(t.TempDir())
		gen := strings.Repeat("f", 64)
		// VPN with missing gateway reference is skipped by tolerant render belt
		// -> rendered connections empty, generation marker pool still emitted.
		skippedCfg := &config.IPsecConfig{
			VPNs: map[string]*config.IPsecVPN{
				"dangling": {Name: "dangling", Gateway: "nonexistent-gw"},
			},
		}
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--load-all" {
				return []byte(
					"no authorities found, 0 unloaded\n" +
						"loaded pool 'xpf-gen-" + gen + "'\n" +
						"successfully loaded 1 pools, 0 unloaded\n" +
						"no connections found, 0 unloaded\n",
				), nil
			}
			return nil, nil
		}
		loadedCount := 0
		if err := m.ApplyGeneration(skippedCfg, gen, ApplyHooks{Loaded: func() { loadedCount++ }}); err != nil {
			t.Fatalf("all-skipped render with loaded marker pool must succeed, got: %v", err)
		}
		if loadedCount != 1 {
			t.Fatalf("hooks.Loaded fired %d times, want 1", loadedCount)
		}
	})

	t.Run("all-vpns-render-skipped-missing-pool-fails-closed", func(t *testing.T) {
		m := NewWithConfigDir(t.TempDir())
		oldGen := strings.Repeat("1", 64)
		newGen := strings.Repeat("2", 64)
		m.swanctl = func(args ...string) ([]byte, error) { return nil, nil }
		if err := m.ApplyGeneration(vpnCfg("vpn-old"), oldGen, ApplyHooks{}); err != nil {
			t.Fatalf("FIXTURE: %v", err)
		}
		priorBytes, _ := os.ReadFile(m.configPath)

		skippedCfg := &config.IPsecConfig{
			VPNs: map[string]*config.IPsecVPN{
				"dangling": {Name: "dangling", Gateway: "nonexistent-gw"},
			},
		}
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--load-all" {
				disk, _ := os.ReadFile(m.configPath)
				if string(disk) != string(priorBytes) {
					return []byte("no authorities found, 0 unloaded\nno pools found, 1 unloaded\nno connections found, 0 unloaded\n"), nil
				}
				return []byte("loaded pool 'xpf-gen-" + oldGen + "'\nloaded connection 'vpn-old'\nsuccessfully loaded 1 connections, 0 unloaded\n"), nil
			}
			return nil, nil
		}
		loadedCount := 0
		err := m.ApplyGeneration(skippedCfg, newGen, ApplyHooks{Loaded: func() { loadedCount++ }})
		if err == nil {
			t.Fatal("all-skipped render with 'no pools found' must fail closed (expectPool=true)")
		}
		if loadedCount != 0 {
			t.Fatalf("hooks.Loaded fired %d times, want 0", loadedCount)
		}
		gotDisk, _ := os.ReadFile(m.configPath)
		if string(gotDisk) != string(priorBytes) {
			t.Fatal("prior bytes must be restored when marker pool failed to load")
		}
		if !m.tracks("vpn-old") {
			t.Fatalf("prevConnNames = %v, want {vpn-old}", m.prevConnNames)
		}
	})
}

// TestIntentionalEmptyTeardownNoConnectionsFoundSucceeds19436 is the positive
// negative-control: removing all IPsec VPNs (via Clear, ApplyGeneration(nil),
// or ApplyGeneration(empty)) legitimately causes strongSwan 6.0.5 to exit 0
// with "no pools found, 1 unloaded" and "no connections found, 2 unloaded"
// and NO parse error. This MUST succeed, fire Loaded, remove xpf.conf, clear
// prevConnNames, and terminate live SAs.
func TestIntentionalEmptyTeardownNoConnectionsFoundSucceeds19436(t *testing.T) {
	for _, entry := range []string{"clear", "apply-nil", "apply-empty"} {
		t.Run(entry, func(t *testing.T) {
			m := NewWithConfigDir(t.TempDir())
			m.swanctl = func(args ...string) ([]byte, error) { return nil, nil }
			if err := m.Apply(vpnCfg("vpn-a", "vpn-b")); err != nil {
				t.Fatalf("FIXTURE: initial Apply: %v", err)
			}

			var terminated []string
			m.swanctl = func(args ...string) ([]byte, error) {
				if len(args) == 0 {
					return nil, nil
				}
				switch args[0] {
				case "--load-all":
					return []byte(
						"no authorities found, 0 unloaded\n" +
							"no pools found, 1 unloaded\n" +
							"no connections found, 2 unloaded\n",
					), nil
				case "--list-sas":
					return []byte(liveSA("vpn-a", "vpn-b")), nil
				case "--terminate":
					if len(args) >= 3 {
						terminated = append(terminated, args[2])
					}
					return nil, nil
				}
				return nil, nil
			}

			loadedCount := 0
			var err error
			switch entry {
			case "clear":
				err = m.Clear()
			case "apply-nil":
				err = m.ApplyGeneration(nil, UnknownGeneration, ApplyHooks{Loaded: func() { loadedCount++ }})
			case "apply-empty":
				err = m.ApplyGeneration(&config.IPsecConfig{VPNs: map[string]*config.IPsecVPN{}}, UnknownGeneration, ApplyHooks{Loaded: func() { loadedCount++ }})
			}
			if err != nil {
				t.Fatalf("intentional empty-VPN teardown (%s) must succeed, got error: %v", entry, err)
			}
			if entry != "clear" && loadedCount != 1 {
				t.Fatalf("hooks.Loaded fired %d times, want 1", loadedCount)
			}
			if _, statErr := os.Stat(m.configPath); !os.IsNotExist(statErr) {
				t.Fatalf("xpf.conf must be removed after teardown, stat err=%v", statErr)
			}
			if len(m.prevConnNames) != 0 {
				t.Fatalf("prevConnNames = %v, want empty after teardown", m.prevConnNames)
			}
			if len(terminated) != 2 {
				t.Fatalf("terminated = %v, want both vpn-a and vpn-b terminated", terminated)
			}
		})
	}
}

// TestClearWithForeignParseFailureSurfacesErrorAndTearsDown19436 verifies that
// when a foreign /etc/swanctl/conf.d/zz.conf breaks parsing during an empty
// clear (exit 0 + syntax error + no connections found, 2 unloaded), both Clear
// and ApplyGeneration(nil) surface the parse error loudly, skip Loaded, keep
// xpf.conf removed (never resurrecting deleted VPNs/PSKs on disk), and still
// terminate live SAs for the removed VPNs.
func TestClearWithForeignParseFailureSurfacesErrorAndTearsDown19436(t *testing.T) {
	for _, entry := range []string{"clear", "apply-nil"} {
		t.Run(entry, func(t *testing.T) {
			m := NewWithConfigDir(t.TempDir())
			m.swanctl = func(args ...string) ([]byte, error) { return nil, nil }
			if err := m.Apply(vpnCfg("vpn-a", "vpn-b")); err != nil {
				t.Fatalf("FIXTURE: initial Apply: %v", err)
			}

			var terminated []string
			m.swanctl = func(args ...string) ([]byte, error) {
				if len(args) == 0 {
					return nil, nil
				}
				switch args[0] {
				case "--load-all":
					return []byte(
						"syntax error, unexpected end of file [/etc/swanctl/conf.d/zz.conf:2]\n" +
							"invalid config file '/etc/swanctl/swanctl.conf'\n" +
							"no authorities found, 0 unloaded\n" +
							"no pools found, 1 unloaded\n" +
							"no connections found, 2 unloaded\n",
					), nil
				case "--list-pools":
					return []byte("get-pools reply {}\n"), nil
				case "--list-conns":
					return []byte("list-conns reply {}\n"), nil
				case "--list-sas":
					return []byte(liveSA("vpn-a", "vpn-b")), nil
				case "--terminate":
					if len(args) >= 3 {
						terminated = append(terminated, args[2])
					}
					return nil, nil
				}
				return nil, nil
			}

			loadedCount := 0
			var err error
			if entry == "clear" {
				err = m.Clear()
			} else {
				err = m.ApplyGeneration(nil, UnknownGeneration, ApplyHooks{Loaded: func() { loadedCount++ }})
			}
			if err == nil {
				t.Fatalf("%s must return an error when foreign conf.d causes parse failure", entry)
			}
			var parseErr *parseFailureReloadError
			if !errors.As(err, &parseErr) {
				t.Fatalf("%s error = %v, want *parseFailureReloadError", entry, err)
			}
			if loadedCount != 0 {
				t.Fatalf("hooks.Loaded fired %d times on foreign parse failure, want 0", loadedCount)
			}
			if _, statErr := os.Stat(m.configPath); !os.IsNotExist(statErr) {
				t.Fatalf("xpf.conf must remain removed during clear with broken foreign file, stat err=%v", statErr)
			}
			if len(terminated) != 2 {
				t.Fatalf("terminated = %v, want deleted VPN SAs vpn-a and vpn-b torn down", terminated)
			}
		})
	}
}

// TestParseConfigFailureDiagnosticsMatrix19436 pins the exact classifier rules
// for strongSwan 6.0.5 parse/open diagnostics and unexpected-empty checks.
func TestParseConfigFailureDiagnosticsMatrix19436(t *testing.T) {
	diagCases := []struct {
		name     string
		output   string
		wantHit  bool
		wantPart string
	}{
		{
			name:     "strongswan-6.0.5-syntax-and-invalid-file",
			output:   "syntax error, unexpected end of file [/etc/swanctl/conf.d/xpf.conf:9]\ninvalid config file '/etc/swanctl/swanctl.conf'\nno connections found, 1 unloaded\n",
			wantHit:  true,
			wantPart: "syntax error",
		},
		{
			name:     "invalid-config-file-only",
			output:   "invalid config file '/etc/swanctl/conf.d/zz.conf'\nno connections found, 0 unloaded\n",
			wantHit:  true,
			wantPart: "invalid config file",
		},
		{
			name:     "failed-to-open-config-file",
			output:   "failed to open config file '/etc/swanctl/swanctl.conf': Permission denied\n",
			wantHit:  true,
			wantPart: "failed to open config file",
		},
		{
			name:     "too-many-nested-includes",
			output:   "too many nested includes in '/etc/swanctl/conf.d/loop.conf'\n",
			wantHit:  true,
			wantPart: "too many nested includes",
		},
		{
			name:     "strongswan-settings-not-supported",
			output:   "settings with %b not supported!\nno pools found, 1 unloaded\nno connections found, 1 unloaded\n",
			wantHit:  true,
			wantPart: "unsupported settings syntax",
		},
		{
			name:     "strongswan-failed-to-parse-settings",
			output:   "failed to parse settings from '/etc/swanctl/swanctl.conf'\n",
			wantHit:  true,
			wantPart: "failed to parse settings",
		},
		{
			name:    "loaded-cert-path-with-syntax-error-ignored",
			output:  "loaded certificate '/etc/swanctl/x509/syntax error.pem'\nsuccessfully loaded 1 connections, 0 unloaded\n",
			wantHit: false,
		},
		{
			name:    "successfully-loaded-line-ignored",
			output:  "successfully loaded 1 connections (invalid config file note)\n",
			wantHit: false,
		},
		{
			name:    "normal-load-success",
			output:  "loaded ike secret 'ike-vpn1'\nno authorities found, 0 unloaded\nloaded pool 'xpf-gen-abc'\nsuccessfully loaded 1 pools, 0 unloaded\nloaded connection 'vpn1'\nsuccessfully loaded 1 connections, 0 unloaded\n",
			wantHit: false,
		},
		{
			name:    "intentional-empty-teardown",
			output:  "no authorities found, 0 unloaded\nno pools found, 1 unloaded\nno connections found, 2 unloaded\n",
			wantHit: false,
		},
		{
			name:    "empty-output",
			output:  "",
			wantHit: false,
		},
	}
	for _, tc := range diagCases {
		t.Run(tc.name, func(t *testing.T) {
			reason, hit := parseConfigFailure19436(tc.output)
			if hit != tc.wantHit {
				t.Fatalf("parseConfigFailure19436 hit=%v (reason=%q), want %v", hit, reason, tc.wantHit)
			}
			if tc.wantHit && !strings.Contains(reason, tc.wantPart) {
				t.Fatalf("reason=%q, want containing %q", reason, tc.wantPart)
			}
		})
	}

	emptyCases := []struct {
		name        string
		output      string
		expectConns bool
		expectPool  bool
		wantHit     bool
	}{
		{name: "empty-output-never-fails", output: "", expectConns: true, expectPool: true, wantHit: false},
		{name: "clear-allows-both-empty", output: "no pools found, 1 unloaded\nno connections found, 2 unloaded\n", expectConns: false, expectPool: false, wantHit: false},
		{name: "expected-conns-missing", output: "no connections found, 2 unloaded\n", expectConns: true, expectPool: true, wantHit: true},
		{name: "expected-pool-missing", output: "no pools found, 1 unloaded\n", expectConns: false, expectPool: true, wantHit: true},
		{name: "all-skipped-pool-present", output: "loaded pool 'xpf-gen-1'\nno connections found, 1 unloaded\n", expectConns: false, expectPool: true, wantHit: false},
	}
	for _, tc := range emptyCases {
		t.Run("empty/"+tc.name, func(t *testing.T) {
			reason, hit := parseUnexpectedEmptyLoad19436(tc.output, tc.expectConns, tc.expectPool)
			if hit != tc.wantHit {
				t.Fatalf("parseUnexpectedEmptyLoad19436 hit=%v (reason=%q), want %v", hit, reason, tc.wantHit)
			}
		})
	}
}

// TestNonZeroExitWholeFileUnloadRestoresAndReloadsPrior19436 pins Seat 1's
// ordering fix: when swanctl --load-all exits non-zero after unloading
// everything (both for strongSwan 6.0.5 "settings with %b not supported!"
// AND for an unrecognized non-zero message paired with "no pools found" /
// "no connections found"), applyConfig classifies it as
// *parseFailureReloadError (preserving the wrapped error), restores and
// reloads prior bytes, skips hooks.Loaded, and does NOT route through
// probeReload17882 (which would leave the candidate on disk and tear down
// live prior SAs under probeLiveIndeterminate17882).
func TestNonZeroExitWholeFileUnloadRestoresAndReloadsPrior19436(t *testing.T) {
	for _, tc := range []struct {
		name   string
		output string
	}{
		{
			name: "settings-not-supported-nonzero",
			output: "settings with %b not supported!\n" +
				"no authorities found, 0 unloaded\n" +
				"no pools found, 1 unloaded\n" +
				"no connections found, 1 unloaded\n",
		},
		{
			name: "unknown-diagnostic-unexpected-empty-nonzero",
			output: "custom strongswan parser abort\n" +
				"no authorities found, 0 unloaded\n" +
				"no pools found, 1 unloaded\n" +
				"no connections found, 1 unloaded\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewWithConfigDir(t.TempDir())
			oldGen := strings.Repeat("a", 64)
			newGen := strings.Repeat("b", 64)
			m.swanctl = func(args ...string) ([]byte, error) { return nil, nil }
			if err := m.ApplyGeneration(vpnCfg("vpn-old"), oldGen, ApplyHooks{}); err != nil {
				t.Fatalf("FIXTURE: initial ApplyGeneration: %v", err)
			}
			priorBytes, err := os.ReadFile(m.configPath)
			if err != nil {
				t.Fatalf("FIXTURE: read prior: %v", err)
			}
			exitErr := errors.New("exit status 255")
			probeCalls := 0
			terminateCalls := 0
			loadCalls := 0
			m.swanctl = func(args ...string) ([]byte, error) {
				if len(args) == 0 {
					return nil, nil
				}
				switch args[0] {
				case "--load-all":
					loadCalls++
					disk, _ := os.ReadFile(m.configPath)
					if string(disk) != string(priorBytes) {
						return []byte(tc.output), exitErr
					}
					return []byte("loaded pool 'xpf-gen-" + oldGen + "'\nloaded connection 'vpn-old'\nsuccessfully loaded 1 connections, 0 unloaded\n"), nil
				case "--list-pools":
					probeCalls++
					return []byte("get-pools reply {}\n"), nil
				case "--list-conns":
					probeCalls++
					return []byte("list-conns reply {}\n"), nil
				case "--list-sas":
					return []byte(liveSA("vpn-old")), nil
				case "--terminate":
					terminateCalls++
					return nil, nil
				}
				return nil, nil
			}

			loadedCount := 0
			applyErr := m.ApplyGeneration(vpnCfg("vpn-new"), newGen, ApplyHooks{
				Loaded: func() { loadedCount++ },
			})
			if applyErr == nil {
				t.Fatal("ApplyGeneration returned nil; want error")
			}
			var parseErr *parseFailureReloadError
			if !errors.As(applyErr, &parseErr) {
				t.Fatalf("ApplyGeneration error = %v, want *parseFailureReloadError", applyErr)
			}
			if !errors.Is(applyErr, exitErr) {
				t.Fatalf("ApplyGeneration error = %v, must unwrap underlying exitErr", applyErr)
			}
			if loadedCount != 0 {
				t.Fatalf("hooks.Loaded fired %d times, want 0", loadedCount)
			}
			if loadCalls != 2 {
				t.Fatalf("--load-all calls = %d, want 2 (candidate + rollback reload)", loadCalls)
			}
			gotDisk, _ := os.ReadFile(m.configPath)
			if string(gotDisk) != string(priorBytes) {
				t.Fatal("prior bytes must be restored on disk (not left with candidate)")
			}
			if probeCalls != 0 {
				t.Fatalf("probeReload17882 must not be invoked (got %d probe calls)", probeCalls)
			}
			if terminateCalls != 0 {
				t.Fatalf("live prior SAs must not be torn down (got %d terminate calls)", terminateCalls)
			}
			if !m.tracks("vpn-old") || m.tracks("vpn-new") {
				t.Fatalf("prevConnNames = %v, want {vpn-old}", m.prevConnNames)
			}
		})
	}
}

// TestPriorReloadExpectationsRollbackAndPoolScoping19436 pins
// priorReloadExpectations19436 in both directions:
//  1. Restoring a populated prior file whose rollback --load-all exits 0 with
//     "no pools found, 0 unloaded\nno connections found, 0 unloaded\n" (no
//     syntax text) MUST fail and join "rollback reload after config parse
//     failure" (kills returning (false, false) on havePrior==true).
//  2. Pool detection is scoped strictly to top-level `pools { ... }`, so a
//     legacy file mentioning xpf-gen-unknown in a comment or VPN name does
//     not spuriously set expectPool=true.
func TestPriorReloadExpectationsRollbackAndPoolScoping19436(t *testing.T) {
	t.Run("populated-prior-empty-rollback-fails", func(t *testing.T) {
		m := NewWithConfigDir(t.TempDir())
		oldGen := strings.Repeat("3", 64)
		newGen := strings.Repeat("4", 64)
		m.swanctl = func(args ...string) ([]byte, error) { return nil, nil }
		if err := m.ApplyGeneration(vpnCfg("vpn-old"), oldGen, ApplyHooks{}); err != nil {
			t.Fatalf("FIXTURE: %v", err)
		}
		priorBytes, _ := os.ReadFile(m.configPath)

		loadCount := 0
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--load-all" {
				loadCount++
				if loadCount == 1 {
					return []byte(
						"syntax error, unexpected end of file [/etc/swanctl/conf.d/xpf.conf:4]\n" +
							"invalid config file '/etc/swanctl/swanctl.conf'\n" +
							"no pools found, 1 unloaded\n" +
							"no connections found, 1 unloaded\n",
					), nil
				}
				// Rollback reload exits 0 with NO syntax text, only empty-load lines.
				return []byte("no authorities found, 0 unloaded\nno pools found, 0 unloaded\nno connections found, 0 unloaded\n"), nil
			}
			return nil, nil
		}

		err := m.ApplyGeneration(vpnCfg("vpn-new"), newGen, ApplyHooks{})
		if err == nil {
			t.Fatal("ApplyGeneration returned nil; want error")
		}
		if !strings.Contains(err.Error(), "rollback reload after config parse failure") {
			t.Fatalf("err = %v, want joined rollback reload error when populated prior yields empty load", err)
		}
		gotDisk, _ := os.ReadFile(m.configPath)
		if string(gotDisk) != string(priorBytes) {
			t.Fatal("prior bytes must still be restored on disk")
		}
	})

	t.Run("pool-detection-scoped-to-top-level-pools-block", func(t *testing.T) {
		legacyWithCommentAndVPN := []byte(
			"# legacy file mentioning xpf-gen-unknown in comment\n" +
				"connections {\n" +
				"  # commented-out {\n" +
				"  xpf-gen-branch {\n" +
				"    version = 2\n" +
				"  }\n" +
				"}\n",
		)
		gotConns, gotPool := priorReloadExpectations19436(legacyWithCommentAndVPN, true)
		if !gotConns {
			t.Fatal("expectConns = false, want true for xpf-gen-branch connection")
		}
		if gotPool {
			t.Fatal("expectPool = true, want false when xpf-gen-* appears only in comments/connections")
		}

		commentOnlyConns := []byte(
			"connections {\n" +
				"  # fake-conn {\n" +
				"}\n",
		)
		gotConns, gotPool = priorReloadExpectations19436(commentOnlyConns, true)
		if gotConns || gotPool {
			t.Fatalf("comment-only connections got (%v, %v), want (false, false)", gotConns, gotPool)
		}

		withTopLevelPool := []byte(
			"connections {\n" +
				"  vpn1 {\n" +
				"  }\n" +
				"}\n" +
				"pools {\n" +
				"  xpf-gen-" + strings.Repeat("a", 64) + " {\n" +
				"    addrs = 192.0.2.1/32\n" +
				"  }\n" +
				"}\n",
		)
		gotConns, gotPool = priorReloadExpectations19436(withTopLevelPool, true)
		if !gotConns || !gotPool {
			t.Fatalf("rendered prior with top-level pools got (%v, %v), want (true, true)", gotConns, gotPool)
		}

		gotConns, gotPool = priorReloadExpectations19436(withTopLevelPool, false)
		if gotConns || gotPool {
			t.Fatalf("havePrior=false got (%v, %v), want (false, false)", gotConns, gotPool)
		}
	})
}

// TestPartialRecoveryAndRollbackDetectUnexpectedEmptyLoad19436 pins the
// recoverPartialLoad14589 verification reload (manager.go:1010) and
// rollbackReload14589 rollback reload (manager.go:1110-1111) when swanctl
// --load-all exits 0 with an unexpected empty load (no syntax text):
//  1. Verification reload returning "no pools found / no connections found"
//     must NOT promote subset {a}; it must fall back to rollbackReload14589
//     and restore prior {a,b}.
//  2. Rollback reload returning "no pools found / no connections found" must
//     NOT report rollback success; it must fail loudly with "rollback reload
//     after partial load" and skip promotion/Loaded.
func TestPartialRecoveryAndRollbackDetectUnexpectedEmptyLoad19436(t *testing.T) {
	t.Run("verification-reload-empty-falls-back-to-prior-rollback", func(t *testing.T) {
		m := NewWithConfigDir(t.TempDir())
		m.swanctl = func(args ...string) ([]byte, error) { return nil, nil }
		if err := m.Apply(vpnCfg("a", "b")); err != nil {
			t.Fatalf("FIXTURE: gen1 apply: %v", err)
		}
		priorBytes, _ := os.ReadFile(m.configPath)

		loadCount := 0
		loaded := map[string]bool{"a": true, "b": true}
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) == 0 {
				return nil, nil
			}
			switch args[0] {
			case "--load-all":
				loadCount++
				switch loadCount {
				case 1:
					// Candidate {a,c}: partial load accepts only {a}.
					loaded = map[string]bool{"a": true}
					return []byte("loading connection 'c' failed: config discarded\nloaded 1 of 2 connections, 1 failed to load, 1 unloaded\n"), errors.New("exit status 22")
				case 2:
					// Verification reload of subset {a} exits 0 with empty load
					// (no syntax error text).
					loaded = map[string]bool{}
					return []byte("no authorities found, 0 unloaded\nno pools found, 1 unloaded\nno connections found, 1 unloaded\n"), nil
				default:
					// Rollback reload of restored prior {a,b} succeeds.
					loaded = map[string]bool{"a": true, "b": true}
					return []byte("loaded pool 'xpf-gen-ok'\nloaded connection 'a'\nloaded connection 'b'\nsuccessfully loaded 2 connections, 0 unloaded\n"), nil
				}
			case "--list-conns":
				var b strings.Builder
				for n := range loaded {
					b.WriteString("list-conn event {" + n + " {local_addrs=[10.0.1.1] remote_addrs=[10.0.2.1] children {" + n + " {}}}}\n")
				}
				b.WriteString("list-conns reply {}\n")
				return []byte(b.String()), nil
			}
			return nil, nil
		}

		err := m.Apply(vpnCfg("a", "c"))
		if err == nil {
			t.Fatal("partial apply must return error")
		}
		if loadCount != 3 {
			t.Fatalf("--load-all count = %d, want 3 (partial + empty verification + prior rollback)", loadCount)
		}
		gotDisk, _ := os.ReadFile(m.configPath)
		if string(gotDisk) != string(priorBytes) {
			t.Fatal("disk must be rolled back to prior {a,b} when subset verification load reports empty")
		}
		if !sameSet14589(m.prevConnNames, map[string]bool{"a": true, "b": true}) {
			t.Fatalf("prevConnNames = %v, want rolled-back prior {a,b} (not empty/subset)", m.prevConnNames)
		}
	})

	t.Run("rollback-reload-empty-surfaces-error-and-does-not-promote", func(t *testing.T) {
		m := NewWithConfigDir(t.TempDir())
		m.swanctl = func(args ...string) ([]byte, error) { return nil, nil }
		if err := m.Apply(vpnCfg("a", "b")); err != nil {
			t.Fatalf("FIXTURE: gen1 apply: %v", err)
		}
		priorBytes, _ := os.ReadFile(m.configPath)

		loadCount := 0
		loaded := map[string]bool{"a": true, "b": true}
		terminateCalls := 0
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) == 0 {
				return nil, nil
			}
			switch args[0] {
			case "--load-all":
				loadCount++
				switch loadCount {
				case 1:
					// Candidate {a,c}: partial load accepts only {a}.
					loaded = map[string]bool{"a": true}
					return []byte("loading connection 'c' failed: config discarded\nloaded 1 of 2 connections, 1 failed to load, 1 unloaded\n"), errors.New("exit status 22")
				case 2:
					// Verification reload fails -> forces rollbackReload14589.
					return []byte("verification failed"), errors.New("exit status 22")
				default:
					// Rollback reload of prior {a,b} exits 0 with empty load
					// (no syntax text).
					loaded = map[string]bool{}
					return []byte("no authorities found, 0 unloaded\nno pools found, 0 unloaded\nno connections found, 0 unloaded\n"), nil
				}
			case "--list-conns":
				var b strings.Builder
				for n := range loaded {
					b.WriteString("list-conn event {" + n + " {local_addrs=[10.0.1.1] remote_addrs=[10.0.2.1] children {" + n + " {}}}}\n")
				}
				b.WriteString("list-conns reply {}\n")
				return []byte(b.String()), nil
			case "--list-sas":
				return []byte(liveSA("a", "b")), nil
			case "--terminate":
				terminateCalls++
				return nil, nil
			}
			return nil, nil
		}

		loadedCount := 0
		err := m.ApplyGeneration(vpnCfg("a", "c"), strings.Repeat("9", 64), ApplyHooks{
			Loaded: func() { loadedCount++ },
		})
		if err == nil {
			t.Fatal("partial apply with empty rollback must return error")
		}
		if !strings.Contains(err.Error(), "rollback reload after partial load") {
			t.Fatalf("err = %v, want joined 'rollback reload after partial load' error", err)
		}
		if loadedCount != 0 {
			t.Fatalf("hooks.Loaded fired %d times, want 0", loadedCount)
		}
		gotDisk, _ := os.ReadFile(m.configPath)
		if string(gotDisk) != string(priorBytes) {
			t.Fatal("prior bytes must still be restored on disk")
		}
		if !sameSet14589(m.prevConnNames, map[string]bool{"a": true, "b": true}) {
			t.Fatalf("prevConnNames = %v, want unchanged prior {a,b}", m.prevConnNames)
		}
		if terminateCalls != 0 {
			t.Fatalf("failed rollback must not tear down prior SAs (got %d terminate calls)", terminateCalls)
		}
	})
}

// TestPartialSummaryCombinedWithParseDiagnosticPrecedence19436 pins both sides
// of reloadResultWithExpectation19436's partial+parse-diagnostic precedence:
//  1. loaded 0 of N + "syntax error" -> classifies as *parseFailureReloadError
//     and restores/reloads prior directly (never letting recoverPartialLoad14589
//     treat empty loadedSet={} as a candidate subset and wipe xpf.conf).
//  2. loaded 1 of 2 + "syntax error" -> remains *partialReloadError so
//     recoverPartialLoad14589 reconciles charon's actually-loaded subset {a}.
func TestPartialSummaryCombinedWithParseDiagnosticPrecedence19436(t *testing.T) {
	t.Run("zero-loaded-with-syntax-error-is-parse-failure", func(t *testing.T) {
		m := NewWithConfigDir(t.TempDir())
		oldGen := strings.Repeat("5", 64)
		newGen := strings.Repeat("6", 64)
		m.swanctl = func(args ...string) ([]byte, error) { return nil, nil }
		if err := m.ApplyGeneration(vpnCfg("a", "b"), oldGen, ApplyHooks{}); err != nil {
			t.Fatalf("FIXTURE: %v", err)
		}
		priorBytes, _ := os.ReadFile(m.configPath)

		listConnsCalls := 0
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) == 0 {
				return nil, nil
			}
			switch args[0] {
			case "--load-all":
				disk, _ := os.ReadFile(m.configPath)
				if string(disk) != string(priorBytes) {
					return []byte(
						"syntax error, unexpected end of file [/etc/swanctl/conf.d/xpf.conf:8]\n" +
							"loaded 0 of 1 connections, 1 failed to load, 2 unloaded\n",
					), nil
				}
				return []byte("loaded pool 'xpf-gen-" + oldGen + "'\nloaded connection 'a'\nloaded connection 'b'\nsuccessfully loaded 2 connections, 0 unloaded\n"), nil
			case "--list-conns":
				listConnsCalls++
				return []byte("list-conns reply {}\n"), nil
			}
			return nil, nil
		}

		err := m.ApplyGeneration(vpnCfg("c"), newGen, ApplyHooks{})
		if err == nil {
			t.Fatal("ApplyGeneration returned nil; want *parseFailureReloadError")
		}
		var parseErr *parseFailureReloadError
		if !errors.As(err, &parseErr) {
			t.Fatalf("error = %v, want *parseFailureReloadError (not *partialReloadError)", err)
		}
		if listConnsCalls != 0 {
			t.Fatalf("recoverPartialLoad14589 must not run on loaded=0 + syntax error (got %d --list-conns calls)", listConnsCalls)
		}
		gotDisk, _ := os.ReadFile(m.configPath)
		if string(gotDisk) != string(priorBytes) {
			t.Fatal("disk must be restored to prior {a,b}, not wiped to empty subset")
		}
		if !sameSet14589(m.prevConnNames, map[string]bool{"a": true, "b": true}) {
			t.Fatalf("prevConnNames = %v, want unchanged prior {a,b}", m.prevConnNames)
		}
	})

	t.Run("nonzero-loaded-with-syntax-error-stays-partial", func(t *testing.T) {
		m := NewWithConfigDir(t.TempDir())
		ch := &partialCharon14589{loaded: map[string]bool{}}
		ch.loadedFromDisk = func() map[string]bool {
			data, rerr := os.ReadFile(m.configPath)
			if rerr != nil {
				return map[string]bool{}
			}
			return connNamesInFile14589(t, string(data))
		}
		m.swanctl = ch.run
		if err := m.Apply(vpnCfg("a", "b")); err != nil {
			t.Fatalf("FIXTURE: %v", err)
		}
		ch.loaded = map[string]bool{"a": true, "b": true}

		firstLoad := true
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--load-all" && firstLoad {
				firstLoad = false
				ch.loaded = map[string]bool{"a": true}
				return []byte(
					"syntax error, unexpected token in foreign file\n" +
						"loaded 1 of 2 connections, 1 failed to load, 1 unloaded\n",
				), errors.New("exit status 22")
			}
			return ch.run(args...)
		}

		err := m.Apply(vpnCfg("a", "c"))
		if err == nil {
			t.Fatal("Apply returned nil; want *partialReloadError")
		}
		var partialErr *partialReloadError
		if !errors.As(err, &partialErr) {
			t.Fatalf("error = %v, want *partialReloadError when loaded > 0", err)
		}
		var parseErr *parseFailureReloadError
		if errors.As(err, &parseErr) {
			t.Fatalf("error = %v, must not be classified as *parseFailureReloadError when loaded > 0", err)
		}
		if !sameSet14589(m.prevConnNames, map[string]bool{"a": true}) {
			t.Fatalf("prevConnNames = %v, want reconciled subset {a}", m.prevConnNames)
		}
	})
}
