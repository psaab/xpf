package api

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/configstore"
)

// #19259: REST Set, Delete, Deactivate, Load, Commit, and CommitConfirmed must
// enforce deny-configuration and allow-configuration on expanded `interfaces
// interface-range` members, including group-inherited ranges, removals,
// member scalar override deletion, two-step loads, and active-range controls.

func restStore19259(t *testing.T, extraSeed ...string) *configstore.Store {
	t.Helper()
	s, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("New store: %v", err)
	}
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	lines := append([]string{
		"system login class limited permissions [ configure view ]",
		`system login class limited deny-configuration "interfaces ge-0/0/2"`,
		"interfaces ge-0/0/2 description admin-owned",
	}, extraSeed...)
	for _, line := range lines {
		if err := s.SetFromInput(line); err != nil {
			t.Fatalf("seed %q: %v", line, err)
		}
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("seed commit: %v", err)
	}
	s.ExitConfigure()
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("re-enter configure: %v", err)
	}
	return s
}

func TestRESTInterfaceRangeSetLoadCommitDenied19259(t *testing.T) {
	store := restStore19259(t)
	srv := &Server{store: store}
	p := authz.Principal{Class: "limited"}

	// Set gate: adding disable to staged range spanning ge-0/0/1..3 refused.
	if err := store.SetFromInput("interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3"); err != nil {
		t.Fatalf("seed range: %v", err)
	}
	rSet := httptest.NewRequest(http.MethodPost, "/api/v1/config/set", strings.NewReader(`{"input":"interfaces interface-range R disable"}`))
	if err := srv.authorizeRESTConfigMutation(rSet, store.ActiveConfig(), p); err == nil {
		t.Fatal("REST set allowed interface-range disable covering denied ge-0/0/2 (#19259)")
	}
	// Two-step load against already-staged member-range R refused at Load time.
	rLoadStep2 := httptest.NewRequest(http.MethodPost, "/api/v1/config/load", strings.NewReader(
		`{"mode":"set","content":"set interfaces interface-range R disable"}`))
	if err := srv.authorizeRESTConfigLoad(rLoadStep2, store.ActiveConfig(), p); err == nil {
		t.Fatal("REST two-step load set allowed adding disable to staged range covering ge-0/0/2 (#19259)")
	}

	// Control: allowed ge-0/0/1-only range on the same real store is permitted
	// at Set time and Commit time.
	if err := store.SetFromInput("interfaces interface-range OK member ge-0/0/1"); err != nil {
		t.Fatalf("seed OK range: %v", err)
	}
	rSetOK := httptest.NewRequest(http.MethodPost, "/api/v1/config/set", strings.NewReader(`{"input":"interfaces interface-range OK disable"}`))
	if err := srv.authorizeRESTConfigMutation(rSetOK, store.ActiveConfig(), p); err != nil {
		t.Fatalf("REST set refused allowed ge-0/0/1 interface-range: %v", err)
	}
	if err := store.SetFromInput("interfaces interface-range OK disable"); err != nil {
		t.Fatalf("seed OK disable: %v", err)
	}
	rCommitOK := httptest.NewRequest(http.MethodPost, "/api/v1/config/commit", strings.NewReader("{}"))
	if _, err := srv.priceRESTCommitGate16611(rCommitOK, store.ActiveConfig(), p); err != nil {
		t.Fatalf("REST commit refused allowed ge-0/0/1 interface-range: %v", err)
	}

	// Load gate: flat & group-inherited range spanning denied ge-0/0/2 refused.
	for name, body := range map[string]string{
		"flat":  `{"mode":"merge","content":"set interfaces interface-range L member-range ge-0/0/1 to ge-0/0/3\nset interfaces interface-range L disable"}`,
		"group": `{"mode":"merge","content":"groups { G { interfaces { interface-range L { member-range ge-0/0/1 to ge-0/0/3; disable; } } } }\napply-groups G;"}`,
	} {
		rLoad := httptest.NewRequest(http.MethodPost, "/api/v1/config/load", strings.NewReader(body))
		if err := srv.authorizeRESTConfigLoad(rLoad, store.ActiveConfig(), p); err == nil {
			t.Errorf("REST load (%s) allowed interface-range covering denied ge-0/0/2 (#19259)", name)
		}
	}
	rLoadOK := httptest.NewRequest(http.MethodPost, "/api/v1/config/load", strings.NewReader(
		`{"mode":"merge","content":"set interfaces interface-range LOK member ge-0/0/1\nset interfaces interface-range LOK disable"}`))
	if err := srv.authorizeRESTConfigLoad(rLoadOK, store.ActiveConfig(), p); err != nil {
		t.Fatalf("REST load refused allowed ge-0/0/1 interface-range: %v", err)
	}

	// Commit / CommitConfirmed gate refuses range covering denied ge-0/0/2.
	if err := store.SetFromInput("interfaces interface-range R disable"); err != nil {
		t.Fatalf("seed R disable: %v", err)
	}
	rCommit := httptest.NewRequest(http.MethodPost, "/api/v1/config/commit", strings.NewReader("{}"))
	if _, err := srv.priceRESTCommitGate16611(rCommit, store.ActiveConfig(), p); err == nil {
		t.Fatal("REST commit allowed interface-range covering denied ge-0/0/2 (#19259)")
	}
	rCommitConf := httptest.NewRequest(http.MethodPost, "/api/v1/config/commit-confirmed", strings.NewReader("{}"))
	if _, err := srv.priceRESTCommitGate16611(rCommitConf, store.ActiveConfig(), p); err == nil {
		t.Fatal("REST commit-confirmed allowed interface-range covering denied ge-0/0/2 (#19259)")
	}
}

func TestRESTInterfaceRangeDeleteOverrideGroupAndControls19259(t *testing.T) {
	// Pre-existing active ADMIN range: unrelated edits allowed at Set & Commit;
	// Delete, Deactivate, and Commit-time removal all refused.
	store := restStore19259(t,
		"interfaces interface-range ADMIN member-range ge-0/0/1 to ge-0/0/3",
		"interfaces interface-range ADMIN disable",
	)
	srv := &Server{store: store}
	p := authz.Principal{Class: "limited"}

	rUnrel1 := httptest.NewRequest(http.MethodPost, "/api/v1/config/set", strings.NewReader(`{"input":"interfaces ge-0/0/1 description ok"}`))
	if err := srv.authorizeRESTConfigMutation(rUnrel1, store.ActiveConfig(), p); err != nil {
		t.Fatalf("REST set refused allowed ge-0/0/1 edit alongside active ADMIN range: %v", err)
	}
	rUnrel2 := httptest.NewRequest(http.MethodPost, "/api/v1/config/set", strings.NewReader(`{"input":"system host-name ok"}`))
	if err := srv.authorizeRESTConfigMutation(rUnrel2, store.ActiveConfig(), p); err != nil {
		t.Fatalf("REST set refused allowed system host-name alongside active ADMIN range: %v", err)
	}
	if err := store.SetFromInput("interfaces ge-0/0/1 description ok"); err != nil {
		t.Fatalf("seed unrelated: %v", err)
	}
	rCommitUnrel := httptest.NewRequest(http.MethodPost, "/api/v1/config/commit", strings.NewReader("{}"))
	if _, err := srv.priceRESTCommitGate16611(rCommitUnrel, store.ActiveConfig(), p); err != nil {
		t.Fatalf("REST commit refused unrelated edit alongside active ADMIN range: %v", err)
	}

	rDel := httptest.NewRequest(http.MethodPost, "/api/v1/config/delete", strings.NewReader(`{"input":"interfaces interface-range"}`))
	if err := srv.authorizeRESTConfigMutation(rDel, store.ActiveConfig(), p); err == nil {
		t.Fatal("REST delete allowed removing interface-range covering denied ge-0/0/2 (#19259)")
	}
	rDeact := httptest.NewRequest(http.MethodPost, "/api/v1/config/deactivate", strings.NewReader(`{"input":"interfaces interface-range"}`))
	if err := srv.authorizeRESTConfigMutation(rDeact, store.ActiveConfig(), p); err == nil {
		t.Fatal("REST deactivate allowed deactivating interface-range covering denied ge-0/0/2 (#19259)")
	}
	if err := store.DeleteFromInput("interfaces interface-range"); err != nil {
		t.Fatalf("seed delete range: %v", err)
	}
	rCommitRem := httptest.NewRequest(http.MethodPost, "/api/v1/config/commit", strings.NewReader("{}"))
	if _, err := srv.priceRESTCommitGate16611(rCommitRem, store.ActiveConfig(), p); err == nil {
		t.Fatal("REST commit allowed removing interface-range covering denied ge-0/0/2 (#19259)")
	}

	// Group-inherited interface-range: Set apply-groups + Commit refused.
	storeGrp := restStore19259(t)
	for _, line := range []string{
		"groups G interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3",
		"groups G interfaces interface-range R disable",
	} {
		if err := storeGrp.SetFromInput(line); err != nil {
			t.Fatalf("seed group %q: %v", line, err)
		}
	}
	srvGrp := &Server{store: storeGrp}
	rApplyGrp := httptest.NewRequest(http.MethodPost, "/api/v1/config/set", strings.NewReader(`{"input":"apply-groups G"}`))
	if err := srvGrp.authorizeRESTConfigMutation(rApplyGrp, storeGrp.ActiveConfig(), p); err == nil {
		t.Fatal("REST set apply-groups for group-inherited interface-range covering ge-0/0/2 was ALLOWED (#19259)")
	}
	if err := storeGrp.SetFromInput("apply-groups G"); err != nil {
		t.Fatalf("seed apply-groups: %v", err)
	}
	rCommitGrp := httptest.NewRequest(http.MethodPost, "/api/v1/config/commit", strings.NewReader("{}"))
	if _, err := srvGrp.priceRESTCommitGate16611(rCommitGrp, storeGrp.ActiveConfig(), p); err == nil {
		t.Fatal("REST commit allowed group-inherited interface-range covering ge-0/0/2 (#19259)")
	}

	// Member scalar override deletion (Delete + Commit) unmasking denied range mtu 9000.
	s2, err := configstore.New(filepath.Join(t.TempDir(), "xpf2.conf"))
	if err != nil {
		t.Fatalf("New s2: %v", err)
	}
	if err := s2.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure2: %v", err)
	}
	for _, line := range []string{
		"system login class limited permissions [ configure view ]",
		`system login class limited deny-configuration "interfaces ge-0/0/2 mtu 9000"`,
		"interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3",
		"interfaces interface-range R mtu 9000",
		"interfaces ge-0/0/2 mtu 1500",
	} {
		if err := s2.SetFromInput(line); err != nil {
			t.Fatalf("seed2 %q: %v", line, err)
		}
	}
	if _, err := s2.Commit(); err != nil {
		t.Fatalf("seed2 commit: %v", err)
	}
	s2.ExitConfigure()
	if err := s2.EnterConfigure(); err != nil {
		t.Fatalf("re-enter2: %v", err)
	}
	srv2 := &Server{store: s2}
	rDelOvr := httptest.NewRequest(http.MethodPost, "/api/v1/config/delete", strings.NewReader(`{"input":"interfaces ge-0/0/2 mtu"}`))
	if err := srv2.authorizeRESTConfigMutation(rDelOvr, s2.ActiveConfig(), p); err == nil {
		t.Fatal("REST delete allowed removing ge-0/0/2 mtu override unmasking denied range mtu 9000 (#19259)")
	}
	if err := s2.DeleteFromInput("interfaces ge-0/0/2 mtu"); err != nil {
		t.Fatalf("seed2 delete: %v", err)
	}
	rCommitOvr := httptest.NewRequest(http.MethodPost, "/api/v1/config/commit", strings.NewReader("{}"))
	if _, err := srv2.priceRESTCommitGate16611(rCommitOvr, s2.ActiveConfig(), p); err == nil {
		t.Fatal("REST commit allowed removing ge-0/0/2 mtu override unmasking denied range mtu 9000 (#19259)")
	}

	// allow-configuration cell on REST.
	sAllow, err := configstore.New(filepath.Join(t.TempDir(), "xpf-allow.conf"))
	if err != nil {
		t.Fatalf("New sAllow: %v", err)
	}
	if err := sAllow.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure allow: %v", err)
	}
	for _, line := range []string{
		"system login class limited permissions [ configure view ]",
		`system login class limited allow-configuration "(interfaces interface-range|interfaces ge-0/0/1)"`,
	} {
		if err := sAllow.SetFromInput(line); err != nil {
			t.Fatalf("seed allow %q: %v", line, err)
		}
	}
	if _, err := sAllow.Commit(); err != nil {
		t.Fatalf("seed allow commit: %v", err)
	}
	sAllow.ExitConfigure()
	if err := sAllow.EnterConfigure(); err != nil {
		t.Fatalf("re-enter allow: %v", err)
	}
	if err := sAllow.SetFromInput("interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3"); err != nil {
		t.Fatalf("seed allow range: %v", err)
	}
	srvAllow := &Server{store: sAllow}
	rAllowSet := httptest.NewRequest(http.MethodPost, "/api/v1/config/set", strings.NewReader(`{"input":"interfaces interface-range R disable"}`))
	if err := srvAllow.authorizeRESTConfigMutation(rAllowSet, sAllow.ActiveConfig(), p); err == nil {
		t.Fatal("REST allow-configuration allowed range expanding to out-of-scope ge-0/0/2..3 (#19259)")
	}
}
