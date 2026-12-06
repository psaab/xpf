package grpcapi

import (
	"context"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19259: gRPC Set, Delete, Load, Commit, and CommitConfirmed must enforce
// deny-configuration / allow-configuration on expanded `interfaces
// interface-range` members, including group-inherited ranges, removals,
// member override deletions, trailing semicolons, and two-step loads.

func TestRPCInterfaceRangeSetLoadCommitDenied19259(t *testing.T) {
	cfg := loginCfg9633(&config.LoginClass{
		Name: "ops", Permissions: []string{"all"},
		DenyConfiguration: "interfaces ge-0/0/2", DenyLeavesPresent: []string{"deny-configuration"},
	})

	// Set gate: adding disable to staged range spanning ge-0/0/1..3 refused.
	store := store14981(t)
	seed14981(t, store, "set interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3")
	srv := &Server{store: store}
	if err := srv.authorizeRPCConfigMutation(cfg, "ops", method9633("Set"), &pb.SetRequest{Input: "interfaces interface-range R disable"}); err == nil {
		t.Fatal("gRPC Set allowed interface-range disable covering denied ge-0/0/2 (#19259)")
	}
	// Two-step Load against already-staged member-range R refused at Load time.
	if err := srv.authorizeRPCConfigMutation(cfg, "ops", method9633("Load"), &pb.LoadRequest{
		Mode:    "set",
		Content: "set interfaces interface-range R disable",
	}); err == nil {
		t.Fatal("gRPC two-step Load set allowed adding disable to staged range covering ge-0/0/2 (#19259)")
	}

	// Control: non-overlapping allowed range (ge-0/0/1 only) permitted.
	storeOK := store14981(t)
	seed14981(t, storeOK,
		"set interfaces ge-0/0/2 description existing",
		"set interfaces interface-range OK member ge-0/0/1",
	)
	srvOK := &Server{store: storeOK}
	if err := srvOK.authorizeRPCConfigMutation(cfg, "ops", method9633("Set"), &pb.SetRequest{Input: "interfaces interface-range OK disable"}); err != nil {
		t.Fatalf("gRPC Set refused allowed ge-0/0/1 interface-range: %v", err)
	}

	// Commit / CommitConfirmed gate (via authorizeRPCCommitGate16611).
	seed14981(t, store, "set interfaces interface-range R disable")
	if _, err := srv.authorizeRPCCommitGate16611(context.Background(), cfg, "ops", method9633("Commit"), &pb.CommitRequest{}); err == nil {
		t.Fatal("gRPC Commit allowed interface-range covering denied ge-0/0/2 (#19259)")
	}
	if _, err := srv.authorizeRPCCommitGate16611(context.Background(), cfg, "ops", method9633("CommitConfirmed"), &pb.CommitConfirmedRequest{}); err == nil {
		t.Fatal("gRPC CommitConfirmed allowed interface-range covering denied ge-0/0/2 (#19259)")
	}

	// Load gate: flat, hierarchical, and group-inherited interface-range.
	sNoStore := &Server{}
	for name, body := range map[string]string{
		"flat":         "set interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3\nset interfaces interface-range R disable",
		"hierarchical": "interfaces { interface-range R { member-range ge-0/0/1 to ge-0/0/3; disable; } }",
		"group-range":  "groups { G { interfaces { interface-range R { member-range ge-0/0/1 to ge-0/0/3; disable; } } } }\napply-groups G;",
	} {
		if err := sNoStore.authorizeRPCConfigMutation(cfg, "ops", method9633("Load"), &pb.LoadRequest{Mode: "merge", Content: body}); err == nil {
			t.Errorf("gRPC Load (%s) allowed interface-range covering denied ge-0/0/2 (#19259)", name)
		}
	}
	if err := sNoStore.authorizeRPCConfigMutation(cfg, "ops", method9633("Load"), &pb.LoadRequest{
		Mode:    "merge",
		Content: "set interfaces interface-range OK member ge-0/0/1\nset interfaces interface-range OK disable",
	}); err != nil {
		t.Fatalf("gRPC Load refused allowed ge-0/0/1 interface-range: %v", err)
	}
}

func TestRPCInterfaceRangeRemovalOverrideGroupAndControls19259(t *testing.T) {
	cfg := loginCfg9633(&config.LoginClass{
		Name: "ops", Permissions: []string{"all"},
		DenyConfiguration: "interfaces ge-0/0/2", DenyLeavesPresent: []string{"deny-configuration"},
	})

	// Commit an active range covering ge-0/0/2, then verify unrelated edits
	// are ALLOWED and Delete/Commit removal are DENIED.
	store := store14981(t)
	seed14981(t, store,
		"set interfaces interface-range ADMIN member-range ge-0/0/1 to ge-0/0/3",
		"set interfaces interface-range ADMIN disable",
	)
	if _, err := store.Commit(); err != nil {
		t.Fatalf("seed commit: %v", err)
	}
	store.ExitConfigure()
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("re-enter configure: %v", err)
	}
	srv := &Server{store: store}
	// Positive control with active ADMIN range: unrelated edits allowed at Set & Commit.
	if err := srv.authorizeRPCConfigMutation(cfg, "ops", method9633("Set"), &pb.SetRequest{Input: "interfaces ge-0/0/1 description ok"}); err != nil {
		t.Fatalf("gRPC Set refused allowed ge-0/0/1 edit alongside active ADMIN range: %v", err)
	}
	if err := srv.authorizeRPCConfigMutation(cfg, "ops", method9633("Set"), &pb.SetRequest{Input: "system host-name ok"}); err != nil {
		t.Fatalf("gRPC Set refused allowed system host-name alongside active ADMIN range: %v", err)
	}
	seed14981(t, store, "set interfaces ge-0/0/1 description ok", "set system host-name ok")
	if _, err := srv.authorizeRPCCommitGate16611(context.Background(), cfg, "ops", method9633("Commit"), &pb.CommitRequest{}); err != nil {
		t.Fatalf("gRPC Commit refused unrelated edits alongside active ADMIN range: %v", err)
	}

	// Removal of active ADMIN range refused at Delete and Commit.
	if err := srv.authorizeRPCConfigMutation(cfg, "ops", method9633("Delete"), &pb.DeleteRequest{Input: "interfaces interface-range"}); err == nil {
		t.Fatal("gRPC Delete allowed removing range covering denied ge-0/0/2 (#19259)")
	}
	if err := store.DeleteFromInput("interfaces interface-range"); err != nil {
		t.Fatalf("seed delete: %v", err)
	}
	if _, err := srv.authorizeRPCCommitGate16611(context.Background(), cfg, "ops", method9633("Commit"), &pb.CommitRequest{}); err == nil {
		t.Fatal("gRPC Commit allowed removing range covering denied ge-0/0/2 (#19259)")
	}

	// Group-inherited interface-range: Set apply-groups + Commit both refused.
	storeGrp := store14981(t)
	seed14981(t, storeGrp,
		"set groups G interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3",
		"set groups G interfaces interface-range R disable",
	)
	srvGrp := &Server{store: storeGrp}
	if err := srvGrp.authorizeRPCConfigMutation(cfg, "ops", method9633("Set"), &pb.SetRequest{Input: "apply-groups G"}); err == nil {
		t.Fatal("gRPC Set apply-groups for group-inherited interface-range covering ge-0/0/2 was ALLOWED (#19259)")
	}
	seed14981(t, storeGrp, "set apply-groups G")
	if _, err := srvGrp.authorizeRPCCommitGate16611(context.Background(), cfg, "ops", method9633("Commit"), &pb.CommitRequest{}); err == nil {
		t.Fatal("gRPC Commit allowed group-inherited interface-range covering ge-0/0/2 (#19259)")
	}

	// Deleting a member's explicit scalar override unmasking a denied range scalar (Delete + Commit).
	cfgOverride := loginCfg9633(&config.LoginClass{
		Name: "ops", Permissions: []string{"all"},
		DenyConfiguration: "interfaces ge-0/0/2 mtu 9000", DenyLeavesPresent: []string{"deny-configuration"},
	})
	store2 := store14981(t)
	seed14981(t, store2,
		"set interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3",
		"set interfaces interface-range R mtu 9000",
		"set interfaces ge-0/0/2 mtu 1500",
	)
	if _, err := store2.Commit(); err != nil {
		t.Fatalf("seed2 commit: %v", err)
	}
	store2.ExitConfigure()
	if err := store2.EnterConfigure(); err != nil {
		t.Fatalf("re-enter2: %v", err)
	}
	srv2 := &Server{store: store2}
	if err := srv2.authorizeRPCConfigMutation(cfgOverride, "ops", method9633("Delete"), &pb.DeleteRequest{Input: "interfaces ge-0/0/2 mtu"}); err == nil {
		t.Fatal("gRPC Delete allowed removing ge-0/0/2 mtu override unmasking denied range mtu 9000 (#19259)")
	}
	if err := store2.DeleteFromInput("interfaces ge-0/0/2 mtu"); err != nil {
		t.Fatalf("seed2 delete: %v", err)
	}
	if _, err := srv2.authorizeRPCCommitGate16611(context.Background(), cfgOverride, "ops", method9633("Commit"), &pb.CommitRequest{}); err == nil {
		t.Fatal("gRPC Commit allowed deleting ge-0/0/2 mtu override unmasking denied range mtu 9000 (#19259)")
	}

	// allow-configuration cell on gRPC.
	cfgAllow := loginCfg9633(&config.LoginClass{
		Name: "ops", Permissions: []string{"all"},
		AllowConfiguration: "(interfaces interface-range|interfaces ge-0/0/1)",
		AllowLeavesPresent: []string{"allow-configuration"},
	})
	storeAllow := store14981(t)
	seed14981(t, storeAllow, "set interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3")
	srvAllow := &Server{store: storeAllow}
	if err := srvAllow.authorizeRPCConfigMutation(cfgAllow, "ops", method9633("Set"), &pb.SetRequest{Input: "interfaces interface-range R disable"}); err == nil {
		t.Fatal("gRPC allow-configuration allowed range expanding to out-of-scope ge-0/0/2..3 (#19259)")
	}

	// Trailing semicolon staging bypass on surcharged-only (!PermAll, no-regex) class.
	cfgSurcharged := loginCfg9633(&config.LoginClass{
		Name: "ops", Permissions: []string{"configure", "view"},
	})
	storeSemi := store14981(t)
	seed14981(t, storeSemi, "set groups G system root-authentication plain-text-password hunter2")
	srvSemi := &Server{store: storeSemi}
	if err := srvSemi.authorizeRPCConfigMutation(cfgSurcharged, "ops", method9633("Set"), &pb.SetRequest{Input: "apply-groups G;"}); err == nil {
		t.Fatal("gRPC Set with trailing semicolon bypassed surcharged expanded gate (#19259)")
	}
}
