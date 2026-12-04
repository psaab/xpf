package dataplane

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
)

func TestApplyResultFromCompileResultCarriesDisplayMetadata(t *testing.T) {
	compileResult := &CompileResult{
		ZoneIDs: map[string]uint32{
			"trust": 1,
		},
		ManagedInterfaces: []networkd.InterfaceConfig{
			{Name: "xe-0/0/0", Addresses: []string{"192.0.2.1/24"}},
		},
		FilterIDs: map[string]uint32{
			"inet:edge-in": 3,
		},
		NATCounterIDs: map[string]uint32{
			"srcnat/rule-a": 9,
		},
		PolicyNames: map[uint32]string{
			100: "trust/untrust/allow-all",
		},
		AppNames: map[config.AssignedAppID]string{
			5: "junos-http",
		},
		PolicyScheduleRuleSlots: []PolicyScheduleRuleSlot{
			{PolicySetID: 1, RuleIndex: 0, RuleID: 100, PolicyName: "allow-all", SchedulerName: "biz-hours"},
		},
	}

	result := ApplyResultFromCompileResult(compileResult)
	if result == nil {
		t.Fatal("ApplyResultFromCompileResult returned nil")
	}
	if got := result.FilterIDs["inet:edge-in"]; got != 3 {
		t.Fatalf("FilterIDs[inet:edge-in] = %d, want 3", got)
	}
	if got := result.ManagedInterfaces[0].Addresses[0]; got != "192.0.2.1/24" {
		t.Fatalf("ManagedInterfaces[0].Addresses[0] = %q, want 192.0.2.1/24", got)
	}
	if got := result.NATCounterIDs["srcnat/rule-a"]; got != 9 {
		t.Fatalf("NATCounterIDs[srcnat/rule-a] = %d, want 9", got)
	}
	if !result.Capabilities.ForwardingSupported {
		t.Fatal("Capabilities.ForwardingSupported = false, want true")
	}
	if got := result.PolicyNames[100]; got != "trust/untrust/allow-all" {
		t.Fatalf("PolicyNames[100] = %q, want trust/untrust/allow-all", got)
	}
	if got := result.AppNames[5]; got != "junos-http" {
		t.Fatalf("AppNames[5] = %q, want junos-http", got)
	}
	if n := len(result.PolicyScheduleRuleSlots); n != 1 {
		t.Fatalf("PolicyScheduleRuleSlots len = %d, want 1", n)
	}
	if got := result.PolicyScheduleRuleSlots[0].PolicyName; got != "allow-all" {
		t.Fatalf("PolicyScheduleRuleSlots[0].PolicyName = %q, want allow-all", got)
	}
	if result.SnapshotPublishDeferred {
		t.Fatal("SnapshotPublishDeferred = true, want false (unset on the source)")
	}

	// Mutate source — verify ApplyResult has independent copies.
	compileResult.ManagedInterfaces[0].Addresses[0] = "198.51.100.1/24"
	compileResult.FilterIDs["inet:edge-in"] = 99
	compileResult.NATCounterIDs["srcnat/rule-a"] = 99
	compileResult.PolicyNames[100] = "mutated"
	compileResult.AppNames[5] = "mutated"
	compileResult.PolicyScheduleRuleSlots[0].PolicyName = "mutated"
	if got := result.FilterIDs["inet:edge-in"]; got != 3 {
		t.Fatalf("FilterIDs was not copied, got %d", got)
	}
	if got := result.ManagedInterfaces[0].Addresses[0]; got != "192.0.2.1/24" {
		t.Fatalf("ManagedInterfaces nested Addresses was not copied, got %q", got)
	}
	if got := result.NATCounterIDs["srcnat/rule-a"]; got != 9 {
		t.Fatalf("NATCounterIDs was not copied, got %d", got)
	}
	if got := result.PolicyNames[100]; got != "trust/untrust/allow-all" {
		t.Fatalf("PolicyNames was not copied, got %q", got)
	}
	if got := result.AppNames[5]; got != "junos-http" {
		t.Fatalf("AppNames was not copied, got %q", got)
	}
	if got := result.PolicyScheduleRuleSlots[0].PolicyName; got != "allow-all" {
		t.Fatalf("PolicyScheduleRuleSlots was not copied, got %q", got)
	}

	clone := result.Clone()
	clone.ManagedInterfaces[0].Addresses[0] = "203.0.113.1/24"
	clone.PolicyScheduleRuleSlots[0].PolicyName = "clone-mutated"
	if got := result.ManagedInterfaces[0].Addresses[0]; got != "192.0.2.1/24" {
		t.Fatalf("Clone shared ManagedInterfaces nested Addresses, original = %q", got)
	}
	if got := result.PolicyScheduleRuleSlots[0].PolicyName; got != "allow-all" {
		t.Fatalf("Clone shared PolicyScheduleRuleSlots backing array, original PolicyName = %q", got)
	}
}

// TestApplyResultFromCompileResultCarriesDeferredPublish is the #9637-D1/F1-B
// pin: the deferred-publish mark must survive the CompileResult→ApplyResult
// copy, or the daemon gate reads every success as published. RED-on-revert:
// drop the SnapshotPublishDeferred line from ApplyResultFromCompileResult
// and this goes RED.
func TestApplyResultFromCompileResultCarriesDeferredPublish(t *testing.T) {
	result := ApplyResultFromCompileResult(&CompileResult{SnapshotPublishDeferred: true})
	if result == nil {
		t.Fatal("ApplyResultFromCompileResult returned nil")
	}
	if !result.SnapshotPublishDeferred {
		t.Fatal("SnapshotPublishDeferred = false, want true (set on the source)")
	}
	if got := result.Clone(); got == nil || !got.SnapshotPublishDeferred {
		t.Fatal("Clone must preserve SnapshotPublishDeferred")
	}
}

type applyResultReaderTestDouble struct {
	result *ApplyResult
}

func (d applyResultReaderTestDouble) LastApplyResult() *ApplyResult {
	return d.result
}

func TestLastApplyResultOfReadsRuntimeProviderOnly(t *testing.T) {
	want := &ApplyResult{Generation: 7}
	if got := LastApplyResultOf(applyResultReaderTestDouble{result: want}); got != want {
		t.Fatalf("LastApplyResultOf(provider) = %p, want %p", got, want)
	}
	if got := LastApplyResultOf(struct{}{}); got != nil {
		t.Fatalf("LastApplyResultOf(non-provider) = %+v, want nil", got)
	}
	if got := LastApplyResultOf(nil); got != nil {
		t.Fatalf("LastApplyResultOf(nil) = %+v, want nil", got)
	}
}

func TestRuntimeDataPlaneContractStaysSmallAndBackendNeutral(t *testing.T) {
	typ := reflect.TypeOf((*RuntimeDataPlane)(nil)).Elem()
	if got := typ.NumMethod(); got > 15 {
		t.Fatalf("RuntimeDataPlane has %d methods, want <= 15", got)
	}

	forbidden := map[string]bool{
		"AttachXDP":                 true,
		"AttachTC":                  true,
		"Map":                       true,
		"SetZone":                   true,
		"SetPolicyRule":             true,
		"SetSNATRule":               true,
		"SetDNATEntry":              true,
		"ClearDNATStatic":           true,
		"DeleteStaleIfaceZone":      true,
		"ReadFilterConfig":          true,
		"LastCompileResult":         true,
		"UpdatePolicyScheduleState": true,
	}
	for name := range forbidden {
		if _, ok := typ.MethodByName(name); ok {
			t.Fatalf("RuntimeDataPlane exposes BPF-shaped method %s", name)
		}
	}
}

func TestOperatorSurfacesUseApplyResultMetadata(t *testing.T) {
	roots := []string{"../api", "../cli", "../grpcapi", "../daemon"}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if strings.Contains(string(data), "LastCompileResult(") {
				t.Fatalf("%s still reads LastCompileResult; use LastApplyResult metadata instead", path)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
}

func TestManagerApplyConfigReturnsRetiredError(t *testing.T) {
	m := New()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if res, err := m.ApplyConfig(context.Background(), &config.Config{}); res != nil || !errors.Is(err, ErrEBPFBackendRetired) {
		t.Fatalf("ApplyConfig(active ctx) = (%v, %v), want (nil, ErrEBPFBackendRetired)", res, err)
	}
	if res, err := m.ApplyConfig(ctx, nil); res != nil || !errors.Is(err, ErrEBPFBackendRetired) {
		t.Fatalf("ApplyConfig(canceled ctx) = (%v, %v), want (nil, ErrEBPFBackendRetired)", res, err)
	}
	if got := m.LastApplyResult(); got != nil {
		t.Fatalf("LastApplyResult after retired apply = %+v, want nil", got)
	}
}
