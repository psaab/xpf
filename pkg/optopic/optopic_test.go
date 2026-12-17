package optopic

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// Registry-internal invariants. The cross-check against the actual handler
// dispatch lives in pkg/grpcapi (an independent source scrape); these tests
// pin only what this package itself guarantees, so they cannot become the
// registry grading its own homework.

// validateEntryTypeIsMetadataOnly rejects any struct containing callable,
// channel, pointer, or interface fields so an Entry can never silently gain a
// handler or behavioral reference (#20904).
func validateEntryTypeIsMetadataOnly(rt reflect.Type) error {
	if rt.Kind() != reflect.Struct {
		return fmt.Errorf("expected struct type, got %s", rt.Kind())
	}
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		ft := f.Type
		switch ft.Kind() {
		case reflect.Func, reflect.Chan, reflect.Ptr, reflect.UnsafePointer, reflect.Interface:
			return fmt.Errorf("Entry field %q has non-metadata kind %s (%s)", f.Name, ft.Kind(), ft)
		case reflect.Slice, reflect.Array, reflect.Map:
			elem := ft.Elem()
			switch elem.Kind() {
			case reflect.Func, reflect.Chan, reflect.Ptr, reflect.UnsafePointer, reflect.Interface:
				return fmt.Errorf("Entry field %q element has non-metadata kind %s (%s)", f.Name, elem.Kind(), elem)
			}
		case reflect.Struct:
			if err := validateEntryTypeIsMetadataOnly(ft); err != nil {
				return fmt.Errorf("Entry field %q: %w", f.Name, err)
			}
		}
	}
	return nil
}

func TestRegistryHasNoHandlerValues16136(t *testing.T) {
	// Metadata-only split: an Entry is pure data. Reflect on Entry's actual
	// field schema so adding a handler/func/pointer/interface field fails this
	// assertion (#20904).
	if err := validateEntryTypeIsMetadataOnly(reflect.TypeOf(Entry{})); err != nil {
		t.Fatalf("Entry violates metadata-only invariant: %v", err)
	}
	// Negative mutation proof: a struct with a func field must fail the check.
	type entryWithHandler struct {
		Entry
		Handler func()
	}
	if err := validateEntryTypeIsMetadataOnly(reflect.TypeOf(entryWithHandler{})); err == nil {
		t.Fatal("validateEntryTypeIsMetadataOnly failed to reject added func field")
	}

	for _, e := range append(ShowTextEntries(), SystemActionEntries()...) {
		if e.Key == "" {
			t.Error("entry with empty key")
		}
		if e.Command == "" {
			t.Errorf("entry %q has no canonical command; an uncommanded topic/verb must be a named absence, not an empty string", e.Key)
		}
	}
}

func TestShowTextLookupExactThenPrefix16136(t *testing.T) {
	if e, ok := LookupShowText("version"); !ok || e.Permission != config.PermView || e.Command != "show version" {
		t.Fatalf("version = (%+v,%v), want view/show version", e, ok)
	}
	if e, ok := LookupShowText("route-table:inet.0"); !ok || e.Key != "route-table:" {
		t.Fatalf("route-table:inet.0 resolved to %q (ok=%v), want the route-table: prefix rule", e.Key, ok)
	}
	if e, ok := LookupShowText("test-policy:from=a,to=b"); !ok || e.Permission != config.PermControl {
		t.Fatalf("test-policy: priced %+v (ok=%v), want PermControl", e, ok)
	}
	if _, ok := LookupShowText("zzbogus-topic"); ok {
		t.Fatal("unknown topic resolved; unknown must stay unregistered so callers price it strict")
	}
	// A bare prefix key itself resolves (the dispatcher's prefix arm fires
	// on the packed form; the key alone is the rule's name).
	if _, ok := LookupShowText("route-table:"); !ok {
		t.Fatal("prefix key route-table: does not resolve to its own rule")
	}
}

// #17108: ShowTextCommand is the one topic→command resolution both gates
// use. RED-on-revert: an exact-only body makes every packed (prefix-key)
// topic below unresolvable.
func TestShowTextCommand17108(t *testing.T) {
	for topic, want := range map[string]string{
		"version":            "show version",
		"route-table:":       "show route table",
		"route-table:inet.0": "show route table",
		"log:messages":       "show log",
		"test-policy:from=a": "test policy",
		"chassis-forwarding": "show chassis forwarding",
	} {
		if got, ok := ShowTextCommand(topic); !ok || got != want {
			t.Errorf("ShowTextCommand(%q) = (%q,%v), want (%q,true)", topic, got, ok, want)
		}
		// The command helper must agree with the priced entry.
		e, ok := LookupShowText(topic)
		if !ok || e.Command != want {
			t.Errorf("LookupShowText(%q) = (%q,%v), disagreeing with ShowTextCommand", topic, e.Command, ok)
		}
	}
	if got, ok := ShowTextCommand("zzbogus-topic-17108"); ok || got != "" {
		t.Errorf("ShowTextCommand(unknown) = (%q,%v), want (\"\",false) — unmapped must stay deny", got, ok)
	}
	// Every registered key resolves to its own command; every prefix key
	// also resolves key+"x" to the same command.
	for _, e := range ShowTextEntries() {
		if got, ok := ShowTextCommand(e.Key); !ok || got != e.Command {
			t.Errorf("ShowTextCommand(%q) = (%q,%v), want (%q,true)", e.Key, got, ok, e.Command)
		}
		if e.IsPrefix() {
			if got, ok := ShowTextCommand(e.Key + "x"); !ok || got != e.Command {
				t.Errorf("ShowTextCommand(%q) = (%q,%v), want (%q,true)", e.Key+"x", got, ok, e.Command)
			}
		}
	}
}

func TestSystemActionLookupAndPrefixPrice16136(t *testing.T) {
	if e, ok := LookupSystemAction("reboot"); !ok || e.Permission != config.PermMaint {
		t.Fatalf("reboot = (%+v,%v), want PermMaint", e, ok)
	}
	if e, ok := LookupSystemAction("clear-arp"); !ok || e.Permission != config.PermClear || e.IsPrefix() {
		t.Fatalf("clear-arp = (%+v,%v), want an exact PermClear entry", e, ok)
	}
	if e, ok := LookupSystemAction("clear-persistent-nat"); !ok || !e.FabricAllowed {
		t.Fatalf("clear-persistent-nat fabric=%v ok=%v, want the one fabric-admitted exact verb", e.FabricAllowed, ok)
	}
	// Prefix families resolve through the same lookup.
	if e, ok := LookupSystemAction("userspace-queue:3:arm"); !ok || e.Permission != config.PermMaint {
		t.Fatalf("userspace-queue:3:arm = (%+v,%v), want the PermMaint prefix family", e, ok)
	}
	if _, ok := LookupSystemAction("a-verb-nobody-has-written-yet"); ok {
		t.Fatal("unknown verb resolved; it must fall to the caller's PermMaint default")
	}
}

func TestFabricAdmissionIsNarrow16136(t *testing.T) {
	var show []string
	for _, e := range ShowTextEntries() {
		if e.FabricAllowed {
			show = append(show, e.Key)
		}
	}
	if len(show) != 1 || show[0] != "chassis-forwarding" {
		t.Fatalf("fabric-admitted ShowText topics = %v, want exactly [chassis-forwarding]", show)
	}
	var verbs []string
	for _, e := range SystemActionEntries() {
		if e.FabricAllowed {
			verbs = append(verbs, e.Key)
		}
	}
	if len(verbs) != 1 || verbs[0] != "clear-persistent-nat" {
		t.Fatalf("fabric-admitted SystemAction verbs = %v, want exactly [clear-persistent-nat]", verbs)
	}
}

func TestEntriesAreCopies16136(t *testing.T) {
	checkFreshCopy := func(name string, list func() []Entry, lookup func(string) (Entry, bool)) {
		t.Helper()
		a := list()
		if len(a) == 0 {
			t.Fatalf("no %s entries", name)
		}
		// Sorted by key, so diffs and censuses are deterministic.
		for i := 1; i < len(a); i++ {
			if a[i-1].Key > a[i].Key {
				t.Fatalf("%s entries not sorted: %q before %q", name, a[i-1].Key, a[i].Key)
			}
		}
		orig := a[0]
		a[0].Key = "mutated"
		defer func() { a[0] = orig }()
		if _, ok := lookup("mutated"); ok {
			t.Fatalf("%s: mutating returned slice changed registry lookups", name)
		}
		// #20904: Re-read the enumeration itself so returning the internal
		// `all` slice directly fails this assertion.
		b := list()
		if len(b) != len(a) || b[0].Key != orig.Key || b[0].Key == "mutated" {
			t.Fatalf("%s: mutating returned slice mutated subsequent enumeration: got %q, want %q", name, b[0].Key, orig.Key)
		}
	}
	checkFreshCopy("ShowTextEntries", ShowTextEntries, LookupShowText)
	checkFreshCopy("SystemActionEntries", SystemActionEntries, LookupSystemAction)
}

func TestPrefixPermissionsEnumerateHandlerFamilies16136(t *testing.T) {
	fams := SystemActionPrefixPermissions()
	if len(fams) != 7 {
		t.Fatalf("prefix families = %d, want 7 (3 failover + 4 userspace)", len(fams))
	}
	for _, e := range fams {
		if !e.IsPrefix() || e.Permission != config.PermMaint {
			t.Errorf("prefix family %+v: want a ':' prefix at PermMaint", e)
		}
	}
	if AttestArmPermission != config.PermAll {
		t.Errorf("attest arm priced %v, want PermAll", AttestArmPermission)
	}
}
