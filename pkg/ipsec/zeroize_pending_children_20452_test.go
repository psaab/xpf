package ipsec

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// TestCheckAndEraseConnStateRejectsPendingInitiateChildren20452 verifies that
// a durable state file holding only pending_initiate_children fails
// CheckConnStateEmpty and is preserved verbatim by EraseConnStateIfEmpty, and
// that every durable field on connState blocks emptiness (#20452).
func TestCheckAndEraseConnStateRejectsPendingInitiateChildren20452(t *testing.T) {
	t.Run("pending_initiate_children only blocks check and erase", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "conn_state.json")
		raw := []byte("{\"loaded\":[],\"pending_terminate\":[],\"pending_initiate_children\":[\"vpn-deferred\"]}\n")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatalf("write state: %v", err)
		}
		if err := CheckConnStateEmpty(path); err == nil {
			t.Fatal("CheckConnStateEmpty returned nil for pending_initiate_children-only state (#20452)")
		}
		if err := EraseConnStateIfEmpty(path); err == nil {
			t.Fatal("EraseConnStateIfEmpty erased pending_initiate_children-only state (#20452)")
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("state file missing after refused erase: %v", err)
		}
		if !bytes.Equal(after, raw) {
			t.Fatalf("state file mutated on refused erase: got %q, want %q", after, raw)
		}
	})

	t.Run("every connState field independently blocks emptiness", func(t *testing.T) {
		rt := reflect.TypeOf(connState{})
		for i := 0; i < rt.NumField(); i++ {
			field := rt.Field(i)
			var st connState
			fv := reflect.ValueOf(&st).Elem().Field(i)
			switch fv.Kind() {
			case reflect.Slice:
				s := reflect.MakeSlice(fv.Type(), 1, 1)
				s.Index(0).SetString("item-" + field.Name)
				fv.Set(s)
			case reflect.Map:
				m := reflect.MakeMap(fv.Type())
				m.SetMapIndex(reflect.ValueOf("k-"+field.Name), reflect.ValueOf("v-"+field.Name))
				fv.Set(m)
			default:
				t.Fatalf("unexpected connState field kind %s for %s; update test generator", fv.Kind(), field.Name)
			}

			dir := t.TempDir()
			path := filepath.Join(dir, "conn_state.json")
			data, err := json.Marshal(st)
			if err != nil {
				t.Fatalf("marshal %s: %v", field.Name, err)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatalf("write %s: %v", field.Name, err)
			}
			if err := CheckConnStateEmpty(path); err == nil {
				t.Errorf("CheckConnStateEmpty passed with non-empty field %s (%s)", field.Name, string(data))
			}
			if err := EraseConnStateIfEmpty(path); err == nil {
				t.Errorf("EraseConnStateIfEmpty erased file with non-empty field %s", field.Name)
			}
			if _, err := os.Stat(path); err != nil {
				t.Errorf("file disappeared after refused erase for field %s: %v", field.Name, err)
			}
		}
	})

	t.Run("genuinely empty connState passes and erases", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "conn_state.json")
		data, err := json.Marshal(connState{Loaded: []string{}, Pending: []string{}})
		if err != nil {
			t.Fatalf("marshal empty: %v", err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write empty: %v", err)
		}
		if err := CheckConnStateEmpty(path); err != nil {
			t.Fatalf("CheckConnStateEmpty on genuinely empty state: %v", err)
		}
		if err := EraseConnStateIfEmpty(path); err != nil {
			t.Fatalf("EraseConnStateIfEmpty on genuinely empty state: %v", err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("expected empty state file removed, stat err=%v", err)
		}
	})
}
