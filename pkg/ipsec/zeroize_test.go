package ipsec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/fsatomic"
)

func TestEraseConnStateIfEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ipsec-conn-state.json")
	if err := os.WriteFile(path, []byte(`{"loaded":[],"pending_terminate":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EraseConnStateIfEmpty(path); err != nil {
		t.Fatalf("erase trusted-empty state: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("trusted-empty state survived: %v", err)
	}
}

func TestEraseConnStateIfEmptyPreservesTeardownDebt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ipsec-conn-state.json")
	state := `{"loaded":["site-a"],"pending_terminate":["site-b"]}`
	if err := os.WriteFile(path, []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EraseConnStateIfEmpty(path); err == nil {
		t.Fatal("non-empty connection state must refuse erasure")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != state {
		t.Fatalf("failed erase changed teardown authority: body=%q err=%v", got, err)
	}
}

func TestEraseConnStateIfEmptyPreservesDeferredReinitiationDebt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ipsec-conn-state.json")
	state := `{"loaded":[],"pending_terminate":[],"pending_reinitiate":["site-a"]}`
	if err := os.WriteFile(path, []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EraseConnStateIfEmpty(path); err == nil {
		t.Fatal("pending deferred re-initiation must refuse erasure")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != state {
		t.Fatalf("failed erase changed deferred-initiation authority: body=%q err=%v", got, err)
	}
}

func TestEraseConnStateIfEmptyRemovesCrashTemps(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ipsec-conn-state.json")
	if err := os.WriteFile(path, []byte(`{"loaded":[],"pending_terminate":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	temp := filepath.Join(dir, fsatomic.TempPrefix(path)+"12345")
	if err := os.WriteFile(temp, []byte(`{"loaded":["site-a"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, fsatomic.TempPrefix("unrelated.json")+"1")
	if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EraseConnStateIfEmpty(path); err != nil {
		t.Fatalf("erase with crash temp: %v", err)
	}
	if _, err := os.Lstat(temp); !os.IsNotExist(err) {
		t.Fatalf("crash temp survived: %v", err)
	}
	if _, err := os.Lstat(other); err != nil {
		t.Fatalf("another writer's temp must survive: %v", err)
	}
}

// RED on revert: unlinking before the census destroys the nlink evidence,
// so a retry succeeds while the sibling retains the bytes.
func TestEraseConnStateIfEmptyRefusesHardlinkedStore10769(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ipsec-conn-state.json")
	if err := os.WriteFile(path, []byte(`{"loaded":[],"pending_terminate":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sibling := filepath.Join(dir, "sibling.json")
	if err := os.Link(path, sibling); err != nil {
		t.Fatalf("hardlink plant: %v", err)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		var linkErr *configstore.FactoryResetHardlinkError
		if err := EraseConnStateIfEmpty(path); !errors.As(err, &linkErr) {
			t.Fatalf("attempt %d: expected FactoryResetHardlinkError, got %v", attempt, err)
		}
		for _, p := range []string{path, sibling} {
			if _, serr := os.Lstat(p); serr != nil {
				t.Fatalf("attempt %d: refusal must remove nothing, %s stat err=%v", attempt, p, serr)
			}
		}
	}
}

func TestEraseConnStateIfEmptyRefusesHardlinkedTemp10769(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ipsec-conn-state.json")
	if err := os.WriteFile(path, []byte(`{"loaded":[],"pending_terminate":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	temp := filepath.Join(dir, fsatomic.TempPrefix(path)+"1")
	if err := os.WriteFile(temp, []byte(`{"orphan":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sibling := filepath.Join(dir, "sibling.tmp")
	if err := os.Link(temp, sibling); err != nil {
		t.Fatalf("hardlink plant: %v", err)
	}
	var linkErr *configstore.FactoryResetHardlinkError
	if err := EraseConnStateIfEmpty(path); !errors.As(err, &linkErr) {
		t.Fatalf("expected FactoryResetHardlinkError, got %v", err)
	}
	for _, p := range []string{temp, sibling} {
		if _, serr := os.Lstat(p); serr != nil {
			t.Fatalf("refusal must remove nothing, %s stat err=%v", p, serr)
		}
	}
}

func TestEraseConnStateIfEmptyRemovesRealLeakedTemp17293(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ipsec-conn-state.json")
	if err := os.WriteFile(path, []byte(`{"loaded":[],"pending_terminate":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var leaked string
	stash := filepath.Join(t.TempDir(), "stashed-temp")
	restore := fsatomic.SetRenameFileForTesting(func(oldpath, newpath string) error {
		leaked = oldpath
		if err := os.Rename(oldpath, stash); err != nil {
			return fmt.Errorf("stash temp: %w", err)
		}
		return errors.New("simulated crash before rename")
	})
	werr := fsatomic.WriteFileDurable(path, []byte(`{"loaded":["site-a"]}`), 0o600)
	restore()
	if werr == nil || leaked == "" {
		t.Fatalf("expected failed rename to produce a leaked temp, err=%v leaked=%q", werr, leaked)
	}
	if err := os.Rename(stash, leaked); err != nil {
		t.Fatalf("restore leaked temp: %v", err)
	}
	if err := EraseConnStateIfEmpty(path); err != nil {
		t.Fatalf("EraseConnStateIfEmpty: %v", err)
	}
	if _, err := os.Lstat(leaked); !os.IsNotExist(err) {
		t.Fatalf("real leaked fsatomic temp %s survived: %v", leaked, err)
	}
}
