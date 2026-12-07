package configstore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestReadActiveReadOnly_19402(t *testing.T) {
	t.Run("missing dir returns nil without creating dir", func(t *testing.T) {
		dbDir := filepath.Join(t.TempDir(), ".configdb")
		tree, err := ReadActiveReadOnly(dbDir)
		if err != nil {
			t.Fatalf("ReadActiveReadOnly(missing): unexpected error: %v", err)
		}
		if tree != nil {
			t.Fatalf("ReadActiveReadOnly(missing): got non-nil tree")
		}
		if _, serr := os.Stat(dbDir); !os.IsNotExist(serr) {
			t.Fatalf("ReadActiveReadOnly created missing dir %s (err=%v)", dbDir, serr)
		}
	})

	t.Run("empty dir returns nil without chmod or temp sweep", func(t *testing.T) {
		dbDir := filepath.Join(t.TempDir(), ".configdb")
		if err := os.MkdirAll(dbDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dbDir, 0o755); err != nil {
			t.Fatal(err)
		}
		// fsatomic temp name that NewDB would sweep; ReadActiveReadOnly must not.
		tmpFile := filepath.Join(dbDir, ".active.json.tmp-19402")
		if err := os.WriteFile(tmpFile, []byte("keep-me"), 0o600); err != nil {
			t.Fatal(err)
		}

		tree, err := ReadActiveReadOnly(dbDir)
		if err != nil {
			t.Fatalf("ReadActiveReadOnly(empty): unexpected error: %v", err)
		}
		if tree != nil {
			t.Fatalf("ReadActiveReadOnly(empty): got non-nil tree")
		}
		fi, err := os.Stat(dbDir)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != 0o755 {
			t.Fatalf("ReadActiveReadOnly mutated dir mode: got %04o, want 0755", got)
		}
		if _, err := os.Stat(tmpFile); err != nil {
			t.Fatalf("ReadActiveReadOnly swept temp file %s: %v", tmpFile, err)
		}
	})

	t.Run("reads plaintext and encrypted active configs", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			text      string
			wantHost  string
			encrypted bool
		}{
			{
				name:     "plaintext",
				text:     "system { host-name ro-plain; }\n",
				wantHost: "ro-plain",
			},
			{
				name:      "encrypted",
				text:      "system { host-name ro-enc; master-password { pseudorandom-function hmac-sha256; } }\n",
				wantHost:  "ro-enc",
				encrypted: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dbDir := filepath.Join(t.TempDir(), ".configdb")
				tree, errs := config.NewParser(tc.text).Parse()
				if len(errs) > 0 {
					t.Fatalf("parse: %v", errs)
				}
				db, err := NewDB(dbDir)
				if err != nil {
					t.Fatalf("NewDB: %v", err)
				}
				if err := db.WriteActive(tree); err != nil {
					t.Fatalf("WriteActive: %v", err)
				}
				if tc.encrypted {
					raw, rerr := os.ReadFile(ActiveDBPath(dbDir))
					if rerr != nil {
						t.Fatal(rerr)
					}
					if !strings.Contains(string(raw), "xpf-master-password-v1") {
						t.Fatalf("expected encrypted on-disk envelope, got: %q", string(raw))
					}
					if _, kerr := os.Stat(filepath.Join(dbDir, "master.key")); kerr != nil {
						t.Fatalf("expected master.key alongside encrypted active.json: %v", kerr)
					}
				}
				got, err := ReadActiveReadOnly(dbDir)
				if err != nil {
					t.Fatalf("ReadActiveReadOnly: %v", err)
				}
				if got == nil {
					t.Fatal("ReadActiveReadOnly returned nil tree")
				}
				cfg, err := config.CompileConfigLenient(got)
				if err != nil {
					t.Fatalf("CompileConfigLenient: %v", err)
				}
				if cfg.System.HostName != tc.wantHost {
					t.Fatalf("HostName = %q, want %q", cfg.System.HostName, tc.wantHost)
				}
			})
		}
	})

	t.Run("missing master key fails closed", func(t *testing.T) {
		dbDir := filepath.Join(t.TempDir(), ".configdb")
		tree, errs := config.NewParser("system { host-name enc-nokey; master-password { pseudorandom-function hmac-sha256; } }\n").Parse()
		if len(errs) > 0 {
			t.Fatalf("parse: %v", errs)
		}
		db, err := NewDB(dbDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.WriteActive(tree); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dbDir, "master.key")); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadActiveReadOnly(dbDir); err == nil {
			t.Fatal("expected missing master.key to fail closed")
		}
	})

	t.Run("invalid dbDir, symlink/FIFO/empty/oversized/too-new active.json fail closed", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(root, "link")
		if err := os.Symlink(realDir, link); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadActiveReadOnly(link); !errors.Is(err, ErrConfigDBDirInvalid) {
			t.Fatalf("symlinked dir err = %v, want ErrConfigDBDirInvalid", err)
		}
		reg := filepath.Join(root, "file")
		if err := os.WriteFile(reg, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadActiveReadOnly(reg); !errors.Is(err, ErrConfigDBDirInvalid) {
			t.Fatalf("non-dir err = %v, want ErrConfigDBDirInvalid", err)
		}
		if _, err := ReadActiveReadOnly(""); !errors.Is(err, ErrConfigDBDirInvalid) {
			t.Fatalf("empty dir err = %v, want ErrConfigDBDirInvalid", err)
		}

		// Symlinked active.json
		symDir := filepath.Join(root, "sym-active")
		if err := os.MkdirAll(symDir, 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(root, "real-active.json")
		if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, ActiveDBPath(symDir)); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadActiveReadOnly(symDir); err == nil {
			t.Fatal("expected symlinked active.json to fail closed")
		}

		// FIFO active.json
		fifoDir := filepath.Join(root, "fifo-active")
		if err := os.MkdirAll(fifoDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(ActiveDBPath(fifoDir), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadActiveReadOnly(fifoDir); err == nil {
			t.Fatal("expected FIFO active.json to fail closed")
		}

		// Empty active.json
		emptyFileDir := filepath.Join(root, "empty-file")
		if err := os.MkdirAll(emptyFileDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ActiveDBPath(emptyFileDir), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadActiveReadOnly(emptyFileDir); err == nil {
			t.Fatal("expected empty active.json to fail closed")
		}

		// Oversized active.json (> MaxConfigSize)
		bigDir := filepath.Join(root, "big-file")
		if err := os.MkdirAll(bigDir, 0o700); err != nil {
			t.Fatal(err)
		}
		bigBody := bytes.Repeat([]byte(" "), MaxConfigSize+1)
		if err := os.WriteFile(ActiveDBPath(bigDir), bigBody, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadActiveReadOnly(bigDir); err == nil {
			t.Fatal("expected oversized active.json to fail closed")
		}

		// Too-new envelope
		newDir := filepath.Join(root, "too-new")
		if err := os.MkdirAll(newDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ActiveDBPath(newDir),
			[]byte("#xpf-config-envelope v=99 writer=future ast=1 min-reader=99 rollback-fmt=1 committed=1\n{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadActiveReadOnly(newDir); err == nil {
			t.Fatal("expected too-new envelope to fail closed")
		}
	})

	t.Run("HasHistoryArtifactsReadOnly detects surviving #10297 markers", func(t *testing.T) {
		root := t.TempDir()
		missing := filepath.Join(root, "absent")
		if has, err := HasHistoryArtifactsReadOnly(missing); err != nil || has {
			t.Fatalf("missing dir = (%v, %v), want (false, nil)", has, err)
		}
		empty := filepath.Join(root, "empty")
		if err := os.MkdirAll(empty, 0o700); err != nil {
			t.Fatal(err)
		}
		if has, err := HasHistoryArtifactsReadOnly(empty); err != nil || has {
			t.Fatalf("empty dir = (%v, %v), want (false, nil)", has, err)
		}
		for _, name := range historyArtifactNames {
			d := filepath.Join(root, "with-"+name)
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, name), []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if has, err := HasHistoryArtifactsReadOnly(d); err != nil || !has {
				t.Fatalf("dir with %s = (%v, %v), want (true, nil)", name, has, err)
			}
		}
	})
}
