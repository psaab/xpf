package configstore

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #8597 / #17287 (R4-Q27-02) — every authoritative file read in
// pkg/configstore/** (including pkg/configstore/journal/**) must route through
// OpenRegularNoFollow / ReadBoundedFile / ReadBoundedPrefix (which open with
// O_NONBLOCK|O_NOFOLLOW and verify IsRegular before reading).
//
// Previously (#8597) this guard was a literal line scan for "os.ReadFile(" over
// *.go in the top-level package only, which missed raw os.Open readers
// (readFilePrefix, hasFactoryResetPendingMarker, adoptPublishedMasterKey) and
// omitted pkg/configstore/journal/**. #17287 replaces it with a go/parser +
// go/ast canary walking the full pkg/configstore tree (filesystem-only, no
// .git dependency) flagging os.Open, os.ReadFile, and os.OpenFile outside
// bounded_read.go.

// allowedDirectOsReadFunctions_17287 is the explicit, receiver-aware allowlist
// for direct os.Open / os.ReadFile / os.OpenFile references (both calls and
// function-value expressions) inside pkg/configstore/**.
// Key format: "<rel-dir>::[RecvType.]func" (matching pkg/fsatomic canaries).
//
// ONLY directory handles and O_APPEND|O_CREATE|O_RDWR write-mode seams belong
// here (OpenRegularNoFollow is read-only and rejects directories by design).
// Never allowlist a regular-file reader here — route it through
// OpenRegularNoFollow, ReadBoundedFile, or ReadBoundedPrefix instead.
var allowedDirectOsReadFunctions_17287 = map[string]string{
	// NewDB opens the .configdb directory itself with O_RDONLY|O_NOFOLLOW|O_NONBLOCK
	// solely to fstat IsDir() and fchmod 0700 without a path race (#9897 F-037).
	".::NewDB": "directory handle for fstat(IsDir)+fchmod(0700) on .configdb (#9897)",
	// Journal.New wires the append-write openFile seam (O_APPEND|O_CREATE|O_RDWR|O_NOFOLLOW + IsRegular).
	"journal::New": "append-write openFile seam initializer (O_APPEND|O_CREATE|O_RDWR|O_NOFOLLOW)",
	// Journal.appendLocked defaults nil openFile to os.OpenFile for append-only writes with O_NOFOLLOW+IsRegular.
	"journal::Journal.appendLocked": "append-write openFile seam default (O_APPEND|O_CREATE|O_RDWR|O_NOFOLLOW)",
}

var forbiddenOsReadCalls_17287 = map[string]bool{
	"Open":     true,
	"ReadFile": true,
	"OpenFile": true,
}

type boundedReadScanResult struct {
	scanned        int
	scannedJournal int
	violations     []string
	allowedHits    map[string]int
}

func scanBoundedReadTree(root string) (boundedReadScanResult, error) {
	res := boundedReadScanResult{
		allowedHits: make(map[string]int),
	}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		res.scanned++
		if strings.HasPrefix(rel, "journal/") {
			res.scannedJournal++
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		viols, hits, perr := scanBoundedReadFile(rel, src)
		if perr != nil {
			return perr
		}
		res.violations = append(res.violations, viols...)
		for k, n := range hits {
			res.allowedHits[k] += n
		}
		return nil
	})
	return res, err
}

func scanBoundedReadFile(relPath string, src []byte) (violations []string, allowedHits map[string]int, err error) {
	allowedHits = make(map[string]int)
	fset := token.NewFileSet()
	f, perr := parser.ParseFile(fset, relPath, src, 0)
	if perr != nil {
		return nil, nil, fmt.Errorf("parse %s: %w", relPath, perr)
	}
	osAliases := make(map[string]bool)
	for _, imp := range f.Imports {
		ip, uerr := strconv.Unquote(imp.Path.Value)
		if uerr != nil || ip != "os" {
			continue
		}
		alias := "os"
		if imp.Name != nil {
			alias = imp.Name.Name
			if alias == "." {
				violations = append(violations,
					fmt.Sprintf("%s: dot-import of os defeats the bounded-read canary", relPath))
				return violations, allowedHits, nil
			}
			if alias == "_" {
				continue
			}
		}
		osAliases[alias] = true
	}
	if len(osAliases) == 0 {
		return nil, allowedHits, nil
	}

	relDir := filepath.ToSlash(filepath.Dir(relPath))
	checkNode := func(node ast.Node, scopeKey string) {
		ast.Inspect(node, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || !osAliases[id.Name] {
				return true
			}
			if !forbiddenOsReadCalls_17287[sel.Sel.Name] {
				return true
			}
			if _, allowed := allowedDirectOsReadFunctions_17287[scopeKey]; allowed {
				allowedHits[scopeKey]++
				return true
			}
			pos := fset.Position(sel.Pos())
			violations = append(violations,
				fmt.Sprintf("%s:%d (%s): direct %s.%s reference — use OpenRegularNoFollow / ReadBoundedFile / ReadBoundedPrefix",
					relPath, pos.Line, scopeKey, id.Name, sel.Sel.Name))
			return true
		})
	}

	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body == nil {
				continue
			}
			scopeKey := relDir + "::" + funcDeclKey(d)
			checkNode(d.Body, scopeKey)
		case *ast.GenDecl:
			scopeKey := relDir + "::<pkg-init>"
			checkNode(d, scopeKey)
		}
	}
	return violations, allowedHits, nil
}

func funcDeclKey(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	t := fn.Recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	if idx, ok := t.(*ast.IndexExpr); ok {
		t = idx.X
	}
	if idxList, ok := t.(*ast.IndexListExpr); ok {
		t = idxList.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}

// TestNoUnboundedAuthoritativeReadRemains_8597 is the AST canary enforcing
// that NO production file under pkg/configstore/** (including journal/**)
// calls os.Open, os.ReadFile, or os.OpenFile outside bounded_read.go, except
// the explicit directory-handle allowlist.
func TestNoUnboundedAuthoritativeReadRemains_8597(t *testing.T) {
	res, err := scanBoundedReadTree(".")
	if err != nil {
		t.Fatalf("scanBoundedReadTree: %v", err)
	}
	if res.scanned == 0 {
		t.Fatal("the AST canary scanned no files; the walk is wrong, not the package clean")
	}
	if res.scannedJournal == 0 {
		t.Fatal("the AST canary did not scan pkg/configstore/journal/**; subpackage coverage is broken")
	}
	for key := range allowedDirectOsReadFunctions_17287 {
		if res.allowedHits[key] == 0 {
			t.Errorf("allowlist entry %q had 0 hits — remove stale exemption", key)
		}
	}
	if len(res.violations) > 0 {
		t.Errorf("raw os.Open / os.ReadFile / os.OpenFile call(s) in pkg/configstore/** "+
			"— use OpenRegularNoFollow / ReadBoundedFile / ReadBoundedPrefix (#8597/#17287):\n  %s",
			strings.Join(res.violations, "\n  "))
	}
}

// TestBoundedReadCanaryCatchesMutation_17287 is the mutation self-test for the
// AST canary: re-adding os.Open in readFilePrefix (the exact #17287 regression
// class) MUST turn the canary RED, along with os.ReadFile, os.OpenFile,
// aliased os imports, and violations under journal/. Comments mentioning
// os.Open must NOT false-positive.
func TestBoundedReadCanaryCatchesMutation_17287(t *testing.T) {
	t.Run("mutated crypto.go readFilePrefix with os.Open turns canary RED", func(t *testing.T) {
		src, err := os.ReadFile("crypto.go")
		if err != nil {
			t.Fatalf("read crypto.go: %v", err)
		}
		target := "return ReadBoundedPrefix(path, n)"
		if !strings.Contains(string(src), target) {
			t.Fatalf("crypto.go no longer contains %q; update mutation anchor", target)
		}
		mutated := strings.Replace(string(src), target, "f, err := os.Open(path); if err != nil { return nil, err }; _ = f.Close(); return nil, nil", 1)
		viols, _, err := scanBoundedReadFile("crypto.go", []byte(mutated))
		if err != nil {
			t.Fatalf("scan mutated crypto.go: %v", err)
		}
		if len(viols) == 0 {
			t.Fatal("AST canary stayed GREEN after re-adding os.Open in crypto.go readFilePrefix")
		}
		joined := strings.Join(viols, "\n")
		if !strings.Contains(joined, "readFilePrefix") || !strings.Contains(joined, "os.Open") {
			t.Fatalf("violation did not name readFilePrefix / os.Open: %s", joined)
		}
	})

	t.Run("catches os.ReadFile, os.OpenFile, aliased os, and journal subpackage", func(t *testing.T) {
		cases := []struct {
			rel  string
			src  string
			want string
		}{
			{
				rel:  "synthetic_readfile.go",
				src:  "package configstore\nimport \"os\"\nfunc f(p string) ([]byte, error) { return os.ReadFile(p) }\n",
				want: "os.ReadFile",
			},
			{
				rel:  "synthetic_openfile.go",
				src:  "package configstore\nimport \"os\"\nfunc f(p string) (*os.File, error) { return os.OpenFile(p, 0, 0) }\n",
				want: "os.OpenFile",
			},
			{
				rel:  "synthetic_alias.go",
				src:  "package configstore\nimport myos \"os\"\nfunc f(p string) (*myos.File, error) { return myos.Open(p) }\n",
				want: "myos.Open",
			},
			{
				rel:  "journal/synthetic_journal.go",
				src:  "package journal\nimport \"os\"\nfunc f(p string) (*os.File, error) { return os.Open(p) }\n",
				want: "journal/synthetic_journal.go",
			},
			{
				rel:  "synthetic_funcval.go",
				src:  "package configstore\nimport \"os\"\nvar fn = os.Open\n",
				want: "os.Open",
			},
			{
				rel:  "synthetic_multi_import.go",
				src:  "package configstore\nimport (\n\t\"os\"\n\t_ \"os\"\n)\nfunc f(p string) (*os.File, error) { return os.Open(p) }\n",
				want: "os.Open",
			},
		}
		for _, tc := range cases {
			viols, _, err := scanBoundedReadFile(tc.rel, []byte(tc.src))
			if err != nil {
				t.Fatalf("scan %s: %v", tc.rel, err)
			}
			if len(viols) == 0 || !strings.Contains(strings.Join(viols, "\n"), tc.want) {
				t.Errorf("%s: got violations %v, want substring %q", tc.rel, viols, tc.want)
			}
		}
	})

	t.Run("comments mentioning os.Open do not false-positive", func(t *testing.T) {
		src := "package configstore\nimport \"os\"\n// Never call os.Open or os.ReadFile directly.\nvar _ = os.ErrNotExist\n"
		viols, _, err := scanBoundedReadFile("comment_only.go", []byte(src))
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		if len(viols) != 0 {
			t.Fatalf("comment triggered false-positive violation: %v", viols)
		}
	})
}

// TestBoundedReadersRefuseSymlinkAndFIFO_17287 verifies behaviorally that
// every reader migrated in #17287 refuses symlinks and FIFOs without hanging,
// adoptPublishedMasterKey fsyncs through its single opened fd, and
// ReadActiveEnvelopeHeader enforces the bounded-header contract for pkg/upgrade.
func TestBoundedReadersRefuseSymlinkAndFIFO_17287(t *testing.T) {
	dir := t.TempDir()

	realFile := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(realFile, []byte(FactoryResetPendingPrefix+"payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(dir, "sym.txt")
	if err := os.Symlink(realFile, symPath); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(dir, "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	t.Run("ReadBoundedPrefix handles short, exact, long, symlink, FIFO", func(t *testing.T) {
		short, err := ReadBoundedPrefix(realFile, 4096)
		if err != nil || string(short) != FactoryResetPendingPrefix+"payload" {
			t.Fatalf("short prefix = (%q, %v)", short, err)
		}
		capped, err := ReadBoundedPrefix(realFile, len(FactoryResetPendingPrefix))
		if err != nil || string(capped) != FactoryResetPendingPrefix {
			t.Fatalf("capped prefix = (%q, %v)", capped, err)
		}
		if _, err := ReadBoundedPrefix(symPath, 32); err == nil {
			t.Fatal("ReadBoundedPrefix followed symlink")
		}
		if _, err := ReadBoundedPrefix(fifoPath, 32); err == nil {
			t.Fatal("ReadBoundedPrefix accepted FIFO")
		}
	})

	t.Run("readFilePrefix refuses symlink and FIFO", func(t *testing.T) {
		if _, err := readFilePrefix(symPath, 32); err == nil {
			t.Fatal("readFilePrefix followed symlink")
		}
		if _, err := readFilePrefix(fifoPath, 32); err == nil {
			t.Fatal("readFilePrefix accepted FIFO")
		}
	})

	t.Run("hasFactoryResetPendingMarker refuses symlink and FIFO", func(t *testing.T) {
		ok, err := hasFactoryResetPendingMarker(realFile)
		if err != nil || !ok {
			t.Fatalf("real marker = (%v, %v), want (true, nil)", ok, err)
		}
		if _, err := hasFactoryResetPendingMarker(symPath); err == nil {
			t.Fatal("hasFactoryResetPendingMarker followed symlink")
		}
		if _, err := hasFactoryResetPendingMarker(fifoPath); err == nil {
			t.Fatal("hasFactoryResetPendingMarker accepted FIFO")
		}
	})

	t.Run("adoptPublishedMasterKey refuses symlink/FIFO and fsyncs same fd", func(t *testing.T) {
		if _, err := adoptPublishedMasterKey(symPath); err == nil {
			t.Fatal("adoptPublishedMasterKey followed symlink")
		}
		if _, err := adoptPublishedMasterKey(fifoPath); err == nil {
			t.Fatal("adoptPublishedMasterKey accepted FIFO")
		}

		keyDir := t.TempDir()
		keyPath := filepath.Join(keyDir, "master.key")
		wantKey := bytes.Repeat([]byte{0x42}, 32)
		if err := os.WriteFile(keyPath, wantKey, 0o600); err != nil {
			t.Fatal(err)
		}
		keyInfo, err := os.Stat(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		wantStat := keyInfo.Sys().(*syscall.Stat_t)

		origSync := syncMasterKeyFile
		t.Cleanup(func() { syncMasterKeyFile = origSync })
		syncedSameInode := false
		syncMasterKeyFile = func(f *os.File) error {
			fi, serr := f.Stat()
			if serr != nil {
				return serr
			}
			st := fi.Sys().(*syscall.Stat_t)
			if st.Dev == wantStat.Dev && st.Ino == wantStat.Ino {
				syncedSameInode = true
			}
			return f.Sync()
		}

		gotKey, err := adoptPublishedMasterKey(keyPath)
		if err != nil {
			t.Fatalf("adoptPublishedMasterKey: %v", err)
		}
		if !bytes.Equal(gotKey, wantKey) {
			t.Fatalf("key mismatch")
		}
		if !syncedSameInode {
			t.Fatal("adoptPublishedMasterKey did not fsync the opened key inode")
		}
	})

	t.Run("ReadActiveEnvelopeHeader contract", func(t *testing.T) {
		absentDir := t.TempDir()
		_, enveloped, err := ReadActiveEnvelopeHeader(absentDir)
		if enveloped || !os.IsNotExist(err) {
			t.Fatalf("absent = (enveloped=%v, err=%v), want (false, ErrNotExist)", enveloped, err)
		}

		legacyDir := t.TempDir()
		if err := os.WriteFile(ActiveDBPath(legacyDir), []byte(`{"Children":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		_, enveloped, err = ReadActiveEnvelopeHeader(legacyDir)
		if err != nil || enveloped {
			t.Fatalf("legacy = (enveloped=%v, err=%v), want (false, nil)", enveloped, err)
		}

		envDir := t.TempDir()
		header := buildEnvelopeHeaderLine("test-17287", true, EnvelopeFormatVersion)
		// Oversized body (>MaxConfigSize) still parses the bounded header prefix cleanly.
		bigBody := append(append([]byte(nil), header...), bytes.Repeat([]byte("x"), 64*1024)...)
		if err := os.WriteFile(ActiveDBPath(envDir), bigBody, 0o600); err != nil {
			t.Fatal(err)
		}
		compat, enveloped, err := ReadActiveEnvelopeHeader(envDir)
		if err != nil || !enveloped || compat.FormatVersion != EnvelopeFormatVersion || compat.MinReader != EnvelopeFormatVersion {
			t.Fatalf("valid envelope = (%+v, %v, %v)", compat, enveloped, err)
		}

		badDir := t.TempDir()
		if err := os.WriteFile(ActiveDBPath(badDir), []byte(envelopeMagic+" v=bogus\n{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, enveloped, err = ReadActiveEnvelopeHeader(badDir)
		if err == nil || !enveloped {
			t.Fatalf("malformed envelope = (enveloped=%v, err=%v), want (true, non-nil)", enveloped, err)
		}

		fifoDir := t.TempDir()
		if err := syscall.Mkfifo(ActiveDBPath(fifoDir), 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		_, enveloped, err = ReadActiveEnvelopeHeader(fifoDir)
		if err == nil || enveloped {
			t.Fatalf("FIFO active.json = (enveloped=%v, err=%v), want (false, non-nil)", enveloped, err)
		}

		symDir := t.TempDir()
		if err := os.Symlink(ActiveDBPath(envDir), ActiveDBPath(symDir)); err != nil {
			t.Fatal(err)
		}
		_, enveloped, err = ReadActiveEnvelopeHeader(symDir)
		if err == nil || enveloped {
			t.Fatalf("symlink active.json = (enveloped=%v, err=%v), want (false, non-nil)", enveloped, err)
		}
	})
}

// TestAuthoritativeReadsRefuseAnOversizedFile_8597 drives the two the finding
// names, end to end, so the census above is backed by behaviour rather than by
// source shape alone.
func TestAuthoritativeReadsRefuseAnOversizedFile_8597(t *testing.T) {
	dir := t.TempDir()
	big := make([]byte, MaxConfigSize+1)
	for i := range big {
		big[i] = 'a'
	}

	t.Run("readTreeMeta", func(t *testing.T) {
		path := filepath.Join(dir, "active.json")
		if err := os.WriteFile(path, big, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		db := &DB{dir: dir}
		_, _, err := db.readTreeMeta(path)
		if err == nil {
			t.Fatal("readTreeMeta accepted a file above MaxConfigSize; the SSOT the " +
				"daemon must load to take over is the one read that must not be able " +
				"to exhaust memory before any gate runs (#8597/K70)")
		}
		if !errors.Is(err, ErrExceedsLimit) {
			t.Errorf("refused for the wrong reason: %v (want ErrExceedsLimit)", err)
		}
	})

	t.Run("ReadConfirm", func(t *testing.T) {
		db := &DB{dir: filepath.Join(dir, "db2")}
		if err := os.MkdirAll(db.dir, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(db.confirmPath(), big, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		_, err := db.ReadConfirm()
		if err == nil {
			t.Fatal("ReadConfirm accepted a file above MaxConfigSize")
		}
		if !errors.Is(err, ErrExceedsLimit) {
			t.Errorf("refused for the wrong reason: %v (want ErrExceedsLimit)", err)
		}
	})
}

// TestOrdinaryAuthoritativeReadsStillWork_8597 is the OVER-BROAD control. A
// bound that refused a normal file would brick every boot, and ReadBoundedFile
// additionally refuses non-regular files — so a path that legitimately does not
// exist must still read as absent rather than as an error.
func TestOrdinaryAuthoritativeReadsStillWork_8597(t *testing.T) {
	dir := t.TempDir()
	db := &DB{dir: dir}

	// Absent confirm.json is the common case and must stay (nil, nil).
	rec, err := db.ReadConfirm()
	if err != nil || rec != nil {
		t.Errorf("absent confirm.json gave (%v, %v), want (nil, nil) — an absent file "+
			"is not an error on this path", rec, err)
	}

	// Absent tree file: (nil, true, nil) per readTreeMeta's contract.
	tree, committed, err := db.readTreeMeta(filepath.Join(dir, "nope.json"))
	if err != nil || tree != nil || !committed {
		t.Errorf("absent tree gave (%v, %v, %v), want (nil, true, nil)", tree, committed, err)
	}

	// A REAL config DB must round-trip. This is the half the first draft of
	// this control missed: it tested only ABSENT files, which never reach the
	// read at all — so an absurdly small ceiling (8 bytes) passed every cell.
	// The mutation is what said so.
	if err := os.MkdirAll(db.dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	want := &config.ConfigTree{Children: []*config.Node{{Keys: []string{"system", "host-name", "fw1"}}}}
	if err := db.WriteActive(want); err != nil {
		t.Fatalf("WriteActive: %v", err)
	}
	got, _, err := db.readTreeMeta(db.activePath())
	if err != nil {
		t.Fatalf("readTreeMeta refused an ordinary config DB: %v — the ceiling must "+
			"bound a hostile file, not a real one", err)
	}
	if got == nil || len(got.Children) != 1 || len(got.Children[0].Keys) != 3 {
		t.Fatalf("round-trip lost the tree: %+v", got)
	}
}
