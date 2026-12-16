package factoryreset

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// Owned Tailscale identity file shapes written by pkg/tailscale/identity.go:
//   - <state-dir>/node-identity.json (machine_priv_hex, node_priv_hex, disco_priv_hex)
//   - <state-dir>/.node-identity-<hex>.tmp (writeFileAtomicNoFollow crash temps)
//
// #20171: state-dir is an operator-chosen directory that may sit outside the
// erased config root and may hold unrelated files, so zeroize erases ONLY the
// xpf-owned Tailscale identity files inside configured persistent state-dirs
// (and never deletes unrelated operator files or touches ephemeral/unconfigured
// paths).
const (
	tailscaleIdentityFile       = "node-identity.json"
	tailscaleIdentityTempPrefix = ".node-identity-"
	tailscaleIdentityTempSuffix = ".tmp"
)

func isTailscaleIdentityArtifact(name string) bool {
	if name == tailscaleIdentityFile {
		return true
	}
	if strings.HasPrefix(name, tailscaleIdentityTempPrefix) &&
		strings.HasSuffix(name, tailscaleIdentityTempSuffix) &&
		len(name) > len(tailscaleIdentityTempPrefix)+len(tailscaleIdentityTempSuffix) {
		return true
	}
	if strings.HasPrefix(name, "."+tailscaleIdentityFile+".") && fsatomic.IsTempName(name) {
		return true
	}
	return false
}

// hasDotDotSegment reports whether raw contains any literal ".." path
// component before filepath.Clean can collapse it.
func hasDotDotSegment(raw string) bool {
	for _, part := range strings.Split(raw, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

// normalizeTailscaleStateDirKey returns the deduplication key for a configured
// state-dir while preserving any raw ".." segments so later validation refuses
// them fail-closed instead of letting filepath.Clean silently collapse them.
func normalizeTailscaleStateDirKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if hasDotDotSegment(trimmed) || !filepath.IsAbs(trimmed) {
		return trimmed
	}
	return filepath.Clean(trimmed)
}

// validateTailscaleStateDirAncestors rejects non-absolute paths, raw ".."
// segments (before filepath.Clean), and any live or dangling symlink along
// every ancestor component up to and including state-dir. Returns (cleanDir,
// exists, symlinkTarget, err):
//   - sym != nil: state-dir or an ancestor is a live or dangling symlink;
//   - err != nil: unsafe path or non-ENOENT stat/non-directory error;
//   - exists == false: a real non-symlink path (or ancestor) is absent.
func validateTailscaleStateDirAncestors(raw string) (string, bool, *configstore.SymlinkedTarget, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !filepath.IsAbs(trimmed) {
		return "", false, nil, fmt.Errorf("zeroize: refusing non-absolute Tailscale state-dir %q", raw)
	}
	if hasDotDotSegment(trimmed) {
		return "", false, nil, fmt.Errorf("zeroize: refusing Tailscale state-dir %q containing '..' segment", raw)
	}
	cleanDir := filepath.Clean(trimmed)
	rel := strings.TrimPrefix(cleanDir, "/")
	if rel == "" {
		return "", false, nil, fmt.Errorf("zeroize: refusing root directory as Tailscale state-dir %q", raw)
	}
	parts := strings.Split(rel, "/")
	cur := ""
	for i, part := range parts {
		if part == "" {
			continue
		}
		cur += "/" + part
		if sk, isLink := configstore.SymlinkTarget(cur); isLink {
			return cleanDir, false, &sk, nil
		}
		fi, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return cleanDir, false, nil, nil
			}
			return cleanDir, false, nil, fmt.Errorf("zeroize: stat Tailscale state-dir component %s: %w", cur, err)
		}
		if !fi.IsDir() {
			if i == len(parts)-1 {
				return cleanDir, false, nil, fmt.Errorf("zeroize: Tailscale state-dir %s is not a directory (mode %s)", cur, fi.Mode())
			}
			return cleanDir, false, nil, fmt.Errorf("zeroize: Tailscale state-dir ancestor %s is not a directory (mode %s)", cur, fi.Mode())
		}
	}
	return cleanDir, true, nil, nil
}

// tailscaleStateDirsFromConfig extracts every persistent (non-ephemeral)
// configured Tailscale state-dir from cfg, deduplicated and sorted. Returns nil
// when none is configured so ZeroizeLogInventory{} remains zero-valued.
func tailscaleStateDirsFromConfig(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	seen := make(map[string]struct{})
	add := func(tc *config.TailscaleConfig) {
		if tc == nil || tc.Ephemeral {
			return
		}
		if key := normalizeTailscaleStateDirKey(tc.StateDir); key != "" {
			seen[key] = struct{}{}
		}
	}
	add(cfg.Services.Tailscale)
	for _, ifc := range cfg.Interfaces.Interfaces {
		if ifc != nil {
			add(ifc.Tailscale)
		}
	}
	if len(seen) == 0 {
		return nil
	}
	dirs := make([]string, 0, len(seen))
	for dir := range seen {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	return dirs
}

func mergeTailscaleStateDirs(existing, discovered []string) []string {
	if len(existing) == 0 && len(discovered) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(existing)+len(discovered))
	for _, d := range existing {
		if key := normalizeTailscaleStateDirKey(d); key != "" {
			seen[key] = struct{}{}
		}
	}
	for _, d := range discovered {
		if key := normalizeTailscaleStateDirKey(d); key != "" {
			seen[key] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// discoverTailscaleStateDirs inspects the active config under configDir
// read-only (before wipeConfigDir erases it) to capture any persistent
// Tailscale state-dirs even for callers that did not pass a pre-populated
// ZeroizeLogInventory (#20171). Never creates or mutates files in configDir.
func discoverTailscaleStateDirs(configDir, configBase string) []string {
	if configDir == "" {
		return nil
	}
	var dirs []string
	if tree, err := configstore.ReadActiveReadOnly(filepath.Join(configDir, ".configdb")); err == nil && tree != nil {
		if cfg, cerr := config.CompileConfigLenient(tree); cerr == nil && cfg != nil {
			dirs = mergeTailscaleStateDirs(dirs, tailscaleStateDirsFromConfig(cfg))
		}
	}
	if configBase != "" {
		confPath := filepath.Join(configDir, configBase)
		if fi, err := os.Lstat(confPath); err == nil && fi.Mode().IsRegular() {
			if raw, rerr := os.ReadFile(confPath); rerr == nil {
				if tree, perr := config.NewParser(string(raw)).Parse(); perr == nil && tree != nil {
					if cfg, cerr := config.CompileConfigLenient(tree); cerr == nil && cfg != nil {
						dirs = mergeTailscaleStateDirs(dirs, tailscaleStateDirsFromConfig(cfg))
					}
				}
			}
		}
	}
	return dirs
}

// wipeTailscaleStateDirs erases the persisted Tailscale node-identity.json and
// any crash-leaked .node-identity-*.tmp files from every configured persistent
// state-dir, syncing each directory for durability and failing closed on
// non-absolute / ".." paths, live or dangling ancestor/leaf symlinks,
// hardlinks, or I/O errors (#20171).
func wipeTailscaleStateDirs(dirs []string) error {
	if len(dirs) == 0 {
		return nil
	}
	var (
		skipped   []configstore.SymlinkedTarget
		hardlinks []configstore.HardlinkedPath
		errs      []error
	)
	for _, dir := range dirs {
		cleanDir, exists, sym, err := validateTailscaleStateDirAncestors(dir)
		if sym != nil {
			slog.Warn("zeroize: Tailscale state-dir or ancestor is a symlink; NOT erasing identity through link",
				"dir", dir, "symlink", sym.Path, "target", sym.Target)
			skipped = append(skipped, *sym)
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !exists {
			continue
		}
		entries, err := os.ReadDir(cleanDir)
		if err != nil {
			errs = append(errs, fmt.Errorf("zeroize: read Tailscale state-dir %s: %w", cleanDir, err))
			continue
		}
		for _, entry := range entries {
			if !isTailscaleIdentityArtifact(entry.Name()) {
				continue
			}
			path := filepath.Join(cleanDir, entry.Name())
			if sk, isLink := configstore.SymlinkTarget(path); isLink {
				slog.Warn("zeroize: Tailscale identity artifact is a symlink; NOT erasing through link",
					"path", sk.Path, "target", sk.Target)
				skipped = append(skipped, sk)
				continue
			}
			if efi, lerr := os.Lstat(path); lerr == nil {
				if st, ok := efi.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
					hardlinks = append(hardlinks, configstore.HardlinkedPath{
						Path:  path,
						Nlink: uint64(st.Nlink),
						Dev:   uint64(st.Dev),
						Ino:   st.Ino,
					})
				}
			} else if !errors.Is(lerr, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("zeroize: stat Tailscale identity artifact %s: %w", path, lerr))
			}
			if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("zeroize: remove Tailscale identity artifact %s: %w", path, rerr))
			}
		}
		if serr := wipeSyncDir(cleanDir); serr != nil && !errors.Is(serr, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("zeroize: sync Tailscale state-dir %s: %w", cleanDir, serr))
		}
	}
	var result []error
	if len(skipped) > 0 {
		result = append(result, &configstore.FactoryResetSymlinkError{Skipped: skipped})
	}
	if len(hardlinks) > 0 {
		result = append(result, &configstore.FactoryResetHardlinkError{Paths: hardlinks})
	}
	result = append(result, errs...)
	switch len(result) {
	case 0:
		return nil
	case 1:
		return result[0]
	default:
		return errors.Join(result...)
	}
}

// wipeVerifyTailscaleStateDirs confirms at final verification that no
// persisted Tailscale identity file or crash temp survived erasure, and fails
// closed on unsafe paths or live/dangling ancestor symlinks (#20171).
func wipeVerifyTailscaleStateDirs(dirs []string) error {
	if len(dirs) == 0 {
		return nil
	}
	var errs []error
	for _, dir := range dirs {
		cleanDir, exists, sym, err := validateTailscaleStateDirAncestors(dir)
		if sym != nil {
			errs = append(errs, fmt.Errorf("zeroize: Tailscale state-dir %s traverses symlink %s -> %s at final verification", dir, sym.Path, sym.Target))
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !exists {
			continue
		}
		entries, err := os.ReadDir(cleanDir)
		if err != nil {
			errs = append(errs, fmt.Errorf("zeroize: read Tailscale state-dir %s at final verification: %w", cleanDir, err))
			continue
		}
		for _, entry := range entries {
			if isTailscaleIdentityArtifact(entry.Name()) {
				errs = append(errs, fmt.Errorf("zeroize: Tailscale identity artifact %s present at final verification", filepath.Join(cleanDir, entry.Name())))
			}
		}
	}
	return errors.Join(errs...)
}
