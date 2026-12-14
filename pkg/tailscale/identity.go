package tailscale

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/psaab/xpf/pkg/config"
)

type persistedIdentity struct {
	NodePrivHex  string `json:"node_priv_hex"`
	DiscoPrivHex string `json:"disco_priv_hex"`
}

// loadIdentityIfExists reads and validates stateDir/node-identity.json if it exists.
// Returns (found=false, err=nil) when the file does not exist; fails closed on
// symlinks, permissive modes, or corrupt contents.
func loadIdentityIfExists(stateDir string) (nodePriv, nodePub, discoPriv, discoPub Key, found bool, err error) {
	if err := validateStateDir(stateDir); err != nil {
		return Key{}, Key{}, Key{}, Key{}, false, err
	}
	statePath := filepath.Join(stateDir, "node-identity.json")
	fi, statErr := os.Lstat(statePath)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return Key{}, Key{}, Key{}, Key{}, false, nil
		}
		return Key{}, Key{}, Key{}, Key{}, false, fmt.Errorf("tailscale state-dir stat %q: %w", statePath, statErr)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return Key{}, Key{}, Key{}, Key{}, false, fmt.Errorf("tailscale state-dir: %q must be a regular non-symlink file", statePath)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return Key{}, Key{}, Key{}, Key{}, false, fmt.Errorf("tailscale state-dir: %q permissions %04o are too permissive (require <= 0600)", statePath, fi.Mode().Perm())
	}
	raw, readErr := readRegularFileBounded(statePath, maxIdentityFileBytes)
	if readErr != nil {
		return Key{}, Key{}, Key{}, Key{}, false, fmt.Errorf("tailscale state-dir read %q: %w", statePath, readErr)
	}
	defer clear(raw)
	var id persistedIdentity
	if err := json.Unmarshal(raw, &id); err != nil {
		return Key{}, Key{}, Key{}, Key{}, false, fmt.Errorf("tailscale state-dir corrupt identity %q (refusing to overwrite): %w", statePath, err)
	}
	np, err1 := ParseKeyHex(id.NodePrivHex)
	dp, err2 := ParseKeyHex(id.DiscoPrivHex)
	if err1 != nil || err2 != nil || np.IsZero() || dp.IsZero() {
		return Key{}, Key{}, Key{}, Key{}, false, fmt.Errorf("tailscale state-dir invalid keys in %q (refusing to overwrite)", statePath)
	}
	np = ClampPrivateKey(np)
	dp = ClampPrivateKey(dp)
	pub, err3 := PublicFromPrivate(np)
	dpub, err4 := PublicFromPrivate(dp)
	if err3 != nil || err4 != nil {
		np.Zero()
		dp.Zero()
		return Key{}, Key{}, Key{}, Key{}, false, fmt.Errorf("tailscale state-dir key derivation failed for %q", statePath)
	}
	return np, pub, dp, dpub, true, nil
}

// persistIdentity atomically persists (nodePriv, discoPriv) into stateDir/node-identity.json
// with 0700 directory and 0600 temp-file permissions + fsync + rename.
func persistIdentity(stateDir string, nodePriv, discoPriv Key) error {
	if err := validateStateDir(stateDir); err != nil {
		return err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(persistedIdentity{
		NodePrivHex:  nodePriv.Hex(),
		DiscoPrivHex: discoPriv.Hex(),
	})
	if err != nil {
		return fmt.Errorf("tailscale marshal identity: %w", err)
	}
	defer clear(raw)
	return writeFileAtomicNoFollow(stateDir, filepath.Join(stateDir, "node-identity.json"), raw)
}

// loadOrCreateIdentity loads a persisted Tailscale identity from state-dir or
// generates a fresh keypair and persists it atomically.
//
// Security hardening:
//   - Rejects symlinks on stateDir and node-identity.json.
//   - Enforces 0700 directory and <= 0600 file permissions.
//   - Fails closed on corrupt node-identity.json (NEVER silently overwrites it!).
//   - Persists atomically via temp file (O_CREATE|O_EXCL|O_NOFOLLOW, 0600) +
//     fsync + rename + directory fsync, zeroizing serialized secret bytes.
func loadOrCreateIdentity(cfg *config.TailscaleConfig) (nodePriv, nodePub, discoPriv, discoPub Key, err error) {
	persistent := !cfg.Ephemeral && cfg.StateDir != ""
	if persistent {
		np, pub, dp, dpub, found, err := loadIdentityIfExists(cfg.StateDir)
		if err != nil {
			return Key{}, Key{}, Key{}, Key{}, err
		}
		if found {
			return np, pub, dp, dpub, nil
		}
	}

	np, pub, err := GenerateKeypair()
	if err != nil {
		return Key{}, Key{}, Key{}, Key{}, err
	}
	dp, dpub, err := GenerateKeypair()
	if err != nil {
		np.Zero()
		return Key{}, Key{}, Key{}, Key{}, err
	}

	if persistent {
		if err := persistIdentity(cfg.StateDir, np, dp); err != nil {
			np.Zero()
			dp.Zero()
			return Key{}, Key{}, Key{}, Key{}, err
		}
	}
	return np, pub, dp, dpub, nil
}

// reconcileIdentity aligns the active node's in-memory identity with cfg's
// Ephemeral and StateDir settings, handling cold start, ephemeral->persistent
// promotion (loading existing or persisting current keys), and live persistent
// StateDir switches (#19614).
func reconcileIdentity(
	cfg *config.TailscaleConfig,
	curNodePriv, curNodePub, curDiscoPriv, curDiscoPub Key,
	wasPersisted bool,
	prevStateDir string,
) (nodePriv, nodePub, discoPriv, discoPub Key, persisted bool, stateDir string, changed bool, err error) {
	wantPersistent := !cfg.Ephemeral && cfg.StateDir != ""
	wantDir := ""
	if wantPersistent {
		wantDir = filepath.Clean(cfg.StateDir)
	}

	// Cold start or uninitialized identity.
	if curNodePriv.IsZero() || curDiscoPriv.IsZero() {
		np, npub, dp, dpub, err := loadOrCreateIdentity(cfg)
		if err != nil {
			return Key{}, Key{}, Key{}, Key{}, false, "", false, err
		}
		return np, npub, dp, dpub, wantPersistent, wantDir, true, nil
	}

	// Persistent -> ephemeral (or no state-dir): stop tracking a state-dir.
	if !wantPersistent {
		return curNodePriv, curNodePub, curDiscoPriv, curDiscoPub, false, "", false, nil
	}

	// Already persisted to the exact same directory: no change needed.
	if wasPersisted && prevStateDir == wantDir {
		return curNodePriv, curNodePub, curDiscoPriv, curDiscoPub, true, wantDir, false, nil
	}

	// Ephemeral -> persistent OR persistent StateDir A -> B:
	// If target directory already contains a valid identity file, switch to it.
	np, npub, dp, dpub, found, err := loadIdentityIfExists(wantDir)
	if err != nil {
		return Key{}, Key{}, Key{}, Key{}, false, "", false, err
	}
	if found {
		keyChanged := npub != curNodePub || dpub != curDiscoPub
		return np, npub, dp, dpub, true, wantDir, keyChanged, nil
	}

	// Target directory has no identity file yet:
	// - Ephemeral -> persistent: persist the currently running identity so
	//   restarting preserves the exact same node keys and tailnet IPs.
	// - Persistent A -> B: create and persist a fresh identity for B so B
	//   never silently aliases A's keys.
	if !wasPersisted {
		if err := persistIdentity(wantDir, curNodePriv, curDiscoPriv); err != nil {
			return Key{}, Key{}, Key{}, Key{}, false, "", false, err
		}
		return curNodePriv, curNodePub, curDiscoPriv, curDiscoPub, true, wantDir, false, nil
	}

	np, npub, dp, dpub, err = loadOrCreateIdentity(cfg)
	if err != nil {
		return Key{}, Key{}, Key{}, Key{}, false, "", false, err
	}
	return np, npub, dp, dpub, true, wantDir, true, nil
}

func validateStateDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("tailscale state-dir %q: %w", dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("tailscale state-dir %q must be a real directory (not a symlink)", dir)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("tailscale state-dir %q permissions %04o are too permissive (require 0700)", dir, fi.Mode().Perm())
	}
	return nil
}

func writeFileAtomicNoFollow(dir, target string, data []byte) error {
	var randBuf [8]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return err
	}
	tmpPath := filepath.Join(dir, fmt.Sprintf(".node-identity-%s.tmp", hex.EncodeToString(randBuf[:])))
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("tailscale create identity temp file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("tailscale write identity temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("tailscale fsync identity temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("tailscale close identity temp file: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("tailscale rename identity file: %w", err)
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// resolveAuthKey loads the auth key from AuthKeyFile (rejecting symlinks,
// non-regular files like FIFOs/devices, overly permissive modes > 0600, and
// oversized files > 4 KiB) or falls back to inline AuthKey.
func resolveAuthKey(cfg *config.TailscaleConfig) (string, error) {
	if cfg.AuthKeyFile != "" {
		raw, err := readRegularFileBounded(cfg.AuthKeyFile, maxAuthKeyFileBytes)
		if err != nil {
			return "", fmt.Errorf("tailscale auth-key-file %q: %w", cfg.AuthKeyFile, err)
		}
		defer clear(raw)
		return strings.TrimSpace(string(raw)), nil
	}
	return strings.TrimSpace(cfg.AuthKey.Reveal()), nil
}

func readRegularFileBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("must be a regular file")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("permissions %04o are too permissive (require <= 0600)", fi.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		clear(data)
		return nil, fmt.Errorf("file exceeds %d-byte limit", maxBytes)
	}
	return data, nil
}
