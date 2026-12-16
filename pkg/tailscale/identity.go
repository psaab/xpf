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
	MachinePrivHex string `json:"machine_priv_hex,omitempty"`
	NodePrivHex    string `json:"node_priv_hex"`
	DiscoPrivHex   string `json:"disco_priv_hex"`
}

type nodeIdentity struct {
	machinePriv Key
	machinePub  Key
	nodePriv    Key
	nodePub     Key
	discoPriv   Key
	discoPub    Key
}

func (id nodeIdentity) isComplete() bool {
	return !id.machinePriv.IsZero() && !id.nodePriv.IsZero() && !id.discoPriv.IsZero()
}

func (id *nodeIdentity) zero() {
	if id == nil {
		return
	}
	id.machinePriv.Zero()
	id.machinePub.Zero()
	id.nodePriv.Zero()
	id.nodePub.Zero()
	id.discoPriv.Zero()
	id.discoPub.Zero()
}

// loadIdentityIfExists reads and validates stateDir/node-identity.json if it exists.
// Returns (found=false, err=nil) when the file does not exist; fails closed on
// symlinks, permissive modes, or corrupt contents. Upgrades legacy 2-key identity
// files (missing machine_priv_hex) by minting and persisting a MachineKey.
func loadIdentityIfExists(stateDir string) (id nodeIdentity, found bool, err error) {
	if err := validateStateDir(stateDir); err != nil {
		return nodeIdentity{}, false, err
	}
	statePath := filepath.Join(stateDir, "node-identity.json")
	fi, statErr := os.Lstat(statePath)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nodeIdentity{}, false, nil
		}
		return nodeIdentity{}, false, fmt.Errorf("tailscale state-dir stat %q: %w", statePath, statErr)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nodeIdentity{}, false, fmt.Errorf("tailscale state-dir: %q must be a regular non-symlink file", statePath)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nodeIdentity{}, false, fmt.Errorf("tailscale state-dir: %q permissions %04o are too permissive (require <= 0600)", statePath, fi.Mode().Perm())
	}
	raw, readErr := readRegularFileBounded(statePath, maxIdentityFileBytes)
	if readErr != nil {
		return nodeIdentity{}, false, fmt.Errorf("tailscale state-dir read %q: %w", statePath, readErr)
	}
	defer clear(raw)
	var wire persistedIdentity
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nodeIdentity{}, false, fmt.Errorf("tailscale state-dir corrupt identity %q (refusing to overwrite): %w", statePath, err)
	}
	np, err1 := ParseKeyHex(wire.NodePrivHex)
	dp, err2 := ParseKeyHex(wire.DiscoPrivHex)
	if err1 != nil || err2 != nil || np.IsZero() || dp.IsZero() {
		return nodeIdentity{}, false, fmt.Errorf("tailscale state-dir invalid keys in %q (refusing to overwrite)", statePath)
	}
	np = ClampPrivateKey(np)
	dp = ClampPrivateKey(dp)
	npub, err3 := PublicFromPrivate(np)
	dpub, err4 := PublicFromPrivate(dp)
	if err3 != nil || err4 != nil {
		np.Zero()
		dp.Zero()
		return nodeIdentity{}, false, fmt.Errorf("tailscale state-dir key derivation failed for %q", statePath)
	}

	var mp, mpub Key
	upgraded := false
	if strings.TrimSpace(wire.MachinePrivHex) == "" {
		mp, mpub, err = GenerateKeypair()
		if err != nil {
			np.Zero()
			dp.Zero()
			return nodeIdentity{}, false, err
		}
		upgraded = true
	} else {
		mp, err = ParseKeyHex(wire.MachinePrivHex)
		if err != nil || mp.IsZero() {
			np.Zero()
			dp.Zero()
			return nodeIdentity{}, false, fmt.Errorf("tailscale state-dir invalid machine key in %q (refusing to overwrite)", statePath)
		}
		mp = ClampPrivateKey(mp)
		mpub, err = PublicFromPrivate(mp)
		if err != nil {
			mp.Zero()
			np.Zero()
			dp.Zero()
			return nodeIdentity{}, false, fmt.Errorf("tailscale state-dir machine key derivation failed for %q", statePath)
		}
	}

	out := nodeIdentity{
		machinePriv: mp,
		machinePub:  mpub,
		nodePriv:    np,
		nodePub:     npub,
		discoPriv:   dp,
		discoPub:    dpub,
	}
	if upgraded {
		if err := persistIdentity(stateDir, out); err != nil {
			out.zero()
			return nodeIdentity{}, false, err
		}
	}
	return out, true, nil
}

// persistIdentity atomically persists (machinePriv, nodePriv, discoPriv) into
// stateDir/node-identity.json with 0700 directory and 0600 temp-file permissions
// + fsync + rename.
func persistIdentity(stateDir string, id nodeIdentity) error {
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
		MachinePrivHex: id.machinePriv.Hex(),
		NodePrivHex:    id.nodePriv.Hex(),
		DiscoPrivHex:   id.discoPriv.Hex(),
	})
	if err != nil {
		return fmt.Errorf("tailscale marshal identity: %w", err)
	}
	defer clear(raw)
	return writeFileAtomicNoFollow(stateDir, filepath.Join(stateDir, "node-identity.json"), raw)
}

// loadOrCreateNodeIdentity loads a persisted Tailscale identity from state-dir or
// generates fresh keypairs (MachineKey, NodeKey, DiscoKey) and persists them atomically.
//
// Security hardening:
//   - Rejects symlinks on stateDir and node-identity.json.
//   - Enforces 0700 directory and <= 0600 file permissions.
//   - Fails closed on corrupt node-identity.json (NEVER silently overwrites it!).
//   - Persists atomically via temp file (O_CREATE|O_EXCL|O_NOFOLLOW, 0600) +
//     fsync + rename + directory fsync, zeroizing serialized secret bytes.
func loadOrCreateNodeIdentity(cfg *config.TailscaleConfig) (nodeIdentity, error) {
	persistent := !cfg.Ephemeral && cfg.StateDir != ""
	if persistent {
		id, found, err := loadIdentityIfExists(cfg.StateDir)
		if err != nil {
			return nodeIdentity{}, err
		}
		if found {
			return id, nil
		}
	}

	mp, mpub, err := GenerateKeypair()
	if err != nil {
		return nodeIdentity{}, err
	}
	np, npub, err := GenerateKeypair()
	if err != nil {
		mp.Zero()
		return nodeIdentity{}, err
	}
	dp, dpub, err := GenerateKeypair()
	if err != nil {
		mp.Zero()
		np.Zero()
		return nodeIdentity{}, err
	}
	out := nodeIdentity{
		machinePriv: mp,
		machinePub:  mpub,
		nodePriv:    np,
		nodePub:     npub,
		discoPriv:   dp,
		discoPub:    dpub,
	}

	if persistent {
		if err := persistIdentity(cfg.StateDir, out); err != nil {
			out.zero()
			return nodeIdentity{}, err
		}
	}
	return out, nil
}

// loadOrCreateIdentity preserves the 5-return helper signature for callers/tests
// inspecting only (nodePriv, nodePub, discoPriv, discoPub).
func loadOrCreateIdentity(cfg *config.TailscaleConfig) (nodePriv, nodePub, discoPriv, discoPub Key, err error) {
	id, err := loadOrCreateNodeIdentity(cfg)
	if err != nil {
		return Key{}, Key{}, Key{}, Key{}, err
	}
	id.machinePriv.Zero()
	return id.nodePriv, id.nodePub, id.discoPriv, id.discoPub, nil
}

// reconcileIdentity aligns the active node's in-memory identity with cfg's
// Ephemeral and StateDir settings, handling cold start, ephemeral->persistent
// promotion (loading existing or persisting current keys), and live persistent
// StateDir switches (#19614).
func reconcileIdentity(
	cfg *config.TailscaleConfig,
	cur nodeIdentity,
	wasPersisted bool,
	prevStateDir string,
) (next nodeIdentity, persisted bool, stateDir string, changed bool, err error) {
	wantPersistent := !cfg.Ephemeral && cfg.StateDir != ""
	wantDir := ""
	if wantPersistent {
		wantDir = filepath.Clean(cfg.StateDir)
	}

	// Cold start or uninitialized identity.
	if !cur.isComplete() {
		id, err := loadOrCreateNodeIdentity(cfg)
		if err != nil {
			return nodeIdentity{}, false, "", false, err
		}
		return id, wantPersistent, wantDir, true, nil
	}

	// Persistent -> ephemeral (or no state-dir): stop tracking a state-dir.
	if !wantPersistent {
		return cur, false, "", false, nil
	}

	// Already persisted to the exact same directory: no change needed.
	if wasPersisted && prevStateDir == wantDir {
		return cur, true, wantDir, false, nil
	}

	// Ephemeral -> persistent OR persistent StateDir A -> B:
	// If target directory already contains a valid identity file, switch to it.
	id, found, err := loadIdentityIfExists(wantDir)
	if err != nil {
		return nodeIdentity{}, false, "", false, err
	}
	if found {
		keyChanged := id.machinePub != cur.machinePub || id.nodePub != cur.nodePub || id.discoPub != cur.discoPub
		return id, true, wantDir, keyChanged, nil
	}

	// Target directory has no identity file yet:
	// - Ephemeral -> persistent: persist the currently running identity so
	//   restarting preserves the exact same keys and tailnet IPs.
	// - Persistent A -> B: create and persist a fresh identity for B so B
	//   never silently aliases A's keys.
	if !wasPersisted {
		if err := persistIdentity(wantDir, cur); err != nil {
			return nodeIdentity{}, false, "", false, err
		}
		return cur, true, wantDir, false, nil
	}

	id, err = loadOrCreateNodeIdentity(cfg)
	if err != nil {
		return nodeIdentity{}, false, "", false, err
	}
	return id, true, wantDir, true, nil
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

// checkStandbyTakeoverReadiness validates local identity and auth-key takeover
// prerequisites in strict read-only mode on an HA standby node (#20175).
// It NEVER creates directories, NEVER writes node-identity.json, and NEVER
// logs in to the coordination server.
//
// HA identity contract: each cluster member keeps its own per-node identity in
// its local state-dir (independent subnet router failover). Standby readiness
// verifies that if an identity file exists it is intact and safely permissioned,
// and that the configured auth-key-file (or inline auth-key when no persisted
// identity exists yet) is readable before RG promotion occurs.
func checkStandbyTakeoverReadiness(cfg *config.TailscaleConfig) error {
	if cfg == nil {
		return nil
	}
	hasPersistedIdentity := false
	if !cfg.Ephemeral && cfg.StateDir != "" {
		if err := validateStateDir(cfg.StateDir); err != nil {
			return err
		}
		statePath := filepath.Join(cfg.StateDir, "node-identity.json")
		fi, statErr := os.Lstat(statePath)
		if statErr != nil {
			if !errors.Is(statErr, os.ErrNotExist) {
				return fmt.Errorf("tailscale standby state-dir stat %q: %w", statePath, statErr)
			}
		} else {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				return fmt.Errorf("tailscale standby state-dir: %q must be a regular non-symlink file", statePath)
			}
			if fi.Mode().Perm()&0o077 != 0 {
				return fmt.Errorf("tailscale standby state-dir: %q permissions %04o are too permissive (require <= 0600)", statePath, fi.Mode().Perm())
			}
			raw, readErr := readRegularFileBounded(statePath, maxIdentityFileBytes)
			if readErr != nil {
				return fmt.Errorf("tailscale standby state-dir read %q: %w", statePath, readErr)
			}
			defer clear(raw)
			var wire persistedIdentity
			if err := json.Unmarshal(raw, &wire); err != nil {
				return fmt.Errorf("tailscale standby corrupt identity %q: %w", statePath, err)
			}
			np, err1 := ParseKeyHex(wire.NodePrivHex)
			dp, err2 := ParseKeyHex(wire.DiscoPrivHex)
			npInvalid := err1 != nil || np.IsZero()
			dpInvalid := err2 != nil || dp.IsZero()
			np.Zero()
			dp.Zero()
			if npInvalid || dpInvalid || strings.TrimSpace(wire.NodePrivHex) == "" || strings.TrimSpace(wire.DiscoPrivHex) == "" {
				return fmt.Errorf("tailscale standby invalid or zero keys in %q", statePath)
			}
			if strings.TrimSpace(wire.MachinePrivHex) != "" {
				mp, err3 := ParseKeyHex(wire.MachinePrivHex)
				mpInvalid := err3 != nil || mp.IsZero()
				mp.Zero()
				if mpInvalid {
					return fmt.Errorf("tailscale standby invalid or zero machine key in %q", statePath)
				}
			}
			hasPersistedIdentity = true
		}
	}

	authKey, err := resolveAuthKey(cfg)
	if err != nil {
		return err
	}
	if cfg.AuthKeyFile != "" && authKey == "" {
		return fmt.Errorf("tailscale auth-key-file %q is empty", cfg.AuthKeyFile)
	}
	if !hasPersistedIdentity && authKey == "" {
		return errors.New("tailscale standby without persisted identity requires a readable auth-key or auth-key-file for takeover")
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
