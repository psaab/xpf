package config

import (
	"fmt"
	"sort"

	"github.com/psaab/xpf/pkg/secretfile"
)

// resolveSecretFiles loads external credential files referenced by *-file
// configuration leaves (WireGuard, IPsec, BGP, web-management api-auth) into
// the compiled config.Secret fields via pkg/secretfile.
//
// Strict compiles (lenient=false) fail closed on any unreadable, symlinked,
// FIFO, oversized, or group/world-readable file. Tolerant boot/peer-sync
// compiles (lenient=true) record a warning and leave the secret unset so a
// missing local credential file cannot brick startup or HA sync.
//
// Because only the file path lives in the ConfigTree AST and the resolved
// material lives strictly inside compiled config.Secret fields (which redact on
// JSON/YAML/String marshalling), resolved secret bytes are never echoed in
// `show configuration`, logs, or REST API responses.
func resolveSecretFiles(cfg *Config, lenient bool) error {
	if cfg == nil {
		return nil
	}

	fail := func(err error) error {
		if lenient {
			cfg.Warnings = append(cfg.Warnings, err.Error())
			return nil
		}
		return err
	}

	// 1. WireGuard interface and peer secret files (deterministic interface order).
	ifNames := make([]string, 0, len(cfg.Interfaces.Interfaces))
	for name := range cfg.Interfaces.Interfaces {
		ifNames = append(ifNames, name)
	}
	sort.Strings(ifNames)
	for _, ifName := range ifNames {
		iface := cfg.Interfaces.Interfaces[ifName]
		if iface == nil {
			continue
		}
		if err := resolveTunnelSecretFiles(ifName, iface.Tunnel, fail); err != nil {
			return err
		}
		unitNums := make([]int, 0, len(iface.Units))
		for u := range iface.Units {
			unitNums = append(unitNums, u)
		}
		sort.Ints(unitNums)
		for _, u := range unitNums {
			if unit := iface.Units[u]; unit != nil {
				if err := resolveTunnelSecretFiles(fmt.Sprintf("%s.%d", ifName, u), unit.Tunnel, fail); err != nil {
					return err
				}
			}
		}
	}

	// 2. IPsec IKE policy and VPN pre-shared-key-file.
	polNames := make([]string, 0, len(cfg.Security.IPsec.IKEPolicies))
	for name := range cfg.Security.IPsec.IKEPolicies {
		polNames = append(polNames, name)
	}
	sort.Strings(polNames)
	for _, name := range polNames {
		pol := cfg.Security.IPsec.IKEPolicies[name]
		if pol == nil || pol.pskFile == "" {
			continue
		}
		if pol.PSK.Reveal() != "" {
			if err := fail(fmt.Errorf("security ike policy %q: cannot specify both pre-shared-key and pre-shared-key-file", name)); err != nil {
				return err
			}
			continue
		}
		raw, err := secretfile.LoadNamed("pre-shared-key-file", pol.pskFile)
		if err != nil {
			if ferr := fail(fmt.Errorf("security ike policy %q: %w", name, err)); ferr != nil {
				return ferr
			}
			continue
		}
		pol.PSK = NewSecret(raw)
		pol.PSKHex = false
	}

	vpnNames := make([]string, 0, len(cfg.Security.IPsec.VPNs))
	for name := range cfg.Security.IPsec.VPNs {
		vpnNames = append(vpnNames, name)
	}
	sort.Strings(vpnNames)
	for _, name := range vpnNames {
		vpn := cfg.Security.IPsec.VPNs[name]
		if vpn == nil || vpn.pskFile == "" {
			continue
		}
		if vpn.PSK.Reveal() != "" {
			if err := fail(fmt.Errorf("security ipsec vpn %q: cannot specify both pre-shared-key and pre-shared-key-file", name)); err != nil {
				return err
			}
			continue
		}
		raw, err := secretfile.LoadNamed("pre-shared-key-file", vpn.pskFile)
		if err != nil {
			if ferr := fail(fmt.Errorf("security ipsec vpn %q: %w", name, err)); ferr != nil {
				return ferr
			}
			continue
		}
		vpn.PSK = NewSecret(raw)
		vpn.PSKHex = false
	}

	// 3. BGP TCP-MD5 authentication-key-file (global + routing instances).
	if err := resolveBGPSecretFiles("protocols bgp", cfg.Protocols.BGP, fail); err != nil {
		return err
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		if err := resolveBGPSecretFiles("routing-instances "+ri.Name+" protocols bgp", ri.BGP, fail); err != nil {
			return err
		}
	}

	// 4. Web-management api-auth secret files (#10825: validate minimum length
	// and bcrypt-hash into $xpf-bcrypt$ verifiers so plaintext secrets never
	// remain resident in memory and constant-time bcrypt verification holds).
	if cfg.System.Services != nil && cfg.System.Services.WebManagement != nil && cfg.System.Services.WebManagement.APIAuth != nil {
		auth := cfg.System.Services.WebManagement.APIAuth
		for _, u := range auth.Users {
			if u == nil || u.passwordFile == "" {
				continue
			}
			if u.Password.Reveal() != "" {
				if err := fail(fmt.Errorf("system services web-management api-auth user %q: cannot specify both password and password-file", u.Username)); err != nil {
					return err
				}
				continue
			}
			hashed, err := loadAndHashAPIAuthSecretFile("password-file", u.passwordFile, ValidateAPIAuthBasicPassword)
			if err != nil {
				if ferr := fail(fmt.Errorf("system services web-management api-auth user %q: %w", u.Username, err)); ferr != nil {
					return ferr
				}
				continue
			}
			u.Password = NewSecret(hashed)
		}
		for _, path := range auth.apiKeyFiles {
			hashed, err := loadAndHashAPIAuthSecretFile("api-key-file", path, ValidateAPIAuthKey)
			if err != nil {
				if ferr := fail(fmt.Errorf("system services web-management api-auth: %w", err)); ferr != nil {
					return ferr
				}
				continue
			}
			auth.APIKeys = append(auth.APIKeys, NewSecret(hashed))
		}
		for _, k := range auth.Keys {
			if k == nil || k.secretFile == "" {
				continue
			}
			if k.Secret.Reveal() != "" {
				if err := fail(fmt.Errorf("system services web-management api-auth key %q: cannot specify both secret and secret-file", k.Name)); err != nil {
					return err
				}
				continue
			}
			hashed, err := loadAndHashAPIAuthSecretFile("secret-file", k.secretFile, ValidateAPIAuthKey)
			if err != nil {
				if ferr := fail(fmt.Errorf("system services web-management api-auth key %q: %w", k.Name, err)); ferr != nil {
					return ferr
				}
				continue
			}
			k.Secret = NewSecret(hashed)
		}
	}

	return nil
}

func resolveTunnelSecretFiles(ifLabel string, tc *TunnelConfig, fail func(error) error) error {
	if tc == nil {
		return nil
	}
	if tc.wgLocalPrivkeyFile != "" {
		if tc.WgLocalPrivkeyHex.Reveal() != "" {
			if err := fail(fmt.Errorf("interfaces %s tunnel wireguard: cannot specify both private-key and private-key-file", ifLabel)); err != nil {
				return err
			}
		} else {
			raw, err := secretfile.LoadNamed("private-key-file", tc.wgLocalPrivkeyFile)
			if err != nil {
				if ferr := fail(fmt.Errorf("interfaces %s tunnel wireguard: %w", ifLabel, err)); ferr != nil {
					return ferr
				}
			} else {
				tc.WgLocalPrivkeyHex = NewSecret(normalizeWireguardKey(raw))
			}
		}
	}
	for i := range tc.WgPeers {
		peer := &tc.WgPeers[i]
		if peer.presharedKeyFile == "" {
			continue
		}
		if peer.PresharedKeyHex.Reveal() != "" {
			if err := fail(fmt.Errorf("interfaces %s tunnel wireguard peer %q: cannot specify both preshared-key and preshared-key-file", ifLabel, peer.PublicKeyHex)); err != nil {
				return err
			}
			continue
		}
		raw, err := secretfile.LoadNamed("preshared-key-file", peer.presharedKeyFile)
		if err != nil {
			if ferr := fail(fmt.Errorf("interfaces %s tunnel wireguard peer %q: %w", ifLabel, peer.PublicKeyHex, err)); ferr != nil {
				return ferr
			}
			continue
		}
		peer.PresharedKeyHex = NewSecret(normalizeWireguardKey(raw))
	}
	return nil
}

func resolveBGPSecretFiles(scope string, bgp *BGPConfig, fail func(error) error) error {
	if bgp == nil {
		return nil
	}
	for _, n := range bgp.Neighbors {
		if n == nil || n.authPasswordFile == "" {
			continue
		}
		raw, err := secretfile.LoadNamed("authentication-key-file", n.authPasswordFile)
		if err != nil {
			n.AuthPasswordUnresolved = true
			n.AuthPassword = Secret{}
			if ferr := fail(fmt.Errorf("%s neighbor %s: %w", scope, n.Address, err)); ferr != nil {
				return ferr
			}
			continue
		}
		if err := ValidateBGPAuthKeyLength(raw); err != nil {
			n.AuthPasswordUnresolved = true
			n.AuthPassword = Secret{}
			if ferr := fail(fmt.Errorf("%s neighbor %s authentication-key-file: %w", scope, n.Address, err)); ferr != nil {
				return ferr
			}
			continue
		}
		n.AuthPasswordUnresolved = false
		n.AuthPassword = NewSecret(raw)
	}
	return nil
}

// loadAndHashAPIAuthSecretFile reads a credential file with hardened
// secretfile checks, validates it against validate (#10825 minimum length /
// stored-verifier format), hashes plaintext into an $xpf-bcrypt$ verifier, and
// zeroes the raw byte buffer before returning.
//
// #20336: reuse the cached $xpf-bcrypt$ verifier across repeated compiles
// (including clustered local/peer views under Store.mu) whenever the file still
// passes every secretfile security check and validation with identical content
// digest. Any permission/ownership/symlink failure, validation failure, or
// content rotation immediately invalidates the entry and re-hashes once.
func loadAndHashAPIAuthSecretFile(what, path string, validate func(string) error) (string, error) {
	rawBytes, err := secretfile.LoadBytesWithOptions(what, path, secretfile.Options{})
	if err != nil {
		sharedAPIAuthFileVerifierCache.delete(path)
		return "", err
	}
	defer secretfile.ZeroBytes(rawBytes)
	raw := string(rawBytes)
	if err := validate(raw); err != nil {
		sharedAPIAuthFileVerifierCache.delete(path)
		return "", fmt.Errorf("%s %q: %w", what, path, err)
	}
	if isStoredAPIAuthSecret(raw) {
		sharedAPIAuthFileVerifierCache.delete(path)
		return raw, nil
	}
	digest := sharedAPIAuthFileVerifierCache.digest(path, rawBytes)
	if cached, ok := sharedAPIAuthFileVerifierCache.lookup(path, digest); ok {
		return cached, nil
	}
	apiAuthFileBcryptCount.Add(1)
	hashed, err := HashAPIAuthSecret(raw)
	if err != nil {
		return "", fmt.Errorf("%s %q: hash secret: %w", what, path, err)
	}
	sharedAPIAuthFileVerifierCache.store(path, digest, hashed)
	return hashed, nil
}

// applyBGPAuthKeyNode applies an authentication-key or authentication-key-file
// node to a (key, keyFile) pair with last-writer-wins semantics so
// compiler_protocols.go stays under the file-size budget (#19589).
func applyBGPAuthKeyNode(child *Node, key, keyFile *string, requireNonEmpty bool) {
	v := nodeVal(child)
	if requireNonEmpty && v == "" {
		return
	}
	if child.Name() == "authentication-key" {
		*key = v
		*keyFile = ""
		return
	}
	*keyFile = v
	*key = ""
}
