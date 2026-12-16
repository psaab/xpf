package config

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"sync"
	"sync/atomic"
)

const apiAuthFileVerifierCacheMaxEntries = 256

type apiAuthFileVerifierEntry struct {
	digest   [sha256.Size]byte
	verifier string
}

type apiAuthFileVerifierCache struct {
	mu      sync.RWMutex
	keyOnce sync.Once
	key     [32]byte
	entries map[string]apiAuthFileVerifierEntry
}

var (
	sharedAPIAuthFileVerifierCache apiAuthFileVerifierCache
	apiAuthFileBcryptCount         atomic.Int64
)

func (c *apiAuthFileVerifierCache) hmacKey() []byte {
	c.keyOnce.Do(func() {
		_, _ = rand.Read(c.key[:])
	})
	return c.key[:]
}

func (c *apiAuthFileVerifierCache) digest(path string, raw []byte) [sha256.Size]byte {
	mac := hmac.New(sha256.New, c.hmacKey())
	mac.Write([]byte(path))
	mac.Write([]byte{0})
	mac.Write(raw)
	var out [sha256.Size]byte
	mac.Sum(out[:0])
	return out
}

func (c *apiAuthFileVerifierCache) lookup(path string, digest [sha256.Size]byte) (string, bool) {
	c.mu.RLock()
	entry, ok := c.entries[path]
	c.mu.RUnlock()
	if !ok || !hmac.Equal(entry.digest[:], digest[:]) {
		return "", false
	}
	return entry.verifier, true
}

func (c *apiAuthFileVerifierCache) store(path string, digest [sha256.Size]byte, verifier string) {
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]apiAuthFileVerifierEntry, 16)
	} else if _, exists := c.entries[path]; !exists && len(c.entries) >= apiAuthFileVerifierCacheMaxEntries {
		c.entries = make(map[string]apiAuthFileVerifierEntry, 16)
	}
	c.entries[path] = apiAuthFileVerifierEntry{
		digest:   digest,
		verifier: verifier,
	}
	c.mu.Unlock()
}

func (c *apiAuthFileVerifierCache) delete(path string) {
	c.mu.Lock()
	delete(c.entries, path)
	c.mu.Unlock()
}
