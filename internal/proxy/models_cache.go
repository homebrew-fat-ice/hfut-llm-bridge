package proxy

import (
	"crypto/sha256"
	"sync"
	"time"
)

type cacheEntry struct {
	body      []byte
	expiresAt time.Time
}

// ModelsCache caches GET /v1/models responses for a short TTL keyed by SHA-256(Authorization)
// so plaintext API keys are never retained in cache keys while masking GPUStack's 4-15s latency spikes.
type ModelsCache struct {
	mu      sync.RWMutex
	ttl     time.Duration
	entries map[[32]byte]cacheEntry
}

func NewModelsCache(ttl time.Duration) *ModelsCache {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	return &ModelsCache{
		ttl:     ttl,
		entries: make(map[[32]byte]cacheEntry),
	}
}

func (c *ModelsCache) Get(authHeader string) ([]byte, bool) {
	if authHeader == "" {
		return nil, false
	}
	k := sha256.Sum256([]byte(authHeader))
	c.mu.RLock()
	ent, ok := c.entries[k]
	c.mu.RUnlock()
	if !ok || time.Now().After(ent.expiresAt) {
		return nil, false
	}
	cp := make([]byte, len(ent.body))
	copy(cp, ent.body)
	return cp, true
}

func (c *ModelsCache) Set(authHeader string, body []byte) {
	if authHeader == "" || len(body) == 0 {
		return
	}
	k := sha256.Sum256([]byte(authHeader))
	cp := make([]byte, len(body))
	copy(cp, body)
	c.mu.Lock()
	c.entries[k] = cacheEntry{
		body:      cp,
		expiresAt: time.Now().Add(c.ttl),
	}
	c.mu.Unlock()
}
