// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package advisor

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/radumarias/pqcscope/internal/finding"
)

// Cache stores advisories by CacheKey.
type Cache interface {
	Get(key string) (finding.Advisory, bool)
	Put(key string, a finding.Advisory)
}

// CacheKey namespaces an advisory by model id and prompt version, so a model
// or prompt swap never reuses (or overwrites) another model's annotation.
func CacheKey(modelID, promptVersion, fingerprint string) string {
	return modelID + "|" + promptVersion + "|" + fingerprint
}

// MemoryCache is an in-process cache.
type MemoryCache struct {
	mu sync.Mutex
	m  map[string]finding.Advisory
}

// NewMemoryCache returns an empty cache.
func NewMemoryCache() *MemoryCache { return &MemoryCache{m: map[string]finding.Advisory{}} }

// Get implements Cache.
func (c *MemoryCache) Get(k string) (finding.Advisory, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	a, ok := c.m[k]
	return a, ok
}

// Put implements Cache.
func (c *MemoryCache) Put(k string, a finding.Advisory) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[k] = a
}

// FileCache is a MemoryCache persisted as one JSON file (--advisor-cache).
type FileCache struct {
	*MemoryCache
	path string
}

// OpenFileCache loads path if it exists.
func OpenFileCache(path string) (*FileCache, error) {
	c := &FileCache{MemoryCache: NewMemoryCache(), path: path}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &c.m); err != nil {
		return nil, err
	}
	return c, nil
}

// Save writes the cache back.
func (c *FileCache) Save() error {
	c.mu.Lock()
	raw, err := json.MarshalIndent(c.m, "", "  ")
	c.mu.Unlock()
	if err != nil {
		return err
	}
	if dir := filepath.Dir(c.path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(c.path, raw, 0o644)
}
