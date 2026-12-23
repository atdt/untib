package tib

import "sync"

type fifoCache[K comparable, V any] struct {
	mu       sync.Mutex
	maxBytes int64
	sizeOf   func(V) int64
	entries  map[K]V
	order    []K
	bytes    int64
}

func newFIFOCache[K comparable, V any](maxBytes int64, sizeOf func(V) int64) *fifoCache[K, V] {
	return &fifoCache[K, V]{
		maxBytes: maxBytes,
		sizeOf:   sizeOf,
		entries:  make(map[K]V),
	}
}

func (c *fifoCache[K, V]) get(key K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.entries[key]
	return v, ok
}

func (c *fifoCache[K, V]) put(key K, val V) {
	entryBytes := c.sizeOf(val)
	if entryBytes > c.maxBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; exists {
		return
	}
	for len(c.order) > 0 && c.bytes+entryBytes > c.maxBytes {
		evict := c.order[0]
		c.order = c.order[1:]
		old, ok := c.entries[evict]
		if !ok {
			continue
		}
		c.bytes -= c.sizeOf(old)
		delete(c.entries, evict)
	}
	c.entries[key] = val
	c.order = append(c.order, key)
	c.bytes += entryBytes
}
