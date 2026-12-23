package crypto

import (
	"container/list"
	"sync"
	"time"
)

const (
	defaultNonceCacheShards  = 64
	defaultNonceCacheEntries = 100000
	defaultNonceCacheTTL     = 60 * time.Second
)

type nonceEntry struct {
	nonce     [16]byte
	expiresAt time.Time
}

type nonceShard struct {
	mu         sync.Mutex
	maxEntries int
	entries    map[[16]byte]*list.Element
	order      *list.List // front = oldest, back = newest
}

// NonceCache is a sharded, bounded TTL cache for 16-byte authentication nonces.
type NonceCache struct {
	shards [defaultNonceCacheShards]nonceShard
	ttl    time.Duration
	nowFn  func() time.Time
}

// NewNonceCache creates a sharded NonceCache with bounded capacity and TTL.
// If nowFn is nil, time.Now is used.
func NewNonceCache(maxEntries int, ttl time.Duration, nowFn func() time.Time) *NonceCache {
	if maxEntries <= 0 {
		maxEntries = defaultNonceCacheEntries
	}
	if ttl <= 0 {
		ttl = defaultNonceCacheTTL
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	perShard := (maxEntries + defaultNonceCacheShards - 1) / defaultNonceCacheShards
	if perShard < 1 {
		perShard = 1
	}

	c := &NonceCache{
		ttl:   ttl,
		nowFn: nowFn,
	}
	for i := range c.shards {
		c.shards[i] = nonceShard{
			maxEntries: perShard,
			entries:    make(map[[16]byte]*list.Element),
			order:      list.New(),
		}
	}
	return c
}

// CheckAndInsert checks whether nonce is already present and unexpired at time now.
// If not present (or expired), it inserts nonce with expiry now+ttl and returns false.
// If already present and unexpired, it returns true (replay detected).
func (c *NonceCache) CheckAndInsert(nonce [16]byte, now time.Time) (replayed bool) {
	if now.IsZero() {
		now = c.nowFn()
	}

	shard := &c.shards[nonce[0]%defaultNonceCacheShards]
	shard.mu.Lock()
	defer shard.mu.Unlock()

	if elem, ok := shard.entries[nonce]; ok {
		entry := elem.Value.(*nonceEntry)
		if now.Before(entry.expiresAt) {
			return true
		}
		// Expired: remove before re-inserting.
		shard.order.Remove(elem)
		delete(shard.entries, nonce)
	}

	// Lazily evict expired entries from the front (oldest first).
	for front := shard.order.Front(); front != nil; {
		entry := front.Value.(*nonceEntry)
		if now.Before(entry.expiresAt) {
			break
		}
		next := front.Next()
		shard.order.Remove(front)
		delete(shard.entries, entry.nonce)
		front = next
	}

	// Strictly enforce shard capacity by evicting the oldest entry if full.
	for len(shard.entries) >= shard.maxEntries {
		oldest := shard.order.Front()
		if oldest == nil {
			break
		}
		entry := oldest.Value.(*nonceEntry)
		shard.order.Remove(oldest)
		delete(shard.entries, entry.nonce)
	}

	elem := shard.order.PushBack(&nonceEntry{
		nonce:     nonce,
		expiresAt: now.Add(c.ttl),
	})
	shard.entries[nonce] = elem
	return false
}

// Len returns the current total number of cached nonces across all shards.
func (c *NonceCache) Len() int {
	total := 0
	for i := range c.shards {
		c.shards[i].mu.Lock()
		total += len(c.shards[i].entries)
		c.shards[i].mu.Unlock()
	}
	return total
}
