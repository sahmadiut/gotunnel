package crypto

import (
	"crypto/rand"
	"sync"
	"testing"
	"time"
)

func TestNonceCache_ReplayAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	cache := NewNonceCache(1024, 60*time.Second, func() time.Time { return now })

	var nonce [16]byte
	copy(nonce[:], []byte("0123456789abcdef"))

	if replayed := cache.CheckAndInsert(nonce, now); replayed {
		t.Fatal("first insert must not be marked replayed")
	}
	if replayed := cache.CheckAndInsert(nonce, now.Add(30*time.Second)); !replayed {
		t.Fatal("duplicate within TTL must be marked replayed")
	}
	// Advance past TTL.
	afterTTL := now.Add(61 * time.Second)
	if replayed := cache.CheckAndInsert(nonce, afterTTL); replayed {
		t.Fatal("expired nonce must be allowed to re-insert")
	}
}

func TestNonceCache_BoundedCapacityAndConcurrency(t *testing.T) {
	const maxEntries = 256
	now := time.Now()
	cache := NewNonceCache(maxEntries, 5*time.Minute, func() time.Time { return now })

	var wg sync.WaitGroup
	const workers = 8
	const perWorker = 200

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				var n [16]byte
				_, _ = rand.Read(n[:])
				cache.CheckAndInsert(n, now)
			}
		}()
	}
	wg.Wait()

	// Total entries across all 64 shards must remain bounded by 64 * ceil(maxEntries/64).
	maxAllowed := defaultNonceCacheShards * ((maxEntries + defaultNonceCacheShards - 1) / defaultNonceCacheShards)
	if got := cache.Len(); got > maxAllowed {
		t.Fatalf("cache length %d exceeded bounded maximum %d", got, maxAllowed)
	}
}
