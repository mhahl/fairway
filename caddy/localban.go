package fairway

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	localInstantBanTTL = 60 * time.Second
	maxLocalBans       = 10000
	localBanPruneAt    = 1024
)

// localBanCache provides a bounded, short-TTL in-memory ban cache on the edge node
// so clients triggering an instant_ban URL rule are blocked immediately without waiting
// for the event flush + central sync round-trip.
type localBanCache struct {
	ttl     int64 // seconds
	count   atomic.Int32
	mu      sync.RWMutex
	entries map[netip.Addr]int64 // addr -> unix expiry timestamp
}

func newLocalBanCache(ttl time.Duration) *localBanCache {
	secs := int64(ttl.Seconds())
	if secs <= 0 {
		secs = int64(localInstantBanTTL.Seconds())
	}
	return &localBanCache{
		ttl:     secs,
		entries: make(map[netip.Addr]int64),
	}
}

func (c *localBanCache) Add(ip netip.Addr, nowUnix int64) {
	if c == nil || !ip.IsValid() {
		return
	}
	addr := ip.Unmap()
	exp := nowUnix + c.ttl

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.entries == nil {
		c.entries = make(map[netip.Addr]int64)
	}
	if len(c.entries) >= localBanPruneAt {
		c.pruneLocked(nowUnix)
	}
	if _, exists := c.entries[addr]; !exists && len(c.entries) >= maxLocalBans {
		return
	}
	c.entries[addr] = exp
	c.count.Store(int32(len(c.entries)))
}

func (c *localBanCache) IsBanned(ip netip.Addr, nowUnix int64) bool {
	if c == nil || !ip.IsValid() || c.count.Load() == 0 {
		return false
	}
	addr := ip.Unmap()

	c.mu.RLock()
	exp, ok := c.entries[addr]
	c.mu.RUnlock()
	if !ok {
		return false
	}
	if nowUnix < exp {
		return true
	}

	// Lazily evict expired entry
	c.mu.Lock()
	if curExp, exists := c.entries[addr]; exists && nowUnix >= curExp {
		delete(c.entries, addr)
		c.count.Store(int32(len(c.entries)))
	}
	c.mu.Unlock()
	return false
}

func (c *localBanCache) Len() int {
	if c == nil {
		return 0
	}
	return int(c.count.Load())
}

func (c *localBanCache) pruneLocked(nowUnix int64) {
	for k, exp := range c.entries {
		if nowUnix >= exp {
			delete(c.entries, k)
		}
	}
	c.count.Store(int32(len(c.entries)))
}
