package fairway

import (
	"hash/fnv"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	localInstantBanTTL    = 60 * time.Second
	maxLocalBans          = 10000
	localBanPruneAt       = 1024
	localBanPruneInterval = 5 // seconds
	localBanShards        = 32
	localBanEvictProbe    = 64
)

type localBanShard struct {
	mu        sync.RWMutex
	entries   map[netip.Addr]int64 // addr -> unix expiry timestamp
	lastPrune int64
	hasPruned bool
}

// localBanCache provides a sharded, bounded, short-TTL in-memory ban cache on the edge node
// so clients triggering an instant_ban URL rule are blocked immediately without waiting
// for the event flush + central sync round-trip.
type localBanCache struct {
	ttl        int64 // seconds
	maxEntries int
	pruneAt    int
	count      atomic.Int32
	shards     [localBanShards]localBanShard
}

func newLocalBanCache(ttl time.Duration) *localBanCache {
	secs := int64(ttl.Seconds())
	if secs <= 0 {
		secs = int64(localInstantBanTTL.Seconds())
	}
	c := &localBanCache{
		ttl:        secs,
		maxEntries: maxLocalBans,
		pruneAt:    localBanPruneAt,
	}
	for i := range c.shards {
		c.shards[i].entries = make(map[netip.Addr]int64)
	}
	return c
}

func (c *localBanCache) shardParams(addr netip.Addr) (int, int, int) {
	capLimit := c.maxEntries
	if capLimit <= 0 {
		capLimit = maxLocalBans
	}
	pruneAt := c.pruneAt
	if pruneAt <= 0 {
		pruneAt = localBanPruneAt
	}
	if capLimit < localBanShards {
		return 0, capLimit, pruneAt
	}
	h := fnv.New32a()
	if addr.Is4() {
		a4 := addr.As4()
		_, _ = h.Write(a4[:])
	} else {
		a16 := addr.As16()
		_, _ = h.Write(a16[:])
	}
	idx := int(h.Sum32() % localBanShards)
	perShardCap := (capLimit + localBanShards - 1) / localBanShards
	perShardPrune := max(1, (pruneAt+localBanShards-1)/localBanShards)
	return idx, perShardCap, perShardPrune
}

func (c *localBanCache) Add(ip netip.Addr, nowUnix int64) {
	if c == nil || !ip.IsValid() {
		return
	}
	addr := normalizeEdgeClientKey(ip)
	exp := nowUnix + c.ttl
	idx, shardCap, shardPruneAt := c.shardParams(addr)
	s := &c.shards[idx]

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.entries == nil {
		s.entries = make(map[netip.Addr]int64)
	}
	if _, exists := s.entries[addr]; exists {
		s.entries[addr] = exp
		return
	}

	atCap := len(s.entries) >= shardCap
	if atCap || (len(s.entries) >= shardPruneAt && (!s.hasPruned || nowUnix-s.lastPrune >= localBanPruneInterval)) {
		removed := pruneLocalBanShardLocked(s, nowUnix)
		if removed > 0 {
			c.count.Add(-int32(removed))
		}
	}
	if len(s.entries) >= shardCap {
		if evictSoonestLocalBanShardLocked(s) {
			c.count.Add(-1)
		}
	}
	s.entries[addr] = exp
	c.count.Add(1)
}

func (c *localBanCache) IsBanned(ip netip.Addr, nowUnix int64) bool {
	if c == nil || !ip.IsValid() || c.count.Load() == 0 {
		return false
	}
	addr := normalizeEdgeClientKey(ip)
	idx, _, _ := c.shardParams(addr)
	s := &c.shards[idx]

	s.mu.RLock()
	exp, ok := s.entries[addr]
	s.mu.RUnlock()
	if !ok {
		return false
	}
	if nowUnix < exp {
		return true
	}

	// Lazily evict expired entry
	s.mu.Lock()
	if curExp, exists := s.entries[addr]; exists && nowUnix >= curExp {
		delete(s.entries, addr)
		c.count.Add(-1)
	}
	s.mu.Unlock()
	return false
}

func (c *localBanCache) Len() int {
	if c == nil {
		return 0
	}
	n := int(c.count.Load())
	if n < 0 {
		return 0
	}
	return n
}

func pruneLocalBanShardLocked(s *localBanShard, nowUnix int64) int {
	removed := 0
	for k, exp := range s.entries {
		if nowUnix >= exp {
			delete(s.entries, k)
			removed++
		}
	}
	s.lastPrune = nowUnix
	s.hasPruned = true
	return removed
}

func evictSoonestLocalBanShardLocked(s *localBanShard) bool {
	var oldestKey netip.Addr
	var oldestExp int64
	first := true
	probed := 0
	for k, exp := range s.entries {
		if first || exp < oldestExp {
			oldestKey = k
			oldestExp = exp
			first = false
		}
		probed++
		if probed >= localBanEvictProbe {
			break
		}
	}
	if !first {
		delete(s.entries, oldestKey)
		return true
	}
	return false
}
