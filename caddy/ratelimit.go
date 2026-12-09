package fairway

import (
	"hash/fnv"
	"net/netip"
	"sync"
)

const (
	maxEdgeRateLimitEntries = 50000
	edgeRateLimitPruneAt    = 4096
	edgeRateLimitPruneEvery = 10
	edgeRateLimitShards     = 32
	edgeRateLimitEvictProbe = 64
)

// normalizeEdgeClientKey preserves exact IPv4 addresses and masks IPv6 addresses to /64
// so clients cannot bypass edge rate limits or local instant-ban caches by rotating IPv6 host bits.
func normalizeEdgeClientKey(ip netip.Addr) netip.Addr {
	u := ip.Unmap().WithZone("")
	if u.Is6() {
		return netip.PrefixFrom(u, 64).Masked().Addr()
	}
	return u
}

type edgeRateKey struct {
	ruleID string
	ip     netip.Addr
}

type edgeRateEntry struct {
	windowStart int64
	windowSec   int64
	count       int
}

type edgeRateShard struct {
	mu        sync.Mutex
	entries   map[edgeRateKey]*edgeRateEntry
	lastPrune int64
}

// edgeRateLimiter provides sharded, bounded in-memory per-(rule, IP/64) fixed-window rate limiting on the edge.
type edgeRateLimiter struct {
	maxEntries int
	shards     [edgeRateLimitShards]edgeRateShard
}

func newEdgeRateLimiter() *edgeRateLimiter {
	rl := &edgeRateLimiter{
		maxEntries: maxEdgeRateLimitEntries,
	}
	for i := range rl.shards {
		rl.shards[i].entries = make(map[edgeRateKey]*edgeRateEntry)
	}
	return rl
}

func (l *edgeRateLimiter) shardIndex(key edgeRateKey, capLimit int) (int, int, int) {
	if capLimit < edgeRateLimitShards {
		return 0, capLimit, max(1, edgeRateLimitPruneAt/edgeRateLimitShards)
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(key.ruleID))
	var b [16]byte
	if key.ip.Is4() {
		a4 := key.ip.As4()
		_, _ = h.Write(a4[:])
	} else {
		b = key.ip.As16()
		_, _ = h.Write(b[:])
	}
	idx := int(h.Sum32() % edgeRateLimitShards)
	perShardCap := (capLimit + edgeRateLimitShards - 1) / edgeRateLimitShards
	perShardPrune := max(1, edgeRateLimitPruneAt/edgeRateLimitShards)
	return idx, perShardCap, perShardPrune
}

// Exceeds increments the counter for (ruleID, ip) and returns true once count > limit within windowSec.
func (l *edgeRateLimiter) Exceeds(ruleID string, ip netip.Addr, limit, windowSec int, nowUnix int64) bool {
	if l == nil || ruleID == "" || !ip.IsValid() || limit <= 0 || windowSec <= 0 {
		return false
	}
	key := edgeRateKey{ruleID: ruleID, ip: normalizeEdgeClientKey(ip)}
	win := int64(windowSec)

	capLimit := l.maxEntries
	if capLimit <= 0 {
		capLimit = maxEdgeRateLimitEntries
	}
	idx, shardCap, shardPruneAt := l.shardIndex(key, capLimit)
	s := &l.shards[idx]

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.entries == nil {
		s.entries = make(map[edgeRateKey]*edgeRateEntry)
	}
	if len(s.entries) >= shardCap || (len(s.entries) >= shardPruneAt && nowUnix-s.lastPrune >= edgeRateLimitPruneEvery) {
		for k, e := range s.entries {
			if nowUnix-e.windowStart >= e.windowSec {
				delete(s.entries, k)
			}
		}
		s.lastPrune = nowUnix
	}

	e, ok := s.entries[key]
	if ok {
		if nowUnix-e.windowStart >= win {
			e.windowStart = nowUnix
			e.windowSec = win
			e.count = 1
		} else {
			e.windowSec = win
			e.count++
		}
		return e.count > limit
	}

	if len(s.entries) >= shardCap {
		var oldestKey edgeRateKey
		var oldestTs int64
		first := true
		probed := 0
		for k, ent := range s.entries {
			if first || ent.windowStart < oldestTs {
				oldestKey = k
				oldestTs = ent.windowStart
				first = false
			}
			probed++
			if probed >= edgeRateLimitEvictProbe {
				break
			}
		}
		if !first {
			delete(s.entries, oldestKey)
		}
	}

	s.entries[key] = &edgeRateEntry{
		windowStart: nowUnix,
		windowSec:   win,
		count:       1,
	}
	return 1 > limit
}
