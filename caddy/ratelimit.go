package fairway

import (
	"net/netip"
	"sync"
)

const (
	maxEdgeRateLimitEntries = 50000
	edgeRateLimitPruneAt    = 4096
	edgeRateLimitPruneEvery = 10
)

type edgeRateKey struct {
	ruleID string
	ip     netip.Addr
}

type edgeRateEntry struct {
	windowStart int64
	windowSec   int64
	count       int
}

// edgeRateLimiter provides bounded in-memory per-(rule, IP) fixed-window rate limiting on the edge.
type edgeRateLimiter struct {
	maxEntries int
	mu         sync.Mutex
	entries    map[edgeRateKey]*edgeRateEntry
	lastPrune  int64
}

func newEdgeRateLimiter() *edgeRateLimiter {
	return &edgeRateLimiter{
		maxEntries: maxEdgeRateLimitEntries,
		entries:    make(map[edgeRateKey]*edgeRateEntry),
	}
}

// Exceeds increments the counter for (ruleID, ip) and returns true once count > limit within windowSec.
func (l *edgeRateLimiter) Exceeds(ruleID string, ip netip.Addr, limit, windowSec int, nowUnix int64) bool {
	if l == nil || ruleID == "" || !ip.IsValid() || limit <= 0 || windowSec <= 0 {
		return false
	}
	u := ip.Unmap().WithZone("")
	key := edgeRateKey{ruleID: ruleID, ip: u}
	win := int64(windowSec)

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.entries == nil {
		l.entries = make(map[edgeRateKey]*edgeRateEntry)
	}
	capLimit := l.maxEntries
	if capLimit <= 0 {
		capLimit = maxEdgeRateLimitEntries
	}
	if len(l.entries) >= capLimit || (len(l.entries) >= edgeRateLimitPruneAt && nowUnix-l.lastPrune >= edgeRateLimitPruneEvery) {
		for k, e := range l.entries {
			if nowUnix-e.windowStart >= e.windowSec {
				delete(l.entries, k)
			}
		}
		l.lastPrune = nowUnix
	}

	e, ok := l.entries[key]
	if ok {
		if nowUnix-e.windowStart >= win {
			e.windowStart = nowUnix
			e.windowSec = win
			e.count = 1
		} else {
			e.count++
		}
		return e.count > limit
	}

	if len(l.entries) >= capLimit {
		var oldestKey edgeRateKey
		var oldestTs int64
		first := true
		for k, ent := range l.entries {
			if first || ent.windowStart < oldestTs {
				oldestKey = k
				oldestTs = ent.windowStart
				first = false
			}
		}
		if !first {
			delete(l.entries, oldestKey)
		}
	}

	l.entries[key] = &edgeRateEntry{
		windowStart: nowUnix,
		windowSec:   win,
		count:       1,
	}
	return 1 > limit
}
