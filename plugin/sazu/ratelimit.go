package sazu

import (
	"sync"
	"time"
)

// DefaultFullPushesPerDay and DefaultKeyManagementPushesPerDay are
// §11.2's starting quota numbers: 5 content pushes (sazuctl publish-zone)
// and 50 key-management pushes (publish-trust, add-zsk, retire-zsk,
// rotate-key) per zone, per rolling 24h window. Different limits for
// the two kinds because they have very different costs -- a content
// push re-verifies and re-signs an entire zone's worth of content (and,
// at first contact, walks the chain of trust to the real DNS root),
// while a key-management push never touches served content at all.
const (
	DefaultFullPushesPerDay          = 5
	DefaultKeyManagementPushesPerDay = 50
)

// RateLimiter enforces §11.2's per-zone push quotas over a rolling (not
// calendar-day) 24h window: FullPerDay content pushes and
// KeyManagementPerDay key-management ones, tracked and enforced
// independently per zone.
//
// Not persisted: a restart resets every zone's quota, a deliberate,
// conservative simplification for this first cut -- the failure mode of
// losing quota history across a restart is "briefly too permissive,"
// never "a customer locked out of their own zone," and there is no
// operational reason yet to persist what is purely an abuse/churn guard
// rather than something a customer depends on for correctness.
type RateLimiter struct {
	mu            sync.Mutex
	fullPerDay    int
	keyMgmtPerDay int
	window        time.Duration
	full          map[string][]time.Time
	keyManagement map[string][]time.Time
	now           func() time.Time // overridable in tests
	lastSwept     time.Time
}

// NewRateLimiter returns a RateLimiter enforcing fullPerDay content
// pushes and keyMgmtPerDay key-management pushes per zone, per rolling
// 24h window.
func NewRateLimiter(fullPerDay, keyMgmtPerDay int) *RateLimiter {
	return &RateLimiter{
		fullPerDay:    fullPerDay,
		keyMgmtPerDay: keyMgmtPerDay,
		window:        24 * time.Hour,
		full:          make(map[string][]time.Time),
		keyManagement: make(map[string][]time.Time),
		now:           time.Now,
	}
}

// Allow is AllowPush for a push of one kind: full content, or key
// management.
func (r *RateLimiter) Allow(zone string, full bool) bool {
	return r.AllowPush(zone, full, !full)
}

// AllowPush reports whether a push for zone is within quota: the content
// quota if it carries content, the key-management quota if it is a control
// change, both if it is both. If so, it is recorded in the same step, so
// two concurrent callers can't both take the last slot; if not, nothing is
// recorded. Call it only for a push by a key already proven to belong to
// the zone -- registered, or matched by the parent's DS. Anything else
// would let anyone use up a zone's quota.
func (r *RateLimiter) AllowPush(zone string, content, control bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	sweepIfDue(&r.lastSwept, r.window, now, r.full, r.keyManagement)
	zone = normalizeZone(zone)
	if content && slidingWindowCount(r.full, zone, r.window, now) >= r.fullPerDay ||
		control && slidingWindowCount(r.keyManagement, zone, r.window, now) >= r.keyMgmtPerDay {
		return false
	}
	if content {
		r.full[zone] = append(r.full[zone], now)
	}
	if control {
		r.keyManagement[zone] = append(r.keyManagement[zone], now)
	}
	return true
}

// DefaultChainAttemptsPerHour is how many chain-of-trust checks one source
// may cause for one zone per hour.
const DefaultChainAttemptsPerHour = 20

// ChainLimiter bounds the chain-of-trust checks of onboarding and KSK
// rollover attempts, per zone and source address. The key behind such an
// attempt is still unproven, so it is counted here instead of against the
// zone's quota: whoever causes them only locks themselves out.
type ChainLimiter struct {
	mu        sync.Mutex
	perHour   int
	seen      map[string][]time.Time
	lastSwept time.Time
}

// NewChainLimiter returns a ChainLimiter allowing perHour checks per zone
// and source address, per rolling hour.
func NewChainLimiter(perHour int) *ChainLimiter {
	return &ChainLimiter{perHour: perHour, seen: make(map[string][]time.Time)}
}

// Allow reports whether another check for zone caused by remoteAddr is
// within the limit, recording it if so.
func (c *ChainLimiter) Allow(zone, remoteAddr string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	sweepIfDue(&c.lastSwept, time.Hour, now, c.seen)
	return slidingWindowAllow(c.seen, normalizeZone(zone)+" "+rateLimitKey(remoteAddr), c.perHour, time.Hour, now)
}

// slidingWindowAllow reports whether key has fewer than limit events
// within window of now, and if so records one. Callers lock.
func slidingWindowAllow(bucket map[string][]time.Time, key string, limit int, window time.Duration, now time.Time) bool {
	if slidingWindowCount(bucket, key, window, now) >= limit {
		return false
	}
	bucket[key] = append(bucket[key], now)
	return true
}

// slidingWindowCount returns how many events key has within window of now,
// dropping older ones from bucket. Callers lock.
func slidingWindowCount(bucket map[string][]time.Time, key string, window time.Duration, now time.Time) int {
	times, ok := bucket[key]
	if !ok {
		return 0
	}
	cutoff := now.Add(-window)
	kept := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	bucket[key] = kept
	return len(kept)
}

// sweepIfDue garbage-collects every bucket's stale entries at most once
// per window, updating *lastSwept when it does. Without this, a sliding-
// window limiter's memory grows with the number of *distinct keys ever
// seen*, never shrinking -- for RateLimiter, one entry per distinct zone
// name a caller has attempted (even a first-contact attempt that never
// verified, since garbage zone names are free to vary); for IPRateLimiter,
// one entry per distinct source address (including a single one-shot
// spoofed UDP packet, which by construction is never seen from the same
// address twice). An attacker who can cheaply vary that identity on every
// attempt could otherwise grow this map's memory usage without bound, one
// entry per attempt, forever. Sweeping at most once per window keeps
// memory instead bounded by "how many distinct keys were active in
// roughly the last window," which is bounded by the attacker's own
// sustained traffic rate -- an ordinary, expected property of a rate
// limiter, not a new attack surface it introduces.
func sweepIfDue(lastSwept *time.Time, window time.Duration, now time.Time, buckets ...map[string][]time.Time) {
	if now.Sub(*lastSwept) < window {
		return
	}
	*lastSwept = now
	cutoff := now.Add(-window)
	for _, bucket := range buckets {
		for key, times := range bucket {
			stillLive := false
			for _, t := range times {
				if t.After(cutoff) {
					stillLive = true
					break
				}
			}
			if !stillLive {
				delete(bucket, key)
			}
		}
	}
}
