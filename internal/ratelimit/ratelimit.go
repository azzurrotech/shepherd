// Package ratelimit implements a per-client token-bucket rate limiter.
//
// Each client (keyed by peer IP or access key, see config) gets an
// independent bucket of `burst` tokens refilled at `requests_per_minute / 60`
// tokens per second. This bounds brute-force and DoS amplification against
// every endpoint, including the magic-link consumer.
package ratelimit

import (
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter is a concurrency-safe token-bucket limiter.
type Limiter struct {
	mu      sync.Mutex
	rate    float64 // tokens per second
	burst   int
	buckets map[string]*bucket
}

// New returns a Limiter allowing requestsPerMinute sustained per client with
// a burst of up to `burst` concurrent tokens.
func New(requestsPerMinute, burst int) *Limiter {
	if requestsPerMinute <= 0 {
		requestsPerMinute = 60
	}
	if burst <= 0 {
		burst = 10
	}
	return &Limiter{rate: float64(requestsPerMinute) / 60.0, burst: burst, buckets: map[string]*bucket{}}
}

// Allow reports whether the request identified by key may proceed and,
// if so, consumes one token.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: float64(l.burst), last: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > float64(l.burst) {
		b.tokens = float64(l.burst)
	}
	b.last = now
	if b.tokens >= 1 {
		b.tokens -= 1
		return true
	}
	return false
}

// Tracked returns the number of distinct clients seen so far.
func (l *Limiter) Tracked() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}
