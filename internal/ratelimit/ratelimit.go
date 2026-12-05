// Package ratelimit implements a thread-safe per-key sliding-window rate limiter.
package ratelimit

import (
	"sync"
	"time"
)

// Limiter tracks per-key call timestamps over a 1-minute sliding window.
type Limiter struct {
	mu           sync.Mutex
	defaultLimit int
	toolLimits   map[string]int
	window       time.Duration
	events       map[string][]time.Time
	nowFn        func() time.Time
}

// New constructs a Limiter with a default per-minute quota and optional per-tool overrides.
func New(defaultPerMinute int, toolLimits map[string]int) *Limiter {
	if defaultPerMinute <= 0 {
		defaultPerMinute = 60
	}
	copied := make(map[string]int, len(toolLimits))
	for k, v := range toolLimits {
		if v > 0 {
			copied[k] = v
		}
	}
	return &Limiter{
		defaultLimit: defaultPerMinute,
		toolLimits:   copied,
		window:       time.Minute,
		events:       make(map[string][]time.Time),
		nowFn:        time.Now,
	}
}

// Allow records an attempt for (agentID, toolName) and reports whether it is permitted.
func (l *Limiter) Allow(agentID, toolName string) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	limit := l.defaultLimit
	if override, ok := l.toolLimits[toolName]; ok {
		limit = override
	}

	now := l.nowFn()
	cutoff := now.Add(-l.window)
	key := agentID + "::" + toolName

	prev := l.events[key]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}

	if len(kept) >= limit {
		l.events[key] = kept
		return false, 0
	}

	kept = append(kept, now)
	l.events[key] = kept
	return true, limit - len(kept)
}
