package ratelimit

import (
	"testing"
	"time"
)

func TestSlidingWindowLimiter(t *testing.T) {
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	lim := New(2, map[string]int{"expensive_tool": 1})
	lim.nowFn = func() time.Time { return now }

	if ok, _ := lim.Allow("a1", "fs_read"); !ok {
		t.Fatal("1st call should be allowed")
	}
	if ok, _ := lim.Allow("a1", "fs_read"); !ok {
		t.Fatal("2nd call should be allowed")
	}
	if ok, _ := lim.Allow("a1", "fs_read"); ok {
		t.Fatal("3rd call within 1m should be blocked")
	}
	if ok, _ := lim.Allow("a1", "expensive_tool"); !ok {
		t.Fatal("1st expensive_tool call should be allowed")
	}
	if ok, _ := lim.Allow("a1", "expensive_tool"); ok {
		t.Fatal("2nd expensive_tool call should be blocked")
	}

	// Advance clock past window
	now = now.Add(61 * time.Second)
	if ok, _ := lim.Allow("a1", "fs_read"); !ok {
		t.Fatal("call after window reset should be allowed")
	}
}
