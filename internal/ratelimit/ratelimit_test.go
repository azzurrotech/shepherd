package ratelimit

import (
	"testing"
	"time"
)

func TestBurstIsRespected(t *testing.T) {
	l := New(60, 3)
	for i := 0; i < 3; i++ {
		if !l.Allow("a") {
			t.Fatalf("request %d should pass within burst", i+1)
		}
	}
	if l.Allow("a") {
		t.Error("4th request from same client should be limited")
	}
	if !l.Allow("b") {
		t.Error("different client should have its own bucket")
	}
}

func TestRefill(t *testing.T) {
	l := New(600, 2) // 10 tokens/sec
	l.Allow("a")
	l.Allow("a")
	if l.Allow("a") {
		t.Error("bucket should be empty after burst")
	}
	time.Sleep(350 * time.Millisecond)
	if !l.Allow("a") {
		t.Error("refill should have produced a token")
	}
}

func TestTracked(t *testing.T) {
	l := New(60, 1)
	l.Allow("a")
	l.Allow("b")
	if l.Tracked() != 2 {
		t.Errorf("want 2 tracked clients, got %d", l.Tracked())
	}
}

func TestSaneDefaults(t *testing.T) {
	l := New(0, 0)
	if !l.Allow("x") || l.burst <= 0 {
		t.Error("zero config should fall back to sane defaults")
	}
}
