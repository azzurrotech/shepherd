package authkeys

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func newManager(t *testing.T) *Manager {
	t.Helper()
	return NewManager("test-secret-at-least-thirty-two-bytes!!")
}

func TestIssueAndVerify(t *testing.T) {
	m := newManager(t)
	key, meta, err := m.Issue([]string{ScopeAdmin}, time.Hour)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if !strings.HasPrefix(key, Prefix+".") {
		t.Fatalf("key should start with %q, got %q", Prefix, key[:4])
	}
	claims, err := m.Verify(key)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.ID != meta.ID || !claims.HasScope(ScopeAdmin) || claims.Expired(time.Now()) {
		t.Errorf("claims mismatch: %+v vs meta %+v", claims, meta)
	}
}

func TestVerifyRejectsTamperedPayload(t *testing.T) {
	m := newManager(t)
	key, _, err := m.Issue([]string{ScopeAdmin}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(key, ".")
	pl := parts[1]
	flip := 'A'
	if pl[len(pl)-1] == 'A' {
		flip = 'B'
	}
	parts[1] = pl[:len(pl)-1] + string(flip)
	tampered := strings.Join(parts, ".")
	if _, err := m.Verify(tampered); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("want ErrInvalidSignature, got %v", err)
	}
}

func TestVerifyRejectsForeignSecret(t *testing.T) {
	m1 := newManager(t)
	m2 := NewManager("other-secret-at-least-thirty-two-bytes!!")
	key, _, _ := m1.Issue([]string{ScopeAdmin}, time.Hour)
	if _, err := m2.Verify(key); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("want ErrInvalidSignature, got %v", err)
	}
}

func TestVerifyRejectsExpired(t *testing.T) {
	m := newManager(t)
	key, _, _ := m.Issue([]string{"x"}, time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	if _, err := m.Verify(key); !errors.Is(err, ErrExpired) {
		t.Fatalf("want ErrExpired, got %v", err)
	}
}

func TestBlockRevokes(t *testing.T) {
	m := newManager(t)
	key, meta, _ := m.Issue([]string{ScopeAdmin}, time.Hour)
	if err := m.Block(meta.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Verify(key); !errors.Is(err, ErrBlocked) {
		t.Fatalf("want ErrBlocked, got %v", err)
	}
	got, ok := m.Get(meta.ID)
	if !ok || !got.Blocked {
		t.Error("meta should be marked blocked")
	}
}

func TestRemoveKeepsSelfContainedVerification(t *testing.T) {
	m := newManager(t)
	key, meta, _ := m.Issue([]string{ScopeAdmin}, time.Hour)
	if err := m.Remove(meta.ID); err != nil {
		t.Fatal(err)
	}
	// Zero-knowledge property: the token still verifies (it is self-signed),
	// but all bookkeeping is gone.
	if _, err := m.Verify(key); err != nil {
		t.Fatalf("self-contained key should still verify, got %v", err)
	}
	if len(m.List()) != 0 {
		t.Error("list should be empty after Remove")
	}
}

func TestNoExpiry(t *testing.T) {
	m := newManager(t)
	key, meta, _ := m.Issue([]string{ScopeAdmin}, 0)
	claims, err := m.Verify(key)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Exp != 0 || !meta.Expires.IsZero() {
		t.Error("no-expiry key should have Exp=0")
	}
}

func TestIssueRequiresScopes(t *testing.T) {
	m := newManager(t)
	if _, _, err := m.Issue(nil, time.Hour); err == nil {
		t.Fatal("expected error for empty scopes")
	}
}
