// Package authkeys implements shepherd's identity-less (zero-knowledge) IAM.
//
// Access keys are self-contained, HMAC-SHA256 signed tokens of the form
//
//	shep.<base64url(claims)>.<base64url(hmac-sha256)>
//
// The server never stores a key in clear text — not even to verify it:
// verification is a pure signature + expiry + revocation check, and the
// revocation list only ever sees a 16-byte opaque key id. No user accounts,
// no passwords, no PII: security without identification.
package authkeys

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// Prefix identifies a shepherd access key.
	Prefix = "shep"
	// Version is the claims schema version.
	Version = 1
	// ScopeAdmin grants access to the management API and dashboard data.
	ScopeAdmin = "admin"
)

// Errors returned by Manager.Verify.
var (
	ErrInvalidFormat      = errors.New("authkeys: malformed key")
	ErrInvalidSignature   = errors.New("authkeys: invalid signature")
	ErrUnsupportedVersion = errors.New("authkeys: unsupported key version")
	ErrExpired            = errors.New("authkeys: key expired")
	ErrBlocked            = errors.New("authkeys: key blocked")
)

// Claims is the signed payload of an access key.
type Claims struct {
	V      int      `json:"v"`
	ID     string   `json:"id"`
	Scopes []string `json:"scopes"`
	Exp    int64    `json:"exp"` // unix seconds; 0 = never expires
}

// Expired reports whether the claims are past their expiry at time t.
func (c Claims) Expired(t time.Time) bool { return c.Exp != 0 && t.Unix() >= c.Exp }

// HasScope reports whether the claims carry scope s.
func (c Claims) HasScope(s string) bool {
	for _, x := range c.Scopes {
		if x == s {
			return true
		}
	}
	return false
}

// Meta is the bookkeeping record kept for a key id. It contains no secret
// material and no identity data.
type Meta struct {
	ID      string   `json:"id"`
	Scopes  []string `json:"scopes"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires,omitempty"`
	Blocked bool     `json:"blocked"`
}

// Manager issues, verifies and blocks access keys.
type Manager struct {
	mu      sync.RWMutex
	secret  []byte
	keys    map[string]Meta // id -> bookkeeping
	blocked map[string]bool // id -> revoked
}

// NewManager returns a Manager signing with the given HMAC secret.
func NewManager(secret string) *Manager {
	return &Manager{secret: []byte(secret), keys: map[string]Meta{}, blocked: map[string]bool{}}
}

// Issue creates a new key for scopes with the given lifetime. A ttl <= 0
// produces a key that never expires.
func (m *Manager) Issue(scopes []string, ttl time.Duration) (string, Meta, error) {
	if len(scopes) == 0 {
		return "", Meta{}, errors.New("authkeys: at least one scope required")
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", Meta{}, fmt.Errorf("authkeys: entropy: %w", err)
	}
	id := hex.EncodeToString(raw)
	var exp int64
	var expires time.Time
	if ttl > 0 {
		expires = time.Now().Add(ttl).UTC()
		exp = expires.Unix()
	}
	cl := Claims{V: Version, ID: id, Scopes: scopes, Exp: exp}
	payload, err := json.Marshal(cl)
	if err != nil {
		return "", Meta{}, err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payload)
	key := Prefix + "." + payloadB64 + "." + m.sign(payloadB64)
	meta := Meta{ID: id, Scopes: scopes, Created: time.Now().UTC(), Expires: expires, Blocked: false}
	m.mu.Lock()
	m.keys[id] = meta
	m.mu.Unlock()
	return key, meta, nil
}

func (m *Manager) sign(payloadB64 string) string {
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(Prefix + "." + payloadB64))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// Verify checks format, signature (constant-time), version, revocation and
// expiry for key.
func (m *Manager) Verify(key string) (Claims, error) {
	var zero Claims
	parts := strings.Split(key, ".")
	if len(parts) != 3 || parts[0] != Prefix {
		return zero, ErrInvalidFormat
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return zero, ErrInvalidFormat
	}
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(Prefix + "." + parts[1]))
	if subtle.ConstantTimeCompare(sig, mac.Sum(nil)) != 1 {
		return zero, ErrInvalidSignature
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return zero, ErrInvalidFormat
	}
	var cl Claims
	if err := json.Unmarshal(payload, &cl); err != nil || cl.V != Version {
		return zero, ErrUnsupportedVersion
	}
	m.mu.RLock()
	blocked := m.blocked[cl.ID]
	m.mu.RUnlock()
	if blocked {
		return zero, ErrBlocked
	}
	if cl.Expired(time.Now()) {
		return zero, ErrExpired
	}
	return cl, nil
}

// Block revokes the key carrying id. The opaque id is all that is stored —
// never the key itself.
func (m *Manager) Block(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	meta, ok := m.keys[id]
	if !ok {
		return fmt.Errorf("authkeys: unknown key %q", id)
	}
	meta.Blocked = true
	m.keys[id] = meta
	m.blocked[id] = true
	return nil
}

// Remove forgets the bookkeeping for id. Because keys are self-contained,
// the token itself keeps verifying until it expires — use Block to actually
// revoke.
func (m *Manager) Remove(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.keys[id]; !ok {
		return fmt.Errorf("authkeys: unknown key %q", id)
	}
	delete(m.keys, id)
	delete(m.blocked, id)
	return nil
}

// Get returns the bookkeeping record for id.
func (m *Manager) Get(id string) (Meta, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	meta, ok := m.keys[id]
	return meta, ok
}

// List returns all keys, oldest first.
func (m *Manager) List() []Meta {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Meta, 0, len(m.keys))
	for _, meta := range m.keys {
		out = append(out, meta)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}
