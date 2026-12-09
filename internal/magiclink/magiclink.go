// Package magiclink issues single-use, expiring, HMAC-signed magic links.
//
// A link is a query string on the /magic endpoint:
//
//	/magic?token=<128-bit random>&path=<target>&exp=<unix>&sig=<hmac-sha256>
//
// The signature binds token, target path and expiry to the server secret,
// so links cannot be forged or re-pointed. Consume marks a link used after
// its first successful redemption (replay protection).
package magiclink

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Errors returned by the Issuer.
var (
	ErrInvalidPath   = errors.New("magiclink: path must be an absolute path")
	ErrMissingParams = errors.New("magiclink: missing query parameters")
	ErrBadSignature  = errors.New("magiclink: invalid signature")
	ErrExpired       = errors.New("magiclink: link expired")
	ErrAlreadyUsed   = errors.New("magiclink: link already used")
	ErrUnknownLink   = errors.New("magiclink: unknown link")
)

// Link is the bookkeeping record for an issued magic link.
type Link struct {
	ID        string    `json:"id"`
	Path      string    `json:"path"`
	URL       string    `json:"url"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Used      bool      `json:"used"`
}

// Issuer creates and consumes magic links.
type Issuer struct {
	mu     sync.Mutex
	secret []byte
	links  map[string]*Link // keyed by sha256(token)
}

// NewIssuer returns an Issuer signing with the given HMAC secret.
func NewIssuer(secret string) *Issuer {
	return &Issuer{secret: []byte(secret), links: map[string]*Link{}}
}

// Issue creates a single-use magic link for path valid for ttl.
func (i *Issuer) Issue(path string, ttl time.Duration) (*Link, error) {
	if !ValidPath(path) {
		return nil, ErrInvalidPath
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("magiclink: entropy: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	expiresAt := time.Now().Add(ttl).UTC()
	exp := expiresAt.Unix()
	link := &Link{
		ID:        tokenHash(token)[:16],
		Path:      path,
		URL: fmt.Sprintf("/magic?token=%s&path=%s&exp=%d&sig=%s",
			token, url.QueryEscape(path), exp, i.sign(token, path, exp)),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: expiresAt,
	}
	i.mu.Lock()
	i.links[tokenHash(token)] = link
	i.mu.Unlock()
	return link, nil
}

func (i *Issuer) sign(token, path string, exp int64) string {
	mac := hmac.New(sha256.New, i.secret)
	for _, part := range []string{"magic|", token, "|", path, "|", strconv.FormatInt(exp, 10)} {
		mac.Write([]byte(part))
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// Consume validates a /magic query and returns the target path. Links are
// single-use: a second consume of the same query fails with ErrAlreadyUsed.
func (i *Issuer) Consume(q url.Values) (string, error) {
	token := q.Get("token")
	path := q.Get("path")
	expStr := q.Get("exp")
	sig := q.Get("sig")
	if token == "" || path == "" || expStr == "" || sig == "" {
		return "", ErrMissingParams
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil {
		return "", ErrMissingParams
	}
	expected := i.sign(token, path, exp)
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		return "", ErrBadSignature
	}
	if time.Now().Unix() >= exp {
		return "", ErrExpired
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	key := tokenHash(token)
	link, ok := i.links[key]
	if !ok {
		return "", ErrUnknownLink
	}
	if link.Used {
		return "", ErrAlreadyUsed
	}
	link.Used = true
	return link.Path, nil
}

// List returns issued links, newest first (capped at 100).
func (i *Issuer) List() []Link {
	i.mu.Lock()
	out := make([]Link, 0, len(i.links))
	for _, l := range i.links {
		out = append(out, *l)
	}
	i.mu.Unlock()
	sort.Slice(out, func(a, b int) bool { return out[a].CreatedAt.After(out[b].CreatedAt) })
	if len(out) > 100 {
		out = out[:100]
	}
	return out
}

// Counts returns (total, used) across all issued links.
func (i *Issuer) Counts() (int, int) {
	i.mu.Lock()
	defer i.mu.Unlock()
	used := 0
	for _, l := range i.links {
		if l.Used {
			used++
		}
	}
	return len(i.links), used
}

// ValidPath reports whether p is a safe absolute path for a redirect target.
func ValidPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return false
	}
	if strings.ContainsAny(p, "\\ \t\r\n\x00") {
		return false
	}
	return true
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
