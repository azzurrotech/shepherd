// Package config defines shepherd's declarative configuration format.
//
// Shepherd is configured by a single strict JSON document (shepherd.json).
// Unknown fields are rejected, so the file acts as a contract between the
// operator and every security control: firewall rules, rate limits, key
// policy, magic-link policy and gateway routes all live in one place. Run
// `shepherd --init` to generate a safe baseline automatically.
package config

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

// Accepted values for firewall / rule actions.
const (
	ActionAllow = "allow"
	ActionDeny  = "deny"
)

// Accepted values for RateLimitConfig.KeyedBy.
const (
	KeyedByIP   = "ip"
	KeyedByAuth = "key"
)

// Errors returned by the configuration API.
var (
	ErrMissingFile   = errors.New("config: file not found")
	ErrInvalidConfig = errors.New("config: invalid configuration")
)

// FirewallRule is one ordered firewall entry. Rules are evaluated top to
// bottom; the first matching rule wins.
type FirewallRule struct {
	Action  string `json:"action"`  // "allow" | "deny"
	Network string `json:"network"` // single IP ("10.0.0.1") or CIDR ("10.0.0.0/8")
	Comment string `json:"comment,omitempty"`
}

// FirewallConfig is the software firewall policy.
type FirewallConfig struct {
	DefaultAction string         `json:"default_action"` // "allow" | "deny"
	Rules         []FirewallRule `json:"rules"`
}

// RateLimitConfig sizes the per-client token-bucket limiter.
type RateLimitConfig struct {
	RequestsPerMinute int    `json:"requests_per_minute"` // sustained tokens per minute
	Burst             int    `json:"burst"`               // bucket capacity
	KeyedBy           string `json:"keyed_by"`            // "ip" | "key"
}

// KeysConfig is the access-key policy.
type KeysConfig struct {
	DefaultTTLHours int `json:"default_ttl_hours"`
}

// MagicLinkConfig is the magic-link policy.
type MagicLinkConfig struct {
	TTLSeconds int `json:"ttl_seconds"`
}

// ProxyRoute maps a URL prefix to an upstream target.
type ProxyRoute struct {
	Prefix string `json:"prefix"` // e.g. "/app/" (must end with '/')
	Target string `json:"target"` // e.g. "http://127.0.0.1:9000"
}

// SecurityHeadersConfig configures the response security headers.
type SecurityHeadersConfig struct {
	StrictTransport bool   `json:"strict_transport_security"`
	CSP             string `json:"content_security_policy,omitempty"`
}

// Config is the root of shepherd.json.
type Config struct {
	Listen          string                `json:"listen"`
	Secret          string                `json:"secret"` // 256-bit HMAC secret (base64url), never transmitted
	Firewall        FirewallConfig        `json:"firewall"`
	RateLimit       RateLimitConfig       `json:"rate_limit"`
	Keys            KeysConfig            `json:"keys"`
	MagicLinks      MagicLinkConfig       `json:"magic_links"`
	ProxyRoutes     []ProxyRoute          `json:"proxy_routes"`
	SecurityHeaders SecurityHeadersConfig `json:"security_headers"`
}

// Default returns a safe, working baseline configuration.
func Default() *Config {
	return &Config{
		Listen:          ":8080",
		Secret:          "",
		Firewall:        FirewallConfig{DefaultAction: ActionAllow, Rules: []FirewallRule{}},
		RateLimit:       RateLimitConfig{RequestsPerMinute: 120, Burst: 30, KeyedBy: KeyedByIP},
		Keys:            KeysConfig{DefaultTTLHours: 72},
		MagicLinks:      MagicLinkConfig{TTLSeconds: 900},
		ProxyRoutes:     []ProxyRoute{},
		SecurityHeaders: SecurityHeadersConfig{StrictTransport: false, CSP: "default-src 'self'; frame-ancestors 'none'"},
	}
}

// NewSecret generates a fresh 256-bit HMAC secret (base64url encoded).
func NewSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("config: entropy: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Load reads and strictly validates the configuration file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrMissingFile
	}
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Save writes c as pretty-printed JSON with file mode 0600 (it holds the
// HMAC secret).
func (c *Config) Save(path string) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("config: encode: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("config: write %s: %w", path, err)
	}
	return nil
}

// Validate checks every field of c against the documented format.
func (c *Config) Validate() error {
	if c == nil {
		return ErrInvalidConfig
	}
	if _, port, err := net.SplitHostPort(c.Listen); err != nil || port == "" {
		return fmt.Errorf("config: listen %q is not a valid host:port", c.Listen)
	}
	if len(c.Secret) < 32 {
		return errors.New("config: secret must be at least 32 characters")
	}
	if c.Firewall.DefaultAction != ActionAllow && c.Firewall.DefaultAction != ActionDeny {
		return fmt.Errorf(`config: firewall.default_action must be %q or %q`, ActionAllow, ActionDeny)
	}
	for i, r := range c.Firewall.Rules {
		if r.Action != ActionAllow && r.Action != ActionDeny {
			return fmt.Errorf("config: firewall.rules[%d].action must be %q or %q", i, ActionAllow, ActionDeny)
		}
		if !IsValidNetwork(r.Network) {
			return fmt.Errorf("config: firewall.rules[%d].network %q is not a valid IP address or CIDR block", i, r.Network)
		}
	}
	if c.RateLimit.RequestsPerMinute < 1 || c.RateLimit.Burst < 1 {
		return errors.New("config: rate_limit.requests_per_minute and rate_limit.burst must be >= 1")
	}
	if c.RateLimit.KeyedBy != KeyedByIP && c.RateLimit.KeyedBy != KeyedByAuth {
		return fmt.Errorf(`config: rate_limit.keyed_by must be %q or %q`, KeyedByIP, KeyedByAuth)
	}
	if c.Keys.DefaultTTLHours < 1 {
		return errors.New("config: keys.default_ttl_hours must be >= 1")
	}
	if c.MagicLinks.TTLSeconds < 30 {
		return errors.New("config: magic_links.ttl_seconds must be >= 30")
	}
	for i, rt := range c.ProxyRoutes {
		if !strings.HasPrefix(rt.Prefix, "/") || len(rt.Prefix) == 1 || !strings.HasSuffix(rt.Prefix, "/") {
			return fmt.Errorf("config: proxy_routes[%d].prefix %q must start and end with '/' (e.g. \"/app/\")", i, rt.Prefix)
		}
		if reservedPrefix(rt.Prefix) {
			return fmt.Errorf("config: proxy_routes[%d].prefix %q is reserved for shepherd itself", i, rt.Prefix)
		}
		u, err := url.Parse(rt.Target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("config: proxy_routes[%d].target %q must be an http(s) URL with a host", i, rt.Target)
		}
	}
	return nil
}

// reservedPrefix reports whether p collides with shepherd's own routes.
func reservedPrefix(p string) bool {
	for _, r := range []string{"/api/", "/static/", "/magic", "/openapi", "/healthz"} {
		if strings.HasPrefix(p, r) {
			return true
		}
	}
	return false
}

// IsValidNetwork reports whether s is a single IP address or CIDR block.
func IsValidNetwork(s string) bool {
	if net.ParseIP(strings.TrimSpace(s)) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(strings.TrimSpace(s))
	return err == nil
}
