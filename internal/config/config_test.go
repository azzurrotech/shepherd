package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultIsValid(t *testing.T) {
	// The baseline is valid once a secret has been generated (as --init does).
	c := Default()
	secret, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	c.Secret = secret
	if err := c.Validate(); err != nil {
		t.Fatalf("default config should be valid, got: %v", err)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "shepherd.json")

	cfg := Default()
	secret, err := NewSecret()
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}
	cfg.Secret = secret
	cfg.Firewall.Rules = append(cfg.Firewall.Rules, FirewallRule{Action: ActionDeny, Network: "203.0.113.0/24", Comment: "test net"})
	cfg.ProxyRoutes = append(cfg.ProxyRoutes, ProxyRoute{Prefix: "/app/", Target: "http://127.0.0.1:9000"})

	if err := cfg.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Secret != secret {
		t.Error("secret did not survive round trip")
	}
	if len(loaded.Firewall.Rules) != 1 || loaded.Firewall.Rules[0].Network != "203.0.113.0/24" {
		t.Error("firewall rules lost in round trip")
	}
	if len(loaded.ProxyRoutes) != 1 || loaded.ProxyRoutes[0].Target != "http://127.0.0.1:9000" {
		t.Error("proxy routes lost in round trip")
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "nope.json"))
	if !errors.Is(err, ErrMissingFile) {
		t.Fatalf("want ErrMissingFile, got %v", err)
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "shepherd.json")
	if err := os.WriteFile(path, []byte(`{"listen":":8080","bogus_field":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("want unknown-field rejection, got %v", err)
	}
}

func TestValidateRejectsBadValues(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Config)
	}{
		{"short secret", func(c *Config) { c.Secret = "too-short" }},
		{"bad listen", func(c *Config) { c.Listen = "not-a-port" }},
		{"bad default action", func(c *Config) { c.Firewall.DefaultAction = "maybe" }},
		{"bad rule action", func(c *Config) { c.Firewall.Rules = []FirewallRule{{Action: "ban", Network: "10.0.0.0/8"}} }},
		{"bad rule network", func(c *Config) { c.Firewall.Rules = []FirewallRule{{Action: ActionDeny, Network: "nope"}} }},
		{"zero rate limit", func(c *Config) { c.RateLimit.RequestsPerMinute = 0 }},
		{"bad keyed_by", func(c *Config) { c.RateLimit.KeyedBy = "banana" }},
		{"bad key ttl", func(c *Config) { c.Keys.DefaultTTLHours = 0 }},
		{"bad magic ttl", func(c *Config) { c.MagicLinks.TTLSeconds = 5 }},
		{"target not http(s)", func(c *Config) { c.ProxyRoutes = []ProxyRoute{{Prefix: "/a/", Target: "ftp://x"}} }},
		{"prefix without slash", func(c *Config) { c.ProxyRoutes = []ProxyRoute{{Prefix: "app", Target: "http://127.0.0.1:9000"}} }},
		{"reserved prefix", func(c *Config) { c.ProxyRoutes = []ProxyRoute{{Prefix: "/api/", Target: "http://127.0.0.1:9000"}} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			secret, _ := NewSecret()
			c.Secret = secret
			tc.mut(c)
			if err := c.Validate(); err == nil {
				t.Fatal("expected validation error, got none")
			}
		})
	}
}

func TestIsValidNetwork(t *testing.T) {
	for _, ok := range []string{"10.0.0.1", "::1", "10.0.0.0/8"} {
		if !IsValidNetwork(ok) {
			t.Errorf("%s should be valid", ok)
		}
	}
	for _, bad := range []string{"", "nope", "10.0.0.0/33"} {
		if IsValidNetwork(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}
