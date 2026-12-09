// Package firewall implements shepherd's stateless software firewall: an
// ordered list of IP/CIDR rules evaluated against the peer address. The
// first matching rule wins; otherwise the default action applies.
package firewall

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// Action is a rule or default verdict.
type Action string

const (
	Allow Action = "allow"
	Deny  Action = "deny"
)

// Spec is one rule as it appears in configuration.
type Spec struct {
	Action  string
	Network string
	Comment string
}

// RuleInfo is the serialisable view of a loaded rule.
type RuleInfo struct {
	Action  string `json:"action"`
	Network string `json:"network"`
	Comment string `json:"comment,omitempty"`
}

type rule struct {
	action  Action
	network *net.IPNet
	info    RuleInfo
}

// Firewall evaluates peer IPs against ordered rules.
type Firewall struct {
	defaultAction Action
	rules         []rule
}

// New compiles the default action and rule specs into a Firewall.
func New(defaultAction string, specs []Spec) (*Firewall, error) {
	da, ok := parseAction(strings.ToLower(strings.TrimSpace(defaultAction)))
	if !ok {
		return nil, fmt.Errorf("firewall: default_action must be %q or %q", Allow, Deny)
	}
	fw := &Firewall{defaultAction: da}
	for i, s := range specs {
		a, ok := parseAction(strings.ToLower(strings.TrimSpace(s.Action)))
		if !ok {
			return nil, fmt.Errorf("firewall: rules[%d]: action must be %q or %q", i, Allow, Deny)
		}
		ipnet, err := parseNetwork(s.Network)
		if err != nil {
			return nil, fmt.Errorf("firewall: rules[%d]: %w", i, err)
		}
		fw.rules = append(fw.rules, rule{action: a, network: ipnet, info: RuleInfo{Action: string(a), Network: s.Network, Comment: s.Comment}})
	}
	return fw, nil
}

func parseAction(s string) (Action, bool) {
	switch Action(s) {
	case Allow, Deny:
		return Action(s), true
	}
	return "", false
}

func parseNetwork(s string) (*net.IPNet, error) {
	s = strings.TrimSpace(s)
	if ip := net.ParseIP(s); ip != nil {
		var mask net.IPMask
		if ip.To4() != nil {
			mask = net.CIDRMask(32, 32)
		} else {
			mask = net.CIDRMask(128, 128)
		}
		return &net.IPNet{IP: ip.Mask(mask), Mask: mask}, nil
	}
	_, ipnet, err := net.ParseCIDR(s)
	if err != nil {
		return nil, errors.New("network is not a valid IP address or CIDR block")
	}
	return ipnet, nil
}

// Allow reports whether peer ip may pass the firewall (first match wins).
func (f *Firewall) Allow(ip net.IP) bool {
	if ip == nil {
		return f.defaultAction == Allow
	}
	for _, r := range f.rules {
		if r.network.Contains(ip) {
			return r.action == Allow
		}
	}
	return f.defaultAction == Allow
}

// Rules returns the compiled rules for display / API purposes.
func (f *Firewall) Rules() []RuleInfo {
	out := make([]RuleInfo, 0, len(f.rules))
	for _, r := range f.rules {
		out = append(out, r.info)
	}
	return out
}

// DefaultAction returns the compiled default verdict.
func (f *Firewall) DefaultAction() Action { return f.defaultAction }
