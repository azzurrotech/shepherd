package firewall

import (
	"net"
	"testing"
)

func TestDefaultActions(t *testing.T) {
	allow, err := New("allow", nil)
	if err != nil || !allow.Allow(net.ParseIP("1.2.3.4")) {
		t.Errorf("default-allow should pass 1.2.3.4 (err=%v)", err)
	}
	deny, err := New("deny", nil)
	if err != nil || deny.Allow(net.ParseIP("1.2.3.4")) {
		t.Errorf("default-deny should block 1.2.3.4 (err=%v)", err)
	}
}

func TestFirstMatchWins(t *testing.T) {
	specs := []Spec{
		{Action: "allow", Network: "10.0.0.5"},
		{Action: "deny", Network: "10.0.0.0/8"},
	}
	fw, err := New("deny", specs)
	if err != nil {
		t.Fatal(err)
	}
	if !fw.Allow(net.ParseIP("10.0.0.5")) {
		t.Error("10.0.0.5 should match the first (allow) rule")
	}
	if fw.Allow(net.ParseIP("10.9.9.9")) {
		t.Error("10.9.9.9 should hit the deny rule")
	}
	if fw.Allow(net.ParseIP("8.8.8.8")) {
		t.Error("8.8.8.8 should fall through to default-deny")
	}
}

func TestCIDRAndIPv6(t *testing.T) {
	specs := []Spec{
		{Action: "allow", Network: "192.168.0.0/16"},
		{Action: "allow", Network: "::1"},
	}
	fw, err := New("deny", specs)
	if err != nil {
		t.Fatal(err)
	}
	if !fw.Allow(net.ParseIP("192.168.77.2")) {
		t.Error("192.168.77.2 should match 192.168.0.0/16")
	}
	if !fw.Allow(net.ParseIP("::1")) {
		t.Error("::1 should match the loopback rule")
	}
	if fw.Allow(net.ParseIP("8.8.8.8")) {
		t.Error("8.8.8.8 should be denied")
	}
}

func TestInvalidSpecsRejected(t *testing.T) {
	if _, err := New("maybe", nil); err == nil {
		t.Error("bad default action should fail")
	}
	if _, err := New("allow", []Spec{{Action: "allow", Network: "nope"}}); err == nil {
		t.Error("bad network should fail")
	}
	if _, err := New("allow", []Spec{{Action: "ban", Network: "10.0.0.0/8"}}); err == nil {
		t.Error("bad action should fail")
	}
}

func TestRulesView(t *testing.T) {
	fw, err := New("allow", []Spec{{Action: "deny", Network: "203.0.113.0/24", Comment: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	rules := fw.Rules()
	if len(rules) != 1 || rules[0].Action != string(Deny) || rules[0].Network != "203.0.113.0/24" || rules[0].Comment != "test" {
		t.Errorf("rules view wrong: %+v", rules)
	}
}
