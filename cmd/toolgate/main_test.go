package main

import (
	"testing"

	"github.com/muhammaddani/toolgate/internal/policy"
)

func TestCheckServeAuth(t *testing.T) {
	cases := []struct {
		addr, apiTok, mcpTok string
		ok                   bool
	}{
		{"127.0.0.1:8787", "", "", true},
		{"[::1]:8787", "", "", true},
		{"0.0.0.0:8787", "", "", false},
		{":8787", "", "m", false},
		{"0.0.0.0:8787", "a", "", false},
		{"0.0.0.0:8787", "a", "m", true},
		{"127.0.0.1:8787", "same", "same", false},
	}
	for _, c := range cases {
		if err := checkServeAuth(c.addr, c.apiTok, c.mcpTok); (err == nil) != c.ok {
			t.Errorf("checkServeAuth(%q, %q, %q) = %v, want ok=%v", c.addr, c.apiTok, c.mcpTok, err, c.ok)
		}
	}
}

func TestStarterPolicyRejectsStackedSQL(t *testing.T) {
	engine, err := policy.Parse([]byte(starterPolicy))
	if err != nil {
		t.Fatal(err)
	}
	for sql, want := range map[string]policy.Action{
		"SELECT id FROM users":         policy.ActionAllow,
		"SELECT id\nFROM users;":       policy.ActionAllow,
		"SELECT 1; DROP TABLE users":   policy.ActionDeny,
		"SELECT 1;\nDELETE FROM users": policy.ActionDeny,
	} {
		if got := engine.Evaluate("db_query", map[string]any{"sql": sql}).Action; got != want {
			t.Errorf("%q: got %s, want %s", sql, got, want)
		}
	}
}
