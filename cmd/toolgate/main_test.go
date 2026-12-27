package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/muhammaddani/toolgate/internal/audit"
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

func TestAuditVerifyExitCodes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.db")
	verify := func(want int, extra ...string) {
		t.Helper()
		if got := cmdAudit(append([]string{"verify", "--audit", path}, extra...)); got != want {
			t.Fatalf("exit code %d, want %d", got, want)
		}
	}

	verify(2) // a deleted log is an error, not a valid empty one
	if _, err := os.Stat(path); err == nil {
		t.Fatal("verify created the log")
	}

	record := func() audit.Event {
		t.Helper()
		store, err := audit.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		ev, err := store.Record(audit.Event{ToolName: "t"})
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	record()
	last := record()
	verify(0)

	saved := filepath.Join(dir, "saved.json")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(saved, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"valid": true, "head_seq": 2, "head_hash": "` + last.EventHash + `"}`)
	verify(0, "--checkpoint", saved)
	write(`{"valid": true, "head_seq": 3, "head_hash": "` + last.EventHash + `"}`)
	verify(1, "--checkpoint", saved)
	write(`{}`)
	verify(2, "--checkpoint", saved)
	verify(2, "--checkpoint", saved+".missing")
}
