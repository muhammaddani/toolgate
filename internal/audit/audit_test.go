package audit

import (
	"database/sql"
	"path/filepath"
	"sync"
	"testing"
)

func TestHashChainedAuditDetectsTampering(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "audit.db")
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open audit store: %v", err)
	}
	defer store.Close()

	for _, tool := range []string{"fs_read", "db_query", "web_fetch"} {
		if _, err := store.Record(Event{
			AgentID:  "agent-1",
			ToolName: tool,
			Decision: "ALLOW",
			RuleID:   "rule-1",
			Risk:     "low",
			Reason:   "ok",
		}); err != nil {
			t.Fatalf("record %s: %v", tool, err)
		}
	}

	res, err := store.VerifyChain()
	if err != nil || !res.Valid || res.TotalEvents != 3 {
		t.Fatalf("expected valid 3-event chain, got %+v err=%v", res, err)
	}

	// Simulate an attacker directly tampering with row #2 in SQLite
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw db: %v", err)
	}
	defer rawDB.Close()

	if _, err := rawDB.Exec(`UPDATE audit_events SET decision = 'ALLOW', reason = 'forged' WHERE seq = 2`); err != nil {
		t.Fatalf("tamper update: %v", err)
	}

	tampered, err := store.VerifyChain()
	if err != nil {
		t.Fatalf("verify after tamper: %v", err)
	}
	if tampered.Valid || tampered.BrokenAtSeq != 2 {
		t.Fatalf("expected tampering detected at seq 2, got %+v", tampered)
	}
}

func TestOpenReadOnlyRejectsWrites(t *testing.T) {
	path := t.TempDir() + "/audit.db"
	w, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ro, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if _, err := ro.Record(Event{ToolName: "x"}); err == nil {
		t.Fatal("write succeeded through a read-only store")
	}
}

// Two toolgate processes can share one audit file. Neither may lose an event or fork the chain.
func TestConcurrentStoresShareOneChain(t *testing.T) {
	const perStore = 40
	path := filepath.Join(t.TempDir(), "audit.db")
	errs := make(chan error, 2*perStore)
	var stores []*Store
	for range 2 {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		stores = append(stores, s)
	}

	var wg sync.WaitGroup
	for _, s := range stores {
		wg.Go(func() {
			for range perStore {
				_, err := s.Record(Event{AgentID: "a", ToolName: "t", Decision: "ALLOW"})
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("lost an audit event: %v", err)
		}
	}
	res, err := stores[0].VerifyChain()
	if err != nil || !res.Valid || res.TotalEvents != 2*perStore {
		t.Fatalf("expected %d chained events, got %+v err=%v", 2*perStore, res, err)
	}
}
