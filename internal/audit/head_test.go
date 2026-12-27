package audit

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// logWith creates a log file with n events.
func logWith(t *testing.T, n int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.db")
	record(t, path, n)
	return path
}

// record opens the log like a new toolgate process and appends n events.
func record(t *testing.T, path string, n int) {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for range n {
		if _, err := s.Record(Event{AgentID: "a", ToolName: "t", Decision: "ALLOW"}); err != nil {
			t.Fatalf("an event was not recorded: %v", err)
		}
	}
}

// edit changes the file behind toolgate's back.
func edit(t *testing.T, path string, statements ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range statements {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

func verify(t *testing.T, path string, checkpoints ...Checkpoint) VerifyResult {
	t.Helper()
	s, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	res, err := s.VerifyChain(checkpoints...)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// oldToolgate appends events the way v0.5.0 did: after the last row, without a head record.
func oldToolgate(t *testing.T, path string, n int) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for range n {
		tail, err := readTail(db)
		if err != nil {
			t.Fatal(err)
		}
		ev := Event{Seq: tail.Seq + 1, Timestamp: "2026-01-01T00:00:00Z", AgentID: "old", ToolName: "t", ArgsRedacted: "{}", Decision: "ALLOW", PrevHash: tail.Hash}
		if _, err := db.Exec(`INSERT INTO audit_events
			(seq, timestamp, agent_id, tool_name, args_redacted, decision, rule_id, risk, reason, prev_hash, event_hash)
			VALUES (?, ?, ?, ?, ?, ?, '', '', '', ?, ?)`,
			ev.Seq, ev.Timestamp, ev.AgentID, ev.ToolName, ev.ArgsRedacted, ev.Decision, ev.PrevHash, computeHash(ev)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDeletedEndIsDetectedForGood(t *testing.T) {
	for name, tc := range map[string]struct {
		edits    []string
		brokenAt int64
	}{
		"last event":              {[]string{`DELETE FROM audit_events WHERE seq = 5`}, 5},
		"last three events":       {[]string{`DELETE FROM audit_events WHERE seq > 2`}, 3},
		"all events":              {[]string{`DELETE FROM audit_events`}, 1},
		"end and SQLite's count":  {[]string{`DELETE FROM audit_events WHERE seq > 2`, `UPDATE sqlite_sequence SET seq = 2`}, 3},
		"end and head record":     {[]string{`DELETE FROM audit_events WHERE seq > 2`, `DELETE FROM audit_head`}, 3},
		"end and head table":      {[]string{`DELETE FROM audit_events WHERE seq > 2`, `DROP TABLE audit_head`}, 3},
		"only the head record":    {[]string{`DELETE FROM audit_head`}, 5},
		"head record was changed": {[]string{`UPDATE audit_head SET event_hash = 'x'`}, 5},
	} {
		t.Run(name, func(t *testing.T) {
			path := logWith(t, 5)
			edit(t, path, tc.edits...)
			if res := verify(t, path); res.Valid || res.BrokenAtSeq != tc.brokenAt {
				t.Fatalf("got %+v, want broken at %d", res, tc.brokenAt)
			}
			// toolgate keeps recording, but new events must not cover up the gap.
			for _, n := range []int{1, 10} {
				record(t, path, n)
				if res := verify(t, path); res.Valid {
					t.Fatalf("the log looks intact after new events: %+v", res)
				}
			}
		})
	}
}

// Without a head record, deleted events could be replaced by a forged end with valid hashes.
func TestReplacedEndIsDetected(t *testing.T) {
	for _, forged := range []int{1, 3, 6} { // shorter than, equal to, and longer than the original
		path := logWith(t, 5)
		edit(t, path, `DELETE FROM audit_events WHERE seq > 2`)
		oldToolgate(t, path, forged)
		if res := verify(t, path); res.Valid {
			t.Errorf("%d forged events: %+v", forged, res)
		}
		record(t, path, 10)
		if res := verify(t, path); res.Valid {
			t.Errorf("%d forged events look genuine after new events: %+v", forged, res)
		}
	}
}

func TestIntactLogsStayValid(t *testing.T) {
	expect := func(t *testing.T, path string, n int) VerifyResult {
		t.Helper()
		res := verify(t, path)
		if !res.Valid || res.TotalEvents != n || res.HeadSeq != int64(n) || res.HeadHash == "" {
			t.Fatalf("got %+v, want %d valid events", res, n)
		}
		return res
	}
	t.Run("new and reopened", func(t *testing.T) {
		path := logWith(t, 0)
		expect(t, path, 0)
		record(t, path, 2)
		record(t, path, 0)
		record(t, path, 2)
		expect(t, path, 4)
	})
	t.Run("from an earlier version", func(t *testing.T) {
		path := logWith(t, 0)
		edit(t, path, `DROP TABLE audit_head`)
		expect(t, path, 0)
		oldToolgate(t, path, 3)
		expect(t, path, 3) // read-only, before the upgrade
		record(t, path, 0)
		expect(t, path, 3)
		record(t, path, 2)
		expect(t, path, 5)
	})
	t.Run("shared with an earlier version", func(t *testing.T) {
		path := logWith(t, 2)
		oldToolgate(t, path, 2)
		expect(t, path, 4)
		record(t, path, 2)
		expect(t, path, 6)
		fresh := logWith(t, 0)
		oldToolgate(t, fresh, 1)
		record(t, fresh, 1)
		expect(t, fresh, 2)
	})
}

// Someone who edits the whole file can make it consistent again. Only a checkpoint kept elsewhere shows it.
func TestCheckpointDetectsWhatTheFileCannot(t *testing.T) {
	path := logWith(t, 5)
	saved := verify(t, path)
	output, err := json.MarshalIndent(saved, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cp, err := ParseCheckpoint(output)
	if err != nil || cp.Seq != 5 || cp.Hash != saved.HeadHash {
		t.Fatalf("parsed %+v, %v", cp, err)
	}
	if res := verify(t, path, cp); !res.Valid {
		t.Fatalf("unchanged log: %+v", res)
	}
	record(t, path, 3)
	if res := verify(t, path, cp); !res.Valid || res.HeadSeq != 8 {
		t.Fatalf("log that grew: %+v", res)
	}

	forge := func(rows int) {
		edit(t, path, `DELETE FROM audit_events`, `DELETE FROM sqlite_sequence`, `DROP TABLE audit_head`)
		oldToolgate(t, path, rows)
		record(t, path, 0)
		if res := verify(t, path); !res.Valid {
			t.Fatalf("the forged log should look intact on its own: %+v", res)
		}
	}
	forge(3)
	if res := verify(t, path, cp); res.Valid || res.BrokenAtSeq != 4 {
		t.Errorf("shorter forged log: %+v", res)
	}
	forge(9)
	if res := verify(t, path, cp); res.Valid || res.BrokenAtSeq != 5 {
		t.Errorf("longer forged log: %+v", res)
	}
}

func TestCheckpointOfAnEmptyLog(t *testing.T) {
	path := logWith(t, 0)
	b, _ := json.Marshal(verify(t, path))
	cp, err := ParseCheckpoint(b)
	if err != nil {
		t.Fatal(err)
	}
	record(t, path, 1)
	if res := verify(t, path, cp); !res.Valid {
		t.Errorf("%+v", res)
	}
}

func TestUnusableCheckpointsAreRefused(t *testing.T) {
	path := logWith(t, 2)
	edit(t, path, `DELETE FROM audit_events WHERE seq = 2`)
	broken, _ := json.Marshal(verify(t, path))
	for _, data := range []string{
		"", "{}", "[]", "null", string(broken),
		`{"head_seq":3,"head_hash":"x"}`,
		`{"valid":true,"head_seq":3}`,
		`{"valid":true,"head_seq":-1,"head_hash":"x"}`,
		`{"valid":true,"total_events":3,"detail":"from v0.5.0"}`,
	} {
		if cp, err := ParseCheckpoint([]byte(data)); err == nil {
			t.Errorf("accepted %s as %+v", data, cp)
		}
	}
}

// Verifying while another process writes must not report a mismatch.
func TestVerifyWhileRecording(t *testing.T) {
	path := logWith(t, 1)
	writer, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	reader, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 60 {
			if _, err := writer.Record(Event{ToolName: "t"}); err != nil {
				t.Errorf("record: %v", err)
				return
			}
		}
	})
	for range 60 {
		if res, err := reader.VerifyChain(); err != nil || !res.Valid {
			t.Errorf("%+v, %v", res, err)
			break
		}
	}
	wg.Wait()
}

// The dashboard verifies often. It must not compete with processes that are writing.
func TestVerifyDoesNotNeedTheWriteLock(t *testing.T) {
	path := logWith(t, 1)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	other, err := sql.Open("sqlite", path+"?_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	tx, err := other.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if res, err := s.VerifyChain(); err != nil || !res.Valid {
		t.Fatalf("%+v, %v", res, err)
	}
}

func TestVerifyDetailsNameTheProblem(t *testing.T) {
	path := logWith(t, 5)
	edit(t, path, `DELETE FROM audit_events WHERE seq > 3`)
	if d := verify(t, path).Detail; !strings.Contains(d, "seq 3") || !strings.Contains(d, "seq 5") {
		t.Error(d)
	}
}
