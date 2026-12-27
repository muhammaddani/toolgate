// Package audit implements an append-only, SHA-256 hash-chained SQLite audit log.
package audit

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // Pure-Go SQLite driver (zero CGO)
)

const genesisHash = "GENESIS"

// Event represents a single tamper-evident security audit record.
type Event struct {
	Seq          int64  `json:"seq"`
	Timestamp    string `json:"timestamp"`
	AgentID      string `json:"agent_id"`
	ToolName     string `json:"tool_name"`
	ArgsRedacted string `json:"args_redacted"`
	Decision     string `json:"decision"` // FORWARDED | ALLOW | DENY | REQUIRE_APPROVAL | APPROVED | DENIED | EXPIRED | QUARANTINED | PIN_VIOLATION | RATE_LIMITED | DLP_BLOCKED | UPSTREAM_ERROR
	RuleID       string `json:"rule_id"`
	Risk         string `json:"risk"`
	Reviewer     string `json:"reviewer,omitempty"`
	Reason       string `json:"reason"`
	PrevHash     string `json:"prev_hash"`
	EventHash    string `json:"event_hash"`
}

// VerifyResult reports the cryptographic integrity check outcome of the audit ledger.
type VerifyResult struct {
	Valid       bool   `json:"valid"`
	TotalEvents int    `json:"total_events"`
	BrokenAtSeq int64  `json:"broken_at_seq,omitempty"`
	Detail      string `json:"detail"`
	// HeadSeq and HeadHash name the newest event of a valid log. Kept elsewhere, they serve as a Checkpoint.
	HeadSeq  int64  `json:"head_seq"`
	HeadHash string `json:"head_hash"`
}

// Store wraps a SQLite database with serialized hash-chained writes.
type Store struct {
	mu sync.Mutex
	db *sql.DB
}

// Open initializes or opens a SQLite audit log database at dsn (file path or ":memory:").
func Open(dsn string) (*Store, error) {
	// Another process may be reading or writing the same file. Wait for it instead of failing,
	// and take the write lock before reading the last hash so the chain cannot fork.
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	db, err := sql.Open("sqlite", dsn+sep+"_pragma=busy_timeout(5000)&_txlock=immediate")
	if err != nil {
		return nil, fmt.Errorf("open sqlite audit db %q: %w", dsn, err)
	}
	db.SetMaxOpenConns(1)

	schema := `
	CREATE TABLE IF NOT EXISTS audit_events (
		seq INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp TEXT NOT NULL,
		agent_id TEXT NOT NULL,
		tool_name TEXT NOT NULL,
		args_redacted TEXT NOT NULL,
		decision TEXT NOT NULL,
		rule_id TEXT NOT NULL,
		risk TEXT NOT NULL,
		reviewer TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL,
		prev_hash TEXT NOT NULL,
		event_hash TEXT NOT NULL
	);`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init audit schema: %w", err)
	}
	s := &Store{db: db}
	if err := s.initHead(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init audit head: %w", err)
	}
	return s, nil
}

// OpenReadOnly opens an existing audit log without creating, migrating, or modifying it.
func OpenReadOnly(path string) (*Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("audit log is not available: %w", err)
	}
	escaped := (&url.URL{Path: filepath.ToSlash(path)}).EscapedPath()
	db, err := sql.Open("sqlite", "file:"+escaped+"?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)")
	if err != nil {
		return nil, fmt.Errorf("open audit log read-only: %w", err)
	}
	db.SetMaxOpenConns(1)
	return &Store{db: db}, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	return s.db.Close()
}

// Record appends a new event linked to the previous event's SHA-256 hash.
func (s *Store) Record(ev Event) (Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if ev.ArgsRedacted == "" {
		ev.ArgsRedacted = "{}"
	}

	tx, err := s.db.Begin()
	if err != nil {
		return Event{}, fmt.Errorf("begin audit write: %w", err)
	}
	defer tx.Rollback() // no-op after Commit

	nextSeq, prevHash, err := nextLink(tx)
	if err != nil {
		return Event{}, fmt.Errorf("query previous audit hash: %w", err)
	}

	ev.Seq = nextSeq
	ev.PrevHash = prevHash
	ev.EventHash = computeHash(ev)

	_, err = tx.Exec(
		`INSERT INTO audit_events
		 (seq, timestamp, agent_id, tool_name, args_redacted, decision, rule_id, risk, reviewer, reason, prev_hash, event_hash)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.Seq,
		ev.Timestamp,
		ev.AgentID,
		ev.ToolName,
		ev.ArgsRedacted,
		ev.Decision,
		ev.RuleID,
		ev.Risk,
		ev.Reviewer,
		ev.Reason,
		ev.PrevHash,
		ev.EventHash,
	)
	if err != nil {
		return Event{}, fmt.Errorf("insert audit event: %w", err)
	}
	if err := writeHead(tx, Checkpoint{Seq: ev.Seq, Hash: ev.EventHash}); err != nil {
		return Event{}, fmt.Errorf("update audit head: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Event{}, fmt.Errorf("commit audit event: %w", err)
	}
	return ev, nil
}

// List returns the most recent N events ordered newest-first.
func (s *Store) List(limit int) ([]Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(
		`SELECT seq, timestamp, agent_id, tool_name, args_redacted, decision, rule_id, risk, reviewer, reason, prev_hash, event_hash
		 FROM audit_events ORDER BY seq DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()

	var events []Event
	for rows.Next() {
		var ev Event
		if err := rows.Scan(
			&ev.Seq, &ev.Timestamp, &ev.AgentID, &ev.ToolName, &ev.ArgsRedacted,
			&ev.Decision, &ev.RuleID, &ev.Risk, &ev.Reviewer, &ev.Reason,
			&ev.PrevHash, &ev.EventHash,
		); err != nil {
			return nil, fmt.Errorf("scan audit event: %w", err)
		}
		events = append(events, ev)
	}
	return events, rows.Err()
}

// walkChain validates the events that are in the table, from the first one on. It stores the hash
// of each event whose seq is a key of found.
func walkChain(tx *sql.Tx, found map[int64]string) (VerifyResult, error) {
	rows, err := tx.Query(
		`SELECT seq, timestamp, agent_id, tool_name, args_redacted, decision, rule_id, risk, reviewer, reason, prev_hash, event_hash
		 FROM audit_events ORDER BY seq ASC`,
	)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("query audit chain: %w", err)
	}
	defer rows.Close()

	expectedPrev := genesisHash
	var expectedSeq int64 = 1
	count := 0

	for rows.Next() {
		var ev Event
		if err := rows.Scan(
			&ev.Seq, &ev.Timestamp, &ev.AgentID, &ev.ToolName, &ev.ArgsRedacted,
			&ev.Decision, &ev.RuleID, &ev.Risk, &ev.Reviewer, &ev.Reason,
			&ev.PrevHash, &ev.EventHash,
		); err != nil {
			return VerifyResult{}, fmt.Errorf("scan chain row: %w", err)
		}
		count++

		if ev.Seq != expectedSeq {
			return VerifyResult{
				Valid:       false,
				TotalEvents: count,
				BrokenAtSeq: ev.Seq,
				Detail:      fmt.Sprintf("sequence gap/deletion detected: expected seq %d, got %d", expectedSeq, ev.Seq),
			}, nil
		}
		if ev.PrevHash != expectedPrev {
			return VerifyResult{
				Valid:       false,
				TotalEvents: count,
				BrokenAtSeq: ev.Seq,
				Detail:      fmt.Sprintf("prev_hash mismatch at seq %d", ev.Seq),
			}, nil
		}
		recomputed := computeHash(ev)
		if ev.EventHash != recomputed {
			return VerifyResult{
				Valid:       false,
				TotalEvents: count,
				BrokenAtSeq: ev.Seq,
				Detail:      fmt.Sprintf("event_hash tampering detected at seq %d", ev.Seq),
			}, nil
		}

		if _, wanted := found[ev.Seq]; wanted {
			found[ev.Seq] = ev.EventHash
		}
		expectedPrev = ev.EventHash
		expectedSeq++
	}
	if err := rows.Err(); err != nil {
		return VerifyResult{}, err
	}

	return VerifyResult{
		Valid:       true,
		TotalEvents: count,
		Detail:      fmt.Sprintf("All %d audit event(s) verified with intact SHA-256 hash chain.", count),
		HeadSeq:     expectedSeq - 1,
		HeadHash:    expectedPrev,
	}, nil
}

func computeHash(ev Event) string {
	payload := struct {
		Seq          int64  `json:"seq"`
		Timestamp    string `json:"timestamp"`
		AgentID      string `json:"agent_id"`
		ToolName     string `json:"tool_name"`
		ArgsRedacted string `json:"args_redacted"`
		Decision     string `json:"decision"`
		RuleID       string `json:"rule_id"`
		Risk         string `json:"risk"`
		Reviewer     string `json:"reviewer"`
		Reason       string `json:"reason"`
		PrevHash     string `json:"prev_hash"`
	}{
		Seq:          ev.Seq,
		Timestamp:    ev.Timestamp,
		AgentID:      ev.AgentID,
		ToolName:     ev.ToolName,
		ArgsRedacted: ev.ArgsRedacted,
		Decision:     ev.Decision,
		RuleID:       ev.RuleID,
		Risk:         ev.Risk,
		Reviewer:     ev.Reviewer,
		Reason:       ev.Reason,
		PrevHash:     ev.PrevHash,
	}
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
