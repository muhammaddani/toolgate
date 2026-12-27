package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// A Checkpoint names an event that the log must contain. A hash chain alone cannot show that its
// newest events were deleted, because what is left is still a valid chain.
type Checkpoint struct {
	Seq  int64  `json:"head_seq"`
	Hash string `json:"head_hash"`
}

// ParseCheckpoint reads the JSON that `toolgate audit verify` printed for a valid log.
func ParseCheckpoint(data []byte) (Checkpoint, error) {
	var saved struct {
		Valid bool `json:"valid"`
		Checkpoint
	}
	if err := json.Unmarshal(data, &saved); err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint is not valid JSON: %w", err)
	}
	if !saved.Valid || saved.Hash == "" || saved.Seq < 0 {
		return Checkpoint{}, errors.New("checkpoint is not the output of a successful `toolgate audit verify`")
	}
	return saved.Checkpoint, nil
}

// unknownHash marks a head whose event is gone. No event has this hash, so verification fails.
const unknownHash = ""

// querier is a *sql.DB or *sql.Tx.
type querier interface {
	QueryRow(query string, args ...any) *sql.Row
}

func headTableExists(q querier) (exists bool, err error) {
	err = q.QueryRow(`SELECT COUNT(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'audit_head'`).Scan(&exists)
	return exists, err
}

// readTail returns the newest event that is still in the table.
func readTail(q querier) (Checkpoint, error) {
	tail := Checkpoint{Hash: genesisHash}
	err := q.QueryRow(`SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&tail.Seq, &tail.Hash)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return tail, err
}

// readHead returns the newest event ever recorded, even if it was deleted since.
func readHead(q querier) (Checkpoint, error) {
	exists, err := headTableExists(q)
	if err != nil {
		return Checkpoint{}, err
	}
	if exists {
		var head Checkpoint
		err := q.QueryRow(`SELECT seq, event_hash FROM audit_head WHERE id = 1`).Scan(&head.Seq, &head.Hash)
		if !errors.Is(err, sql.ErrNoRows) {
			return head, err
		}
	}

	// Logs written by v0.5.0 and earlier have no head record. SQLite keeps its own count of the
	// highest seq ever used, and deleting rows does not lower it.
	tail, err := readTail(q)
	if err != nil {
		return Checkpoint{}, err
	}
	var highest int64
	err = q.QueryRow(`SELECT seq FROM sqlite_sequence WHERE name = 'audit_events'`).Scan(&highest)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Checkpoint{}, err
	}
	switch {
	case highest > tail.Seq:
		return Checkpoint{Seq: highest, Hash: unknownHash}, nil
	case exists: // the record itself was deleted
		return Checkpoint{Seq: tail.Seq, Hash: unknownHash}, nil
	}
	return tail, nil
}

// initHead adds the head record to a new log, or to one from an earlier version.
func (s *Store) initHead() error {
	if exists, err := headTableExists(s.db); err != nil || exists {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() // no-op after Commit
	// Another process may have added it while this one waited for the lock.
	if exists, err := headTableExists(tx); err != nil || exists {
		return err
	}
	head, err := readHead(tx)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`CREATE TABLE audit_head (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		seq INTEGER NOT NULL,
		event_hash TEXT NOT NULL
	)`); err != nil {
		return err
	}
	if err := writeHead(tx, head); err != nil {
		return err
	}
	return tx.Commit()
}

func writeHead(tx *sql.Tx, head Checkpoint) error {
	_, err := tx.Exec(`INSERT OR REPLACE INTO audit_head (id, seq, event_hash) VALUES (1, ?, ?)`, head.Seq, head.Hash)
	return err
}

// nextLink returns the seq and prev_hash of the event to append. If the log was cut or its end
// replaced, the new event does not fit onto what is left. The gap then stays visible for good,
// instead of being filled by new events.
func nextLink(q querier) (seq int64, prevHash string, err error) {
	head, err := readHead(q)
	if err != nil {
		return 0, "", err
	}
	tail, err := readTail(q)
	if err != nil {
		return 0, "", err
	}
	if tail.Seq > head.Seq {
		// An older toolgate that does not know the head record has added events after it.
		intact := head.Seq == 0 && head.Hash == genesisHash
		if !intact {
			var hash string
			err := q.QueryRow(`SELECT event_hash FROM audit_events WHERE seq = ?`, head.Seq).Scan(&hash)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return 0, "", err
			}
			intact = err == nil && hash == head.Hash
		}
		if intact {
			return tail.Seq + 1, tail.Hash, nil
		}
		return tail.Seq + 1, head.Hash, nil
	}
	return head.Seq + 1, head.Hash, nil
}

// VerifyChain validates the hash chain from the first event to the newest one ever recorded, and
// that the log contains each given checkpoint.
func (s *Store) VerifyChain(checkpoints ...Checkpoint) (VerifyResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// One read transaction, so an event that another process adds meanwhile is not a mismatch.
	tx, err := s.db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return VerifyResult{}, fmt.Errorf("begin audit read: %w", err)
	}
	defer tx.Rollback()

	head, err := readHead(tx)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("read audit head: %w", err)
	}
	// Hashes of the events that must be present, filled in while walking the chain.
	found := map[int64]string{0: genesisHash, head.Seq: unknownHash}
	for _, cp := range checkpoints {
		found[cp.Seq] = unknownHash
	}
	found[0] = genesisHash

	res, err := walkChain(tx, found)
	if err != nil || !res.Valid {
		return res, err
	}
	fail := func(seq int64, detail string) (VerifyResult, error) {
		return VerifyResult{TotalEvents: res.TotalEvents, BrokenAtSeq: seq, Detail: detail}, nil
	}
	last := res.HeadSeq
	if last < head.Seq {
		return fail(last+1, fmt.Sprintf("deletion at the end detected: the last event is seq %d, but seq %d was recorded", last, head.Seq))
	}
	if found[head.Seq] != head.Hash {
		return fail(head.Seq, fmt.Sprintf("the record of the newest event does not match seq %d", head.Seq))
	}
	for _, cp := range checkpoints {
		if last < cp.Seq {
			return fail(last+1, fmt.Sprintf("deletion detected: the last event is seq %d, but the checkpoint has seq %d", last, cp.Seq))
		}
		if found[cp.Seq] != cp.Hash {
			return fail(cp.Seq, fmt.Sprintf("the log was rewritten: seq %d does not match the checkpoint", cp.Seq))
		}
		res.Detail += fmt.Sprintf(" The checkpoint at seq %d matches.", cp.Seq)
	}
	return res, nil
}
