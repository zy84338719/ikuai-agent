package buffer

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/oekit/pkg/errors"
	agent "github.com/zy84338719/ikuai-agent/agentrpc/kitex_gen/agent"
	_ "modernc.org/sqlite"
)

// AgentState holds persisted enrollment credentials and router binding returned
// by ikuai-tools-service on first pairing.
type AgentState struct {
	AgentID   string `json:"agent_id"`
	RouterID  string `json:"router_id"`
	SecretKey string `json:"secret_key"`
}

// Store persists Agent enrollment state and offline telemetry snapshots in a
// local SQLite database so snapshots survive restarts and network outages.
type Store struct {
	db        *sql.DB
	mu        sync.Mutex
	maxItems  int
}

// New opens (or creates) the SQLite state/buffer store at path with 0600 file permissions.
func New(path string, maxItems int) (*Store, error) {
	if path == "" {
		path = "data/agent-state.db"
	}
	if maxItems <= 0 {
		maxItems = 2000
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, errors.Wrap(err, "create buffer dir")
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, errors.Wrap(err, "open sqlite buffer")
	}
	db.SetMaxOpenConns(1)

	schema := `
	CREATE TABLE IF NOT EXISTS agent_state (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		agent_id TEXT NOT NULL,
		router_id TEXT NOT NULL,
		secret_key TEXT NOT NULL,
		updated_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS telemetry_queue (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		collected_at INTEGER NOT NULL,
		payload_json TEXT NOT NULL,
		created_at INTEGER NOT NULL
	);`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, errors.Wrap(err, "init buffer schema")
	}
	// Ensure state database file is readable only by the agent user.
	_ = os.Chmod(path, 0o600)

	return &Store{db: db, maxItems: maxItems}, nil
}

// Close closes the underlying SQLite handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// LoadState returns the previously persisted pairing state, if any.
func (s *Store) LoadState(ctx context.Context) (*AgentState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRowContext(ctx, `SELECT agent_id, router_id, secret_key FROM agent_state WHERE id = 1`)
	var st AgentState
	if err := row.Scan(&st.AgentID, &st.RouterID, &st.SecretKey); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, errors.Wrap(err, "scan agent state")
	}
	return &st, nil
}

// SaveState atomically persists agent credentials issued during enrollment.
func (s *Store) SaveState(ctx context.Context, st *AgentState) error {
	if st == nil || st.AgentID == "" {
		return errors.New("agent state missing agent_id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO agent_state (id, agent_id, router_id, secret_key, updated_at)
		VALUES (1, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			agent_id = excluded.agent_id,
			router_id = excluded.router_id,
			secret_key = excluded.secret_key,
			updated_at = excluded.updated_at
	`, st.AgentID, st.RouterID, st.SecretKey, time.Now().Unix())
	if err != nil {
		return errors.Wrap(err, "save agent state")
	}
	return nil
}

// Enqueue stores a telemetry snapshot locally when the server link is down.
func (s *Store) Enqueue(ctx context.Context, snap *agent.TelemetrySnapshot) error {
	if snap == nil {
		return nil
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return errors.Wrap(err, "marshal telemetry snapshot")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO telemetry_queue (collected_at, payload_json, created_at) VALUES (?, ?, ?)`,
		snap.CollectedAtUnix, string(raw), time.Now().Unix(),
	)
	if err != nil {
		return errors.Wrap(err, "insert telemetry buffer")
	}
	return s.trimLocked(ctx)
}

type queuedItem struct {
	id   int64
	snap *agent.TelemetrySnapshot
}

// PeekBatch fetches up to limit oldest buffered snapshots without deleting them
// so data is only removed after the server acknowledges receipt (Send success).
func (s *Store) PeekBatch(ctx context.Context, limit int) (lastID int64, items []*agent.TelemetrySnapshot, err error) {
	if limit <= 0 {
		limit = 20
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, payload_json FROM telemetry_queue ORDER BY id ASC LIMIT ?`, limit,
	)
	if err != nil {
		return 0, nil, errors.Wrap(err, "query telemetry queue")
	}
	defer func() { _ = rows.Close() }()

	var ids []queuedItem
	for rows.Next() {
		var id int64
		var payload string
		if err := rows.Scan(&id, &payload); err != nil {
			return 0, nil, errors.Wrap(err, "scan telemetry queue row")
		}
		var snap agent.TelemetrySnapshot
		if err := json.Unmarshal([]byte(payload), &snap); err != nil {
			// Drop corrupted entry on next DeleteUpTo; keep scanning.
			lastID = id
			continue
		}
		ids = append(ids, queuedItem{id: id, snap: &snap})
		lastID = id
	}
	if err := rows.Err(); err != nil {
		return 0, nil, errors.Wrap(err, "iterate telemetry queue")
	}
	items = make([]*agent.TelemetrySnapshot, 0, len(ids))
	for _, it := range ids {
		items = append(items, it.snap)
	}
	return lastID, items, nil
}

// DeleteUpTo removes queued snapshots whose id <= maxID after successful delivery.
func (s *Store) DeleteUpTo(ctx context.Context, maxID int64) error {
	if maxID <= 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.ExecContext(ctx, `DELETE FROM telemetry_queue WHERE id <= ?`, maxID)
	if err != nil {
		return errors.Wrap(err, "delete flushed telemetry rows")
	}
	return nil
}

// Count returns the number of buffered snapshots awaiting backfill.
func (s *Store) Count(ctx context.Context) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM telemetry_queue`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count telemetry_queue: %w", err)
	}
	return n, nil
}

func (s *Store) trimLocked(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM telemetry_queue
		WHERE id NOT IN (
			SELECT id FROM telemetry_queue ORDER BY id DESC LIMIT ?
		)
	`, s.maxItems)
	if err != nil {
		return errors.Wrap(err, "trim telemetry queue")
	}
	return nil
}
