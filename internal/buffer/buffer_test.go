package buffer

import (
	"context"
	"path/filepath"
	"testing"

	agent "github.com/zy84338719/ikuai-agent/agentrpc/kitex_gen/agent"
)

func TestStoreStateAndQueueTrim(t *testing.T) {
	dir := t.TempDir()
	store, err := New(filepath.Join(dir, "agent.db"), 3)
	if err != nil {
		t.Fatalf("new buffer store: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	if st, err := store.LoadState(ctx); err != nil || st != nil {
		t.Fatalf("expected nil state, got st=%v err=%v", st, err)
	}

	if err := store.SaveState(ctx, &AgentState{
		AgentID: "ag_1", RouterID: "rt_1", SecretKey: "sec_1",
	}); err != nil {
		t.Fatalf("save state: %v", err)
	}
	st, err := store.LoadState(ctx)
	if err != nil || st == nil || st.AgentID != "ag_1" || st.SecretKey != "sec_1" {
		t.Fatalf("unexpected state: %+v err=%v", st, err)
	}

	// Enqueue 5 items with maxItems=3; oldest 2 must be trimmed.
	for i := int64(1); i <= 5; i++ {
		if err := store.Enqueue(ctx, &agent.TelemetrySnapshot{CollectedAtUnix: i, SystemJson: `{}`}); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}
	cnt, err := store.Count(ctx)
	if err != nil || cnt != 3 {
		t.Fatalf("expected 3 queued items after trim, got %d err=%v", cnt, err)
	}
	lastID, items, err := store.PeekBatch(ctx, 10)
	if err != nil || len(items) != 3 {
		t.Fatalf("expected 3 peeked items, got %d err=%v", len(items), err)
	}
	if items[0].CollectedAtUnix != 3 || items[2].CollectedAtUnix != 5 {
		t.Fatalf("unexpected order: first=%d last=%d", items[0].CollectedAtUnix, items[2].CollectedAtUnix)
	}
	if err := store.DeleteUpTo(ctx, lastID); err != nil {
		t.Fatalf("delete up to %d: %v", lastID, err)
	}
	if cnt, _ := store.Count(ctx); cnt != 0 {
		t.Fatalf("expected 0 items after delete, got %d", cnt)
	}
}
