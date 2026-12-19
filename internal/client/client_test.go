package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cloudwego/kitex/pkg/streaming"
	"github.com/zy84338719/ikuai-agent/agentrpc"
	agent "github.com/zy84338719/ikuai-agent/agentrpc/kitex_gen/agent"
	"github.com/zy84338719/ikuai-agent/agentrpc/kitex_gen/agent/agentgatewayservice"
	"github.com/zy84338719/ikuai-agent/internal/buffer"
	"github.com/zy84338719/ikuai-agent/internal/collector"
	"github.com/zy84338719/ikuai-agent/internal/config"
	"github.com/zy84338719/ikuai-agent/internal/executor"
	ikuaiapi "github.com/zy84338719/ikuai-api"
	"github.com/zy84338719/ikuai-api/service"
)

type fakeStream struct {
	streaming.Stream
	in  chan *agent.ServerEnvelope
	out chan *agent.AgentEnvelope
	ctx context.Context
}

func newFakeStream(ctx context.Context) *fakeStream {
	return &fakeStream{
		in:  make(chan *agent.ServerEnvelope, 16),
		out: make(chan *agent.AgentEnvelope, 16),
		ctx: ctx,
	}
}

func (f *fakeStream) Context() context.Context { return f.ctx }
func (f *fakeStream) Send(m *agent.AgentEnvelope) error {
	select {
	case <-f.ctx.Done():
		return f.ctx.Err()
	case f.out <- m:
		return nil
	}
}
func (f *fakeStream) Recv() (*agent.ServerEnvelope, error) {
	select {
	case <-f.ctx.Done():
		return nil, f.ctx.Err()
	case m := <-f.in:
		return m, nil
	}
}
func (f *fakeStream) Close() error { return nil }

func TestRunnerOfflineBufferBackfillAndConfigUpdate(t *testing.T) {
	mockRouter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v4.0/monitoring/system" {
			_, _ = w.Write([]byte(`{"data":{"hostname":"edge-buf","verinfo":"4.0.318"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer mockRouter.Close()

	rClient, err := ikuaiapi.NewClient(mockRouter.URL, ikuaiapi.WithToken("tok"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rClient.Close(context.Background()) }()

	store, err := buffer.New(filepath.Join(t.TempDir(), "buf.db"), 100)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	// Pre-seed 3 buffered offline snapshots into SQLite before connecting.
	ctx := context.Background()
	for i := int64(1); i <= 3; i++ {
		if err := store.Enqueue(ctx, &agent.TelemetrySnapshot{
			CollectedAtUnix: 1700000000 + i,
			SystemJson:      `{"hostname":"offline-snap"}`,
		}); err != nil {
			t.Fatal(err)
		}
	}

	cfg := config.DefaultConfig()
	cfg.Agent.ReportIntervalSec = 15
	cfg.Router.Name = "edge-buf"
	cfg.Router.BaseURL = mockRouter.URL
	cfg.Router.Token = "tok"

	col := collector.New(rClient, service.NewAPIClient(rClient))
	exec := executor.New(executor.ClientAdapter{C: rClient}, cfg.PermissionModeProto(), 5*time.Second)
	runner := NewRunner(cfg, col, exec, store, nil)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	fs := newFakeStream(runCtx)
	var mu sync.Mutex
	var gotBackfill int
	var gotLive int

	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		_ = runner.RunWithConnector(runCtx, func(_ context.Context) (agentgatewayservice.AgentGatewayService_ConnectClient, error) {
			return fs, nil
		})
	}()

	// 1. Receive AgentRegister and reply RegisterAck with interval=5s.
	regEnv := <-fs.out
	reg := regEnv.GetRegister()
	if reg == nil {
		t.Fatal("expected first frame to be Register")
	}
	fs.in <- &agent.ServerEnvelope{
		Payload: &agent.ServerEnvelope_Ack{
			Ack: &agent.RegisterAck{
				Ok:                true,
				AgentId:           "ag_test",
				RouterId:          "edge-buf",
				SecretKey:         "sec_test",
				ReportIntervalSec: 5,
			},
		},
	}

	// 2. Send dynamic ConfigUpdate boosting cadence to 5s & acking RPC ping.
	fs.in <- &agent.ServerEnvelope{
		Payload: &agent.ServerEnvelope_Config{
			Config: &agent.ConfigUpdate{ReportIntervalSec: 5, Paused: false},
		},
	}

	// 3. Collect backfilled + live telemetry frames.
	deadline := time.After(4 * time.Second)
	for {
		if gotBackfill >= 3 && gotLive >= 1 {
			break
		}
		select {
		case env := <-fs.out:
			if tb := env.GetTelemetry(); tb != nil {
				samples, err := agentrpc.DecodeTelemetryBatch(tb)
				if err != nil {
					t.Fatalf("decode batch: %v", err)
				}
				mu.Lock()
				if tb.IsBackfill {
					gotBackfill += len(samples)
				} else {
					gotLive += len(samples)
				}
				mu.Unlock()
			}
		case <-deadline:
			t.Fatalf("timed out waiting for backfill+live (backfill=%d live=%d)", gotBackfill, gotLive)
		}
	}

	cancel()
	<-doneCh

	// Verify SQLite buffer queue is completely drained after backfill.
	if rem, err := store.Count(ctx); err != nil || rem != 0 {
		t.Fatalf("expected 0 remaining buffered items after backfill, got %d err=%v", rem, err)
	}
}
