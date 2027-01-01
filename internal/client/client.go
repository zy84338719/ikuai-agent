package client

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	kclient "github.com/cloudwego/kitex/client"
	"github.com/oekit/concurrency/async"
	"github.com/oekit/concurrency/retry"
	nnskitex "github.com/oekit/kitex/nns/kitex"
	"github.com/oekit/logx"
	nns "github.com/oekit/nns"
	nnsnacos "github.com/oekit/nns/nacos"
	"github.com/oekit/pkg/errors"
	"github.com/oekit/registry"
	"github.com/zy84338719/ikuai-agent/agentrpc"
	agent "github.com/zy84338719/ikuai-agent/agentrpc/kitex_gen/agent"
	"github.com/zy84338719/ikuai-agent/agentrpc/kitex_gen/agent/agentgatewayservice"
	"github.com/zy84338719/ikuai-agent/internal/buffer"
	"github.com/zy84338719/ikuai-agent/internal/collector"
	"github.com/zy84338719/ikuai-agent/internal/config"
	"github.com/zy84338719/ikuai-agent/internal/executor"
)

const AgentVersion = "2.1.0"

// Runner maintains the persistent outbound Kitex bidirectional stream from this
// Agent to central ikuai-tools-service: handling enrollment, telemetry reporting,
// offline backfill, heartbeats, dynamic interval updates, and on-demand RPCs.
type Runner struct {
	cfg       *config.Config
	collector *collector.Collector
	executor  *executor.Executor
	store     *buffer.Store
	logger    logx.Logger

	seq             atomic.Uint64
	intervalSec     atomic.Int32
	paused          atomic.Bool
	routerOnline    atomic.Bool
	routerLatencyMs atomic.Int64
	routerVersion   atomic.Value
	enrolledMu      sync.RWMutex
	agentID         string
	routerID        string
	secretKey       string
}

// NewRunner wires the Agent runtime components.
func NewRunner(
	cfg *config.Config,
	col *collector.Collector,
	exec *executor.Executor,
	store *buffer.Store,
	logger logx.Logger,
) *Runner {
	if logger == nil {
		logger = logx.NewStdLogger("ikuai-agent", logx.WithStdLevel(logx.LevelInfo))
	}
	r := &Runner{
		cfg:       cfg,
		collector: col,
		executor:  exec,
		store:     store,
		logger:    logger,
	}
	r.intervalSec.Store(int32(cfg.Agent.ReportIntervalSec))
	r.routerVersion.Store("")
	return r
}

// SetPairFunc overrides the pairing constructor for in-process Kitex unit tests.
type ConnectFunc func(ctx context.Context) (agentgatewayservice.AgentGatewayService_ConnectClient, error)

// Run dials the central server and keeps the bidirectional stream alive until ctx cancels.
func (r *Runner) Run(ctx context.Context) error {
	opts := []kclient.Option{
		kclient.WithRPCTimeout(0), // streaming RPC is long-lived; per-RPC timeouts handled inside stream
	}
	// Optional Nacos service discovery (oekit NNS): resolve agent.service_name via
	// the registry with agent.server_addr as the static fallback, so a registry
	// outage still connects. Without nacos.addr the client dials server_addr directly.
	if r.cfg.NacosEnabled() {
		if nnsc := r.initNacosDiscovery(ctx, &opts); nnsc != nil {
			defer func() { _ = nnsc.Close(context.Background()) }()
		}
	} else {
		opts = append(opts, kclient.WithHostPorts(r.cfg.Agent.ServerAddr))
	}
	if !r.cfg.Agent.Insecure {
		tlsCfg, err := loadClientTLS(r.cfg.Agent.CACert, r.cfg.Agent.ClientCert, r.cfg.Agent.ClientKey)
		if err != nil {
			return errors.Wrap(err, "load agent tls config")
		}
		opts = append(opts, kclient.WithGRPCTLSConfig(tlsCfg))
	}
	cli, err := agentgatewayservice.NewClient(r.cfg.Agent.ServiceName, opts...)
	if err != nil {
		return errors.Wrap(err, "create kitex agent gateway client")
	}
	return r.RunWithConnector(ctx, func(dialCtx context.Context) (agentgatewayservice.AgentGatewayService_ConnectClient, error) {
		return cli.Connect(dialCtx)
	})
}

// initNacosDiscovery wires the Kitex resolver backed by oekit NNS (Nacos) for the
// gateway service name and returns the NNS client to close when Run returns.
// A nil client with static host ports is the degrade path: an unreachable
// registry must not stop the agent from reaching the gateway.
func (r *Runner) initNacosDiscovery(ctx context.Context, opts *[]kclient.Option) *nns.NNSClient {
	svcName := r.cfg.Agent.ServiceName
	var nnsOpts []nns.NNSOption
	if insts := staticGatewayInstances(svcName, r.cfg.Agent.ServerAddr); len(insts) > 0 {
		// Registry-first with static fallback: discovery wins when healthy,
		// server_addr covers registry outages (production shape).
		nnsOpts = append(nnsOpts, nns.WithStaticFallback(svcName, insts))
	}
	nnsc := nnsnacos.New(r.cfg.Nacos, nnsOpts...)
	if err := nnsc.Init(ctx, "ikuai-agent", []string{svcName}); err != nil {
		r.logger.Warn("nacos discovery init failed; falling back to static server_addr", "err", err)
		_ = nnsc.Close(context.Background())
		*opts = append(*opts, kclient.WithHostPorts(r.cfg.Agent.ServerAddr))
		return nil
	}
	r.logger.Info("nacos service discovery enabled", "gateway_service", svcName, "nacos_addr", r.cfg.Nacos.Addr)
	*opts = append(*opts, kclient.WithResolver(nnskitex.NewResolver(nnsc.ServiceClient())))
	return nnsc
}

// staticGatewayInstances converts a "host:port" fallback address into NNS static
// instances for the gateway service.
func staticGatewayInstances(service, addr string) []registry.Instance {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		return nil
	}
	return []registry.Instance{{Service: service, IP: host, Port: port}}
}

// RunWithConnector executes the reconnect loop using a provided ConnectFunc.
func (r *Runner) RunWithConnector(ctx context.Context, connect ConnectFunc) error {
	// Restore persisted enrollment credentials if present.
	if st, err := r.store.LoadState(ctx); err != nil {
		r.logger.Warn("failed to load persisted agent state", "err", err)
	} else if st != nil {
		r.setState(st.AgentID, st.RouterID, st.SecretKey)
		r.logger.Info("loaded persisted agent pairing state", "agent_id", st.AgentID, "router_id", st.RouterID)
	}

	minBackoff := time.Duration(r.cfg.Agent.ReconnectMinMs) * time.Millisecond
	maxBackoff := time.Duration(r.cfg.Agent.ReconnectMaxMs) * time.Millisecond
	if minBackoff <= 0 {
		minBackoff = time.Second
	}
	if maxBackoff < minBackoff {
		maxBackoff = 30 * time.Second
	}

	backoffCfg := retry.Config{
		Delay:       minBackoff,
		MaxDelay:    maxBackoff,
		Exponential: true,
		JitterRatio: 0.2,
	}
	attempt := 0
	for {
		if ctx.Err() != nil {
			return nil
		}
		start := time.Now()
		err := r.runSession(ctx, connect)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			r.logger.Warn("agent stream disconnected; will reconnect", "err", err, "attempt", attempt+1)
		}
		// If the connection stayed healthy for >15s, reset backoff ladder.
		if time.Since(start) > 15*time.Second {
			attempt = 0
		}
		if err := retry.Wait(ctx, retry.Backoff(backoffCfg, attempt)); err != nil {
			return nil
		}
		attempt++
	}
}

func (r *Runner) runSession(ctx context.Context, connect ConnectFunc) error {
	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	stream, err := connect(streamCtx)
	if err != nil {
		return errors.Wrap(err, "open agent stream")
	}

	// 1. Send AgentRegister first.
	if err := r.sendRegister(stream); err != nil {
		return errors.Wrap(err, "send register")
	}

	// 2. Wait for RegisterAck with a bounded handshake timeout so a stalled
	// central server cannot hang the reconnect loop indefinitely.
	type recvRes struct {
		env *agent.ServerEnvelope
		err error
	}
	ackCh := make(chan recvRes, 1)
	async.GoSafe(func() {
		env, rerr := stream.Recv()
		ackCh <- recvRes{env: env, err: rerr}
	})
	var first *agent.ServerEnvelope
	select {
	case rr := <-ackCh:
		if rr.err != nil {
			return errors.Wrap(rr.err, "recv register ack")
		}
		first = rr.env
	case <-time.After(15 * time.Second):
		return errors.New("register ack handshake timeout")
	case <-streamCtx.Done():
		return nil
	}
	ack := first.GetAck()
	if ack == nil || !ack.Ok {
		msg := "server rejected registration"
		if ack != nil && ack.Msg != "" {
			msg = ack.Msg
		}
		return errors.New(msg)
	}

	agentID, routerID, secret := r.currentState()
	if ack.AgentId != "" {
		agentID = ack.AgentId
	}
	if ack.RouterId != "" {
		routerID = ack.RouterId
	}
	if ack.SecretKey != "" {
		secret = ack.SecretKey
	}
	r.setState(agentID, routerID, secret)
	if err := r.store.SaveState(streamCtx, &buffer.AgentState{
		AgentID:   agentID,
		RouterID:  routerID,
		SecretKey: secret,
	}); err != nil {
		r.logger.Warn("persist agent state failed", "err", err)
	}
	if ack.ReportIntervalSec > 0 {
		r.intervalSec.Store(ack.ReportIntervalSec)
	}

	r.logger.Info("agent stream registered",
		"agent_id", agentID,
		"router_id", routerID,
		"effective_permission", agentrpc.PermissionModeString(ack.EffectivePermission),
		"report_interval_sec", r.intervalSec.Load(),
	)

	// Write mutex because Kitex streams do not allow concurrent Send calls.
	var sendMu sync.Mutex
	sendEnvelope := func(env *agent.AgentEnvelope) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return stream.Send(env)
	}

	// Channel for inbound server errors so any goroutine failure tears down the session.
	errCh := make(chan error, 4)

	// 3. Server -> Agent recv loop (ConfigUpdate, Ping, RPCRequest).
	maxRPC := r.cfg.Agent.MaxConcurrentRPC
	if maxRPC <= 0 {
		maxRPC = 16
	}
	sem := make(chan struct{}, maxRPC)
	async.GoSafe(func() {
		for {
			env, recvErr := stream.Recv()
			if recvErr != nil {
				errCh <- errors.Wrap(recvErr, "stream recv")
				return
			}
			r.handleServerEnvelope(streamCtx, env, sendEnvelope, sem)
		}
	})

	// 4. Backfill any buffered telemetry snapshots collected while offline.
	async.GoSafe(func() {
		if err := r.flushBackfill(streamCtx, sendEnvelope); err != nil && streamCtx.Err() == nil {
			r.logger.Warn("backfill flush interrupted", "err", err)
			errCh <- err
		}
	})

	// 5. Heartbeat loop.
	async.GoSafe(func() {
		ticker := time.NewTicker(time.Duration(r.cfg.Agent.HeartbeatInterval) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-streamCtx.Done():
				return
			case <-ticker.C:
				bufCount, _ := r.store.Count(streamCtx)
				ver, _ := r.routerVersion.Load().(string)
				hb := &agent.AgentEnvelope{
					Payload: &agent.AgentEnvelope_Heartbeat{
						Heartbeat: &agent.AgentHeartbeat{
							Seq:             r.seq.Add(1),
							TimestampUnix:   time.Now().Unix(),
							RouterOnline:    r.routerOnline.Load(),
							RouterLatencyMs: r.routerLatencyMs.Load(),
							BufferedReports: int32(bufCount),
							UptimeSec:       int64(time.Since(agentStartTime).Seconds()),
							RouterVersion:   ver,
						},
					},
				}
				if err := sendEnvelope(hb); err != nil {
					errCh <- errors.Wrap(err, "send heartbeat")
					return
				}
			}
		}
	})

	// 6. Telemetry collection loop (dynamic interval aware + offline buffer fallback).
	async.GoSafe(func() {
		timer := time.NewTimer(200 * time.Millisecond)
		defer timer.Stop()
		for {
			select {
			case <-streamCtx.Done():
				return
			case <-timer.C:
				interval := time.Duration(r.intervalSec.Load()) * time.Second
				if interval < 2*time.Second {
					interval = 2 * time.Second
				}
				timer.Reset(interval)

				if r.paused.Load() {
					continue
				}
				if err := r.collectAndSend(streamCtx, sendEnvelope); err != nil && streamCtx.Err() == nil {
					// Enqueue locally so snapshot is never lost even if Send fails before stream closes.
					r.logger.Warn("telemetry send failed; buffered locally", "err", err)
					_ = err
				}
			}
		}
	})

	// Wait until first error or context cancellation.
	select {
	case <-streamCtx.Done():
		return nil
	case err := <-errCh:
		return err
	}
}

var agentStartTime = time.Now()

func (r *Runner) sendRegister(stream agentgatewayservice.AgentGatewayService_ConnectClient) error {
	hostname, _ := os.Hostname()
	agentID, _, secret := r.currentState()
	seq := r.seq.Add(1)
	now := time.Now().Unix()
	nonce := randomNonce()

	var sig string
	if secret != "" && agentID != "" {
		sig = agentrpc.SignRegister(secret, agentID, seq, now, nonce)
	}

	reg := &agent.AgentRegister{
		EnrollmentToken: r.cfg.Agent.EnrollmentToken,
		AgentId:         agentID,
		Signature:       sig,
		Seq:             seq,
		TimestampUnix:   now,
		Nonce:           nonce,
		Hostname:        hostname,
		Version:         AgentVersion,
		RouterName:      r.cfg.Router.Name,
		PermissionMode:  r.cfg.PermissionModeProto(),
		Capabilities:    []string{"telemetry", "heartbeat", "backfill", "rpc_v4"},
	}
	return stream.Send(&agent.AgentEnvelope{
		Payload: &agent.AgentEnvelope_Register{Register: reg},
	})
}

func (r *Runner) collectAndSend(ctx context.Context, send func(*agent.AgentEnvelope) error) error {
	collectCtx, cancel := context.WithTimeout(ctx, r.cfg.Router.Timeout())
	defer cancel()

	snap, ver, latency, err := r.collector.Collect(collectCtx)
	r.routerLatencyMs.Store(latency)
	if err != nil {
		r.routerOnline.Store(false)
		r.logger.Warn("local router telemetry collection failed", "err", err)
		return nil
	}
	r.routerOnline.Store(true)
	if ver != "" {
		r.routerVersion.Store(ver)
	}

	// If there are already buffered items ahead, keep ordering by enqueueing first.
	if count, _ := r.store.Count(ctx); count > 0 {
		if err := r.store.Enqueue(ctx, snap); err != nil {
			r.logger.Warn("enqueue telemetry failed", "err", err)
		}
		return r.flushBackfill(ctx, send)
	}

	batch, err := agentrpc.EncodeTelemetryBatch(r.seq.Add(1), []*agent.TelemetrySnapshot{snap}, false, r.cfg.Agent.GzipThresholdBytes)
	if err != nil {
		r.logger.Warn("encode telemetry batch failed", "err", err)
		return nil
	}
	batch.SentAtUnix = time.Now().Unix()

	if err := send(&agent.AgentEnvelope{
		Payload: &agent.AgentEnvelope_Telemetry{Telemetry: batch},
	}); err != nil {
		_ = r.store.Enqueue(context.Background(), snap)
		return err
	}
	return nil
}

func (r *Runner) flushBackfill(ctx context.Context, send func(*agent.AgentEnvelope) error) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		lastID, items, err := r.store.PeekBatch(ctx, r.cfg.Agent.MaxBackfillBatch)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			return nil
		}
		batch, err := agentrpc.EncodeTelemetryBatch(r.seq.Add(1), items, true, r.cfg.Agent.GzipThresholdBytes)
		if err != nil {
			return err
		}
		batch.SentAtUnix = time.Now().Unix()
		if err := send(&agent.AgentEnvelope{
			Payload: &agent.AgentEnvelope_Telemetry{Telemetry: batch},
		}); err != nil {
			return err
		}
		if err := r.store.DeleteUpTo(ctx, lastID); err != nil {
			return err
		}
		r.logger.Info("backfilled buffered telemetry", "count", len(items), "up_to_id", lastID)
	}
}

func (r *Runner) handleServerEnvelope(
	ctx context.Context,
	env *agent.ServerEnvelope,
	send func(*agent.AgentEnvelope) error,
	sem chan struct{},
) {
	switch p := env.GetPayload().(type) {
	case *agent.ServerEnvelope_Config:
		cfg := p.Config
		if cfg.ReportIntervalSec >= 5 {
			r.intervalSec.Store(cfg.ReportIntervalSec)
		}
		r.paused.Store(cfg.Paused)
		r.logger.Info("received server config update",
			"report_interval_sec", r.intervalSec.Load(),
			"paused", r.paused.Load(),
		)

	case *agent.ServerEnvelope_Ping:
		// Keepalive acknowledged; respond with a lightweight heartbeat.
		bufCount, _ := r.store.Count(ctx)
		ver, _ := r.routerVersion.Load().(string)
		_ = send(&agent.AgentEnvelope{
			Payload: &agent.AgentEnvelope_Heartbeat{
				Heartbeat: &agent.AgentHeartbeat{
					Seq:             r.seq.Add(1),
					TimestampUnix:   time.Now().Unix(),
					RouterOnline:    r.routerOnline.Load(),
					RouterLatencyMs: r.routerLatencyMs.Load(),
					BufferedReports: int32(bufCount),
					UptimeSec:       int64(time.Since(agentStartTime).Seconds()),
					RouterVersion:   ver,
				},
			},
		})

	case *agent.ServerEnvelope_RpcReq:
		req := p.RpcReq
		select {
		case sem <- struct{}{}:
			async.GoSafe(func() {
				defer func() { <-sem }()
				_, _, secret := r.currentState()
				resp := r.executor.Execute(ctx, req, secret)
				if err := send(&agent.AgentEnvelope{
					Payload: &agent.AgentEnvelope_RpcResp{RpcResp: resp},
				}); err != nil {
					r.logger.Warn("send rpc response failed", "req_id", req.ReqId, "err", err)
				}
			})
		default:
			_ = send(&agent.AgentEnvelope{
				Payload: &agent.AgentEnvelope_RpcResp{
					RpcResp: &agent.RPCResponse{
						ReqId:      req.ReqId,
						Ok:         false,
						HttpStatus: 429,
						IkuaiCode:  42901,
						Msg:        "agent rpc concurrency limit reached",
					},
				},
			})
		}
	}
}

func (r *Runner) setState(agentID, routerID, secret string) {
	r.enrolledMu.Lock()
	defer r.enrolledMu.Unlock()
	r.agentID = agentID
	r.routerID = routerID
	r.secretKey = secret
}

func (r *Runner) currentState() (agentID, routerID, secret string) {
	r.enrolledMu.RLock()
	defer r.enrolledMu.RUnlock()
	return r.agentID, r.routerID, r.secretKey
}

func randomNonce() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func loadClientTLS(caCert, clientCert, clientKey string) (*tls.Config, error) {
	// Placeholder extended in tls.go when CA/client certs are configured.
	return buildTLSConfig(caCert, clientCert, clientKey)
}

// Helper for diagnostic output.
func (r *Runner) String() string {
	id, rid, _ := r.currentState()
	return fmt.Sprintf("AgentRunner(id=%s, router=%s, server=%s)", id, rid, r.cfg.Agent.ServerAddr)
}
