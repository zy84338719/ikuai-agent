package agentrpc

import (
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	agent "github.com/zy84338719/ikuai-agent/agentrpc/kitex_gen/agent"
)

// ModeRank maps PermissionMode to an integer trust level for ceiling checks.
// Higher value means broader privileges.
func ModeRank(m agent.PermissionMode) int {
	switch m {
	case agent.PermissionMode_PERMISSION_MODE_REPORT_ONLY:
		return 1
	case agent.PermissionMode_PERMISSION_MODE_READ_PROXY:
		return 2
	case agent.PermissionMode_PERMISSION_MODE_FULL_CONTROL:
		return 3
	default:
		return 0
	}
}

// NormalizePermission returns a concrete valid PermissionMode.
func NormalizePermission(m agent.PermissionMode, fallback agent.PermissionMode) agent.PermissionMode {
	if ModeRank(m) == 0 {
		return fallback
	}
	return m
}

// EffectivePermission intersects the Agent's local permission ceiling with the
// Server's configured ceiling, always picking the more restrictive mode.
func EffectivePermission(localMode, serverMode agent.PermissionMode) agent.PermissionMode {
	l := NormalizePermission(localMode, agent.PermissionMode_PERMISSION_MODE_REPORT_ONLY)
	s := NormalizePermission(serverMode, agent.PermissionMode_PERMISSION_MODE_FULL_CONTROL)
	if ModeRank(l) <= ModeRank(s) {
		return l
	}
	return s
}

// PermissionModeFromString parses config/API strings into PermissionMode.
func PermissionModeFromString(raw string) agent.PermissionMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "report_only", "report-only", "readonly":
		return agent.PermissionMode_PERMISSION_MODE_REPORT_ONLY
	case "read_proxy", "read-proxy", "read":
		return agent.PermissionMode_PERMISSION_MODE_READ_PROXY
	case "full_control", "full-control", "full":
		return agent.PermissionMode_PERMISSION_MODE_FULL_CONTROL
	default:
		return agent.PermissionMode_PERMISSION_MODE_UNSPECIFIED
	}
}

// PermissionModeString returns a canonical lowercase identifier for a mode.
func PermissionModeString(m agent.PermissionMode) string {
	switch m {
	case agent.PermissionMode_PERMISSION_MODE_REPORT_ONLY:
		return "report_only"
	case agent.PermissionMode_PERMISSION_MODE_READ_PROXY:
		return "read_proxy"
	case agent.PermissionMode_PERMISSION_MODE_FULL_CONTROL:
		return "full_control"
	default:
		return "unspecified"
	}
}

// IsWriteMethod reports whether an HTTP method mutates router state.
func IsWriteMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

// SignRegister computes an HMAC-SHA256 signature proving possession of the
// agent's shared secret key during reconnect.
func SignRegister(secret, agentID string, seq uint64, timestampUnix int64, nonce string) string {
	msg := strings.Join([]string{
		"register",
		agentID,
		strconv.FormatUint(seq, 10),
		strconv.FormatInt(timestampUnix, 10),
		nonce,
	}, "|")
	return hmacHex(secret, msg)
}

// VerifyRegister validates an AgentRegister HMAC in constant time.
func VerifyRegister(secret string, reg *agent.AgentRegister, nowUnix int64, maxSkewSec int64) bool {
	if secret == "" || reg == nil || reg.AgentId == "" || reg.Signature == "" {
		return false
	}
	if maxSkewSec <= 0 {
		maxSkewSec = 300
	}
	skew := nowUnix - reg.TimestampUnix
	if skew < 0 {
		skew = -skew
	}
	if skew > maxSkewSec {
		return false
	}
	expected := SignRegister(secret, reg.AgentId, reg.Seq, reg.TimestampUnix, reg.Nonce)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(reg.Signature)) == 1
}

// SignRPCRequest signs a Server->Agent RPCRequest so the Agent can verify
// authenticity when a shared secret is active.
func SignRPCRequest(secret, reqID, method, group, operation, path string, timestampUnix int64) string {
	msg := strings.Join([]string{
		"rpc",
		reqID,
		strings.ToUpper(strings.TrimSpace(method)),
		strings.ToLower(strings.TrimSpace(group)),
		operation,
		path,
		strconv.FormatInt(timestampUnix, 10),
	}, "|")
	return hmacHex(secret, msg)
}

// VerifyRPCRequest validates a Server->Agent RPCRequest HMAC.
func VerifyRPCRequest(secret string, req *agent.RPCRequest, nowUnix int64, maxSkewSec int64) bool {
	if secret == "" {
		return true
	}
	if req == nil || req.Signature == "" {
		return false
	}
	if maxSkewSec <= 0 {
		maxSkewSec = 300
	}
	skew := nowUnix - req.TimestampUnix
	if skew < 0 {
		skew = -skew
	}
	if skew > maxSkewSec {
		return false
	}
	expected := SignRPCRequest(secret, req.ReqId, req.Method, req.Group, req.Operation, req.Path, req.TimestampUnix)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(req.Signature)) == 1
}

func hmacHex(secret, msg string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}

// EncodeTelemetryBatch packs samples into a TelemetryBatch, applying gzip when
// serialized size exceeds compressThreshold bytes.
func EncodeTelemetryBatch(seq uint64, samples []*agent.TelemetrySnapshot, isBackfill bool, compressThreshold int) (*agent.TelemetryBatch, error) {
	batch := &agent.TelemetryBatch{
		Seq:         seq,
		Samples:     samples,
		IsBackfill:  isBackfill,
	}
	if compressThreshold <= 0 || len(samples) == 0 {
		return batch, nil
	}
	raw, err := json.Marshal(samples)
	if err != nil {
		return nil, fmt.Errorf("marshal telemetry samples: %w", err)
	}
	if len(raw) < compressThreshold {
		return batch, nil
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(raw); err != nil {
		_ = gz.Close()
		return nil, fmt.Errorf("gzip telemetry samples: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("close gzip writer: %w", err)
	}
	batch.Samples = nil
	batch.GzipCompressed = true
	batch.SamplesGz = buf.Bytes()
	return batch, nil
}

// DecodeTelemetryBatch restores snapshots from either compressed or plain batches.
func DecodeTelemetryBatch(batch *agent.TelemetryBatch) ([]*agent.TelemetrySnapshot, error) {
	if batch == nil {
		return nil, nil
	}
	if !batch.GzipCompressed {
		return batch.Samples, nil
	}
	gr, err := gzip.NewReader(bytes.NewReader(batch.SamplesGz))
	if err != nil {
		return nil, fmt.Errorf("open gzip telemetry batch: %w", err)
	}
	defer func() { _ = gr.Close() }()
	raw, err := io.ReadAll(io.LimitReader(gr, 32<<20))
	if err != nil {
		return nil, fmt.Errorf("read gzip telemetry batch: %w", err)
	}
	var samples []*agent.TelemetrySnapshot
	if err := json.Unmarshal(raw, &samples); err != nil {
		return nil, fmt.Errorf("unmarshal gzip telemetry batch: %w", err)
	}
	return samples, nil
}
