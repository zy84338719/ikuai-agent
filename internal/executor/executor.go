package executor

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/oagentkit/guardx/logredact"
	"github.com/oekit/pkg/errors"
	"github.com/zy84338719/ikuai-agent/agentrpc"
	agent "github.com/zy84338719/ikuai-agent/agentrpc/kitex_gen/agent"
	ikuaiapi "github.com/zy84338719/ikuai-api"
)

// RouterCaller abstracts the local ikuai-api client calls so unit tests can
// verify permission enforcement without hitting a real router.
type RouterCaller interface {
	Get(ctx context.Context, path string, params map[string]string) (json.RawMessage, error)
	Post(ctx context.Context, path string, body any) (json.RawMessage, error)
	Put(ctx context.Context, path string, body any) (json.RawMessage, error)
	Patch(ctx context.Context, path string, body any) (json.RawMessage, error)
	Delete(ctx context.Context, path string) (json.RawMessage, error)
}

// ClientAdapter wraps *ikuaiapi.Client into RouterCaller.
type ClientAdapter struct {
	C *ikuaiapi.Client
}

func (a ClientAdapter) Get(ctx context.Context, p string, params map[string]string) (json.RawMessage, error) {
	return a.C.Get(ctx, p, params)
}
func (a ClientAdapter) Post(ctx context.Context, p string, body any) (json.RawMessage, error) {
	return a.C.Post(ctx, p, body)
}
func (a ClientAdapter) Put(ctx context.Context, p string, body any) (json.RawMessage, error) {
	return a.C.Put(ctx, p, body)
}
func (a ClientAdapter) Patch(ctx context.Context, p string, body any) (json.RawMessage, error) {
	return a.C.Patch(ctx, p, body)
}
func (a ClientAdapter) Delete(ctx context.Context, p string) (json.RawMessage, error) {
	return a.C.Delete(ctx, p, nil)
}

// Executor validates permissions and runs whitelisted iKuai v4 API commands locally.
type Executor struct {
	caller     RouterCaller
	localMode  agent.PermissionMode
	rpcTimeout time.Duration
}

// New creates an Executor with the Agent's local permission ceiling.
func New(caller RouterCaller, localMode agent.PermissionMode, timeout time.Duration) *Executor {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	localMode = agentrpc.NormalizePermission(localMode, agent.PermissionMode_PERMISSION_MODE_REPORT_ONLY)
	return &Executor{
		caller:     caller,
		localMode:  localMode,
		rpcTimeout: timeout,
	}
}

// Execute validates signature + local permission policy, calls the local router
// via ikuai-api, and returns a wire RPCResponse.
func (e *Executor) Execute(ctx context.Context, req *agent.RPCRequest, sharedSecret string) *agent.RPCResponse {
	start := time.Now()
	if req == nil || strings.TrimSpace(req.ReqId) == "" {
		return errResp("", http.StatusBadRequest, 40001, "missing rpc req_id", start)
	}

	// Verify HMAC signature when the Agent has completed enrollment.
	if sharedSecret != "" {
		if !agentrpc.VerifyRPCRequest(sharedSecret, req, time.Now().Unix(), 300) {
			return errResp(req.ReqId, http.StatusUnauthorized, 40101, "invalid rpc signature", start)
		}
	}

	// Enforce local permission ceiling (Agent's local config is authoritative).
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	isWrite := agentrpc.IsWriteMethod(method)

	if agentrpc.ModeRank(e.localMode) < agentrpc.ModeRank(agent.PermissionMode_PERMISSION_MODE_READ_PROXY) {
		return errResp(req.ReqId, http.StatusForbidden, 40301, "agent permission_mode is report_only; on-demand RPC denied", start)
	}
	if isWrite && agentrpc.ModeRank(e.localMode) < agentrpc.ModeRank(agent.PermissionMode_PERMISSION_MODE_FULL_CONTROL) {
		return errResp(req.ReqId, http.StatusForbidden, 40302, "agent permission_mode is read_proxy; write operations denied", start)
	}

	// Resolve and validate path against the whitelist.
	targetPath, params, bodyObj, err := resolveRequest(req, method)
	if err != nil {
		return errResp(req.ReqId, http.StatusBadRequest, 40002, err.Error(), start)
	}

	// Preview mode: never touches the router.
	if req.DryRun {
		preview, _ := json.Marshal(map[string]any{
			"dry_run": true,
			"method":  method,
			"path":    targetPath,
			"params":  params,
			"body":    bodyObj,
		})
		return &agent.RPCResponse{
			ReqId:      req.ReqId,
			Ok:         true,
			HttpStatus: http.StatusOK,
			IkuaiCode:  0,
			Msg:        "dry_run ok",
			BodyJson:   string(preview),
			ElapsedMs:  time.Since(start).Milliseconds(),
		}
	}

	timeout := e.rpcTimeout
	if req.TimeoutMs > 0 {
		reqTimeout := time.Duration(req.TimeoutMs) * time.Millisecond
		if reqTimeout < timeout {
			timeout = reqTimeout
		}
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var raw json.RawMessage
	switch method {
	case http.MethodGet:
		raw, err = e.caller.Get(callCtx, targetPath, params)
	case http.MethodPost:
		raw, err = e.caller.Post(callCtx, targetPath, bodyObj)
	case http.MethodPut:
		raw, err = e.caller.Put(callCtx, targetPath, bodyObj)
	case http.MethodPatch:
		raw, err = e.caller.Patch(callCtx, targetPath, bodyObj)
	case http.MethodDelete:
		raw, err = e.caller.Delete(callCtx, targetPath)
	default:
		return errResp(req.ReqId, http.StatusMethodNotAllowed, 40501, "unsupported method: "+method, start)
	}

	if err != nil {
		status, code, msg := classifyError(err)
		return &agent.RPCResponse{
			ReqId:      req.ReqId,
			Ok:         false,
			HttpStatus: int32(status),
			IkuaiCode:  int32(code),
			Msg:        logredact.Redact(msg),
			ElapsedMs:  time.Since(start).Milliseconds(),
		}
	}

	return &agent.RPCResponse{
		ReqId:      req.ReqId,
		Ok:         true,
		HttpStatus: http.StatusOK,
		IkuaiCode:  0,
		Msg:        "ok",
		BodyJson:   logredact.Redact(string(raw)),
		ElapsedMs:  time.Since(start).Milliseconds(),
	}
}

func resolveRequest(req *agent.RPCRequest, method string) (string, map[string]string, any, error) {
	rawPath := req.Path
	if rawPath == "" {
		return "", nil, nil, errors.New("empty rpc path")
	}
	// Prevent SSRF / path traversal / control characters (including trailing CRLF) before trimming.
	if strings.Contains(rawPath, "://") ||
		strings.Contains(rawPath, "..") ||
		strings.Contains(rawPath, "\\") ||
		strings.Contains(rawPath, "//") {
		return "", nil, nil, errors.New("illegal rpc path")
	}
	for i := 0; i < len(rawPath); i++ {
		if rawPath[i] < 0x20 || rawPath[i] == 0x7f || rawPath[i] == ' ' {
			return "", nil, nil, errors.New("illegal rpc path")
		}
	}
	targetPath := strings.TrimSpace(rawPath)
	if !strings.HasPrefix(targetPath, "/") {
		targetPath = "/" + targetPath
	}
	// Strip /api/v4.0 prefix if caller supplied it (keep /Action/* intact for Docker/VM calls).
	if !strings.HasPrefix(targetPath, "/Action/") {
		targetPath = strings.TrimPrefix(targetPath, "/api/v4.0")
	}

	// Validate allowed domain prefixes.
	if !isAllowedPath(method, targetPath) {
		return "", nil, nil, errors.New("path not permitted by agent whitelist: " + targetPath)
	}

	var params map[string]string
	if strings.TrimSpace(req.QueryJson) != "" {
		if err := json.Unmarshal([]byte(req.QueryJson), &params); err != nil {
			return "", nil, nil, errors.Wrap(err, "invalid query_json")
		}
	}

	var bodyObj any
	if strings.TrimSpace(req.BodyJson) != "" {
		if err := json.Unmarshal([]byte(req.BodyJson), &bodyObj); err != nil {
			return "", nil, nil, errors.Wrap(err, "invalid body_json")
		}
	}

	return targetPath, params, bodyObj, nil
}

var allowedReadPrefixes = []string{
	"/monitoring/",
	"/interfaces/",
	"/log/",
	"/network/",
	"/security/",
	"/routing/",
	"/objects/",
	"/vpn/",
	"/auth/",
	"/wireless/",
	"/system/",
	"/advanced/",
	"/advanced-service/",
	"/Action/",
}

func isAllowedPath(method, p string) bool {
	for _, prefix := range allowedReadPrefixes {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func classifyError(err error) (status int, code int, msg string) {
	var apiErr *ikuaiapi.APIError
	if errors.As(err, &apiErr) {
		st := apiErr.HTTPStatus
		if st == 0 {
			st = apiErr.Biz().HTTPCode
		}
		if st == 0 {
			st = http.StatusBadGateway
		}
		return st, apiErr.Code, apiErr.Message
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return http.StatusGatewayTimeout, 50400, "router request timeout"
	}
	return http.StatusBadGateway, 50200, err.Error()
}

func errResp(reqID string, httpStatus, ikuaiCode int, msg string, start time.Time) *agent.RPCResponse {
	return &agent.RPCResponse{
		ReqId:      reqID,
		Ok:         false,
		HttpStatus: int32(httpStatus),
		IkuaiCode:  int32(ikuaiCode),
		Msg:        msg,
		ElapsedMs:  time.Since(start).Milliseconds(),
	}
}
