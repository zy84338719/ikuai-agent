package executor

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/zy84338719/ikuai-agent/agentrpc"
	agent "github.com/zy84338719/ikuai-agent/agentrpc/kitex_gen/agent"
)

type fakeRouter struct {
	lastMethod string
	lastPath   string
}

func (f *fakeRouter) Get(_ context.Context, p string, _ map[string]string) (json.RawMessage, error) {
	f.lastMethod, f.lastPath = http.MethodGet, p
	return json.RawMessage(`{"hostname":"iKuai"}`), nil
}
func (f *fakeRouter) Post(_ context.Context, p string, _ any) (json.RawMessage, error) {
	f.lastMethod, f.lastPath = http.MethodPost, p
	return json.RawMessage(`{"rowid":12}`), nil
}
func (f *fakeRouter) Put(_ context.Context, p string, _ any) (json.RawMessage, error) {
	f.lastMethod, f.lastPath = http.MethodPut, p
	return json.RawMessage(`{"ok":true}`), nil
}
func (f *fakeRouter) Patch(_ context.Context, p string, _ any) (json.RawMessage, error) {
	f.lastMethod, f.lastPath = http.MethodPatch, p
	return json.RawMessage(`{"ok":true}`), nil
}
func (f *fakeRouter) Delete(_ context.Context, p string) (json.RawMessage, error) {
	f.lastMethod, f.lastPath = http.MethodDelete, p
	return json.RawMessage(`{"deleted":true}`), nil
}

func TestExecutorPermissionTiers(t *testing.T) {
	ctx := context.Background()
	secret := "agent-shared-secret"

	// 1. report_only rejects even GET calls (even when properly signed).
	fake := &fakeRouter{}
	exReport := New(fake, agent.PermissionMode_PERMISSION_MODE_REPORT_ONLY, time.Second)
	now := time.Now().Unix()
	resp := exReport.Execute(ctx, &agent.RPCRequest{
		ReqId: "r1", Method: "GET", Operation: "raw", Path: "/monitoring/system", TimestampUnix: now,
		Signature: agentrpc.SignRPCRequest(secret, "r1", "GET", "", "raw", "/monitoring/system", now),
	}, secret)
	if resp.Ok || resp.HttpStatus != http.StatusForbidden {
		t.Fatalf("expected 403 for report_only, got ok=%v status=%d", resp.Ok, resp.HttpStatus)
	}

	// 2. read_proxy allows GET, rejects POST.
	exRead := New(fake, agent.PermissionMode_PERMISSION_MODE_READ_PROXY, time.Second)
	getReq := &agent.RPCRequest{
		ReqId: "r2", Method: "GET", Operation: "raw", Path: "/monitoring/system", TimestampUnix: now,
		Signature: agentrpc.SignRPCRequest(secret, "r2", "GET", "", "raw", "/monitoring/system", now),
	}
	resp = exRead.Execute(ctx, getReq, secret)
	if !resp.Ok || fake.lastPath != "/monitoring/system" {
		t.Fatalf("expected read_proxy GET success, got %+v", resp)
	}

	postReq := &agent.RPCRequest{
		ReqId: "r3", Method: "POST", Operation: "raw", Path: "/security/acl-rules", BodyJson: `{"tagname":"t1"}`, TimestampUnix: now,
		Signature: agentrpc.SignRPCRequest(secret, "r3", "POST", "", "raw", "/security/acl-rules", now),
	}
	resp = exRead.Execute(ctx, postReq, secret)
	if resp.Ok || resp.HttpStatus != http.StatusForbidden {
		t.Fatalf("expected 403 for read_proxy POST, got ok=%v status=%d", resp.Ok, resp.HttpStatus)
	}

	// 3. full_control allows POST with valid signature, rejects bad signature and path traversal.
	exFull := New(fake, agent.PermissionMode_PERMISSION_MODE_FULL_CONTROL, time.Second)
	resp = exFull.Execute(ctx, postReq, secret)
	if !resp.Ok || fake.lastMethod != http.MethodPost {
		t.Fatalf("expected full_control POST success, got %+v", resp)
	}

	badSigReq := &agent.RPCRequest{
		ReqId: "r4", Method: "POST", Operation: "raw", Path: "/security/acl-rules", TimestampUnix: now, Signature: "bad",
	}
	if resp := exFull.Execute(ctx, badSigReq, secret); resp.Ok || resp.HttpStatus != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad signature, got %+v", resp)
	}

	travReq := &agent.RPCRequest{
		ReqId: "r5", Method: "GET", Operation: "raw", Path: "/monitoring/../../etc/passwd", TimestampUnix: now,
		Signature: agentrpc.SignRPCRequest(secret, "r5", "GET", "", "raw", "/monitoring/../../etc/passwd", now),
	}
	if resp := exFull.Execute(ctx, travReq, secret); resp.Ok || resp.HttpStatus != http.StatusBadRequest {
		t.Fatalf("expected 400 for traversal path, got %+v", resp)
	}

	// 4. advanced-service endpoints are permitted and credentials are redacted in responses.
	advReq := &agent.RPCRequest{
		ReqId: "r6", Method: "GET", Operation: "raw", Path: "/advanced-service/snmpd-config", TimestampUnix: now,
		Signature: agentrpc.SignRPCRequest(secret, "r6", "GET", "", "raw", "/advanced-service/snmpd-config", now),
	}
	if resp := exRead.Execute(ctx, advReq, secret); !resp.Ok || fake.lastPath != "/advanced-service/snmpd-config" {
		t.Fatalf("expected /advanced-service/snmpd-config permitted, got %+v", resp)
	}
}

type leakingRouter struct{}

func (leakingRouter) Get(_ context.Context, _ string, _ map[string]string) (json.RawMessage, error) {
	return json.RawMessage(`{"token":"sk-secrettoken1234567890","ok":true}`), nil
}
func (leakingRouter) Post(_ context.Context, _ string, _ any) (json.RawMessage, error) { return nil, nil }
func (leakingRouter) Put(_ context.Context, _ string, _ any) (json.RawMessage, error)  { return nil, nil }
func (leakingRouter) Patch(_ context.Context, _ string, _ any) (json.RawMessage, error) {
	return nil, nil
}
func (leakingRouter) Delete(_ context.Context, _ string) (json.RawMessage, error) { return nil, nil }

func TestExecutorRedactsSensitivePayload(t *testing.T) {
	ctx := context.Background()
	secret := "agent-shared-secret"
	ex := New(leakingRouter{}, agent.PermissionMode_PERMISSION_MODE_READ_PROXY, time.Second)
	now := time.Now().Unix()
	req := &agent.RPCRequest{
		ReqId: "r7", Method: "GET", Operation: "raw", Path: "/monitoring/system", TimestampUnix: now,
		Signature: agentrpc.SignRPCRequest(secret, "r7", "GET", "", "raw", "/monitoring/system", now),
	}
	resp := ex.Execute(ctx, req, secret)
	if !resp.Ok {
		t.Fatalf("expected ok response, got %+v", resp)
	}
	if resp.BodyJson == "" || resp.BodyJson == `{"token":"sk-secrettoken1234567890","ok":true}` {
		t.Fatalf("expected credential to be redacted in agent RPC response, got %s", resp.BodyJson)
	}
}

func TestExecutorBlocksPathTraversalAndControlChars(t *testing.T) {
	ctx := context.Background()
	ex := New(&fakeRouter{}, agent.PermissionMode_PERMISSION_MODE_FULL_CONTROL, time.Second)
	badPaths := []string{
		"/monitoring/../system/backup",
		"/monitoring//system",
		`/monitoring\..\system`,
		"/monitoring/system\r\nX-Inject: 1",
		"https://evil.example/monitoring/system",
	}
	for _, p := range badPaths {
		now := time.Now().Unix()
		req := &agent.RPCRequest{
			ReqId: "bad", Method: "GET", Operation: "raw", Path: p, TimestampUnix: now,
		}
		resp := ex.Execute(ctx, req, "")
		if resp.Ok || resp.HttpStatus != 400 {
			t.Errorf("path %q was not rejected with 400: %+v", p, resp)
		}
	}
}
