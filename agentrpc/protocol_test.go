package agentrpc

import (
	"testing"

	agent "github.com/zy84338719/ikuai-agent/agentrpc/kitex_gen/agent"
)

func TestPermissionCeilingAndHMAC(t *testing.T) {
	// Local ceiling always wins when stricter than server ceiling.
	if got := EffectivePermission(
		agent.PermissionMode_PERMISSION_MODE_READ_PROXY,
		agent.PermissionMode_PERMISSION_MODE_FULL_CONTROL,
	); got != agent.PermissionMode_PERMISSION_MODE_READ_PROXY {
		t.Fatalf("expected read_proxy, got %v", got)
	}
	if got := EffectivePermission(
		agent.PermissionMode_PERMISSION_MODE_REPORT_ONLY,
		agent.PermissionMode_PERMISSION_MODE_FULL_CONTROL,
	); got != agent.PermissionMode_PERMISSION_MODE_REPORT_ONLY {
		t.Fatalf("expected report_only, got %v", got)
	}
	if got := EffectivePermission(
		agent.PermissionMode_PERMISSION_MODE_FULL_CONTROL,
		agent.PermissionMode_PERMISSION_MODE_READ_PROXY,
	); got != agent.PermissionMode_PERMISSION_MODE_READ_PROXY {
		t.Fatalf("expected server cap read_proxy, got %v", got)
	}

	// Register HMAC roundtrip + tamper rejection.
	secret := "test-secret-key"
	sig := SignRegister(secret, "ag_1", 7, 1700000000, "nonce-1")
	reg := &agent.AgentRegister{
		AgentId:       "ag_1",
		Seq:           7,
		TimestampUnix: 1700000000,
		Nonce:         "nonce-1",
		Signature:     sig,
	}
	if !VerifyRegister(secret, reg, 1700000010, 300) {
		t.Fatal("expected valid register signature")
	}
	if VerifyRegister(secret, reg, 1700000900, 300) {
		t.Fatal("expected expired register signature to fail")
	}
	reg.Nonce = "tampered"
	if VerifyRegister(secret, reg, 1700000010, 300) {
		t.Fatal("expected tampered register signature to fail")
	}

	// Telemetry gzip roundtrip.
	bigPayload := ""
	for i := 0; i < 50; i++ {
		bigPayload += `{"ip":"10.10.30.250","rx":123456789,"tx":987654321},`
	}
	batch, err := EncodeTelemetryBatch(1, []*agent.TelemetrySnapshot{
		{CollectedAtUnix: 1700000000, SystemJson: bigPayload},
	}, false, 128)
	if err != nil {
		t.Fatalf("encode batch: %v", err)
	}
	if !batch.GzipCompressed {
		t.Fatal("expected gzip compression for large payload")
	}
	decoded, err := DecodeTelemetryBatch(batch)
	if err != nil {
		t.Fatalf("decode batch: %v", err)
	}
	if len(decoded) != 1 || decoded[0].SystemJson != bigPayload {
		t.Fatalf("decoded mismatch: len=%d", len(decoded))
	}
}
