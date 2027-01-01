package config

import "testing"

func TestLoadEnvOnlyUsesDefaults(t *testing.T) {
	// Env-only startup (no config file): the tag defaults must still apply so
	// intervals and limits are not zero-valued.
	t.Setenv("IKUAI_ROUTER_BASE_URL", "https://192.168.1.1")
	t.Setenv("IKUAI_ROUTER_TOKEN", "tok")
	t.Setenv("NACOS_ADDR", "nacos.example.com:8848")
	t.Setenv("NACOS_GROUP", "MY_GROUP")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("env-only load failed: %v", err)
	}
	if cfg.Agent.ReportIntervalSec != 15 {
		t.Fatalf("ReportIntervalSec = %d, want default 15", cfg.Agent.ReportIntervalSec)
	}
	if cfg.Agent.ServiceName != "ikuai-agent-gateway" {
		t.Fatalf("ServiceName = %q", cfg.Agent.ServiceName)
	}
	if cfg.Log.Level != "info" {
		t.Fatalf("Log.Level = %q, want info", cfg.Log.Level)
	}
	if cfg.Nacos.Addr != "nacos.example.com:8848" || cfg.Nacos.Group != "MY_GROUP" {
		t.Fatalf("nacos env overlay failed: %+v", cfg.Nacos)
	}
	if !cfg.NacosEnabled() {
		t.Fatal("expected nacos enabled")
	}
}

func TestLoadRejectsDataIDWithoutAddr(t *testing.T) {
	t.Setenv("IKUAI_ROUTER_BASE_URL", "https://192.168.1.1")
	t.Setenv("IKUAI_ROUTER_TOKEN", "tok")
	t.Setenv("NACOS_DATA_ID", "agent.yaml")
	t.Setenv("NACOS_ADDR", "")

	if _, err := Load(""); err == nil {
		t.Fatal("expected nacos.data_id without nacos.addr to fail validation")
	}
}
