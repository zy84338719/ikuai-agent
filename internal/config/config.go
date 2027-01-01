package config

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/oekit/core/config"
	"github.com/oekit/pkg/errors"
	nacosreg "github.com/oekit/registry/nacos"
	"github.com/zy84338719/ikuai-agent/agentrpc"
	agent "github.com/zy84338719/ikuai-agent/agentrpc/kitex_gen/agent"
)

// Config holds the full runtime configuration of ikuai-agent.
type Config struct {
	Agent  AgentConfig  `yaml:"agent"`
	Router RouterConfig `yaml:"router"`
	Log    LogConfig    `yaml:"log"`
	// Nacos is the oekit registry/nacos bootstrap block. When addr is set the
	// agent discovers agent.service_name through Nacos (NNS) with agent.server_addr
	// as the static fallback; when empty, server_addr is dialed directly.
	Nacos nacosreg.Bootstrap `yaml:"nacos"`
}

type AgentConfig struct {
	ServerAddr         string `yaml:"server_addr" default:"127.0.0.1:9898" env:"AGENT_SERVER_ADDR"`
	ServiceName        string `yaml:"service_name" default:"ikuai-agent-gateway" env:"AGENT_SERVICE_NAME"`
	Insecure           bool   `yaml:"insecure" default:"true" env:"AGENT_INSECURE"`
	CACert             string `yaml:"ca_cert" env:"AGENT_CA_CERT"`
	ClientCert         string `yaml:"client_cert" env:"AGENT_CLIENT_CERT"`
	ClientKey          string `yaml:"client_key" env:"AGENT_CLIENT_KEY"`
	EnrollmentToken    string `yaml:"enrollment_token" env:"AGENT_ENROLLMENT_TOKEN"`
	PermissionMode     string `yaml:"permission_mode" default:"read_proxy" options:"report_only,read_proxy,full_control" env:"AGENT_PERMISSION_MODE"`
	ReportIntervalSec  int    `yaml:"report_interval_sec" default:"15" range:"[5,3600]"`
	HeartbeatInterval  int    `yaml:"heartbeat_interval_sec" default:"15" range:"[5,600]"`
	GzipThresholdBytes int    `yaml:"gzip_threshold_bytes" default:"2048" range:"[0,1048576]"`
	RPCTimeoutSec      int    `yaml:"rpc_timeout_sec" default:"20" range:"[2,120]"`
	MaxConcurrentRPC   int    `yaml:"max_concurrent_rpc" default:"8" range:"[1,64]"`
	BufferPath         string `yaml:"buffer_path" default:"data/agent-state.db" env:"AGENT_BUFFER_PATH"`
	MaxBufferItems     int    `yaml:"max_buffer_items" default:"2000" range:"[10,100000]"`
	MaxBackfillBatch   int    `yaml:"max_backfill_batch" default:"20" range:"[1,200]"`
	ReconnectMinMs     int    `yaml:"reconnect_min_ms" default:"1000" range:"[100,60000]"`
	ReconnectMaxMs     int    `yaml:"reconnect_max_ms" default:"30000" range:"[1000,300000]"`
}

type RouterConfig struct {
	Name       string `yaml:"name" default:"edge-router" env:"IKUAI_ROUTER_NAME"`
	BaseURL    string `yaml:"base_url" require:"true" env:"IKUAI_ROUTER_BASE_URL"`
	Token      string `yaml:"token" require:"true" env:"IKUAI_ROUTER_TOKEN"`
	Insecure   bool   `yaml:"insecure" default:"true" env:"IKUAI_ROUTER_INSECURE"`
	TimeoutSec int    `yaml:"timeout_sec" default:"15" range:"[2,120]"`
}

type LogConfig struct {
	Level      string `yaml:"level" default:"info" options:"debug,info,warn,error" env:"LOG_LEVEL"`
	Filename   string `yaml:"filename" env:"LOG_FILENAME"`
	MaxSize    int    `yaml:"max_size" default:"100"`
	MaxBackups int    `yaml:"max_backups" default:"7"`
	MaxAge     int    `yaml:"max_age" default:"14"`
	Compress   bool   `yaml:"compress" default:"true"`
}

// nacosEnvOverrides wires the oekit registry/nacos.Bootstrap block to env vars
// (external struct without env tags; see oekit core/config EnvNaming.Overrides).
var nacosEnvOverrides = map[string]string{
	"nacos.addr":                       "NACOS_ADDR",
	"nacos.context_path":               "NACOS_CONTEXT_PATH",
	"nacos.namespace_id":               "NACOS_NAMESPACE_ID",
	"nacos.group":                      "NACOS_GROUP",
	"nacos.data_id":                    "NACOS_DATA_ID",
	"nacos.username":                   "NACOS_USERNAME",
	"nacos.password":                   "NACOS_PASSWORD",
	"nacos.grpc_port":                  "NACOS_GRPC_PORT",
	"nacos.first_read_attempts":        "NACOS_FIRST_READ_ATTEMPTS",
	"nacos.first_read_backoff_seconds": "NACOS_FIRST_READ_BACKOFF_SECONDS",
}

// Load reads YAML from path (strict mode) and applies environment overlays.
// When nacos.addr and nacos.data_id are both set, the remote Nacos config is
// merged over the local file (oekit registry/nacos.LoadAndMerge, fail-fast).
func Load(path string) (*Config, error) {
	cfg := DefaultConfig()
	if path != "" {
		if err := config.LoadFile(path, cfg, config.WithStrict()); err != nil {
			return nil, errors.Wrap(err, "load agent config")
		}
	}
	if err := config.ApplyEnvOverlay(cfg, config.WithEnvNaming(config.EnvNaming{Overrides: nacosEnvOverrides})); err != nil {
		return nil, errors.Wrap(err, "apply env overlay")
	}
	if err := applyNacosOverlay(cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// applyNacosOverlay merges the remote Nacos config (data_id) over the local
// configuration. No-op when nacos is not configured for remote config.
func applyNacosOverlay(cfg *Config) error {
	if cfg.Nacos.Addr == "" || cfg.Nacos.DataId == "" {
		return nil
	}
	cli, err := nacosreg.NewConfigClient(cfg.Nacos)
	if err != nil {
		return errors.Wrap(err, "create nacos config client")
	}
	defer cli.CloseClient()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := nacosreg.LoadAndMerge(ctx, cli, cfg.Nacos, cfg); err != nil {
		return errors.Wrap(err, "merge nacos remote config")
	}
	return nil
}

// Validate ensures required fields and permission tiers are valid.
func (c *Config) Validate() error {
	c.Router.BaseURL = strings.TrimSpace(c.Router.BaseURL)
	c.Router.Token = strings.TrimSpace(c.Router.Token)
	if c.Router.BaseURL == "" {
		return errors.New("router.base_url is required")
	}
	if c.Router.Token == "" {
		return errors.New("router.token is required")
	}
	if c.PermissionModeProto() == 0 {
		return fmt.Errorf("invalid agent.permission_mode %q: expected report_only|read_proxy|full_control", c.Agent.PermissionMode)
	}
	if c.Nacos.Addr == "" && c.Nacos.DataId != "" {
		return fmt.Errorf("nacos.addr is required when nacos.data_id is set")
	}
	return nil
}

// NacosEnabled reports whether Nacos service discovery is configured.
func (c *Config) NacosEnabled() bool {
	return c.Nacos.Addr != ""
}

func (c *Config) PermissionModeProto() agent.PermissionMode {
	return agentrpc.PermissionModeFromString(c.Agent.PermissionMode)
}

// Timeout returns the per-request timeout for the local router SDK client.
func (r RouterConfig) Timeout() time.Duration {
	if r.TimeoutSec <= 0 {
		return 15 * time.Second
	}
	return time.Duration(r.TimeoutSec) * time.Second
}

// DefaultConfig returns a dev-friendly default config.
func DefaultConfig() *Config {
	return &Config{
		Agent: AgentConfig{
			ServerAddr:         "127.0.0.1:9898",
			ServiceName:        "ikuai-agent-gateway",
			Insecure:           true,
			PermissionMode:     "read_proxy",
			ReportIntervalSec:  15,
			HeartbeatInterval:  15,
			GzipThresholdBytes: 2048,
			RPCTimeoutSec:      20,
			MaxConcurrentRPC:   8,
			BufferPath:         "data/agent-state.db",
			MaxBufferItems:     2000,
			MaxBackfillBatch:   20,
			ReconnectMinMs:     1000,
			ReconnectMaxMs:     30000,
		},
		Router: RouterConfig{
			Name:       "edge-router",
			Insecure:   true,
			TimeoutSec: 15,
		},
		Log: LogConfig{
			Level: "info",
		},
	}
}
