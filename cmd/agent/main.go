package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/oagentkit/guardx/logredact"
	"github.com/oekit/logx"
	"github.com/zy84338719/ikuai-agent/internal/buffer"
	"github.com/zy84338719/ikuai-agent/internal/client"
	"github.com/zy84338719/ikuai-agent/internal/collector"
	"github.com/zy84338719/ikuai-agent/internal/config"
	"github.com/zy84338719/ikuai-agent/internal/executor"
	ikuaiapi "github.com/zy84338719/ikuai-api"
	"github.com/zy84338719/ikuai-api/service"
)

func main() {
	cfgPath := flag.String("config", "etc/agent.yaml", "path to agent YAML config")
	flag.Parse()

	// Allow env-only startup when -config is omitted and default file doesn't exist.
	if _, err := os.Stat(*cfgPath); err != nil {
		if envPath := os.Getenv("AGENT_CONFIG"); envPath != "" {
			*cfgPath = envPath
		} else if _, err2 := os.Stat("etc/agent.yaml"); err2 != nil {
			*cfgPath = ""
		}
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config failed: %v\n", err)
		os.Exit(1)
	}

	logger := initLogger(cfg.Log)

	store, err := buffer.New(cfg.Agent.BufferPath, cfg.Agent.MaxBufferItems)
	if err != nil {
		logger.Error("init local sqlite buffer failed", "err", err)
		os.Exit(1)
	}
	defer func() { _ = store.Close() }()

	rClient, err := ikuaiapi.NewClient(cfg.Router.BaseURL,
		ikuaiapi.WithToken(cfg.Router.Token),
		ikuaiapi.WithTimeout(cfg.Router.Timeout()),
		ikuaiapi.WithInsecureSkipVerify(cfg.Router.Insecure),
	)
	if err != nil {
		logger.Error("init ikuai-api client failed", "err", err)
		os.Exit(1)
	}
	defer func() { _ = rClient.Close(context.Background()) }()

	api := service.NewAPIClient(rClient)
	col := collector.New(rClient, api)
	exec := executor.New(executor.ClientAdapter{C: rClient}, cfg.PermissionModeProto(), cfg.Router.Timeout())

	runner := client.NewRunner(cfg, col, exec, store, logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger.Info("starting ikuai-agent",
		"server_addr", cfg.Agent.ServerAddr,
		"router_name", cfg.Router.Name,
		"router_base_url", cfg.Router.BaseURL,
		"permission_mode", cfg.Agent.PermissionMode,
	)

	if err := runner.Run(ctx); err != nil {
		logger.Error("agent exited with error", "err", err)
		os.Exit(1)
	}
	logger.Info("ikuai-agent stopped cleanly")
}

func initLogger(cfg config.LogConfig) logx.Logger {
	lvl := logx.ParseLogLevelOr(cfg.Level, logx.LevelInfo)
	base := logx.NewStdLogger("ikuai-agent", logx.WithStdLevel(lvl))
	return logx.WithFilter(base, logx.FilterKey("token", "password", "secret", "api_key", "apikey"))
}

var _ = logredact.Redact
