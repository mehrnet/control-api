package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mehrnet/o3-agent/internal/agent"
)

var version = "dev"

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
func envBool(key string, fallback bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	b, e := strconv.ParseBool(v)
	if e != nil {
		return fallback
	}
	return b
}
func envDuration(key string, fallback time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return fallback
	}
	return d
}

func main() {
	cfg := agent.Config{}
	showVersion := false
	allowedCIDRs := env("O3_ALLOWED_CIDRS", "")
	flag.StringVar(&cfg.NodeID, "node-id", env("O3_NODE_ID", ""), "stable O3 node ID")
	flag.StringVar(&cfg.Role, "role", env("O3_ROLE", ""), "physical server, relay, or auto pending classification")
	flag.StringVar(&cfg.Listen, "listen", env("O3_LISTEN", "0.0.0.0:63003"), "HTTP listen address")
	flag.StringVar(&cfg.Token, "token", env("O3_API_TOKEN", ""), "controller bearer token")
	flag.StringVar(&cfg.StateDir, "state-dir", env("O3_STATE_DIR", "/var/lib/o3-agent"), "persistent state directory")
	flag.StringVar(&cfg.ControllerURL, "controller-url", env("O3_CONTROLLER_URL", ""), "authenticated controller heartbeat URL")
	flag.BoolVar(&cfg.ApplyEnabled, "apply", envBool("O3_APPLY", false), "allow desired state application")
	flag.IntVar(&cfg.Concurrency, "container-concurrency", 2, "maximum simultaneous container reconciliations")
	flag.DurationVar(&cfg.ContainerStagger, "container-stagger", envDuration("O3_CONTAINER_STAGGER", 3*time.Second), "minimum spacing between mutating container operations")
	flag.DurationVar(&cfg.DrainTimeout, "drain-timeout", envDuration("O3_DRAIN_TIMEOUT", 75*time.Second), "maximum graceful reconciliation drain time")
	flag.DurationVar(&cfg.RepairInterval, "repair-interval", envDuration("O3_REPAIR_INTERVAL", time.Minute), "local runtime drift check interval")
	flag.DurationVar(&cfg.ProfileInterval, "network-profile-interval", envDuration("O3_NETWORK_PROFILE_INTERVAL", 5*time.Minute), "dynamic host network profile reconciliation interval")
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.Parse()
	if showVersion {
		fmt.Println(version)
		return
	}
	for _, raw := range strings.Split(allowedCIDRs, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			slog.Error("invalid allowed CIDR", "cidr", raw, "err", err)
			os.Exit(2)
		}
		cfg.AllowedCIDRs = append(cfg.AllowedCIDRs, prefix)
	}
	cfg.Version = version
	service, err := agent.New(cfg)
	if err != nil {
		slog.Error("invalid configuration", "err", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := service.Run(ctx); err != nil {
		slog.Error("agent stopped", "err", err)
		os.Exit(1)
	}
}
