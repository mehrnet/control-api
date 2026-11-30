package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mehrnet/o3-agent/internal/model"
)

func TestObserveIsolatesMissingContainerAndParsesStats(t *testing.T) {
	binDir := t.TempDir()
	dockerPath := filepath.Join(binDir, "docker")
	logPath := filepath.Join(binDir, "calls.log")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$DOCKER_CALL_LOG"
case "$1" in
  inspect)
    case "$4" in
      good) printf '%s\n' '{"state":"running","running":true,"health":"healthy","restart_count":2,"started_at":"2026-10-06T08:00:00Z"}' ;;
	  omitted) printf '%s\n' '{"state":"running","running":true,"health":"healthy","restart_count":0,"started_at":"2026-10-06T08:01:00Z"}' ;;
      *) echo 'No such container' >&2; exit 1 ;;
    esac
    ;;
  stats)
	printf '%s\n' '"good"|"12.50%"|"32MiB / 1GiB"'
    ;;
  *) exit 2 ;;
esac
`
	if err := os.WriteFile(dockerPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DOCKER_CALL_LOG", logPath)

	docker := Docker{Concurrency: 2, Timeout: time.Second}
	results := docker.Observe(context.Background(), []model.ContainerSpec{
		{Name: "good", PanelID: "panel-1", Image: "node:v1", IPv4: "172.30.0.2"},
		{Name: "omitted", PanelID: "panel-2", Image: "node:v2", IPv4: "172.30.0.3"},
		{Name: "missing", PanelID: "panel-3", Image: "node:v3", IPv4: "172.30.0.4"},
	})
	if len(results) != 3 {
		t.Fatalf("got %d results", len(results))
	}
	good := results[0]
	if !good.Running || good.Health != "healthy" || good.RestartCount != 2 || good.CPUPercent == nil || *good.CPUPercent != 12.5 {
		t.Fatalf("unexpected healthy observation: %+v", good)
	}
	if good.MemoryUsageBytes == nil || *good.MemoryUsageBytes != 32*(1<<20) {
		t.Fatalf("unexpected memory usage: %+v", good.MemoryUsageBytes)
	}
	if good.MemoryLimitBytes == nil || *good.MemoryLimitBytes != 1<<30 {
		t.Fatalf("unexpected memory limit: %+v", good.MemoryLimitBytes)
	}
	omitted := results[1]
	if !omitted.Running || !strings.Contains(omitted.Error, "docker stats omitted container") {
		t.Fatalf("unexpected omitted observation: %+v", omitted)
	}
	missing := results[2]
	if !missing.Missing || missing.DockerState != "missing" || missing.Error == "" {
		t.Fatalf("unexpected missing observation: %+v", missing)
	}

	calls, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var statsCalls []string
	for _, call := range strings.Split(strings.TrimSpace(string(calls)), "\n") {
		if strings.HasPrefix(call, "stats ") {
			statsCalls = append(statsCalls, call)
		}
	}
	if len(statsCalls) != 1 {
		t.Fatalf("expected one docker stats call, got %d: %q", len(statsCalls), statsCalls)
	}
	if !strings.Contains(statsCalls[0], "good omitted") {
		t.Fatalf("batch stats call does not include all running containers: %q", statsCalls[0])
	}
}

func TestObserveEmptyDesiredContainers(t *testing.T) {
	results := (Docker{}).Observe(context.Background(), nil)
	if len(results) != 0 {
		t.Fatalf("expected no results, got %d", len(results))
	}
}

func TestBoundedJSONLogsRequiresExactRotationPolicy(t *testing.T) {
	valid := dockerPlanObservation{LogDriver: "json-file", LogMaxSize: "10m", LogMaxFile: "2"}
	if !boundedJSONLogs(valid) {
		t.Fatal("expected bounded json-file policy to be accepted")
	}
	for _, actual := range []dockerPlanObservation{
		{LogDriver: "json-file", LogMaxSize: "", LogMaxFile: ""},
		{LogDriver: "json-file", LogMaxSize: "100m", LogMaxFile: "2"},
		{LogDriver: "json-file", LogMaxSize: "10m", LogMaxFile: "5"},
		{LogDriver: "local", LogMaxSize: "10m", LogMaxFile: "2"},
	} {
		if boundedJSONLogs(actual) {
			t.Fatalf("unexpectedly accepted log policy: %+v", actual)
		}
	}
}

func TestMatchesPublishedPortsRequiresExactBindings(t *testing.T) {
	wanted := []model.PublishedPortSpec{
		{HostIP: "0.0.0.0", HostPort: 443, ContainerPort: 8443, Protocol: "tcp"},
		{HostIP: "127.0.0.1", HostPort: 62050, ContainerPort: 62050, Protocol: "tcp"},
	}
	actual := map[string][]dockerPortBinding{
		"8443/tcp":  {{HostIP: "0.0.0.0", HostPort: "443"}},
		"62050/tcp": {{HostIP: "127.0.0.1", HostPort: "62050"}},
	}
	if !matchesPublishedPorts(actual, wanted) {
		t.Fatal("exact Docker port bindings should match")
	}
	actual["8443/tcp"][0].HostIP = "127.0.0.1"
	if matchesPublishedPorts(actual, wanted) {
		t.Fatal("wrong bind address should not match")
	}
	actual["8443/tcp"][0].HostIP = "0.0.0.0"
	actual["9443/tcp"] = []dockerPortBinding{{HostIP: "0.0.0.0", HostPort: "9443"}}
	if matchesPublishedPorts(actual, wanted) {
		t.Fatal("extra published container port should not match")
	}
}

func TestLogPathsUsesOneInspectCall(t *testing.T) {
	binDir := t.TempDir()
	dockerPath := filepath.Join(binDir, "docker")
	logPath := filepath.Join(binDir, "calls.log")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$DOCKER_CALL_LOG"
printf '%s\n' '/one|/var/lib/docker/one-json.log'
printf '%s\n' '/two|/var/lib/docker/two-json.log'
`
	if err := os.WriteFile(dockerPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DOCKER_CALL_LOG", logPath)
	paths, err := (Docker{}).LogPaths(context.Background(), []model.ContainerSpec{
		{Name: "one"}, {Name: "two"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if paths["one"] != "/var/lib/docker/one-json.log" || paths["two"] != "/var/lib/docker/two-json.log" {
		t.Fatalf("unexpected paths: %+v", paths)
	}
	calls, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSpace(string(calls)), "\n"); len(lines) != 1 {
		t.Fatalf("expected one inspect call, got %q", calls)
	}
}

func TestObserveBatchesHealthyContainerInspections(t *testing.T) {
	binDir := t.TempDir()
	dockerPath := filepath.Join(binDir, "docker")
	logPath := filepath.Join(binDir, "calls.log")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$DOCKER_CALL_LOG"
case "$1" in
  inspect)
    printf '%s\n' '{"name":"/one","state":"running","running":true,"health":"healthy","restart_count":0,"started_at":"2026-10-06T08:00:00Z"}'
    printf '%s\n' '{"name":"/two","state":"running","running":true,"health":"healthy","restart_count":1,"started_at":"2026-10-06T08:01:00Z"}'
    ;;
  stats)
    printf '%s\n' '"one"|"1.00%"|"1MiB / 1GiB"'
    printf '%s\n' '"two"|"2.00%"|"2MiB / 1GiB"'
    ;;
  *) exit 2 ;;
esac
`
	if err := os.WriteFile(dockerPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DOCKER_CALL_LOG", logPath)
	results := (Docker{Concurrency: 2, Timeout: time.Second}).Observe(
		context.Background(),
		[]model.ContainerSpec{{Name: "one"}, {Name: "two"}},
	)
	if len(results) != 2 || !results[0].Running || !results[1].Running {
		t.Fatalf("unexpected observations: %+v", results)
	}
	calls, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	inspectCalls := 0
	for _, call := range strings.Split(strings.TrimSpace(string(calls)), "\n") {
		if strings.HasPrefix(call, "inspect ") {
			inspectCalls++
		}
	}
	if inspectCalls != 1 {
		t.Fatalf("expected one inspect call, got %d: %s", inspectCalls, calls)
	}
}

func TestApplyRetirementsRequiresOwnershipLabel(t *testing.T) {
	binDir := t.TempDir()
	dockerPath := filepath.Join(binDir, "docker")
	logPath := filepath.Join(binDir, "calls.log")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$DOCKER_CALL_LOG"
if [ "$1" = inspect ]; then
  case "$4" in
    owned) printf 'true\n' ;;
    foreign) printf 'false\n' ;;
    *) exit 1 ;;
  esac
  exit 0
fi
if [ "$1" = rm ] && [ "$3" = owned ]; then exit 0; fi
exit 2
`
	if err := os.WriteFile(dockerPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DOCKER_CALL_LOG", logPath)
	docker := Docker{}
	actions, err := docker.ApplyRetirements(context.Background(), []string{"owned"})
	if err != nil || len(actions) != 1 || actions[0].Kind != "retire-container" {
		t.Fatalf("unexpected owned retirement: actions=%+v err=%v", actions, err)
	}
	if _, err := docker.ApplyRetirements(context.Background(), []string{"foreign"}); err == nil {
		t.Fatal("expected unmanaged retirement rejection")
	}
}
