package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mehrnet/o3-agent/internal/model"
)

type Action struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Detail string `json:"detail"`
}

type Docker struct {
	Concurrency int
	Timeout     time.Duration
	// Stagger spaces mutating container operations. Inspections and no-op
	// reconciliations remain immediate, while pulls/starts/replacements cannot
	// all create a CPU and disk burst at the same instant.
	Stagger time.Duration
}

// LogPaths resolves all desired container log files with one Docker call.
// The access collector tails these files directly, avoiding one long-lived
// `docker logs` process per managed panel container.
func (d Docker) LogPaths(ctx context.Context, specs []model.ContainerSpec) (map[string]string, error) {
	result := make(map[string]string, len(specs))
	if len(specs) == 0 {
		return result, nil
	}
	args := []string{"inspect", "--format", `{{.Name}}|{{.LogPath}}`}
	for _, spec := range specs {
		args = append(args, spec.Name)
	}
	out, err := command(ctx, args...)
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		name, path, ok := strings.Cut(strings.TrimSpace(line), "|")
		if !ok || strings.TrimSpace(path) == "" {
			continue
		}
		result[strings.TrimPrefix(strings.TrimSpace(name), "/")] = strings.TrimSpace(path)
	}
	return result, nil
}

// ContainerObservation is a deliberately limited view of a desired container.
// It must not grow to include raw Docker inspect data because that contains
// environment variables, mounts, labels, and other potentially secret values.
type ContainerObservation struct {
	Name              string   `json:"name"`
	PanelID           string   `json:"panel_id"`
	Image             string   `json:"image"`
	IPv4              string   `json:"ipv4"`
	DesiredHealthPort uint16   `json:"desired_health_port"`
	DockerState       string   `json:"docker_state"`
	DockerStatus      string   `json:"docker_status"`
	Running           bool     `json:"running"`
	Health            string   `json:"health"`
	RestartCount      int      `json:"restart_count"`
	RestartPolicy     string   `json:"restart_policy,omitempty"`
	StartedAt         string   `json:"started_at,omitempty"`
	CPUPercent        *float64 `json:"cpu_percent,omitempty"`
	MemoryUsageBytes  *uint64  `json:"memory_usage_bytes,omitempty"`
	MemoryLimitBytes  *uint64  `json:"memory_limit_bytes,omitempty"`
	Missing           bool     `json:"missing"`
	Error             string   `json:"error,omitempty"`
}

type dockerInspectObservation struct {
	Name          string `json:"name"`
	State         string `json:"state"`
	Running       bool   `json:"running"`
	Health        string `json:"health"`
	RestartCount  int    `json:"restart_count"`
	RestartPolicy string `json:"restart_policy"`
	StartedAt     string `json:"started_at"`
}

type dockerPlanObservation struct {
	SpecHash      string                         `json:"spec_hash"`
	Running       bool                           `json:"running"`
	Health        string                         `json:"health"`
	Image         string                         `json:"image"`
	IPv4          string                         `json:"ipv4"`
	Network       string                         `json:"network"`
	LogDriver     string                         `json:"log_driver"`
	LogMaxSize    string                         `json:"log_max_size"`
	LogMaxFile    string                         `json:"log_max_file"`
	RestartPolicy string                         `json:"restart_policy"`
	PortBindings  map[string][]dockerPortBinding `json:"port_bindings"`
}

type dockerPortBinding struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

const inspectObservationFormat = `{"name":{{json .Name}},"state":{{json .State.Status}},"running":{{json .State.Running}},"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}"none"{{end}},"restart_count":{{.RestartCount}},"restart_policy":{{json .HostConfig.RestartPolicy.Name}},"started_at":{{json .State.StartedAt}}}`

func planInspectFormat(network string) string {
	return fmt.Sprintf(`{"spec_hash":{{json (index .Config.Labels "o3.spec-hash")}},"running":{{json .State.Running}},"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}"none"{{end}},"image":{{json .Config.Image}},"ipv4":{{json (index .NetworkSettings.Networks %q).IPAddress}},"network":%q,"log_driver":{{json .HostConfig.LogConfig.Type}},"log_max_size":{{json (index .HostConfig.LogConfig.Config "max-size")}},"log_max_file":{{json (index .HostConfig.LogConfig.Config "max-file")}},"restart_policy":{{json .HostConfig.RestartPolicy.Name}},"port_bindings":{{json .HostConfig.PortBindings}}}`, network, network)
}

func boundedJSONLogs(actual dockerPlanObservation) bool {
	return actual.LogDriver == "json-file" && actual.LogMaxSize == "10m" && actual.LogMaxFile == "2"
}

func command(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("docker %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func (d Docker) commandTimeout(ctx context.Context) time.Duration {
	timeout := d.Timeout
	if timeout <= 0 || timeout > 3*time.Second {
		timeout = 3 * time.Second
	}
	return timeout
}

// Observe returns one result for every desired container. Docker failures are
// attached to their respective result and never abort observation of siblings.
func (d Docker) Observe(ctx context.Context, specs []model.ContainerSpec) []ContainerObservation {
	if len(specs) == 0 {
		return []ContainerObservation{}
	}
	if results, ok := d.observeBatch(ctx, specs); ok {
		d.applyBatchStats(ctx, results)
		return results
	}
	results := make([]ContainerObservation, len(specs))
	workers := d.Concurrency
	if workers < 1 {
		workers = 4
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, spec := range specs {
		i, spec := i, spec
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[i] = observationFor(spec, ctx.Err())
				return
			}
			results[i] = d.observeOne(ctx, spec)
		}()
	}
	wg.Wait()
	d.applyBatchStats(ctx, results)
	return results
}

// observeBatch keeps the healthy path to one Docker inspect process. If Docker
// reports a missing container or malformed partial output, the caller falls
// back to isolated inspections so one bad workload cannot hide its siblings.
func (d Docker) observeBatch(ctx context.Context, specs []model.ContainerSpec) ([]ContainerObservation, bool) {
	args := []string{"inspect", "--format", inspectObservationFormat}
	for _, spec := range specs {
		args = append(args, spec.Name)
	}
	inspectCtx, cancel := context.WithTimeout(ctx, d.commandTimeout(ctx))
	out, err := command(inspectCtx, args...)
	cancel()
	if err != nil {
		return nil, false
	}
	observed := make(map[string]dockerInspectObservation, len(specs))
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var item dockerInspectObservation
		if err := json.Unmarshal([]byte(line), &item); err != nil || item.Name == "" {
			return nil, false
		}
		observed[strings.TrimPrefix(item.Name, "/")] = item
	}
	if len(observed) != len(specs) {
		return nil, false
	}
	results := make([]ContainerObservation, len(specs))
	for i, spec := range specs {
		item, exists := observed[spec.Name]
		if !exists {
			return nil, false
		}
		results[i] = observationFor(spec, nil)
		applyInspected(&results[i], item)
	}
	d.probeObservations(ctx, specs, results)
	return results, true
}

func applyInspected(result *ContainerObservation, inspected dockerInspectObservation) {
	result.DockerState = inspected.State
	result.Running = inspected.Running
	result.Health = inspected.Health
	result.RestartCount = inspected.RestartCount
	result.RestartPolicy = inspected.RestartPolicy
	result.StartedAt = inspected.StartedAt
	result.DockerStatus = inspected.State
	if inspected.Health != "none" && inspected.Health != "" {
		result.DockerStatus += " (" + inspected.Health + ")"
	}
}

func (d Docker) probeObservations(ctx context.Context, specs []model.ContainerSpec, results []ContainerObservation) {
	workers := d.Concurrency
	if workers < 1 {
		workers = 4
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i := range results {
		if !results[i].Running || results[i].Health != "none" || specs[i].HealthTCPPort == 0 {
			continue
		}
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			probeCtx, cancel := context.WithTimeout(ctx, time.Second)
			results[i].Health = probeTCP(probeCtx, specs[i].IPv4, specs[i].HealthTCPPort)
			cancel()
			results[i].DockerStatus = results[i].DockerState + " (tcp " + results[i].Health + ")"
		}()
	}
	wg.Wait()
}

func observationFor(spec model.ContainerSpec, err error) ContainerObservation {
	result := ContainerObservation{
		Name: spec.Name, PanelID: spec.PanelID, Image: spec.Image, IPv4: spec.IPv4,
		DesiredHealthPort: spec.HealthTCPPort, Health: "unknown",
	}
	if err != nil {
		result.Error = err.Error()
	}
	return result
}

func (d Docker) observeOne(ctx context.Context, spec model.ContainerSpec) ContainerObservation {
	result := observationFor(spec, nil)
	inspectCtx, cancel := context.WithTimeout(ctx, d.commandTimeout(ctx))
	out, err := command(inspectCtx, "inspect", "--format", inspectObservationFormat, spec.Name)
	cancel()
	if err != nil {
		result.Missing = true
		result.DockerState = "missing"
		result.DockerStatus = "missing"
		result.Health = "unknown"
		result.Error = err.Error()
		return result
	}

	var inspected dockerInspectObservation
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &inspected); err != nil {
		result.Error = fmt.Sprintf("decode docker inspect result: %v", err)
		return result
	}
	applyInspected(&result, inspected)

	if result.Running && result.Health == "none" && spec.HealthTCPPort > 0 {
		probeCtx, probeCancel := context.WithTimeout(ctx, time.Second)
		result.Health = probeTCP(probeCtx, spec.IPv4, spec.HealthTCPPort)
		probeCancel()
		result.DockerStatus = inspected.State + " (tcp " + result.Health + ")"
	}
	return result
}

const statsObservationFormat = `{{json .Name}}|{{json .CPUPerc}}|{{json .MemUsage}}`

// applyBatchStats collects metrics for all running desired containers with one
// bounded Docker CLI invocation. Docker can occasionally omit a container that
// exits while stats are being collected, so every requested container must be
// accounted for explicitly.
func (d Docker) applyBatchStats(ctx context.Context, results []ContainerObservation) {
	indices := make(map[string][]int)
	names := make([]string, 0, len(results))
	for i := range results {
		if !results[i].Running {
			continue
		}
		if _, exists := indices[results[i].Name]; !exists {
			names = append(names, results[i].Name)
		}
		indices[results[i].Name] = append(indices[results[i].Name], i)
	}
	if len(names) == 0 {
		return
	}

	args := []string{"stats", "--no-stream", "--format", statsObservationFormat}
	args = append(args, names...)
	statsCtx, cancel := context.WithTimeout(ctx, d.commandTimeout(ctx))
	out, err := command(statsCtx, args...)
	cancel()
	if err != nil {
		for _, resultIndices := range indices {
			for _, i := range resultIndices {
				appendObservationError(&results[i], err)
			}
		}
		return
	}

	seen := make(map[string]bool, len(indices))
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, rawStats, parseErr := parseBatchStatsLine(line)
		resultIndices, desired := indices[name]
		if !desired {
			continue
		}
		seen[name] = true
		for _, i := range resultIndices {
			if parseErr != nil {
				appendObservationError(&results[i], parseErr)
				continue
			}
			if statsErr := applyStats(&results[i], rawStats); statsErr != nil {
				appendObservationError(&results[i], statsErr)
			}
		}
	}
	for name, resultIndices := range indices {
		if seen[name] {
			continue
		}
		for _, i := range resultIndices {
			appendObservationError(&results[i], fmt.Errorf("docker stats omitted container %q", name))
		}
	}
}

func parseBatchStatsLine(line string) (string, string, error) {
	parts := strings.Split(line, "|")
	if len(parts) != 3 {
		return "", "", fmt.Errorf("unexpected docker stats response")
	}
	var name string
	if err := json.Unmarshal([]byte(parts[0]), &name); err != nil {
		return "", "", fmt.Errorf("decode docker stats container name: %w", err)
	}
	return name, parts[1] + "|" + parts[2], nil
}

func appendObservationError(result *ContainerObservation, err error) {
	if err == nil {
		return
	}
	if result.Error == "" {
		result.Error = err.Error()
		return
	}
	result.Error += "; " + err.Error()
}

func probeTCP(ctx context.Context, host string, port uint16) string {
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		return "unhealthy"
	}
	_ = conn.Close()
	return "healthy"
}

func applyStats(result *ContainerObservation, raw string) error {
	parts := strings.Split(raw, "|")
	if len(parts) != 2 {
		return fmt.Errorf("unexpected docker stats response")
	}
	var cpu, memory string
	if err := json.Unmarshal([]byte(parts[0]), &cpu); err != nil {
		return fmt.Errorf("decode docker CPU stats: %w", err)
	}
	if err := json.Unmarshal([]byte(parts[1]), &memory); err != nil {
		return fmt.Errorf("decode docker memory stats: %w", err)
	}
	if value, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(cpu, "%")), 64); err == nil {
		result.CPUPercent = &value
	}
	memoryParts := strings.Split(memory, "/")
	if len(memoryParts) == 2 {
		if value, ok := parseDockerBytes(memoryParts[0]); ok {
			result.MemoryUsageBytes = &value
		}
		if value, ok := parseDockerBytes(memoryParts[1]); ok {
			result.MemoryLimitBytes = &value
		}
	}
	return nil
}

func parseDockerBytes(raw string) (uint64, bool) {
	raw = strings.TrimSpace(raw)
	units := []struct {
		suffix string
		factor float64
	}{
		{"EiB", 1 << 60}, {"PiB", 1 << 50}, {"TiB", 1 << 40}, {"GiB", 1 << 30},
		{"MiB", 1 << 20}, {"KiB", 1 << 10}, {"EB", 1e18}, {"PB", 1e15},
		{"TB", 1e12}, {"GB", 1e9}, {"MB", 1e6}, {"kB", 1e3}, {"B", 1},
	}
	for _, unit := range units {
		if strings.HasSuffix(raw, unit.suffix) {
			value, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(raw, unit.suffix)), 64)
			if err != nil || value < 0 {
				return 0, false
			}
			return uint64(value * unit.factor), true
		}
	}
	return 0, false
}

func (d Docker) Check(ctx context.Context) error {
	_, err := command(ctx, "info", "--format", "{{.ServerVersion}}")
	return err
}

// StopContainers preserves container files, volumes and credentials while
// releasing CPU/RAM on a server temporarily acting as an ingress relay.
func (d Docker) StopContainers(ctx context.Context, names []string) error {
	if len(names) == 0 {
		return nil
	}
	args := []string{"stop", "--time", "30"}
	args = append(args, names...)
	_, err := command(ctx, args...)
	return err
}

// RestartContainer repairs a running supervisor whose child data-plane
// process has disappeared. The caller must provide evidence from customer
// listener probes; ordinary container liveness alone is not sufficient.
func (d Docker) RestartContainer(ctx context.Context, spec model.ContainerSpec) (Action, error) {
	if _, err := command(ctx, "restart", "--time", "30", spec.Name); err != nil {
		return Action{}, err
	}
	if err := d.waitHealthy(ctx, spec); err != nil {
		return Action{}, err
	}
	return Action{"restart-container", spec.Name, "customer data-plane listeners unavailable"}, nil
}

func (d Docker) Plan(ctx context.Context, state model.DesiredState) ([]Action, error) {
	var actions []Action
	if state.Role != "relay" {
		out, err := command(ctx, "network", "inspect", "--format", `{{.Driver}}|{{range .IPAM.Config}}{{.Subnet}}|{{.Gateway}}{{end}}`, state.Network.Name)
		if err != nil {
			actions = append(actions, Action{"create-network", state.Network.Name, state.Network.Subnet})
		} else {
			parts := strings.Split(strings.TrimSpace(string(out)), "|")
			if len(parts) < 2 || parts[0] != "bridge" || parts[1] != state.Network.Subnet ||
				(state.Network.Gateway != "" && (len(parts) < 3 || parts[2] != state.Network.Gateway)) {
				return nil, fmt.Errorf("docker network %s differs from desired bridge/IPAM", state.Network.Name)
			}
		}
	}
	for _, spec := range state.Containers {
		hash, _ := model.Hash(spec)
		out, err := command(ctx, "inspect", "--format", planInspectFormat(state.Network.Name), spec.Name)
		if err != nil {
			actions = append(actions, Action{"create-container", spec.Name, spec.Image})
			continue
		}
		var actual dockerPlanObservation
		if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &actual); err != nil {
			actions = append(actions, Action{"inspect-container", spec.Name, "invalid runtime inspection"})
			continue
		}
		if actual.SpecHash != hash || actual.Image != spec.Image || actual.IPv4 != spec.IPv4 ||
			actual.Network != state.Network.Name || !boundedJSONLogs(actual) ||
			!matchesPublishedPorts(actual.PortBindings, spec.PublishedPorts) {
			kind := "blocked-recreate"
			if spec.Recreate {
				kind = "replace-container"
			}
			actions = append(actions, Action{kind, spec.Name, "container spec changed"})
		} else if actual.RestartPolicy != "" && actual.RestartPolicy != "no" {
			actions = append(actions, Action{"update-restart-policy", spec.Name, actual.RestartPolicy + " -> no"})
		} else if !actual.Running {
			actions = append(actions, Action{"start-container", spec.Name, "container is stopped"})
		} else if actual.Health == "unhealthy" {
			actions = append(actions, Action{"restart-container", spec.Name, "container health check failed"})
		}
	}
	for _, name := range state.RetireContainers {
		out, err := command(ctx, "inspect", "--format", `{{index .Config.Labels "o3.managed"}}`, name)
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(out)) != "true" {
			return nil, fmt.Errorf("refusing to retire unmanaged container %s", name)
		}
		actions = append(actions, Action{"retire-container", name, "after route cutover"})
	}
	sort.Slice(actions, func(i, j int) bool { return actions[i].Target < actions[j].Target })
	return actions, nil
}

// ApplyRetirements removes only explicitly named containers carrying the O3
// ownership label. It is called after the nftables cutover, so no new traffic
// can reach a workload while it is being retired.
func (d Docker) ApplyRetirements(ctx context.Context, names []string) ([]Action, error) {
	actions := make([]Action, 0, len(names))
	for _, name := range names {
		out, err := command(ctx, "inspect", "--format", `{{index .Config.Labels "o3.managed"}}`, name)
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(out)) != "true" {
			return actions, fmt.Errorf("refusing to retire unmanaged container %s", name)
		}
		if _, err := command(ctx, "rm", "-f", name); err != nil {
			return actions, err
		}
		actions = append(actions, Action{"retire-container", name, ""})
	}
	return actions, nil
}

func (d Docker) Apply(ctx context.Context, state model.DesiredState) ([]Action, error) {
	if state.Role != "relay" {
		if err := d.ensureNetwork(ctx, state.Network); err != nil {
			return nil, err
		}
		if err := d.ensureForwarding(ctx, state.Network); err != nil {
			return nil, err
		}
	}
	workers := d.Concurrency
	if workers < 1 {
		workers = 2
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var actions []Action
	var errs []error
	var mutationSlots *mutationPacer
	if d.Stagger > 0 {
		mutationSlots = &mutationPacer{interval: d.Stagger}
	}
	for _, spec := range state.Containers {
		spec := spec
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			action, err := d.reconcileContainer(ctx, state.Network.Name, spec, mutationSlots)
			mu.Lock()
			defer mu.Unlock()
			if action.Kind != "" {
				actions = append(actions, action)
			}
			if err != nil {
				errs = append(errs, err)
			}
		}()
	}
	wg.Wait()
	if len(errs) > 0 {
		return actions, fmt.Errorf("container reconciliation failed: %v", errs)
	}
	sort.Slice(actions, func(i, j int) bool { return actions[i].Target < actions[j].Target })
	return actions, nil
}

// ensureForwarding permits only connections which O3 has already DNATed into
// its private bridge. Docker 29 drops traffic to unpublished container ports
// in DOCKER-USER/DOCKER by default; O3 intentionally does not publish thousands
// of individual ports through Docker because nftables owns that mapping.
func (d Docker) ensureForwarding(ctx context.Context, n model.NetworkSpec) error {
	args := []string{"-w", "-C", "DOCKER-USER", "-d", n.Subnet, "-m", "conntrack", "--ctstate", "DNAT", "-j", "ACCEPT"}
	if exec.CommandContext(ctx, "iptables", args...).Run() == nil {
		return nil
	}
	args[1] = "-I"
	args = append(args[:2], append([]string{"DOCKER-USER", "1"}, args[3:]...)...)
	cmd := exec.CommandContext(ctx, "iptables", args...)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("install O3 Docker forwarding rule: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func (d Docker) ensureNetwork(ctx context.Context, n model.NetworkSpec) error {
	if out, err := command(ctx, "network", "inspect", "--format", `{{.Driver}}|{{range .IPAM.Config}}{{.Subnet}}|{{.Gateway}}{{end}}`, n.Name); err == nil {
		parts := strings.Split(strings.TrimSpace(string(out)), "|")
		if len(parts) >= 2 && parts[0] == "bridge" && parts[1] == n.Subnet &&
			(n.Gateway == "" || (len(parts) >= 3 && parts[2] == n.Gateway)) {
			return nil
		}
		return fmt.Errorf("docker network %s has unexpected driver/IPAM", n.Name)
	}
	args := []string{"network", "create", "--driver", "bridge", "--subnet", n.Subnet}
	if n.Gateway != "" {
		args = append(args, "--gateway", n.Gateway)
	}
	args = append(args, n.Name)
	_, err := command(ctx, args...)
	return err
}

type mutationPacer struct {
	mu       sync.Mutex
	next     time.Time
	interval time.Duration
}

func waitMutationSlot(ctx context.Context, slots *mutationPacer) error {
	if slots == nil {
		return nil
	}
	slots.mu.Lock()
	now := time.Now()
	when := slots.next
	if when.Before(now) {
		when = now
	}
	slots.next = when.Add(slots.interval)
	slots.mu.Unlock()
	delay := time.Until(when)
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d Docker) reconcileContainer(ctx context.Context, network string, spec model.ContainerSpec, slots *mutationPacer) (Action, error) {
	hash, _ := model.Hash(spec)
	out, inspectErr := command(ctx, "inspect", "--format", planInspectFormat(network), spec.Name)
	if inspectErr == nil {
		var actual dockerPlanObservation
		if json.Unmarshal([]byte(strings.TrimSpace(string(out))), &actual) == nil &&
			actual.SpecHash == hash && actual.Image == spec.Image &&
			actual.IPv4 == spec.IPv4 && actual.Network == network && boundedJSONLogs(actual) &&
			matchesPublishedPorts(actual.PortBindings, spec.PublishedPorts) {
			policyUpdated := false
			if actual.RestartPolicy != "" && actual.RestartPolicy != "no" {
				if _, err := command(ctx, "update", "--restart=no", spec.Name); err != nil {
					return Action{}, err
				}
				policyUpdated = true
			}
			if actual.Running && actual.Health != "unhealthy" {
				if policyUpdated {
					return Action{"update-restart-policy", spec.Name, "restart policy set to no"}, nil
				}
				return Action{}, nil
			}
			if err := waitMutationSlot(ctx, slots); err != nil {
				return Action{}, err
			}
			operation := "start"
			kind := "start-container"
			if actual.Running {
				operation, kind = "restart", "restart-container"
			}
			_, err := command(ctx, operation, spec.Name)
			return Action{kind, spec.Name, ""}, err
		}
		if !spec.Recreate {
			return Action{}, fmt.Errorf("%s differs from desired state; set recreate=true after reviewing the plan", spec.Name)
		}
		if err := waitMutationSlot(ctx, slots); err != nil {
			return Action{}, err
		}
		return d.replaceContainer(ctx, network, spec, hash)
	}
	if err := waitMutationSlot(ctx, slots); err != nil {
		return Action{}, err
	}
	if err := d.pull(ctx, spec); err != nil {
		return Action{}, err
	}
	if err := d.create(ctx, network, spec, hash, spec.Name); err != nil {
		return Action{}, err
	}
	if err := d.waitHealthy(ctx, spec); err != nil {
		_, _ = command(context.Background(), "rm", "-f", spec.Name)
		return Action{}, err
	}
	return Action{"create-container", spec.Name, spec.Image}, nil
}

func (d Docker) replaceContainer(ctx context.Context, network string, spec model.ContainerSpec, hash string) (Action, error) {
	// Complete the potentially slow and failure-prone image download while the
	// current container is still serving traffic. The cutover window should
	// contain only stop/create/health-check operations.
	if err := d.pull(ctx, spec); err != nil {
		return Action{}, err
	}
	backup := fmt.Sprintf("%s-o3-backup-%d", spec.Name, time.Now().Unix())
	if _, err := command(ctx, "stop", "--time", "20", spec.Name); err != nil {
		return Action{}, err
	}
	if _, err := command(ctx, "rename", spec.Name, backup); err != nil {
		return Action{}, err
	}
	rollback := func() {
		_, _ = command(context.Background(), "rm", "-f", spec.Name)
		_, _ = command(context.Background(), "rename", backup, spec.Name)
		_, _ = command(context.Background(), "start", spec.Name)
	}
	if err := d.create(ctx, network, spec, hash, spec.Name); err != nil {
		rollback()
		return Action{}, err
	}
	if err := d.waitHealthy(ctx, spec); err != nil {
		rollback()
		return Action{}, err
	}
	if _, err := command(ctx, "rm", backup); err != nil {
		return Action{}, err
	}
	return Action{"replace-container", spec.Name, spec.Image}, nil
}

func (d Docker) pull(ctx context.Context, spec model.ContainerSpec) error {
	policy := spec.Pull
	if policy == "" {
		policy = "if-not-present"
	}
	if policy == "never" {
		return nil
	}
	if policy == "if-not-present" {
		if _, err := command(ctx, "image", "inspect", spec.Image); err == nil {
			return nil
		}
	}
	_, err := command(ctx, "pull", spec.Image)
	return err
}

func (d Docker) create(ctx context.Context, network string, spec model.ContainerSpec, hash, name string) error {
	args := []string{"run", "-d", "--name", name, "--restart", "no", "--network", network, "--ip", spec.IPv4,
		"--label", "o3.managed=true", "--label", "o3.panel-id=" + spec.PanelID, "--label", "o3.spec-hash=" + hash,
		"--ulimit", "nofile=1048576:1048576", "--log-driver", "json-file",
		"--log-opt", "max-size=10m", "--log-opt", "max-file=2"}
	for _, port := range spec.PublishedPorts {
		args = append(args, "--publish", fmt.Sprintf("%s:%d:%d/%s", port.HostIP,
			port.HostPort, port.ContainerPort, port.Protocol))
	}
	keys := make([]string, 0, len(spec.Environment))
	for k := range spec.Environment {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "--env", k+"="+spec.Environment[k])
	}
	for _, m := range spec.Mounts {
		value := m.Source + ":" + m.Target
		if m.ReadOnly {
			value += ":ro"
		}
		args = append(args, "--volume", value)
	}
	if spec.Entrypoint != "" {
		args = append(args, "--entrypoint", spec.Entrypoint)
	}
	args = append(args, spec.Image)
	args = append(args, spec.Command...)
	_, err := command(ctx, args...)
	return err
}

func matchesPublishedPorts(actual map[string][]dockerPortBinding, wanted []model.PublishedPortSpec) bool {
	expected := make(map[string]map[string]bool, len(wanted))
	for _, binding := range wanted {
		key := fmt.Sprintf("%d/%s", binding.ContainerPort, binding.Protocol)
		if expected[key] == nil {
			expected[key] = map[string]bool{}
		}
		expected[key][binding.HostIP+":"+strconv.Itoa(int(binding.HostPort))] = true
	}
	if len(actual) != len(expected) {
		return false
	}
	for key, rows := range actual {
		wantedRows, exists := expected[key]
		if !exists || len(rows) != len(wantedRows) {
			return false
		}
		for _, row := range rows {
			if !wantedRows[row.HostIP+":"+row.HostPort] {
				return false
			}
		}
	}
	return true
}

func (d Docker) waitHealthy(ctx context.Context, spec model.ContainerSpec) error {
	timeout := time.Duration(spec.HealthTimeout) * time.Second
	if timeout <= 0 {
		timeout = d.Timeout
	}
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		out, err := command(ctx, "inspect", "--format", `{{.State.Running}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}`, spec.Name)
		if err == nil {
			parts := strings.Split(strings.TrimSpace(string(out)), "|")
			if len(parts) == 2 && parts[0] == "true" {
				if parts[1] == "healthy" {
					return nil
				}
				if parts[1] == "none" {
					if spec.HealthTCPPort == 0 {
						return nil
					}
					conn, e := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", spec.IPv4, spec.HealthTCPPort), time.Second)
					if e == nil {
						conn.Close()
						return nil
					}
				}
			}
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("container %s did not become healthy within %s", spec.Name, timeout)
}

func ManagedContainers(ctx context.Context) ([]string, error) {
	out, err := command(ctx, "ps", "-a", "--filter", "label=o3.managed=true", "--format", "{{.Names}}")
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line != "" {
			names = append(names, line)
		}
	}
	return names, nil
}
