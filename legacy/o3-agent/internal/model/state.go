package model

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	MinRoutePort      = 10000
	MaxRoutePort      = 62999
	MinManagementPort = 60000
	MaxManagementPort = 62999
	MinPublicPort     = 10000
	MaxPublicPort     = 59999
)

var safeName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
var safeMaterialPath = regexp.MustCompile(`^[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*$`)

type DesiredState struct {
	Version          int             `json:"version"`
	Generation       uint64          `json:"generation"`
	PlanID           int64           `json:"plan_id,omitempty"`
	NodeID           string          `json:"node_id"`
	Role             string          `json:"role"`
	Network          NetworkSpec     `json:"network"`
	Containers       []ContainerSpec `json:"containers,omitempty"`
	RetireContainers []string        `json:"retire_containers,omitempty"`
	Materials        []MaterialSpec  `json:"materials,omitempty"`
	Routes           []RouteSpec     `json:"routes,omitempty"`
	SharedNode       *SharedNodeSpec `json:"shared_node,omitempty"`
	Prune            bool            `json:"prune,omitempty"`
}

type NetworkSpec struct {
	Name    string `json:"name"`
	Subnet  string `json:"subnet"`
	Gateway string `json:"gateway,omitempty"`
}

type ContainerSpec struct {
	Name           string              `json:"name"`
	PanelID        string              `json:"panel_id"`
	Image          string              `json:"image"`
	IPv4           string              `json:"ipv4"`
	Environment    map[string]string   `json:"environment,omitempty"`
	Mounts         []MountSpec         `json:"mounts,omitempty"`
	PublishedPorts []PublishedPortSpec `json:"published_ports,omitempty"`
	Entrypoint     string              `json:"entrypoint,omitempty"`
	Command        []string            `json:"command,omitempty"`
	HealthTCPPort  uint16              `json:"health_tcp_port,omitempty"`
	HealthTimeout  int                 `json:"health_timeout_seconds,omitempty"`
	Pull           string              `json:"pull,omitempty"`
	Recreate       bool                `json:"recreate,omitempty"`
}

// PublishedPortSpec is reserved for the one shared Xray service on a physical
// node. Ordinary panel containers continue to receive customer ingress through
// the O3 nftables route map.
type PublishedPortSpec struct {
	HostIP        string `json:"host_ip"`
	HostPort      uint16 `json:"host_port"`
	ContainerPort uint16 `json:"container_port"`
	Protocol      string `json:"protocol"`
}

// SharedNodeSpec describes the single Xray process that serves panel-scoped
// users on this physical node. User snapshots remain isolated by PanelID and
// their billing counters are keyed by the panel/user identity.
type SharedNodeSpec struct {
	Container               string              `json:"container"`
	ManagementHostPort      uint16              `json:"management_host_port"`
	ManagementContainerPort uint16              `json:"management_container_port"`
	BillingMode             string              `json:"billing_mode"`
	Inbounds                []SharedInboundSpec `json:"inbounds"`
	Panels                  []SharedPanelScope  `json:"panels"`
}

type SharedInboundSpec struct {
	ID            string   `json:"id"`
	Tag           string   `json:"tag"`
	Protocol      string   `json:"protocol"`
	Transports    []string `json:"transports"`
	HostPort      uint16   `json:"host_port"`
	ContainerPort uint16   `json:"container_port"`
}

type SharedPanelScope struct {
	PanelID  string   `json:"panel_id"`
	Inbounds []string `json:"inbounds"`
}

type MountSpec struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

type MaterialSpec struct {
	Container     string `json:"container"`
	Path          string `json:"path"`
	ContentBase64 string `json:"content_base64"`
	Mode          uint32 `json:"mode"`
}

type RouteSpec struct {
	PublicPort      uint16 `json:"public_port"`
	Protocol        string `json:"protocol"`
	DestinationIP   string `json:"destination_ip"`
	DestinationPort uint16 `json:"destination_port"`
	Mode            string `json:"mode"`
	PanelID         string `json:"panel_id,omitempty"`
	InboundID       string `json:"inbound_id,omitempty"`
	BackendID       string `json:"backend_id,omitempty"`
	CoreID          string `json:"core_id,omitempty"`
	InboundTag      string `json:"inbound_tag,omitempty"`
	Scope           string `json:"scope,omitempty"`
	EdgeAccounted   bool   `json:"edge_accounted,omitempty"`
}

type AppliedState struct {
	DesiredState
	Hash      string    `json:"hash"`
	AppliedAt time.Time `json:"applied_at"`
}

func (s DesiredState) Validate(configuredNodeID, configuredRole string) error {
	return s.validate(configuredNodeID, configuredRole)
}

// ValidateDynamic permits the controller to change an installed agent between
// physical and relay roles without reinstalling it. The desired state remains
// authoritative; the configured role is only the bootstrap default.
func (s DesiredState) ValidateDynamic(configuredNodeID string) error {
	return s.validate(configuredNodeID, "")
}

func (s DesiredState) validate(configuredNodeID, configuredRole string) error {
	if s.Version != 1 {
		return fmt.Errorf("unsupported desired-state version %d", s.Version)
	}
	if s.Generation == 0 {
		return errors.New("generation must be greater than zero")
	}
	if s.NodeID == "" || s.NodeID != configuredNodeID {
		return fmt.Errorf("state node_id %q does not match this agent", s.NodeID)
	}
	if s.Role != "physical" && s.Role != "relay" {
		return fmt.Errorf("invalid role %q", s.Role)
	}
	if configuredRole != "" && s.Role != configuredRole {
		return fmt.Errorf("state role %q does not match configured role %q", s.Role, configuredRole)
	}
	if s.Prune {
		return errors.New("container pruning is intentionally unsupported in desired-state v1")
	}
	if s.Role != "relay" {
		if !safeName.MatchString(s.Network.Name) {
			return fmt.Errorf("invalid docker network name %q", s.Network.Name)
		}
		prefix, err := netip.ParsePrefix(s.Network.Subnet)
		if err != nil || !prefix.Addr().Is4() {
			return fmt.Errorf("network subnet must be an IPv4 CIDR: %q", s.Network.Subnet)
		}
		if s.Network.Gateway != "" {
			gateway, err := netip.ParseAddr(s.Network.Gateway)
			if err != nil || !prefix.Contains(gateway) {
				return fmt.Errorf("network gateway %q is outside %s", s.Network.Gateway, prefix)
			}
		}
	}
	names := map[string]bool{}
	ips := map[string]bool{}
	containerByName := map[string]ContainerSpec{}
	publishedPorts := map[string]map[string]PublishedPortSpec{}
	usedPublishedPorts := map[string]bool{}
	for i, c := range s.Containers {
		if s.Role == "relay" {
			return errors.New("relay desired state cannot contain containers")
		}
		if !safeName.MatchString(c.Name) || !safeName.MatchString(c.PanelID) {
			return fmt.Errorf("container %d has invalid name or panel_id", i)
		}
		if names[c.Name] {
			return fmt.Errorf("duplicate container name %q", c.Name)
		}
		names[c.Name] = true
		containerByName[c.Name] = c
		if strings.TrimSpace(c.Image) == "" {
			return fmt.Errorf("container %q has no image", c.Name)
		}
		ip, err := netip.ParseAddr(c.IPv4)
		if err != nil || !ip.Is4() {
			return fmt.Errorf("container %q has invalid IPv4 address", c.Name)
		}
		prefix, _ := netip.ParsePrefix(s.Network.Subnet)
		if !prefix.Contains(ip) {
			return fmt.Errorf("container %q address is outside network subnet", c.Name)
		}
		if ips[c.IPv4] {
			return fmt.Errorf("duplicate container IPv4 %s", c.IPv4)
		}
		ips[c.IPv4] = true
		if c.Pull != "" && c.Pull != "always" && c.Pull != "if-not-present" && c.Pull != "never" {
			return fmt.Errorf("container %q has invalid pull policy", c.Name)
		}
		for _, m := range c.Mounts {
			if !strings.HasPrefix(m.Source, "/") || !strings.HasPrefix(m.Target, "/") {
				return fmt.Errorf("container %q mounts must use absolute paths", c.Name)
			}
		}
		if len(c.PublishedPorts) > 0 {
			publishedPorts[c.Name] = map[string]PublishedPortSpec{}
			for _, port := range c.PublishedPorts {
				host, hostErr := netip.ParseAddr(port.HostIP)
				if hostErr != nil || !host.Is4() || host.IsMulticast() {
					return fmt.Errorf("container %q published port requires an explicit IPv4 bind address", c.Name)
				}
				if port.HostPort == 0 || port.ContainerPort == 0 || (port.Protocol != "tcp" && port.Protocol != "udp") {
					return fmt.Errorf("container %q has an invalid published port", c.Name)
				}
				key := fmt.Sprintf("%s/%s/%d", port.HostIP, port.Protocol, port.HostPort)
				if usedPublishedPorts[key] {
					return fmt.Errorf("duplicate published %s port %d on %s", port.Protocol, port.HostPort, port.HostIP)
				}
				usedPublishedPorts[key] = true
				containerKey := fmt.Sprintf("%s/%d", port.Protocol, port.HostPort)
				if _, exists := publishedPorts[c.Name][containerKey]; exists {
					return fmt.Errorf("container %q has duplicate published port %s", c.Name, containerKey)
				}
				publishedPorts[c.Name][containerKey] = port
			}
		}
	}
	if s.SharedNode == nil {
		for name, container := range containerByName {
			if len(container.PublishedPorts) > 0 {
				return fmt.Errorf("container %q publishes host ports without shared_node ownership", name)
			}
		}
	} else {
		if err := s.validateSharedNode(containerByName, publishedPorts, s.Routes); err != nil {
			return err
		}
		for name, container := range containerByName {
			if name != s.SharedNode.Container && len(container.PublishedPorts) > 0 {
				return fmt.Errorf("only the shared node container may publish host ports, got %q", name)
			}
		}
	}
	retireNames := map[string]bool{}
	for i, name := range s.RetireContainers {
		if s.Role == "relay" {
			return errors.New("relay desired state cannot retire containers")
		}
		if !safeName.MatchString(name) {
			return fmt.Errorf("retired container %d has invalid name %q", i, name)
		}
		if names[name] {
			return fmt.Errorf("container %q cannot be desired and retired", name)
		}
		if retireNames[name] {
			return fmt.Errorf("duplicate retired container %q", name)
		}
		retireNames[name] = true
	}
	if s.Role == "relay" && len(s.Materials) > 0 {
		return errors.New("relay desired state cannot contain materials")
	}
	seenMaterials := map[string]bool{}
	for i, material := range s.Materials {
		if !names[material.Container] {
			return fmt.Errorf("material %d references unknown container %q", i, material.Container)
		}
		unsafeSegment := false
		for _, segment := range strings.Split(material.Path, "/") {
			if segment == "." || segment == ".." {
				unsafeSegment = true
			}
		}
		if !safeMaterialPath.MatchString(material.Path) || unsafeSegment {
			return fmt.Errorf("material %d has invalid relative path %q", i, material.Path)
		}
		if material.Mode != 0600 && material.Mode != 0644 {
			return fmt.Errorf("material %d mode must be 0600 or 0644", i)
		}
		decoded, err := base64.StdEncoding.DecodeString(material.ContentBase64)
		if err != nil || len(decoded) > 2<<20 {
			return fmt.Errorf("material %d must be valid base64 no larger than 2 MiB", i)
		}
		key := material.Container + "/" + material.Path
		if seenMaterials[key] {
			return fmt.Errorf("duplicate material %q", key)
		}
		seenMaterials[key] = true
	}
	type routeKey struct {
		protocol string
		port     uint16
	}
	seen := map[routeKey]bool{}
	for i, r := range s.Routes {
		if r.PublicPort < MinRoutePort || r.PublicPort > MaxRoutePort {
			return fmt.Errorf("route %d public_port must be within %d-%d", i, MinRoutePort, MaxRoutePort)
		}
		if r.DestinationPort == 0 {
			return fmt.Errorf("route %d destination_port is required", i)
		}
		ip, err := netip.ParseAddr(r.DestinationIP)
		if err != nil || !ip.Is4() {
			return fmt.Errorf("route %d destination_ip must be a resolved IPv4 address", i)
		}
		if r.Mode != "local" && r.Mode != "relay" {
			return fmt.Errorf("route %d mode must be local or relay", i)
		}
		if s.Role == "relay" && r.Mode != "relay" {
			return fmt.Errorf("relay agent cannot apply local route on port %d", r.PublicPort)
		}
		protocols := []string{r.Protocol}
		if r.Protocol == "both" {
			protocols = []string{"tcp", "udp"}
		} else if r.Protocol != "tcp" && r.Protocol != "udp" {
			return fmt.Errorf("route %d has invalid protocol %q", i, r.Protocol)
		}
		for _, protocol := range protocols {
			key := routeKey{protocol, r.PublicPort}
			if seen[key] {
				return fmt.Errorf("duplicate %s route for public port %d", protocol, r.PublicPort)
			}
			seen[key] = true
		}
	}
	return nil
}

func (s DesiredState) validateSharedNode(
	containers map[string]ContainerSpec,
	published map[string]map[string]PublishedPortSpec,
	routes []RouteSpec,
) error {
	shared := s.SharedNode
	if s.Role != "physical" {
		return errors.New("shared node runtime is supported only on physical agents")
	}
	if !safeName.MatchString(shared.Container) || !safeName.MatchString(shared.BillingMode) {
		return errors.New("shared node has an invalid container or billing mode")
	}
	_, exists := containers[shared.Container]
	if !exists {
		return fmt.Errorf("shared node references unknown container %q", shared.Container)
	}
	if shared.BillingMode != "xray-user-counters-v1" {
		return fmt.Errorf("unsupported shared node billing mode %q", shared.BillingMode)
	}
	if shared.ManagementHostPort == 0 || shared.ManagementContainerPort == 0 {
		return errors.New("shared node management port mapping is required")
	}
	managementKey := fmt.Sprintf("tcp/%d", shared.ManagementHostPort)
	management, exists := published[shared.Container][managementKey]
	managementIP, managementErr := netip.ParseAddr(management.HostIP)
	if !exists || managementErr != nil || !managementIP.IsLoopback() ||
		management.ContainerPort != shared.ManagementContainerPort {
		return errors.New("shared node management port must bind loopback and match its published container port")
	}
	if len(shared.Inbounds) == 0 {
		return errors.New("shared node must define at least one inbound")
	}
	if len(shared.Panels) == 0 {
		return errors.New("shared node must define at least one panel scope")
	}
	inboundIDs := map[string]bool{}
	inboundTags := map[string]bool{}
	coveredPorts := map[string]bool{managementKey: true}
	usedInboundPorts := map[uint16]bool{shared.ManagementHostPort: true}
	usedContainerPorts := map[uint16]bool{shared.ManagementContainerPort: true}
	for _, inbound := range shared.Inbounds {
		if !safeName.MatchString(inbound.ID) || !safeName.MatchString(inbound.Tag) ||
			(inbound.Protocol != "vless" && inbound.Protocol != "shadowsocks") {
			return errors.New("shared node inbound has an invalid id, tag, or protocol")
		}
		if inboundIDs[inbound.ID] || inboundTags[inbound.Tag] {
			return errors.New("shared node inbound ids and tags must be unique")
		}
		inboundIDs[inbound.ID], inboundTags[inbound.Tag] = true, true
		if inbound.HostPort == 0 || inbound.ContainerPort == 0 {
			return fmt.Errorf("shared node inbound %q has an invalid port mapping", inbound.ID)
		}
		if len(inbound.Transports) == 0 {
			return fmt.Errorf("shared node inbound %q must declare transport protocols", inbound.ID)
		}
		transports := map[string]bool{}
		for _, protocol := range inbound.Transports {
			if (protocol != "tcp" && protocol != "udp") || transports[protocol] {
				return fmt.Errorf("shared node inbound %q has an invalid or duplicate transport", inbound.ID)
			}
			transports[protocol] = true
		}
		if !transports["tcp"] || (inbound.Protocol == "vless" && len(transports) != 1) {
			return fmt.Errorf("shared node inbound %q has incompatible transports", inbound.ID)
		}
		if usedInboundPorts[inbound.HostPort] || usedContainerPorts[inbound.ContainerPort] {
			return fmt.Errorf("shared node inbound %q reuses a host or container port", inbound.ID)
		}
		usedInboundPorts[inbound.HostPort] = true
		usedContainerPorts[inbound.ContainerPort] = true
		for protocol := range transports {
			key := fmt.Sprintf("%s/%d", protocol, inbound.HostPort)
			binding, found := published[shared.Container][key]
			if !found || binding.ContainerPort != inbound.ContainerPort {
				return fmt.Errorf("shared node inbound %q does not match its %s host-port binding", inbound.ID, protocol)
			}
			bindIP, err := netip.ParseAddr(binding.HostIP)
			if err != nil || bindIP.IsLoopback() {
				return fmt.Errorf("shared node inbound %q must bind a non-loopback address", inbound.ID)
			}
			coveredPorts[key] = true
		}
	}
	if len(coveredPorts) != len(published[shared.Container]) {
		return errors.New("shared node container has a published port outside its inbound and management declarations")
	}
	panelIDs := map[string]bool{}
	routedPorts := map[string]bool{}
	for _, route := range routes {
		protocols := []string{route.Protocol}
		if route.Protocol == "both" {
			protocols = []string{"tcp", "udp"}
		}
		for _, protocol := range protocols {
			routedPorts[fmt.Sprintf("%s/%d", protocol, route.PublicPort)] = true
		}
	}
	for _, inbound := range shared.Inbounds {
		for _, protocol := range inbound.Transports {
			if routedPorts[fmt.Sprintf("%s/%d", protocol, inbound.HostPort)] {
				return fmt.Errorf("shared node inbound %q overlaps an O3 route on %s port %d", inbound.ID, protocol, inbound.HostPort)
			}
		}
	}
	for _, panel := range shared.Panels {
		if !safeName.MatchString(panel.PanelID) || panelIDs[panel.PanelID] || len(panel.Inbounds) == 0 {
			return errors.New("shared node panel scope has an invalid or duplicate panel id")
		}
		panelIDs[panel.PanelID] = true
		allowed := map[string]bool{}
		for _, id := range panel.Inbounds {
			if !inboundIDs[id] || allowed[id] {
				return fmt.Errorf("shared node panel %q references an invalid or duplicate inbound %q", panel.PanelID, id)
			}
			allowed[id] = true
		}
	}
	return nil
}

func Hash(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// ContentHash identifies the desired data-plane state. Generation is an
// ordering/acknowledgement field and must not make identical topology look
// different, otherwise every routine reconcile needlessly rewrites nftables.
func (s DesiredState) ContentHash() (string, error) {
	normalized := s.Sorted()
	normalized.Generation = 0
	return Hash(normalized)
}

func (s DesiredState) Sorted() DesiredState {
	out := s
	out.Containers = append([]ContainerSpec(nil), s.Containers...)
	for i := range out.Containers {
		out.Containers[i].PublishedPorts = append([]PublishedPortSpec(nil), s.Containers[i].PublishedPorts...)
		sort.Slice(out.Containers[i].PublishedPorts, func(a, b int) bool {
			left, right := out.Containers[i].PublishedPorts[a], out.Containers[i].PublishedPorts[b]
			if left.HostIP != right.HostIP {
				return left.HostIP < right.HostIP
			}
			if left.HostPort != right.HostPort {
				return left.HostPort < right.HostPort
			}
			if left.ContainerPort != right.ContainerPort {
				return left.ContainerPort < right.ContainerPort
			}
			return left.Protocol < right.Protocol
		})
	}
	out.RetireContainers = append([]string(nil), s.RetireContainers...)
	out.Materials = append([]MaterialSpec(nil), s.Materials...)
	out.Routes = append([]RouteSpec(nil), s.Routes...)
	if s.SharedNode != nil {
		shared := *s.SharedNode
		shared.Inbounds = append([]SharedInboundSpec(nil), s.SharedNode.Inbounds...)
		for i := range shared.Inbounds {
			shared.Inbounds[i].Transports = append([]string(nil), s.SharedNode.Inbounds[i].Transports...)
			sort.Strings(shared.Inbounds[i].Transports)
		}
		shared.Panels = append([]SharedPanelScope(nil), s.SharedNode.Panels...)
		for i := range shared.Panels {
			shared.Panels[i].Inbounds = append([]string(nil), s.SharedNode.Panels[i].Inbounds...)
			sort.Strings(shared.Panels[i].Inbounds)
		}
		sort.Slice(shared.Inbounds, func(i, j int) bool { return shared.Inbounds[i].ID < shared.Inbounds[j].ID })
		sort.Slice(shared.Panels, func(i, j int) bool { return shared.Panels[i].PanelID < shared.Panels[j].PanelID })
		out.SharedNode = &shared
	}
	sort.Slice(out.Containers, func(i, j int) bool { return out.Containers[i].Name < out.Containers[j].Name })
	sort.Strings(out.RetireContainers)
	sort.Slice(out.Routes, func(i, j int) bool {
		if out.Routes[i].PublicPort != out.Routes[j].PublicPort {
			return out.Routes[i].PublicPort < out.Routes[j].PublicPort
		}
		return out.Routes[i].Protocol < out.Routes[j].Protocol
	})
	sort.Slice(out.Materials, func(i, j int) bool {
		if out.Materials[i].Container != out.Materials[j].Container {
			return out.Materials[i].Container < out.Materials[j].Container
		}
		return out.Materials[i].Path < out.Materials[j].Path
	})
	return out
}
