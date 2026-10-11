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
	MinManagementPort = 20000
	MaxManagementPort = 29999
	MinPublicPort     = 30001
	MaxPublicPort     = 39999
)

var safeName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
var safeMaterialPath = regexp.MustCompile(`^[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*$`)

type DesiredState struct {
	Version          int             `json:"version"`
	Generation       uint64          `json:"generation"`
	NodeID           string          `json:"node_id"`
	Role             string          `json:"role"`
	Network          NetworkSpec     `json:"network"`
	Containers       []ContainerSpec `json:"containers,omitempty"`
	RetireContainers []string        `json:"retire_containers,omitempty"`
	Materials        []MaterialSpec  `json:"materials,omitempty"`
	Routes           []RouteSpec     `json:"routes,omitempty"`
	Prune            bool            `json:"prune,omitempty"`
}

type NetworkSpec struct {
	Name    string `json:"name"`
	Subnet  string `json:"subnet"`
	Gateway string `json:"gateway,omitempty"`
}

type ContainerSpec struct {
	Name          string            `json:"name"`
	PanelID       string            `json:"panel_id"`
	Image         string            `json:"image"`
	IPv4          string            `json:"ipv4"`
	Environment   map[string]string `json:"environment,omitempty"`
	Mounts        []MountSpec       `json:"mounts,omitempty"`
	Command       []string          `json:"command,omitempty"`
	HealthTCPPort uint16            `json:"health_tcp_port,omitempty"`
	HealthTimeout int               `json:"health_timeout_seconds,omitempty"`
	Pull          string            `json:"pull,omitempty"`
	Recreate      bool              `json:"recreate,omitempty"`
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
		managementPort := r.PublicPort >= MinManagementPort && r.PublicPort <= MaxManagementPort
		publicPort := r.PublicPort >= MinPublicPort && r.PublicPort <= MaxPublicPort
		if !managementPort && !publicPort {
			return fmt.Errorf("route %d public_port must be within %d-%d or %d-%d", i, MinManagementPort, MaxManagementPort, MinPublicPort, MaxPublicPort)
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
	out.RetireContainers = append([]string(nil), s.RetireContainers...)
	out.Materials = append([]MaterialSpec(nil), s.Materials...)
	out.Routes = append([]RouteSpec(nil), s.Routes...)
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
