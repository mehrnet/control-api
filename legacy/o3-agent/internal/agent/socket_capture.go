package agent

import (
	"github.com/mehrnet/o3-agent/internal/accesslog"
	"github.com/mehrnet/o3-agent/internal/model"
	"path/filepath"
	"strings"
)

// A declared, private O3 bind mount supplies raw records. The agent does not
// interpret their contents or infer ownership from arbitrary host directories.
func socketCaptureSources(containers []model.ContainerSpec) []accesslog.Source {
	sources := []accesslog.Source{}
	for _, container := range containers {
		if !strings.HasPrefix(container.Name, "o3-p") || filepath.Base(container.Name) != container.Name {
			continue
		}
		expected := filepath.Join("/var/lib/o3-agent/socket-raw", container.Name)
		for _, mount := range container.Mounts {
			if mount.Target != "/run/o3-socket-audit" || mount.ReadOnly || filepath.Clean(mount.Source) != expected {
				continue
			}
			sources = append(sources, accesslog.Source{ID: container.Name + ":socket-audit", ContainerName: container.Name, PanelID: container.PanelID, Path: filepath.Join(expected, "events.jsonl")})
		}
	}
	return sources
}
