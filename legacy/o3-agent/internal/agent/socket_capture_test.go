package agent

import (
	"github.com/mehrnet/o3-agent/internal/model"
	"testing"
)

func TestSocketCaptureOnlyReadsExplicitPrivateBind(t *testing.T) {
	c := model.ContainerSpec{Name: "o3-p1-panel", PanelID: "p", Mounts: []model.MountSpec{{Source: "/var/lib/o3-agent/socket-raw/o3-p1-panel", Target: "/run/o3-socket-audit"}}}
	rows := socketCaptureSources([]model.ContainerSpec{c})
	if len(rows) != 1 || rows[0].ContainerName != c.Name || rows[0].PanelID != "p" || rows[0].ID == c.Name {
		t.Fatalf("incorrect raw source identity: %+v", rows)
	}
	c.Mounts[0].Source = "/etc"
	if len(socketCaptureSources([]model.ContainerSpec{c})) != 0 {
		t.Fatal("arbitrary host directory admitted")
	}
	c.Name = "../other"
	if len(socketCaptureSources([]model.ContainerSpec{c})) != 0 {
		t.Fatal("path traversal admitted")
	}
}
