package agent

import (
	"testing"

	"github.com/mehrnet/o3-agent/internal/model"
)

func TestMaterialRootsAcceptNativeXUIAndSharedPostgres(t *testing.T) {
	state := model.DesiredState{Containers: []model.ContainerSpec{
		{Name: "o3-p4-kovira-xui", Mounts: []model.MountSpec{
			{Source: "/var/lib/o3/o3-p4-kovira-xui", Target: "/var/lib/o3-node"},
		}},
		{Name: "o3-xui-postgres", Mounts: []model.MountSpec{
			{Source: "/var/lib/o3/o3-xui-postgres", Target: "/var/lib/o3-postgres"},
		}},
	}}
	roots, err := materialRoots(state)
	if err != nil {
		t.Fatal(err)
	}
	if roots["o3-p4-kovira-xui"] != "/var/lib/o3/o3-p4-kovira-xui" {
		t.Fatalf("unexpected worker root: %q", roots["o3-p4-kovira-xui"])
	}
	if roots["o3-xui-postgres"] != "/var/lib/o3/o3-xui-postgres" {
		t.Fatalf("unexpected postgres root: %q", roots["o3-xui-postgres"])
	}
}

func TestMaterialRootsRejectNativeXUIOutsideManagedRoot(t *testing.T) {
	state := model.DesiredState{Containers: []model.ContainerSpec{{
		Name:   "o3-p4-kovira-xui",
		Mounts: []model.MountSpec{{Source: "/etc", Target: "/var/lib/o3-node"}},
	}}}
	if _, err := materialRoots(state); err == nil {
		t.Fatal("expected an unmanaged material root to be rejected")
	}
}
