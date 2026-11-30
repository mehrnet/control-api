package install_test

import (
	"os"
	"strings"
	"testing"
)

func read(t *testing.T, name string) string {
	t.Helper()
	b, e := os.ReadFile(name)
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}
func TestInstallerSeedsAgentOwnedBaseline(t *testing.T) {
	s := read(t, "install.sh")
	for _, wanted := range []string{"/var/lib/o3-agent/network-profile.conf", "ln -sfn \"$network_baseline\" /etc/sysctl.d/99-o3-network.conf", "sysctl -q -p \"$network_baseline\""} {
		if !strings.Contains(s, wanted) {
			t.Fatalf("missing %q", wanted)
		}
	}
	if strings.Contains(s, "sysctl --system") {
		t.Fatal("global sysctl reload")
	}
	b := read(t, "99-o3-network.conf")
	if !strings.Contains(b, "nf_conntrack_max = 262144") || !strings.Contains(b, "fs.file-max = 1048576") {
		t.Fatal("non-conservative baseline")
	}
}
func TestUnitAndUpgradeSafety(t *testing.T) {
	unit := read(t, "o3-agent.service")
	if !strings.Contains(unit, "After=network-online.target systemd-sysctl.service") {
		t.Fatal("missing sysctl ordering")
	}
	upgrade := read(t, "upgrade.sh")
	if !strings.Contains(upgrade, "network_optimizer_critical_ready") || !strings.Contains(upgrade, "network_profile_revision") {
		t.Fatal("missing optimizer validation")
	}
	if !strings.Contains(upgrade, "candidate_status") {
		t.Fatal("upgrade must wait for optimizer readiness")
	}
	if strings.Contains(upgrade, "$candidate_version") || !strings.Contains(upgrade, "[ -n \"$after_version\" ]") {
		t.Fatal("upgrade must check the running agent response without executing the candidate")
	}
	if strings.Contains(upgrade, "sysctl --system") || strings.Contains(upgrade, "sysctl -p") {
		t.Fatal("upgrade reapplies sysctls")
	}
}
