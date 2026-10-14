package agent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var incarnationIDPattern = regexp.MustCompile(`^[0-9a-z]{8,12}-[0-9a-z]{16}$`)

type AgentIdentity struct {
	NodeID        string `json:"node_id"`
	InstanceID    string `json:"instance_id"`
	MachineIDHash string `json:"machine_id_hash"`
	BootID        string `json:"boot_id"`
	KernelBootID  string `json:"kernel_boot_id"`
}

type persistedIdentity struct {
	NodeID       string `json:"node_id"`
	InstanceID   string `json:"instance_id"`
	BootID       string `json:"boot_id"`
	KernelBootID string `json:"kernel_boot_id"`
}

func readTrimmed(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func newIncarnationID(now time.Time) (string, error) {
	random := make([]byte, 10) // 80 bits; the timestamp is descriptive, not entropy.
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	suffix := new(big.Int).SetBytes(random).Text(36)
	if len(suffix) < 16 {
		suffix = strings.Repeat("0", 16-len(suffix)) + suffix
	}
	return strconv.FormatInt(now.UnixMilli(), 36) + "-" + suffix, nil
}

func loadAgentIdentity(store Store, nodeID string) (AgentIdentity, error) {
	var saved persistedIdentity
	if err := store.load("identity.json", &saved); err != nil {
		return AgentIdentity{}, err
	}
	if saved.NodeID != "" && saved.NodeID != nodeID {
		return AgentIdentity{}, fmt.Errorf("state belongs to node %q, configured as %q", saved.NodeID, nodeID)
	}
	changed := false
	if saved.InstanceID == "" {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return AgentIdentity{}, err
		}
		saved.NodeID = nodeID
		saved.InstanceID = hex.EncodeToString(b)
		changed = true
	}
	kernelBootID := readTrimmed("/proc/sys/kernel/random/boot_id")
	// The O3 boot ID is an incarnation fence, not Linux's cloneable identity.
	// Keep it stable across service restarts in one kernel boot, and rotate it
	// after reboot or when a disk snapshot appears under another kernel boot.
	if kernelBootID == "" || !incarnationIDPattern.MatchString(saved.BootID) || saved.KernelBootID != kernelBootID {
		bootID, err := newIncarnationID(time.Now())
		if err != nil {
			return AgentIdentity{}, err
		}
		saved.BootID = bootID
		saved.KernelBootID = kernelBootID
		changed = true
	}
	if changed {
		if err := store.save("identity.json", saved); err != nil {
			return AgentIdentity{}, err
		}
	}
	machineID := readTrimmed("/etc/machine-id")
	sum := sha256.Sum256([]byte(machineID))
	return AgentIdentity{NodeID: nodeID, InstanceID: saved.InstanceID,
		MachineIDHash: hex.EncodeToString(sum[:]), BootID: saved.BootID,
		KernelBootID: kernelBootID}, nil
}
