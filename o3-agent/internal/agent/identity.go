package agent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

type AgentIdentity struct {
	NodeID        string `json:"node_id"`
	InstanceID    string `json:"instance_id"`
	MachineIDHash string `json:"machine_id_hash"`
	BootID        string `json:"boot_id"`
}

type persistedIdentity struct {
	NodeID     string `json:"node_id"`
	InstanceID string `json:"instance_id"`
}

func readTrimmed(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func loadAgentIdentity(store Store, nodeID string) (AgentIdentity, error) {
	var saved persistedIdentity
	if err := store.load("identity.json", &saved); err != nil {
		return AgentIdentity{}, err
	}
	if saved.NodeID != "" && saved.NodeID != nodeID {
		return AgentIdentity{}, fmt.Errorf("state belongs to node %q, configured as %q", saved.NodeID, nodeID)
	}
	if saved.InstanceID == "" {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return AgentIdentity{}, err
		}
		saved = persistedIdentity{NodeID: nodeID, InstanceID: hex.EncodeToString(b)}
		if err := store.save("identity.json", saved); err != nil {
			return AgentIdentity{}, err
		}
	}
	machineID := readTrimmed("/etc/machine-id")
	sum := sha256.Sum256([]byte(machineID))
	return AgentIdentity{NodeID: nodeID, InstanceID: saved.InstanceID,
		MachineIDHash: hex.EncodeToString(sum[:]), BootID: readTrimmed("/proc/sys/kernel/random/boot_id")}, nil
}
