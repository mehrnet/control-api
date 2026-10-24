package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/mehrnet/o3-agent/internal/model"
	"github.com/mehrnet/o3-agent/internal/netopt"
)

type MeterState struct {
	PolicyHash string                 `json:"policy_hash"`
	Epoch      string                 `json:"epoch"`
	Offsets    map[string]MeterOffset `json:"offsets,omitempty"`
}

type MeterOffset struct {
	ClientToBackendBytes   uint64 `json:"client_to_backend_bytes"`
	BackendToClientBytes   uint64 `json:"backend_to_client_bytes"`
	ClientToBackendPackets uint64 `json:"client_to_backend_packets"`
	BackendToClientPackets uint64 `json:"backend_to_client_packets"`
}

type EdgeState struct {
	PolicyHash string `json:"policy_hash"`
}

type UpdateState struct {
	Pending       bool   `json:"pending"`
	TargetRelease string `json:"target_release,omitempty"`
	Error         string `json:"error,omitempty"`
	RequestedAt   string `json:"requested_at,omitempty"`
	FinishedAt    string `json:"finished_at,omitempty"`
}

type Store struct{ Dir string }

func (s Store) load(name string, out any) error {
	b, err := os.ReadFile(filepath.Join(s.Dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func (s Store) save(name string, value any) error {
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.Dir, "."+name+".tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0600); err != nil {
		return err
	}
	file, err := os.Open(tmp)
	if err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, filepath.Join(s.Dir, name)); err != nil {
		return err
	}
	dir, err := os.Open(s.Dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (s Store) Applied() (model.AppliedState, error) {
	var state model.AppliedState
	return state, s.load("applied.json", &state)
}

func (s Store) SaveApplied(state model.AppliedState) error { return s.save("applied.json", state) }

func (s Store) SaveDesired(state model.DesiredState) error { return s.save("desired.json", state) }

func (s Store) Desired() (model.DesiredState, error) {
	var state model.DesiredState
	return state, s.load("desired.json", &state)
}

func (s Store) Meter() (MeterState, error) {
	var state MeterState
	return state, s.load("meter.json", &state)
}

func (s Store) SaveMeter(state MeterState) error { return s.save("meter.json", state) }

func (s Store) Edge() (EdgeState, error) {
	var state EdgeState
	return state, s.load("edge.json", &state)
}

func (s Store) SaveEdge(state EdgeState) error { return s.save("edge.json", state) }

func (s Store) LoadUpdate(state *UpdateState) error {
	return s.load("update.json", state)
}

func (s Store) SaveUpdate(state UpdateState) error {
	return s.save("update.json", state)
}

func (s Store) LoadNetworkProfile(snapshot *netopt.Snapshot) error {
	return s.load("network-profile.json", snapshot)
}
func (s Store) SaveNetworkProfile(snapshot netopt.Snapshot) error {
	return s.save("network-profile.json", snapshot)
}

func (s Store) LoadIncarnation(state *IncarnationState) error {
	return s.load("incarnation.json", state)
}

func (s Store) SaveIncarnation(state IncarnationState) error {
	return s.save("incarnation.json", state)
}

func (s Store) LoadDataPlaneRepairs(state *map[string]dataPlaneRepairState) error {
	return s.load("data-plane-repairs.json", state)
}

func (s Store) SaveDataPlaneRepairs(state map[string]dataPlaneRepairState) error {
	return s.save("data-plane-repairs.json", state)
}
