package agent

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/mehrnet/o3-agent/internal/nft"
)

type IncarnationState struct {
	Mode            string    `json:"mode"`
	State           string    `json:"state"`
	BootID          string    `json:"boot_id"`
	ActiveBootID    string    `json:"active_boot_id,omitempty"`
	LeaseGeneration uint64    `json:"lease_generation,omitempty"`
	LeaseExpiresAt  int64     `json:"lease_expires_at_ms,omitempty"`
	LastDecisionAt  time.Time `json:"last_decision_at,omitempty"`
	LastError       string    `json:"last_error,omitempty"`
	Quarantined     bool      `json:"quarantined"`
}

type incarnationDecision struct {
	Accepted        bool   `json:"accepted"`
	Code            string `json:"code"`
	Mode            string `json:"mode"`
	BootID          string `json:"boot_id"`
	ActiveBootID    string `json:"active_boot_id"`
	LeaseGeneration uint64 `json:"lease_generation"`
	LeaseExpiresAt  int64  `json:"lease_expires_at_ms"`
	Conflict        bool   `json:"conflict"`
}

func (s *Service) incarnationSnapshot() IncarnationState {
	s.incarnationMu.RLock()
	defer s.incarnationMu.RUnlock()
	return s.incarnation
}

func (s *Service) updateIncarnation(decision incarnationDecision) (becameActive bool) {
	if decision.Mode == "" {
		decision.Mode = "observe"
	}
	next := IncarnationState{
		Mode: decision.Mode, State: decision.Code, BootID: s.identity.BootID,
		ActiveBootID:    decision.ActiveBootID,
		LeaseGeneration: decision.LeaseGeneration,
		LeaseExpiresAt:  decision.LeaseExpiresAt,
		LastDecisionAt:  time.Now().UTC(),
	}
	next.Quarantined = decision.Mode == "enforce" &&
		(!decision.Accepted || decision.ActiveBootID != s.identity.BootID)
	if next.Quarantined {
		next.State = "quarantined"
		next.LastError = "another boot incarnation owns this node slot"
	}
	s.incarnationMu.Lock()
	previous := s.incarnation
	s.incarnation = next
	s.incarnationMu.Unlock()
	_ = s.store.SaveIncarnation(next)
	s.access.SetLeaseGeneration(next.LeaseGeneration)
	s.telemetry.SetLeaseGeneration(next.LeaseGeneration)
	return previous.Quarantined && !next.Quarantined && decision.Accepted
}

func (s *Service) dataPlaneAllowed() bool {
	state := s.incarnationSnapshot()
	return state.Mode != "enforce" ||
		(!state.Quarantined && state.ActiveBootID == s.identity.BootID && state.LeaseGeneration > 0)
}

func (s *Service) addIncarnationHeaders(request *http.Request) {
	state := s.incarnationSnapshot()
	request.Header.Set("X-O3-Node-ID", s.cfg.NodeID)
	request.Header.Set("X-O3-Instance-ID", s.identity.InstanceID)
	request.Header.Set("X-O3-Boot-ID", s.identity.BootID)
	request.Header.Set("X-O3-Kernel-Boot-ID", s.identity.KernelBootID)
	request.Header.Set("X-O3-Lease-Generation", strconv.FormatUint(state.LeaseGeneration, 10))
}

func (s *Service) fenceDataPlane(ctx context.Context) {
	if !s.mu.TryLock() {
		slog.Warn("incarnation fence waiting for active reconciliation")
		go func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.fenceDataPlaneLocked(context.Background())
		}()
		return
	}
	defer s.mu.Unlock()
	s.fenceDataPlaneLocked(ctx)
}

func (s *Service) fenceDataPlaneLocked(ctx context.Context) {
	applied, err := s.store.Applied()
	if err != nil {
		s.setError(fmt.Errorf("load state for incarnation fence: %w", err))
		return
	}
	// Emptying the maps is one atomic nft transaction and does not flush
	// conntrack. It immediately prevents a cloned relay from accepting new
	// customer flows while existing flows age out naturally.
	if err := s.nft.Apply(nft.Render(nil, s.nft.TableExists())); err != nil {
		s.setError(fmt.Errorf("apply incarnation route fence: %w", err))
		return
	}
	if applied.Role != "relay" {
		names := make([]string, 0, len(applied.Containers))
		for _, container := range applied.Containers {
			names = append(names, container.Name)
		}
		if err := s.docker.StopContainers(ctx, names); err != nil {
			s.setError(fmt.Errorf("stop containers for incarnation fence: %w", err))
			return
		}
	}
	slog.Error("data plane quarantined by exclusive incarnation fence",
		"node", s.cfg.NodeID, "boot_id", s.identity.BootID)
}
