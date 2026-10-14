package netopt

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strconv"
	"sync"
	"time"
)

type Snapshot struct {
	State                        string            `json:"state"`
	ProfileRevision              string            `json:"profile_revision,omitempty"`
	AlgorithmVersion             string            `json:"algorithm_version"`
	Facts                        Facts             `json:"resources"`
	Desired                      map[string]string `json:"desired,omitempty"`
	Actual                       map[string]string `json:"actual,omitempty"`
	Drift                        map[string]string `json:"drift,omitempty"`
	Applied                      map[string]string `json:"applied,omitempty"`
	Deferred                     map[string]string `json:"deferred,omitempty"`
	Unsupported                  map[string]string `json:"unsupported,omitempty"`
	LastSuccessfulReconciliation time.Time         `json:"last_successful_reconciliation,omitempty"`
	NextReconciliation           time.Time         `json:"next_reconciliation,omitempty"`
	Trigger                      string            `json:"trigger,omitempty"`
	LastError                    string            `json:"last_error,omitempty"`
	CriticalReady                bool              `json:"critical_ready"`
}

type Persistence interface {
	LoadNetworkProfile(*Snapshot) error
	SaveNetworkProfile(Snapshot) error
}

type Optimizer struct {
	io        IO
	store     Persistence
	interval  time.Duration
	now       func() time.Time
	jitter    func(time.Duration) time.Duration
	mu        sync.RWMutex
	snapshot  Snapshot
	ready     chan struct{}
	readyOnce sync.Once
}

func New(io IO, store Persistence, interval time.Duration) *Optimizer {
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	o := &Optimizer{io: io, store: store, interval: interval, now: time.Now, ready: make(chan struct{}), jitter: func(base time.Duration) time.Duration {
		return time.Duration(float64(base) * (0.8 + rand.Float64()*0.4))
	}, snapshot: Snapshot{State: "pending", AlgorithmVersion: AlgorithmVersion}}
	var old Snapshot
	if store != nil && store.LoadNetworkProfile(&old) == nil && old.AlgorithmVersion != "" {
		o.snapshot = old
		o.snapshot.NextReconciliation = time.Time{}
	}
	return o
}
func cloneMap(source map[string]string) map[string]string {
	if source == nil {
		return nil
	}
	r := make(map[string]string, len(source))
	for k, v := range source {
		r[k] = v
	}
	return r
}
func (o *Optimizer) Snapshot() Snapshot {
	o.mu.RLock()
	defer o.mu.RUnlock()
	r := o.snapshot
	r.Desired = cloneMap(r.Desired)
	r.Actual = cloneMap(r.Actual)
	r.Drift = cloneMap(r.Drift)
	r.Applied = cloneMap(r.Applied)
	r.Deferred = cloneMap(r.Deferred)
	r.Unsupported = cloneMap(r.Unsupported)
	return r
}
func (o *Optimizer) Ready() <-chan struct{} { return o.ready }
func numeric(v string) (uint64, bool)       { n, e := strconv.ParseUint(v, 10, 64); return n, e == nil }
func deferredReason(key, actual, desired string, f Facts) string {
	old, ok1 := numeric(actual)
	next, ok2 := numeric(desired)
	if !ok1 || !ok2 || next >= old {
		return ""
	}
	switch key {
	case "net.core.netdev_max_backlog", "net.core.rmem_max", "net.core.wmem_max", "net.core.somaxconn", "net.ipv4.tcp_max_syn_backlog":
		// These are capacity ceilings, not preallocated memory. Lowering them on a
		// busy host provides little immediate benefit and can reject bursts or
		// constrain existing workloads. Persist the smaller boot profile, but keep
		// the live ceiling until the next clean host boot.
		return "live capacity-ceiling decrease deferred until host reboot"
	case "net.netfilter.nf_conntrack_max":
		if f.ConntrackCount > next/2 {
			return fmt.Sprintf("live decrease deferred: conntrack count %d exceeds 50%% of desired %d", f.ConntrackCount, next)
		}
	case "fs.file-max":
		if f.FileHandlesAllocated > next/2 {
			return fmt.Sprintf("live decrease deferred: allocated file handles %d exceed 50%% of desired %d", f.FileHandlesAllocated, next)
		}
	}
	return ""
}
func factsTrigger(old, current Facts, requested string) string {
	if old.Kernel != "" && old.Kernel != current.Kernel {
		return "kernel_change"
	}
	if old.CPUCount != 0 && (old.CPUCount != current.CPUCount || old.RAMBytes != current.RAMBytes) {
		return "resource_resize"
	}
	return requested
}

type CriticalError struct{ Err error }

func (e *CriticalError) Error() string { return "critical network profile failure: " + e.Err.Error() }
func (e *CriticalError) Unwrap() error { return e.Err }

func (o *Optimizer) Reconcile(ctx context.Context, trigger string) error {
	if trigger == "" {
		trigger = "manual"
	}
	facts, e := o.io.ReadFacts(ctx)
	if e != nil {
		o.fail(trigger, e)
		return &CriticalError{e}
	}
	reserved, e := o.io.ReadSysctl(ctx, "net.ipv4.ip_local_reserved_ports")
	if e != nil && !errors.Is(e, ErrUnsupported) {
		o.fail(trigger, e)
		return &CriticalError{e}
	}
	profile := Calculate(facts, reserved)
	old := o.Snapshot()
	trigger = factsTrigger(old.Facts, facts, trigger)
	s := Snapshot{State: "converged", ProfileRevision: profile.Revision, AlgorithmVersion: AlgorithmVersion, Facts: facts, Desired: cloneMap(profile.Values), Actual: map[string]string{}, Drift: map[string]string{}, Applied: map[string]string{}, Deferred: map[string]string{}, Unsupported: map[string]string{}, Trigger: trigger}
	s.LastSuccessfulReconciliation = old.LastSuccessfulReconciliation
	s.NextReconciliation = old.NextReconciliation
	var criticalErr, optionalErr error
	for key, desired := range profile.Values {
		actual, re := o.io.ReadSysctl(ctx, key)
		if re != nil {
			if errors.Is(re, ErrUnsupported) {
				s.Unsupported[key] = re.Error()
				if CriticalKey(key) {
					criticalErr = errors.Join(criticalErr, re)
				}
			} else {
				s.Drift[key] = "read failed: " + re.Error()
				if CriticalKey(key) {
					criticalErr = errors.Join(criticalErr, re)
				} else {
					optionalErr = errors.Join(optionalErr, re)
				}
			}
			continue
		}
		s.Actual[key] = actual
		if actual == desired {
			continue
		}
		s.Drift[key] = actual + " -> " + desired
		if reason := deferredReason(key, actual, desired, facts); reason != "" {
			s.Deferred[key] = reason
			continue
		}
		if we := o.io.WriteSysctl(ctx, key, desired); we != nil {
			if errors.Is(we, ErrUnsupported) {
				s.Unsupported[key] = we.Error()
			} else {
				s.Drift[key] = "apply failed: " + we.Error()
			}
			if CriticalKey(key) {
				criticalErr = errors.Join(criticalErr, we)
			} else {
				optionalErr = errors.Join(optionalErr, we)
			}
			continue
		}
		s.Actual[key] = desired
		s.Applied[key] = desired
		delete(s.Drift, key)
	}
	if be := o.io.WriteBaseline(ctx, profile.Values); be != nil {
		optionalErr = errors.Join(optionalErr, fmt.Errorf("write boot baseline: %w", be))
	}
	if len(s.Deferred) > 0 {
		s.State = "deferred"
	} else if len(s.Drift) > 0 || len(s.Unsupported) > 0 {
		s.State = "drifted"
	}
	if criticalErr != nil || optionalErr != nil {
		s.State = "error"
		s.LastError = errors.Join(criticalErr, optionalErr).Error()
	}
	if criticalErr == nil {
		s.CriticalReady = true
		s.LastSuccessfulReconciliation = o.now().UTC()
		o.readyOnce.Do(func() { close(o.ready) })
	}
	if pe := o.setSnapshot(s); pe != nil {
		optionalErr = errors.Join(optionalErr, fmt.Errorf("persist network profile: %w", pe))
		s.State = "error"
		s.LastError = errors.Join(criticalErr, optionalErr).Error()
		o.mu.Lock()
		o.snapshot = s
		o.mu.Unlock()
	}
	if criticalErr != nil {
		return &CriticalError{criticalErr}
	}
	return optionalErr
}
func (o *Optimizer) fail(trigger string, e error) {
	s := o.Snapshot()
	s.State = "error"
	s.CriticalReady = false
	s.Trigger = trigger
	s.LastError = e.Error()
	_ = o.setSnapshot(s)
}
func (o *Optimizer) setSnapshot(s Snapshot) error {
	o.mu.Lock()
	o.snapshot = s
	o.mu.Unlock()
	if o.store != nil {
		return o.store.SaveNetworkProfile(s)
	}
	return nil
}
func (o *Optimizer) Run(ctx context.Context) {
	for {
		delay := o.jitter(o.interval)
		o.mu.Lock()
		o.snapshot.NextReconciliation = o.now().Add(delay).UTC()
		pending := o.snapshot
		o.mu.Unlock()
		if o.store != nil {
			_ = o.store.SaveNetworkProfile(pending)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			_ = o.Reconcile(ctx, "periodic")
		}
	}
}
