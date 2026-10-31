package main

import (
	"context"
	"fmt"
	"time"
)

// Only missing memberships are sent, one target at a time. A lost HTTP response
// must never turn into replaying an entire cross-product of clients and nodes.
func (s *synchronizer) remaining(ctx context.Context, emails []string, target int64, attached bool) ([]string, error) {
	if s.memberships != nil {
		return s.memberships(ctx, emails, target, attached)
	}
	started := time.Now()
	defer s.measureDB(started)
	rows, err := s.db.Query(ctx, `
SELECT wanted.email FROM unnest($1::text[]) AS wanted(email)
JOIN clients client ON client.email=wanted.email
LEFT JOIN client_inbounds link ON link.client_id=client.id AND link.inbound_id=$2
WHERE (link.client_id IS NOT NULL) <> $3
ORDER BY wanted.email`, emails, target, attached)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []string
	for rows.Next() {
		var email string
		if err := rows.Scan(&email); err != nil {
			return nil, err
		}
		result = append(result, email)
	}
	return result, rows.Err()
}

func (s *synchronizer) deliver(ctx context.Context, operation string, emails []string, target int64, attached bool) error {
	for attempt := 0; attempt <= s.config.retryAttempts; attempt++ {
		if delay := time.Until(time.UnixMilli(s.nextAPIMS.Load())); delay > 0 {
			s.cooldownDefers.Add(1)
			if !sleepContext(ctx, delay) {
				return ctx.Err()
			}
		}
		missing, err := s.remaining(ctx, emails, target, attached)
		if err != nil {
			return err
		}
		if len(missing) == 0 {
			s.skippedMemberships.Add(int64(len(emails)))
			return nil
		}
		started := time.Now()
		err = s.api.bulk(ctx, operation, missing, []int64{target})
		elapsed := time.Since(started)
		s.apiMS.Store(elapsed.Milliseconds())
		s.apiCalls.Add(1)
		delay := s.config.apiSpacing
		if err != nil || elapsed >= s.config.slowThreshold {
			delay = s.config.slowCooldown
			s.slowCalls.Add(1)
		}
		s.nextAPIMS.Store(time.Now().Add(delay).UnixMilli())
		// Both HTTP success with item errors and a timed-out response may have
		// committed partially. Verify exact membership and retry only what is missing.
		outstanding, verifyErr := s.remaining(ctx, missing, target, attached)
		if verifyErr != nil {
			return fmt.Errorf("bulk %s verification: %w", operation, verifyErr)
		}
		if len(outstanding) == 0 {
			return nil
		}
		if attempt == s.config.retryAttempts {
			return fmt.Errorf("bulk %s target %d: %d memberships pending after verification (API error: %v)", operation, target, len(outstanding), err)
		}
		emails = outstanding
	}
	return nil
}

func (s *synchronizer) bulkWithRecovery(ctx context.Context, operation string, emails []string, targets []int64, attached bool) error {
	size := s.config.apiBatchSize
	if size < 1 {
		size = 25
	}
	for _, target := range targets {
		for start := 0; start < len(emails); start += size {
			end := start + size
			if end > len(emails) {
				end = len(emails)
			}
			if err := s.deliver(ctx, operation, emails[start:end], target, attached); err != nil {
				return err
			}
		}
	}
	return nil
}
