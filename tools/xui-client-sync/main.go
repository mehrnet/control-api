package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const installSQL = `
CREATE TABLE IF NOT EXISTS o3_client_sync_outbox (
    id bigserial PRIMARY KEY,
    operation text NOT NULL CHECK (operation IN ('attach','detach')),
    client_id bigint NOT NULL,
    email text NOT NULL,
    source_inbound_id bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS o3_client_sync_outbox_created
    ON o3_client_sync_outbox(created_at,id);
CREATE INDEX IF NOT EXISTS o3_client_sync_outbox_source_created
    ON o3_client_sync_outbox(source_inbound_id,created_at,id);

-- Keep the safety-net audit away from 3x-ui's normal client-creation path.
CREATE INDEX IF NOT EXISTS o3_xui_worker_inbound_lookup
    ON inbounds(tag,protocol,node_id)
    WHERE node_id IS NOT NULL AND exclude_from_sub=true;
CREATE INDEX IF NOT EXISTS o3_xui_enabled_node_lookup
    ON nodes(id)
    WHERE enable=true AND name LIKE 'o3-%';

CREATE OR REPLACE FUNCTION o3_capture_client_membership() RETURNS trigger AS $$
DECLARE
    selected_client_id bigint;
    selected_inbound_id bigint;
    selected_node_id bigint;
    selected_email text;
BEGIN
    selected_client_id := CASE WHEN TG_OP = 'INSERT' THEN NEW.client_id ELSE OLD.client_id END;
    selected_inbound_id := CASE WHEN TG_OP = 'INSERT' THEN NEW.inbound_id ELSE OLD.inbound_id END;
    SELECT node_id INTO selected_node_id FROM inbounds WHERE id = selected_inbound_id;
    IF coalesce(selected_node_id, 0) <> 0 THEN
        RETURN CASE WHEN TG_OP = 'INSERT' THEN NEW ELSE OLD END;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM inbounds source
        JOIN inbounds worker
          ON worker.node_id IS NOT NULL
         AND worker.tag=('n' || worker.node_id::text || '-' || source.tag)
         AND worker.protocol=source.protocol
        JOIN nodes node ON node.id=worker.node_id
        WHERE source.id=selected_inbound_id AND worker.exclude_from_sub=true
          AND node.enable=true AND node.name LIKE 'o3-%'
    ) THEN
        RETURN CASE WHEN TG_OP = 'INSERT' THEN NEW ELSE OLD END;
    END IF;
    SELECT email INTO selected_email FROM clients WHERE id = selected_client_id;
    IF selected_email IS NOT NULL AND selected_email <> '' THEN
        INSERT INTO o3_client_sync_outbox(operation,client_id,email,source_inbound_id)
        VALUES (CASE WHEN TG_OP = 'INSERT' THEN 'attach' ELSE 'detach' END,
                selected_client_id,selected_email,selected_inbound_id);
        PERFORM pg_notify('o3_client_sync', selected_inbound_id::text);
    END IF;
    RETURN CASE WHEN TG_OP = 'INSERT' THEN NEW ELSE OLD END;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS o3_client_membership_changed ON client_inbounds;
CREATE TRIGGER o3_client_membership_changed
AFTER INSERT OR DELETE ON client_inbounds
FOR EACH ROW EXECUTE FUNCTION o3_capture_client_membership();
`

const singletonLockID int64 = 5629501958658643

type config struct {
	databaseURL    string
	panelURL       string
	apiToken       string
	batchSize      int
	pollInterval   time.Duration
	eventDebounce  time.Duration
	auditInterval  time.Duration
	requestTimeout time.Duration
	auditQuiet     time.Duration
	retryAttempts  int
	listenAddress  string
	insecureTLS    bool
}

func loadConfig() (config, error) {
	value := config{
		databaseURL:    strings.TrimSpace(os.Getenv("O3_XUI_DATABASE_URL")),
		panelURL:       strings.TrimRight(strings.TrimSpace(os.Getenv("O3_XUI_PANEL_URL")), "/"),
		apiToken:       strings.TrimSpace(os.Getenv("O3_XUI_API_TOKEN")),
		batchSize:      envInt("O3_XUI_BATCH_SIZE", 500),
		pollInterval:   envDuration("O3_XUI_POLL_INTERVAL", 30*time.Second),
		eventDebounce:  envDuration("O3_XUI_EVENT_DEBOUNCE", 2*time.Second),
		auditInterval:  envDuration("O3_XUI_AUDIT_INTERVAL", 30*time.Minute),
		requestTimeout: envDuration("O3_XUI_REQUEST_TIMEOUT", 20*time.Second),
		auditQuiet:     envDuration("O3_XUI_AUDIT_QUIET_WINDOW", 90*time.Second),
		retryAttempts:  envInt("O3_XUI_RETRY_ATTEMPTS", 2),
		listenAddress:  envString("O3_XUI_LISTEN", ":9810"),
		insecureTLS:    envBool("O3_XUI_INSECURE_TLS", false),
	}
	if value.databaseURL == "" || value.panelURL == "" || value.apiToken == "" {
		return config{}, errors.New("O3_XUI_DATABASE_URL, O3_XUI_PANEL_URL and O3_XUI_API_TOKEN are required")
	}
	if value.batchSize < 1 || value.batchSize > 5000 {
		return config{}, errors.New("O3_XUI_BATCH_SIZE must be between 1 and 5000")
	}
	if value.retryAttempts < 0 || value.retryAttempts > 5 {
		return config{}, errors.New("O3_XUI_RETRY_ATTEMPTS must be between 0 and 5")
	}
	return value, nil
}

func envString(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func envInt(name string, fallback int) int {
	value, err := strconv.Atoi(strings.TrimSpace(os.Getenv(name)))
	if err != nil {
		return fallback
	}
	return value
}

func envDuration(name string, fallback time.Duration) time.Duration {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func envBool(name string, fallback bool) bool {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}

type event struct {
	id              int64
	email           string
	sourceInboundID int64
	attached        bool
}

type eventKey struct {
	email           string
	sourceInboundID int64
}

type apiClient struct {
	baseURL string
	token   string
	client  *http.Client
}

func (client *apiClient) bulk(ctx context.Context, operation string, emails []string, inboundIDs []int64) error {
	if len(emails) == 0 || len(inboundIDs) == 0 {
		return nil
	}
	payload, err := json.Marshal(map[string]any{"emails": emails, "inboundIds": inboundIDs})
	if err != nil {
		return err
	}
	var path string
	switch operation {
	case "attach":
		path = "/panel/api/clients/bulkAttach"
	case "detach":
		path = "/panel/api/clients/bulkDetach"
	default:
		return fmt.Errorf("unsupported bulk operation %q", operation)
	}
	request, err := http.NewRequestWithContext(
		ctx, http.MethodPost,
		client.baseURL+path,
		bytes.NewReader(payload),
	)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+client.token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "o3-xui-client-sync/1")
	response, err := client.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var result struct {
		Success bool   `json:"success"`
		Message string `json:"msg"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		return fmt.Errorf("3x-ui returned HTTP %d with invalid JSON: %w", response.StatusCode, err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || !result.Success {
		return fmt.Errorf("3x-ui bulk %s failed (HTTP %d): %s", operation, response.StatusCode, result.Message)
	}
	return nil
}

type synchronizer struct {
	config      config
	db          *pgxpool.Pool
	api         *apiClient
	lastSuccess atomic.Int64
	lastEvent   atomic.Int64
	lastChange  atomic.Int64
	lastProcess atomic.Int64
	lastAudit   atomic.Int64
	processMS   atomic.Int64
	auditMS     atomic.Int64
	apiMS       atomic.Int64
	apiCalls    atomic.Int64
	dbMS        atomic.Int64
	dbCalls     atomic.Int64
	auditDefers atomic.Int64
	processed   atomic.Int64
	failures    atomic.Int64
	pending     atomic.Int64
}

func (syncer *synchronizer) install(ctx context.Context) error {
	_, err := syncer.db.Exec(ctx, installSQL)
	return err
}

func (syncer *synchronizer) measureDB(started time.Time) {
	syncer.dbMS.Store(time.Since(started).Milliseconds())
	syncer.dbCalls.Add(1)
}

func (syncer *synchronizer) targetIDs(ctx context.Context, sourceID int64) ([]int64, error) {
	started := time.Now()
	defer syncer.measureDB(started)
	rows, err := syncer.db.Query(ctx, `
SELECT worker.id
FROM inbounds source
JOIN inbounds worker
  ON worker.node_id IS NOT NULL
 AND worker.tag = ('n' || worker.node_id::text || '-' || source.tag)
 AND worker.protocol = source.protocol
JOIN nodes node ON node.id = worker.node_id
WHERE source.id=$1 AND coalesce(source.node_id,0)=0
  AND worker.exclude_from_sub=true AND node.enable=true AND node.name LIKE 'o3-%'
ORDER BY worker.id`, sourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		result = append(result, id)
	}
	return result, rows.Err()
}

// bulkWithRecovery verifies first after an uncertain API result. A timed-out
// 3x-ui request can still have committed; blindly retrying that write would
// amplify load exactly when a panel is under pressure.
func (syncer *synchronizer) bulkWithRecovery(
	ctx context.Context, operation string, emails []string, targets []int64, attached bool,
) error {
	var lastErr error
	for attempt := 0; attempt <= syncer.config.retryAttempts; attempt++ {
		started := time.Now()
		err := syncer.api.bulk(ctx, operation, emails, targets)
		syncer.apiMS.Store(time.Since(started).Milliseconds())
		syncer.apiCalls.Add(1)
		if err == nil {
			return nil
		}
		lastErr = err
		converged, verifyErr := syncer.membershipConverged(ctx, emails, targets, attached)
		if verifyErr != nil {
			return fmt.Errorf("%w (verification failed: %v)", err, verifyErr)
		}
		if converged {
			log.Printf("bulk %s response failed after durable state converged; acknowledging batch", operation)
			return nil
		}
		if attempt == syncer.config.retryAttempts {
			break
		}
		delay := time.Duration(attempt+1) * 500 * time.Millisecond
		log.Printf("bulk %s attempt %d failed; desired membership remains pending; retrying in %s: %v", operation, attempt+1, delay, err)
		if !sleepContext(ctx, delay) {
			return ctx.Err()
		}
	}
	return lastErr
}

func (syncer *synchronizer) pendingEvents(ctx context.Context) ([]event, []int64, error) {
	started := time.Now()
	defer syncer.measureDB(started)
	rows, err := syncer.db.Query(ctx, `
SELECT outbox.id,outbox.email,outbox.source_inbound_id,
       EXISTS(SELECT 1 FROM client_inbounds current
              WHERE current.client_id=outbox.client_id
                AND current.inbound_id=outbox.source_inbound_id) AS attached
FROM o3_client_sync_outbox outbox
ORDER BY outbox.id LIMIT $1`, syncer.config.batchSize)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	latest := make(map[eventKey]event)
	var ids []int64
	for rows.Next() {
		var item event
		if err := rows.Scan(&item.id, &item.email, &item.sourceInboundID, &item.attached); err != nil {
			return nil, nil, err
		}
		ids = append(ids, item.id)
		latest[eventKey{item.email, item.sourceInboundID}] = item
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	result := make([]event, 0, len(latest))
	for _, item := range latest {
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].sourceInboundID == result[j].sourceInboundID {
			return result[i].email < result[j].email
		}
		return result[i].sourceInboundID < result[j].sourceInboundID
	})
	return result, ids, nil
}

func (syncer *synchronizer) process(ctx context.Context) error {
	events, ids, err := syncer.pendingEvents(ctx)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		// An empty durable queue is a successful synchronization pass. Without
		// this heartbeat a clean restart remains permanently unhealthy until the
		// next expensive full drift audit.
		syncer.pending.Store(0)
		syncer.lastSuccess.Store(time.Now().UnixMilli())
		return nil
	}
	syncer.pending.Store(int64(len(ids)))
	type groupKey struct {
		sourceID int64
		attached bool
	}
	groups := make(map[groupKey][]string)
	for _, item := range events {
		key := groupKey{item.sourceInboundID, item.attached}
		groups[key] = append(groups[key], item.email)
	}
	for key, emails := range groups {
		targets, err := syncer.targetIDs(ctx, key.sourceID)
		if err != nil {
			return err
		}
		if len(targets) == 0 {
			return fmt.Errorf("source inbound %d has no O3-managed worker copies", key.sourceID)
		}
		operation := "detach"
		if key.attached {
			operation = "attach"
		}
		for start := 0; start < len(emails); start += syncer.config.batchSize {
			end := start + syncer.config.batchSize
			if end > len(emails) {
				end = len(emails)
			}
			batch := emails[start:end]
			if err := syncer.bulkWithRecovery(ctx, operation, batch, targets, key.attached); err != nil {
				return err
			}
		}
	}
	_, err = syncer.db.Exec(ctx, "DELETE FROM o3_client_sync_outbox WHERE id=ANY($1)", ids)
	if err != nil {
		return err
	}
	syncer.pending.Store(0)
	syncer.processed.Add(int64(len(ids)))
	syncer.lastEvent.Store(time.Now().UnixMilli())
	syncer.lastSuccess.Store(time.Now().UnixMilli())
	return nil
}

func (syncer *synchronizer) membershipConverged(
	ctx context.Context, emails []string, inboundIDs []int64, attached bool,
) (bool, error) {
	if len(emails) == 0 || len(inboundIDs) == 0 {
		return true, nil
	}
	started := time.Now()
	defer syncer.measureDB(started)
	var count int64
	err := syncer.db.QueryRow(ctx, `
SELECT count(*)
FROM client_inbounds links
JOIN clients client ON client.id=links.client_id
WHERE client.email=ANY($1) AND links.inbound_id=ANY($2)`, emails, inboundIDs).Scan(&count)
	if err != nil {
		return false, err
	}
	if attached {
		return count == int64(len(emails)*len(inboundIDs)), nil
	}
	return count == 0, nil
}

func (syncer *synchronizer) watchNotifications(ctx context.Context, wake chan<- struct{}) {
	backoff := time.Second
	for ctx.Err() == nil {
		conn, err := syncer.db.Acquire(ctx)
		if err != nil {
			if !sleepContext(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		_, err = conn.Exec(ctx, "LISTEN o3_client_sync")
		if err == nil {
			backoff = time.Second
			for ctx.Err() == nil {
				if _, err = conn.Conn().WaitForNotification(ctx); err != nil {
					break
				}
				select {
				case wake <- struct{}{}:
				default:
				}
			}
		}
		conn.Release()
		if ctx.Err() == nil && !sleepContext(ctx, backoff) {
			return
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

func sleepContext(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (syncer *synchronizer) audit(ctx context.Context) error {
	started := time.Now()
	defer syncer.measureDB(started)
	rows, err := syncer.db.Query(ctx, `
SELECT source.id,client.email,true AS missing,false AS extra
FROM client_inbounds source_link
JOIN inbounds source ON source.id=source_link.inbound_id AND coalesce(source.node_id,0)=0
JOIN clients client ON client.id=source_link.client_id
JOIN inbounds worker
  ON worker.node_id IS NOT NULL
 AND worker.tag=('n' || worker.node_id::text || '-' || source.tag)
 AND worker.protocol=source.protocol
JOIN nodes node ON node.id=worker.node_id AND node.enable=true AND node.name LIKE 'o3-%'
LEFT JOIN client_inbounds target_link
  ON target_link.client_id=client.id AND target_link.inbound_id=worker.id
WHERE worker.exclude_from_sub=true AND target_link.client_id IS NULL
GROUP BY source.id,client.email
UNION ALL
SELECT source.id,client.email,false AS missing,true AS extra
FROM client_inbounds target_link
JOIN inbounds worker ON worker.id=target_link.inbound_id AND worker.node_id IS NOT NULL
JOIN nodes node ON node.id=worker.node_id AND node.enable=true AND node.name LIKE 'o3-%'
JOIN inbounds source
  ON coalesce(source.node_id,0)=0
 AND worker.tag=('n' || worker.node_id::text || '-' || source.tag)
 AND worker.protocol=source.protocol
JOIN clients client ON client.id=target_link.client_id
LEFT JOIN client_inbounds source_link
  ON source_link.client_id=client.id AND source_link.inbound_id=source.id
WHERE worker.exclude_from_sub=true AND source_link.client_id IS NULL
GROUP BY source.id,client.email
ORDER BY 1,2`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type state struct{ attach, detach []string }
	groups := make(map[int64]*state)
	for rows.Next() {
		var sourceID int64
		var email string
		var missing, extra bool
		if err := rows.Scan(&sourceID, &email, &missing, &extra); err != nil {
			return err
		}
		group := groups[sourceID]
		if group == nil {
			group = &state{}
			groups[sourceID] = group
		}
		if missing {
			group.attach = append(group.attach, email)
		}
		if extra {
			group.detach = append(group.detach, email)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for sourceID, group := range groups {
		targets, err := syncer.targetIDs(ctx, sourceID)
		if err != nil {
			return err
		}
		if len(targets) == 0 {
			return fmt.Errorf("source inbound %d has no O3-managed worker copies", sourceID)
		}
		for operation, emails := range map[string][]string{"attach": group.attach, "detach": group.detach} {
			for start := 0; start < len(emails); start += syncer.config.batchSize {
				end := start + syncer.config.batchSize
				if end > len(emails) {
					end = len(emails)
				}
				if err := syncer.bulkWithRecovery(ctx, operation, emails[start:end], targets, operation == "attach"); err != nil {
					return err
				}
			}
		}
	}
	syncer.lastSuccess.Store(time.Now().UnixMilli())
	return nil
}

func (syncer *synchronizer) healthServer(server *http.Server) {
	http.HandleFunc("/healthz", func(response http.ResponseWriter, _ *http.Request) {
		lastSuccess := syncer.lastSuccess.Load()
		status := "ok"
		response.Header().Set("Content-Type", "application/json")
		if lastSuccess == 0 || time.Since(time.UnixMilli(lastSuccess)) > 2*syncer.config.auditInterval {
			status = "degraded"
			response.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(response).Encode(map[string]any{
			"status": status, "last_success_ms": lastSuccess,
			"last_event_ms": syncer.lastEvent.Load(), "processed": syncer.processed.Load(),
			"failures": syncer.failures.Load(), "pending": syncer.pending.Load(),
			"last_change_ms":  syncer.lastChange.Load(),
			"last_process_ms": syncer.lastProcess.Load(), "process_duration_ms": syncer.processMS.Load(),
			"last_audit_ms": syncer.lastAudit.Load(), "audit_duration_ms": syncer.auditMS.Load(),
			"audit_deferrals":      syncer.auditDefers.Load(),
			"last_api_duration_ms": syncer.apiMS.Load(), "api_calls": syncer.apiCalls.Load(),
			"last_db_duration_ms": syncer.dbMS.Load(), "db_calls": syncer.dbCalls.Load(),
		})
	})
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("health server: %v", err)
	}
}

func (syncer *synchronizer) run(ctx context.Context) error {
	lease, err := syncer.db.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire singleton lease connection: %w", err)
	}
	defer lease.Release()
	var locked bool
	if err := lease.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", singletonLockID).Scan(&locked); err != nil {
		return fmt.Errorf("acquire singleton lease: %w", err)
	}
	if !locked {
		return errors.New("another o3-xui-client-sync instance owns the database lease")
	}
	defer func() { _, _ = lease.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", singletonLockID) }()
	if err := syncer.install(ctx); err != nil {
		return err
	}
	// Startup must not block behind a fleet-wide drift audit. Durable outbox
	// events are processed first; the periodic audit remains a slower safety
	// net after the service is already available.
	syncer.lastSuccess.Store(time.Now().UnixMilli())
	poll := time.NewTicker(syncer.config.pollInterval)
	audit := time.NewTicker(syncer.config.auditInterval)
	defer poll.Stop()
	defer audit.Stop()
	wake := make(chan struct{}, 1)
	go syncer.watchNotifications(ctx, wake)
	var processTimer *time.Timer
	var processC <-chan time.Time
	retryDelay := time.Duration(0)
	schedule := func(delay time.Duration) {
		if processTimer == nil {
			processTimer = time.NewTimer(delay)
		} else {
			if !processTimer.Stop() {
				select {
				case <-processTimer.C:
				default:
				}
			}
			processTimer.Reset(delay)
		}
		processC = processTimer.C
	}
	schedule(syncer.config.eventDebounce)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-wake:
			syncer.lastChange.Store(time.Now().UnixMilli())
			schedule(syncer.config.eventDebounce)
		case <-poll.C:
			// Safety-net polling recovers notifications lost during a database
			// reconnect, but it is no longer the primary 4-Hz work source.
			schedule(0)
		case <-processC:
			processC = nil
			started := time.Now()
			if err := syncer.process(ctx); err != nil {
				syncer.processMS.Store(time.Since(started).Milliseconds())
				syncer.lastProcess.Store(time.Now().UnixMilli())
				syncer.failures.Add(1)
				log.Printf("event sync failed: %v", err)
				if retryDelay == 0 {
					retryDelay = 500 * time.Millisecond
				} else {
					retryDelay *= 2
					if retryDelay > 30*time.Second {
						retryDelay = 30 * time.Second
					}
				}
				schedule(retryDelay)
			} else {
				syncer.processMS.Store(time.Since(started).Milliseconds())
				syncer.lastProcess.Store(time.Now().UnixMilli())
				retryDelay = 0
			}
		case <-audit.C:
			lastChange := syncer.lastChange.Load()
			if syncer.pending.Load() > 0 || (lastChange > 0 && time.Since(time.UnixMilli(lastChange)) < syncer.config.auditQuiet) {
				syncer.auditDefers.Add(1)
				log.Printf("drift audit deferred: recent client membership activity")
				continue
			}
			started := time.Now()
			if err := syncer.audit(ctx); err != nil {
				syncer.auditMS.Store(time.Since(started).Milliseconds())
				syncer.lastAudit.Store(time.Now().UnixMilli())
				syncer.failures.Add(1)
				log.Printf("drift audit failed: %v", err)
			} else {
				syncer.auditMS.Store(time.Since(started).Milliseconds())
				syncer.lastAudit.Store(time.Now().UnixMilli())
			}
		}
	}
}

func main() {
	settings, err := loadConfig()
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	pool, err := pgxpool.New(ctx, settings.databaseURL)
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		log.Fatal(err)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: settings.insecureTLS} //nolint:gosec
	syncer := &synchronizer{
		config: settings, db: pool,
		api: &apiClient{baseURL: settings.panelURL, token: settings.apiToken,
			client: &http.Client{Transport: transport, Timeout: settings.requestTimeout}},
	}
	server := &http.Server{Addr: settings.listenAddress, ReadHeaderTimeout: 3 * time.Second}
	go syncer.healthServer(server)
	runErr := syncer.run(ctx)
	if runErr != nil {
		log.Printf("fatal sync error: %v", runErr)
		cancel()
	}
	shutdown, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	_ = server.Shutdown(shutdown)
	if runErr != nil && !errors.Is(runErr, pgx.ErrNoRows) {
		os.Exit(1)
	}
}
