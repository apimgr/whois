// Package scheduler provides the built-in task scheduler required by AI.md PART 18.
package scheduler

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/whois/src/db"
)

// Scheduler manages persistent scheduled tasks using the built-in scheduler loop.
type Scheduler struct {
	db          *sql.DB
	store       *db.DB
	tasks       map[string]*Task
	mu          sync.RWMutex
	ctx         context.Context
	cancel      context.CancelFunc
	timezone    *time.Location
	catchUpWind time.Duration
	started     bool
	stopping    bool
	running     sync.WaitGroup
	nodeID      string

	// Hooks let the server inject real implementations for built-in tasks.
	// When nil the task logs a no-op message and returns nil rather than failing.
	SSLRenewHook        func(context.Context) error
	BackupDailyHook     func(context.Context) error
	BackupHourlyHook    func(context.Context) error
	LogRotateHook       func(context.Context) error
	GeoIPUpdateHook     func(context.Context) error
	BlocklistUpdateHook func(context.Context) error
	CVEUpdateHook       func(context.Context) error
	// UpdateCheckHook checks the release channel for a newer version (AI.md PART 22).
	UpdateCheckHook func(context.Context) error
	// TokenCleanupHook removes expired API tokens and sessions from the DB (AI.md PART 18).
	TokenCleanupHook func(context.Context) error
	// HealthCheckSelfHook verifies server health and alerts if degraded (AI.md PART 18).
	HealthCheckSelfHook   func(context.Context) error
	TorHealthHook         func(context.Context) error
	I2PHealthHook         func(context.Context) error
	securityRetentionDays int
	retiredPGPPath        string
	// WhoisRefreshHook re-queries the supplied stale queries and upserts fresh records.
	WhoisRefreshHook func(context.Context, []string) error
	// RDAPBootstrapHook fetches latest IANA RDAP bootstrap files.
	RDAPBootstrapHook func(context.Context) error
}

// SetSecurityCleanup configures retention cleanup for encrypted disclosure reports
// and the retired PGP private key.
func (s *Scheduler) SetSecurityCleanup(retentionDays int, retiredPGPPath string) {
	if retentionDays <= 0 {
		retentionDays = 365
	}
	s.mu.Lock()
	s.securityRetentionDays = retentionDays
	if retiredPGPPath != "" {
		s.retiredPGPPath = filepath.Clean(retiredPGPPath)
	} else {
		s.retiredPGPPath = ""
	}
	s.mu.Unlock()
}

func (s *Scheduler) securityCleanupSettings() (int, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	days := s.securityRetentionDays
	if days <= 0 {
		days = 365
	}
	return days, s.retiredPGPPath
}

func (s *Scheduler) cleanupRetiredPGPKey() error {
	_, path := s.securityCleanupSettings()
	if path == "" {
		return nil
	}
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if time.Since(info.ModTime()) < 30*24*time.Hour {
		return nil
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	log.Printf("INFO: security_cleanup: removed retired PGP private key")
	return nil
}

// Task represents a scheduled task
type Task struct {
	ID          string
	Name        string
	Schedule    string
	Handler     func(context.Context) error
	Enabled     bool
	LastRun     time.Time
	LastStatus  string
	LastError   string
	NextRun     time.Time
	RunCount    int64
	FailCount   int64
	RetryPolicy *RetryPolicy
	// Timeout bounds one complete run, including retries; its lock lease is at
	// least twice this duration and never less than ten minutes.
	Timeout time.Duration
	// UTC schedules use UTC regardless of the scheduler's display timezone.
	UTC bool
}

// RetryPolicy defines retry behavior
type RetryPolicy struct {
	MaxRetries int
	RetryDelay time.Duration
	Backoff    string
}

// New creates a new scheduler instance using the built-in time-based loop.
// The scheduler uses the scheduler_tasks table created by the main DB schema (PART 10).
func New(db *sql.DB, timezone string, catchUpWindow time.Duration) (*Scheduler, error) {
	loc, err := time.LoadLocation(timezone)
	if err != nil {
		log.Printf("WARN: Invalid timezone %s, using America/New_York", timezone)
		loc, _ = time.LoadLocation("America/New_York")
	}

	ctx, cancel := context.WithCancel(context.Background())

	s := &Scheduler{
		db:          db,
		tasks:       make(map[string]*Task),
		ctx:         ctx,
		cancel:      cancel,
		timezone:    loc,
		catchUpWind: catchUpWindow,
		nodeID:      schedulerNodeID(),
	}

	return s, nil
}

// NewWithStore wires scheduler writes through the database's serialized writer.
func NewWithStore(store *db.DB, timezone string, catchUpWindow time.Duration) (*Scheduler, error) {
	if store == nil {
		return nil, fmt.Errorf("database store is nil")
	}
	s, err := New(store.Read(), timezone, catchUpWindow)
	if err != nil {
		return nil, err
	}
	s.store = store
	return s, nil
}

func (s *Scheduler) execWrite(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if s.store != nil {
		return s.store.ExecResult(ctx, query, args...)
	}
	if ctx == nil {
		return s.db.Exec(query, args...)
	}
	return s.db.ExecContext(ctx, query, args...)
}

// Register adds a task to the scheduler
// See AI.md PART 18 for built-in required tasks
func (s *Scheduler) Register(task *Task) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if task.ID == "" {
		return fmt.Errorf("task ID cannot be empty")
	}
	if task.Timeout <= 0 {
		task.Timeout = time.Hour
	}

	// Load existing state from database
	if err := s.loadTaskState(task); err != nil {
		log.Printf("WARN: Could not load task state for %s: %v", task.ID, err)
	}

	if task.Schedule == "" {
		task.Schedule = "@hourly"
	}
	location := s.taskLocation(task)
	next, err := nextScheduledTime(task.Schedule, time.Now(), location)
	if err != nil {
		log.Printf("WARN: Invalid schedule %q for task %s: %v; defaulting to hourly", task.Schedule, task.ID, err)
		task.Schedule = "@hourly"
		next, _ = nextScheduledTime(task.Schedule, time.Now(), location)
	}
	if task.NextRun.IsZero() || task.UTC {
		task.NextRun = next
	}

	s.tasks[task.ID] = task
	if err := s.saveTaskState(task); err != nil {
		log.Printf("WARN: Could not persist initial task state for %s: %v", task.ID, err)
	}
	return nil
}

// estimateNextRun computes the next run time from a schedule string.
func (s *Scheduler) taskLocation(task *Task) *time.Location {
	if task.UTC {
		return time.UTC
	}
	return s.timezone
}

func (s *Scheduler) estimateNextRun(task *Task) time.Time {
	location := s.taskLocation(task)
	next, err := nextScheduledTime(task.Schedule, time.Now(), location)
	if err != nil {
		return time.Now().In(location).Add(time.Hour)
	}
	return next
}

// loadTaskState loads task state from the scheduler_tasks table (PART 10 schema).
func (s *Scheduler) loadTaskState(task *Task) error {
	query := `
	SELECT name, schedule, last_run, last_status, last_error,
	       next_run, run_count, fail_count, enabled
	FROM scheduler_tasks
	WHERE id = ?`

	row := s.db.QueryRow(query, task.ID)

	var lastRunValue, nextRunValue any
	err := row.Scan(
		&task.Name,
		&task.Schedule,
		&lastRunValue,
		&task.LastStatus,
		&task.LastError,
		&nextRunValue,
		&task.RunCount,
		&task.FailCount,
		&task.Enabled,
	)

	if err == sql.ErrNoRows {
		// Task not in database yet, insert initial state
		return s.saveTaskState(task)
	}

	if err != nil {
		return err
	}

	lastRun, err := storedUnixTime(lastRunValue)
	if err != nil {
		return fmt.Errorf("decode last_run for task %s: %w", task.ID, err)
	}
	nextRun, err := storedUnixTime(nextRunValue)
	if err != nil {
		return fmt.Errorf("decode next_run for task %s: %w", task.ID, err)
	}
	task.LastRun = lastRun
	task.NextRun = nextRun

	return nil
}

// saveTaskState persists task state to the scheduler_tasks table (PART 10 schema).
func (s *Scheduler) saveTaskState(task *Task) error {
	query := `
	INSERT INTO scheduler_tasks
	(id, name, schedule, last_run, last_status, last_error,
	 next_run, run_count, fail_count, enabled)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(id) DO UPDATE SET
	 name=excluded.name, schedule=excluded.schedule, last_run=excluded.last_run,
	 last_status=excluded.last_status, last_error=excluded.last_error,
	 next_run=excluded.next_run, run_count=excluded.run_count,
	 fail_count=excluded.fail_count, enabled=excluded.enabled`

	_, err := s.execWrite(context.Background(), query,
		task.ID,
		task.Name,
		task.Schedule,
		unixTimeValue(task.LastRun),
		task.LastStatus,
		task.LastError,
		unixTimeValue(task.NextRun),
		task.RunCount,
		task.FailCount,
		task.Enabled,
	)

	return err
}

func unixTimeValue(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value.Unix()
}

func storedUnixTime(value any) (time.Time, error) {
	switch value := value.(type) {
	case nil:
		return time.Time{}, nil
	case time.Time:
		return value, nil
	case int64:
		return time.Unix(value, 0).UTC(), nil
	case float64:
		return time.Unix(int64(value), 0).UTC(), nil
	case []byte:
		return parseStoredUnixTime(string(value))
	case string:
		return parseStoredUnixTime(value)
	default:
		return time.Time{}, fmt.Errorf("unsupported stored time type %T", value)
	}
}

func parseStoredUnixTime(value string) (time.Time, error) {
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		return time.Unix(seconds, 0).UTC(), nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized stored time %q", value)
}

// Start begins the scheduler loop
// Checks for missed tasks and starts continuous scheduling
// See AI.md PART 18: Startup Behavior
func (s *Scheduler) Start() error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return nil
	}
	if s.stopping {
		s.mu.Unlock()
		return fmt.Errorf("scheduler has stopped")
	}
	s.started = true
	s.running.Add(1)
	s.mu.Unlock()
	if err := s.recoverInterruptedTasks(); err != nil {
		log.Printf("ERROR: Could not recover interrupted scheduler tasks: %v", err)
	}

	// Check for missed tasks within catch-up window
	if err := s.catchUpMissedTasks(); err != nil {
		log.Printf("WARN: Error catching up missed tasks: %v", err)
	}
	go s.runLoop()

	log.Println("INFO: Scheduler started")
	return nil
}

// catchUpMissedTasks runs tasks that were missed during downtime
func (s *Scheduler) catchUpMissedTasks() error {
	now := time.Now().In(s.timezone)
	var due []*Task
	s.mu.Lock()
	for _, task := range s.tasks {
		if !task.Enabled || task.NextRun.IsZero() || task.NextRun.After(now) {
			continue
		}
		missedWithinWindow := now.Sub(task.NextRun) <= s.catchUpWind
		if missedWithinWindow {
			log.Printf("INFO: Catching up missed task: %s", task.Name)
		}
		if next, err := nextScheduledTime(task.Schedule, now, s.taskLocation(task)); err == nil {
			task.NextRun = next
		}
		if err := s.saveTaskState(task); err != nil {
			log.Printf("WARN: Could not persist catch-up deadline for %s: %v", task.Name, err)
		}
		if missedWithinWindow {
			due = append(due, task)
		}
	}
	s.mu.Unlock()
	for _, task := range due {
		s.launchTask(task)
	}
	return nil
}

// executeTask executes a single task with state tracking, retry, and history
// logging. See AI.md PART 18: Task Execution Flow, Retry Policy.
func (s *Scheduler) executeTask(task *Task) {
	_ = s.executeTaskWithHolder(task, s.nodeID, false)
}

func (s *Scheduler) executeTaskWithHolder(task *Task, holder string, reportBusy bool) error {
	acquired, err := s.acquireTaskLock(task, holder, time.Now().UTC())
	if err != nil {
		log.Printf("ERROR: Could not acquire task lock for %s: %v", task.Name, err)
		return err
	}
	if !acquired {
		if reportBusy {
			return fmt.Errorf("task %s is already running", task.ID)
		}
		return nil
	}
	if _, err := s.execWrite(context.Background(), `UPDATE scheduler_tasks SET last_status='running' WHERE id=? AND locked_by=?`, task.ID, holder); err != nil {
		_, _ = s.execWrite(context.Background(), `UPDATE scheduler_tasks SET locked_by=NULL, locked_at=NULL WHERE id=? AND locked_by=?`, task.ID, holder)
		return fmt.Errorf("mark task %s running: %w", task.ID, err)
	}
	s.mu.Lock()
	task.LastStatus = "running"
	s.mu.Unlock()
	startTime := time.Now()
	log.Printf("INFO: Executing task: %s", task.Name)

	s.mu.RLock()
	policy := task.RetryPolicy
	s.mu.RUnlock()

	timeout := task.Timeout
	if timeout <= 0 {
		timeout = time.Hour
	}
	runCtx, cancel := context.WithTimeout(s.ctx, timeout)
	defer cancel()
	var taskErr error
	attempt := 0
retryLoop:
	for {
		attemptStart := time.Now()
		historyID := s.recordHistoryStart(task.ID, attemptStart)
		taskErr = runHandlerSafely(runCtx, task.Handler)
		if runCtx.Err() != nil {
			taskErr = runCtx.Err()
		}
		s.recordHistoryFinish(historyID, taskErr, time.Since(attemptStart))

		if taskErr == nil || runCtx.Err() != nil {
			break
		}

		if policy == nil || attempt >= policy.MaxRetries {
			break
		}

		delay := retryDelayForAttempt(policy, attempt)
		log.Printf("WARN: Task %s failed (attempt %d/%d): %v — retrying in %v",
			task.Name, attempt+1, policy.MaxRetries, taskErr, delay)

		select {
		case <-runCtx.Done():
			log.Printf("INFO: Task %s retry aborted: scheduler shutting down", task.Name)
			taskErr = runCtx.Err()
			break retryLoop
		case <-time.After(delay):
		}
		attempt++
	}

	duration := time.Since(startTime)

	// Update task state
	s.mu.Lock()
	task.LastRun = startTime
	interrupted := runCtx.Err() != nil || errors.Is(taskErr, context.Canceled) && s.ctx.Err() != nil
	if interrupted {
		task.LastStatus = "interrupted"
		task.LastError = ""
		log.Printf("WARN: Task %s was interrupted after %v", task.Name, duration)
	} else if taskErr != nil {
		task.LastStatus = "failed"
		task.LastError = taskErr.Error()
		task.FailCount++
		log.Printf("ERROR: Task %s failed after %v (%d attempt(s)): %v", task.Name, duration, attempt+1, taskErr)
	} else {
		task.LastStatus = "success"
		task.LastError = ""
		task.RunCount++
		log.Printf("INFO: Task %s completed successfully in %v", task.Name, duration)
	}

	if task.NextRun.IsZero() || !task.NextRun.After(startTime) {
		task.NextRun = s.estimateNextRun(task)
	}

	// Persist task status and release the lock atomically.
	if err := s.saveTaskStateAndRelease(task, holder); err != nil {
		log.Printf("ERROR: Failed to save task state for %s: %v", task.Name, err)
	}
	s.mu.Unlock()
	return taskErr
}

func schedulerNodeID() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}
	return fmt.Sprintf("node:%s:%d", host, os.Getpid())
}

func schedulerNodeProcessDead(holder string) bool {
	separator := strings.LastIndexByte(holder, ':')
	if separator < 0 {
		return false
	}
	pid, err := strconv.Atoi(holder[separator+1:])
	if err != nil || pid <= 0 {
		return false
	}
	host, err := os.Hostname()
	if err != nil || host == "" || holder[:separator] != "node:"+host {
		return false
	}
	return !schedulerProcessAlive(pid)
}

func schedulerLockLease(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		timeout = time.Hour
	}
	lease := 2 * timeout
	if lease < 10*time.Minute {
		return 10 * time.Minute
	}
	return lease
}

func (s *Scheduler) acquireTaskLock(task *Task, holder string, now time.Time) (bool, error) {
	lease := schedulerLockLease(task.Timeout).Seconds()
	result, err := s.execWrite(context.Background(), `UPDATE scheduler_tasks
		SET last_status = CASE WHEN locked_by IS NOT NULL THEN 'interrupted' ELSE last_status END,
		    locked_by = ?, locked_at = ?
		WHERE id = ? AND (locked_by IS NULL OR locked_at IS NULL OR locked_at < ? - ?)`,
		holder, now.Unix(), task.ID, now.Unix(), int64(lease))
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return changed == 1, nil
}

func (s *Scheduler) saveTaskStateAndRelease(task *Task, holder string) error {
	query := `UPDATE scheduler_tasks SET last_run=?, next_run=?, last_status=?, last_error=?, run_count=?, fail_count=?, enabled=?, locked_by=NULL, locked_at=NULL WHERE id=? AND locked_by=?`
	args := []any{unixTimeValue(task.LastRun), unixTimeValue(task.NextRun), task.LastStatus, task.LastError, task.RunCount, task.FailCount, task.Enabled, task.ID, holder}
	update := func(tx *sql.Tx) error {
		result, err := tx.ExecContext(context.Background(), query, args...)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return fmt.Errorf("task lock for %s is no longer held by %s", task.ID, holder)
		}
		return nil
	}
	if s.store != nil {
		return s.store.Write(context.Background(), update)
	}
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	if err := update(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *Scheduler) recoverInterruptedTasks() error {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT id, locked_by, locked_at FROM scheduler_tasks WHERE last_status='running'`)
	if err != nil {
		return fmt.Errorf("read running scheduler tasks: %w", err)
	}
	type runningTask struct {
		id       string
		holder   sql.NullString
		lockedAt sql.NullInt64
	}
	var running []runningTask
	for rows.Next() {
		var entry runningTask
		if err := rows.Scan(&entry.id, &entry.holder, &entry.lockedAt); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read running scheduler task: %w", err)
		}
		running = append(running, entry)
	}
	rowsErr := rows.Err()
	closeErr := rows.Close()
	if rowsErr != nil {
		return fmt.Errorf("iterate running scheduler tasks: %w", rowsErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close running scheduler task query: %w", closeErr)
	}
	for _, entry := range running {
		task := s.tasks[entry.id]
		timeout := time.Hour
		if task != nil && task.Timeout > 0 {
			timeout = task.Timeout
		}
		leaseExpired := !entry.lockedAt.Valid || entry.lockedAt.Int64 < now.Unix()-int64(schedulerLockLease(timeout).Seconds())
		deadCLI := false
		if entry.holder.Valid && strings.HasPrefix(entry.holder.String, "cli:") {
			pid, parseErr := strconv.Atoi(strings.TrimPrefix(entry.holder.String, "cli:"))
			deadCLI = parseErr == nil && !schedulerProcessAlive(pid)
		}
		deadNode := false
		if entry.holder.Valid && strings.HasPrefix(entry.holder.String, "node:") {
			deadNode = schedulerNodeProcessDead(entry.holder.String)
		}
		ownLock := entry.holder.Valid && entry.holder.String == s.nodeID
		if entry.holder.Valid && !ownLock && !leaseExpired && !deadCLI && !deadNode {
			continue
		}
		var expectedHolder any
		if entry.holder.Valid {
			expectedHolder = entry.holder.String
		}
		var expectedLockTime any
		if entry.lockedAt.Valid {
			expectedLockTime = entry.lockedAt.Int64
		}
		result, err := s.execWrite(context.Background(), `UPDATE scheduler_tasks SET last_status='interrupted', next_run=?, locked_by=NULL, locked_at=NULL WHERE id=? AND last_status='running' AND locked_by IS ? AND locked_at IS ?`,
			now.Unix(), entry.id, expectedHolder, expectedLockTime)
		if err != nil {
			return fmt.Errorf("mark scheduler task %s interrupted: %w", entry.id, err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed == 1 {
			if task != nil {
				task.LastStatus = "interrupted"
				task.NextRun = now
			}
		}
	}
	return nil
}

// retryDelayForAttempt computes the delay before the next retry given the
// zero-based attempt number just completed (AI.md PART 18 Retry Policy).
func retryDelayForAttempt(policy *RetryPolicy, attempt int) time.Duration {
	base := policy.RetryDelay
	if base <= 0 {
		base = 5 * time.Minute
	}
	switch policy.Backoff {
	case "linear":
		return base * time.Duration(attempt+1)
	case "none", "constant":
		return base
	default:
		// exponential (default): 5m, 10m, 20m, ...
		return base * time.Duration(uint(1)<<uint(attempt))
	}
}

// recordHistoryStart inserts a "running" row into scheduler_history and
// returns its ID, or 0 if the insert failed (history logging is best-effort
// and never blocks task execution).
func (s *Scheduler) recordHistoryStart(taskID string, startedAt time.Time) int64 {
	res, err := s.execWrite(context.Background(),
		`INSERT INTO scheduler_history (task_id, started_at, status) VALUES (?, ?, ?)`,
		taskID, startedAt.Unix(), "running",
	)
	if err != nil {
		log.Printf("WARN: Failed to record scheduler_history start for %s: %v", taskID, err)
		return 0
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0
	}
	return id
}

// recordHistoryFinish updates a scheduler_history row with the outcome of
// a completed task attempt.
func (s *Scheduler) recordHistoryFinish(historyID int64, taskErr error, duration time.Duration) {
	if historyID == 0 {
		return
	}
	status := "success"
	var errMsg sql.NullString
	if taskErr != nil {
		status = "failed"
		errMsg = sql.NullString{String: taskErr.Error(), Valid: true}
	}
	_, err := s.execWrite(context.Background(),
		`UPDATE scheduler_history SET finished_at = ?, status = ?, error = ?, duration_ms = ? WHERE id = ?`,
		time.Now().Unix(), status, errMsg, duration.Milliseconds(), historyID,
	)
	if err != nil {
		log.Printf("WARN: Failed to record scheduler_history finish for id %d: %v", historyID, err)
	}
}

// HistoryEntry is one row from scheduler_history (a single task run attempt).
type HistoryEntry struct {
	ID         int64     `json:"id"`
	TaskID     string    `json:"task_id"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at,omitempty"`
	Status     string    `json:"status"`
	Error      string    `json:"error,omitempty"`
	DurationMS int64     `json:"duration_ms,omitempty"`
}

// GetTaskHistory returns the most recent execution attempts for a task,
// newest first (AI.md PART 18 — "scheduler history <id>" CLI command).
func (s *Scheduler) GetTaskHistory(taskID string, limit int) ([]HistoryEntry, error) {
	if limit <= 0 {
		limit = 20
	}

	rows, err := s.db.Query(
		`SELECT id, task_id, started_at, finished_at, status, error, duration_ms
		 FROM scheduler_history WHERE task_id = ? ORDER BY started_at DESC LIMIT ?`,
		taskID, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("querying scheduler_history: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []HistoryEntry
	for rows.Next() {
		var e HistoryEntry
		var started int64
		var finished sql.NullInt64
		var errMsg sql.NullString
		var durMS sql.NullInt64

		if err := rows.Scan(&e.ID, &e.TaskID, &started, &finished, &e.Status, &errMsg, &durMS); err != nil {
			return nil, fmt.Errorf("scanning scheduler_history row: %w", err)
		}

		e.StartedAt = time.Unix(started, 0)
		if finished.Valid {
			e.FinishedAt = time.Unix(finished.Int64, 0)
		}
		if errMsg.Valid {
			e.Error = errMsg.String
		}
		if durMS.Valid {
			e.DurationMS = durMS.Int64
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ApplyTaskOverrides applies operator-supplied per-task retry overrides
// (AI.md PART 18 — server.scheduler.tasks.<id>.retry_on_fail/retry_delay)
// to already-registered tasks. Tasks not present in overrides, or whose
// RetryOnFail is nil, keep their built-in RetryPolicy from tasks.go.
// defaultMaxRetries/defaultRetryDelay/defaultBackoff (server.scheduler.*)
// are used to build a new policy for a task that has no built-in one.
func (s *Scheduler) ApplyTaskOverrides(overrides map[string]TaskOverride, defaultMaxRetries int, defaultRetryDelay time.Duration, defaultBackoff string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, ov := range overrides {
		task, ok := s.tasks[id]
		if !ok {
			continue
		}
		if ov.Timeout > 0 {
			task.Timeout = ov.Timeout
		}
		if ov.RetryOnFail == nil {
			continue
		}

		if !*ov.RetryOnFail {
			task.RetryPolicy = nil
			continue
		}

		policy := &RetryPolicy{
			MaxRetries: defaultMaxRetries,
			RetryDelay: defaultRetryDelay,
			Backoff:    defaultBackoff,
		}
		if task.RetryPolicy != nil {
			policy.MaxRetries = task.RetryPolicy.MaxRetries
			policy.RetryDelay = task.RetryPolicy.RetryDelay
			policy.Backoff = task.RetryPolicy.Backoff
		}
		if ov.RetryDelay > 0 {
			policy.RetryDelay = ov.RetryDelay
		}
		if ov.MaxRetries > 0 {
			policy.MaxRetries = ov.MaxRetries
		}
		if ov.Backoff != "" {
			policy.Backoff = ov.Backoff
		}
		task.RetryPolicy = policy
	}
}

// TaskOverride carries per-task retry overrides parsed from server.yml
// (AI.md PART 18 — server.scheduler.tasks.<id>.*).
type TaskOverride struct {
	// RetryOnFail is nil when the operator did not set retry_on_fail for this
	// task (keep the built-in default), true to force retries, false to
	// disable retries for this task.
	RetryOnFail *bool
	RetryDelay  time.Duration
	MaxRetries  int
	Backoff     string
	Timeout     time.Duration
}

// Stop gracefully stops the scheduler
// Waits for running tasks to complete (max 30 seconds)
// See AI.md PART 18: Shutdown Behavior
func (s *Scheduler) Stop() error {
	log.Println("INFO: Stopping scheduler...")

	s.cancel()
	done := make(chan struct{})
	go func() {
		s.running.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		log.Printf("WARN: Scheduler shutdown timed out with tasks still running")
	}

	log.Println("INFO: Scheduler stopped")
	return nil
}

// GetTasks returns all registered tasks
func (s *Scheduler) GetTasks() []*Task {
	s.mu.RLock()
	defer s.mu.RUnlock()

	tasks := make([]*Task, 0, len(s.tasks))
	for _, task := range s.tasks {
		tasks = append(tasks, task)
	}
	return tasks
}

// GetTask returns a specific task by ID
func (s *Scheduler) GetTask(id string) (*Task, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	task, ok := s.tasks[id]
	if !ok {
		return nil, fmt.Errorf("task not found: %s", id)
	}
	return task, nil
}

// RunTaskNow triggers immediate execution of a task
func (s *Scheduler) RunTaskNow(id string) error {
	task, err := s.GetTask(id)
	if err != nil {
		return err
	}

	s.launchTask(task)
	return nil
}

// RunTaskNowCLI runs a task synchronously under the CLI process lock, so the
// process remains alive until the task has finished and cannot overlap a
// server-side or other CLI execution.
func (s *Scheduler) RunTaskNowCLI(id string) error {
	task, err := s.GetTask(id)
	if err != nil {
		return err
	}
	return s.executeTaskWithHolder(task, fmt.Sprintf("cli:%d", os.Getpid()), true)
}

// checkTasks runs due tasks and advances their deadlines before dispatch so
// slow handlers cannot trigger duplicate runs on subsequent scheduler ticks.
func (s *Scheduler) checkTasks() {
	now := time.Now().In(s.timezone)
	var due []*Task
	s.mu.Lock()
	for _, task := range s.tasks {
		if !task.Enabled || task.NextRun.IsZero() || task.NextRun.After(now) {
			continue
		}
		if next, err := nextScheduledTime(task.Schedule, now, s.taskLocation(task)); err == nil {
			task.NextRun = next
		}
		due = append(due, task)
		if err := s.saveTaskState(task); err != nil {
			log.Printf("ERROR: Failed to save task deadline for %s: %v", task.Name, err)
		}
	}
	s.mu.Unlock()
	for _, task := range due {
		s.launchTask(task)
	}
}

func (s *Scheduler) launchTask(task *Task) {
	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		return
	}
	tracked := s.started
	if tracked {
		s.running.Add(1)
	}
	s.mu.Unlock()
	go func() {
		if tracked {
			defer s.running.Done()
		}
		s.executeTask(task)
	}()
}

func (s *Scheduler) runLoop() {
	defer s.running.Done()
	for {
		s.checkTasks()
		delay := s.nextDelay()
		timer := time.NewTimer(delay)
		select {
		case <-s.ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return
		case <-timer.C:
		}
	}
}

func (s *Scheduler) nextDelay() time.Duration {
	now := time.Now().In(s.timezone)
	delay := time.Minute
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, task := range s.tasks {
		if !task.Enabled || task.NextRun.IsZero() {
			continue
		}
		if remaining := task.NextRun.Sub(now); remaining < delay {
			delay = remaining
		}
	}
	if delay < time.Second {
		return time.Second
	}
	return delay
}

func runHandlerSafely(ctx context.Context, handler func(context.Context) error) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("task panic: %v", recovered)
		}
	}()
	return handler(ctx)
}

// GetTimezone returns the scheduler's configured timezone
func (s *Scheduler) GetTimezone() string {
	return s.timezone.String()
}

// GetCatchUpWindow returns the catch-up window duration
func (s *Scheduler) GetCatchUpWindow() time.Duration {
	return s.catchUpWind
}

// IsRunning returns whether the scheduler is actively running
func (s *Scheduler) IsRunning() bool {
	select {
	case <-s.ctx.Done():
		return false
	default:
		return true
	}
}

// EnableTask enables a task by ID
func (s *Scheduler) EnableTask(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	task, ok := s.tasks[id]
	if !ok {
		return fmt.Errorf("task not found: %s", id)
	}

	task.Enabled = true

	// Persist enabled state to scheduler_tasks
	_, err := s.execWrite(context.Background(),
		"UPDATE scheduler_tasks SET enabled = 1 WHERE id = ?",
		id,
	)
	return err
}

// DisableTask disables a task by ID
func (s *Scheduler) DisableTask(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	task, ok := s.tasks[id]
	if !ok {
		return fmt.Errorf("task not found: %s", id)
	}

	task.Enabled = false

	// Persist disabled state to scheduler_tasks
	_, err := s.execWrite(context.Background(),
		"UPDATE scheduler_tasks SET enabled = 0 WHERE id = ?",
		id,
	)
	return err
}

// TaskStatus holds the current status snapshot of a single task.
type TaskStatus struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Schedule   string    `json:"schedule"`
	Enabled    bool      `json:"enabled"`
	LastRun    time.Time `json:"last_run"`
	LastStatus string    `json:"last_status"`
	LastError  string    `json:"last_error,omitempty"`
	NextRun    time.Time `json:"next_run"`
	RunCount   int64     `json:"run_count"`
	FailCount  int64     `json:"fail_count"`
}

// Status returns a snapshot of all registered task statuses.
func (s *Scheduler) Status() []TaskStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]TaskStatus, 0, len(s.tasks))
	for _, t := range s.tasks {
		out = append(out, TaskStatus{
			ID:         t.ID,
			Name:       t.Name,
			Schedule:   t.Schedule,
			Enabled:    t.Enabled,
			LastRun:    t.LastRun,
			LastStatus: t.LastStatus,
			LastError:  t.LastError,
			NextRun:    t.NextRun,
			RunCount:   t.RunCount,
			FailCount:  t.FailCount,
		})
	}
	return out
}
