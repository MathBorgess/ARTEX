// Package external implements a closed, offline worker protocol. It has no
// dynamic command, skill, host or MCP tool resolver.
package external

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
)

type task struct {
	ID        int64
	Active    bool
	Scope     map[string]bool
	Now       time.Time
	UpdatedAt time.Time
}

// A transaction holds the task row through the ledger and activity writes.
// Never perform a runner check, hook or tool invocation under this lock.
type store interface {
	update(context.Context, int64, func(task, *ledger) error) error
}

type postgres struct{ db *sql.DB }

func (p postgres) update(ctx context.Context, id int64, fn func(task, *ledger) error) error {
	if p.db == nil {
		return errUnavailable
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	t := task{ID: id, Scope: map[string]bool{}}
	var exp int64
	var mode string
	var deadline sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT exploration_id, control_mode, updated_at, deadline_at,
   status IN ('created','running') AND NOT paused AND NOT queued
   AND target_gate AND NOT target_gate_opt_out AND NOT turbo
   FROM tasks WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL FOR NO KEY UPDATE`, id).Scan(&exp, &mode, &t.UpdatedAt, &deadline, &t.Active)
	if errors.Is(err, sql.ErrNoRows) || err == nil && mode != "external" {
		return errForbidden
	}
	if err != nil {
		return err
	}
	// Only explicit, operator-approved roots. An inferred coverage entry is
	// never authority. This slice permits exact matches, no suffix expansion.
	rows, err := tx.QueryContext(ctx, `WITH local_grants AS (
   SELECT pattern AS value FROM task_intercept_rules
    WHERE task_id=$1 AND enabled AND action='allow' AND kind IN ('exact_domain','exact_ip','cidr','domain_suffix')
 ), frozen_grants AS (
   SELECT value FROM task_scope_egress WHERE task_id=$1
 ) SELECT value FROM (
   SELECT value FROM local_grants UNION SELECT value FROM frozen_grants
 ) grants ORDER BY value LIMIT 129`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err = rows.Scan(&v); err != nil {
			return err
		}
		if v != "" {
			t.Scope[v] = true
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if len(t.Scope) > 128 {
		t.Active = false
	}
	var raw []byte
	var l ledger
	err = tx.QueryRowContext(ctx, `SELECT ledger FROM external_broker WHERE task_id=$1`, id).Scan(&raw)
	if err == nil {
		if err = json.Unmarshal(raw, &l); err != nil {
			return err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&t.Now); err != nil {
		return err
	}
	if deadline.Valid && !t.Now.Before(deadline.Time) {
		t.Active = false
	}
	prev := len(l.Events)
	if err = fn(t, &l); err != nil {
		return err
	}
	if len(l.Events) == prev {
		return tx.Commit()
	} // reads and idempotent replays
	// An external task has no internal engine to stamp its first run. Start
	// its configured wall-clock budget when the harness first attaches, in
	// the same transaction as the durable attach event.
	for _, ev := range l.Events[prev:] {
		if ev.Kind == "attached" {
			if _, err := tx.ExecContext(ctx, `UPDATE tasks SET
			 first_run_at=COALESCE(first_run_at, clock_timestamp()),
			 deadline_at=CASE WHEN first_run_at IS NOT NULL THEN deadline_at
			   WHEN timeout_seconds>0 THEN clock_timestamp()+make_interval(secs=>timeout_seconds)
			   ELSE NULL END
			 WHERE id=$1`, id); err != nil {
				return err
			}
			break
		}
	}
	for _, ev := range l.Events[prev:] {
		// A proposal may have waited on the task lock since checking its
		// binding. Pin the exact built-in through the admission/start commit.
		// Only metadata is read here. The handler and hooks run outside tx.
		if (ev.Kind == pending || ev.Kind == running) && ev.Tool != probe {
			if err := lockBinding(ctx, tx, ev.Tool); err != nil {
				return err
			}
		}
		if ev.Kind == running {
			// Serialize this final authorization with operator edits of block
			// rules. A block committed before start must veto dispatch; a new
			// edit waits until the running transition commits.
			c := l.lookupCall(ev.CallID)
			if c == nil {
				return errForbidden
			}
			if err := lockPolicyForStart(ctx, tx, id, c.Target); err != nil {
				return err
			}
		}
		if ev.Kind == pending || ev.Kind == running {
			// A tool-row lock can outlive the lease or task deadline. The
			// callback's earlier time snapshot must not authorize dispatch.
			var now time.Time
			var deadline *time.Time
			if err := tx.QueryRowContext(ctx, `SELECT clock_timestamp(), deadline_at FROM tasks WHERE id=$1`, id).Scan(&now, &deadline); err != nil {
				return err
			}
			if !now.Before(l.LeaseEnd) || deadline != nil && !now.Before(*deadline) {
				return errForbidden
			}
		}
		meta, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO activity
 (exploration_id,worker,kind,tool,tool_use_id,summary,metadata,created_at)
 VALUES ($1,$2,'external',$3,$4,$5,$6::jsonb,$7)`, exp, "external:"+strconv.FormatInt(ev.WorkerID, 10), ev.Tool, strconv.FormatInt(ev.CallID, 10), ev.Kind, string(meta), ev.At)
		if err != nil {
			return err
		}
	}
	body, err := json.Marshal(l)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO external_broker(task_id,ledger) VALUES($1,$2::jsonb)
 ON CONFLICT(task_id) DO UPDATE SET ledger=EXCLUDED.ledger`, id, string(body))
	if err != nil {
		return err
	}
	if !l.startBy.IsZero() {
		var now time.Time
		if err = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		if !l.canCommitStart(now) || deadline.Valid && !now.Before(deadline.Time) {
			return errConflict // roll back both running and its activity
		}
	}
	return tx.Commit()
}

func lockPolicyForStart(ctx context.Context, tx *sql.Tx, taskID int64, target string) error {
	if target == "" {
		return errForbidden
	}
	if _, err := tx.ExecContext(ctx, `LOCK TABLE task_intercept_rules, asset_intercept_rules, task_scope_egress IN SHARE MODE`); err != nil {
		return err
	}
	// The earlier state snapshot is advisory: a grant can change before the
	// final table lock. Re-read the exact approved root under that lock.
	var allowed bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
 SELECT 1 FROM task_intercept_rules WHERE task_id=$1 AND enabled AND action='allow'
   AND kind IN ('exact_domain','exact_ip','cidr','domain_suffix') AND pattern=$2
 UNION ALL
 SELECT 1 FROM task_scope_egress WHERE task_id=$1 AND value=$2
 )`, taskID, target).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return errForbidden
	}
	rows, err := tx.QueryContext(ctx, `
SELECT kind, pattern FROM task_intercept_rules
 WHERE task_id=$1 AND enabled AND action='block'
UNION ALL
SELECT kind, pattern FROM asset_intercept_rules WHERE enabled`, taskID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var rules []db.AssetInterceptRule
	for rows.Next() {
		var rule db.AssetInterceptRule
		rule.Enabled = true
		if err := rows.Scan(&rule.Kind, &rule.Pattern); err != nil {
			return err
		}
		rules = append(rules, rule)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if _, _, blocked := db.MatchAssetInterceptRules(rules, []string{target}, []string{target}, nil); blocked {
		return errForbidden
	}
	return nil
}

func lockBinding(ctx context.Context, tx *sql.Tx, name string) error {
	tool := builtinRead(0, nil, name)
	if tool == nil {
		return errForbidden
	}
	schema, err := json.Marshal(tool.InputSchema())
	if err != nil {
		return err
	}
	var key string
	err = tx.QueryRowContext(ctx, `SELECT key FROM tools
 WHERE key=$1 AND system AND kind='builtin' AND enabled AND NOT deferred
   AND jsonb_typeof(agents)='array' AND agents ? 'worker'
   AND description=$2 AND schema=$3::jsonb FOR SHARE`,
		name, tool.Description(), string(schema)).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return errForbidden
	}
	return err
}
