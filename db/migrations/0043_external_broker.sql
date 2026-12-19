-- 0042 is reserved for task control_mode. This bounded, per-task ledger is
-- deliberately separate from task exports (no credentials in archives).
-- Do not record version 43 out of order on a standalone broker branch.
SELECT control_mode FROM tasks WHERE FALSE;

-- Older upgrade tests replay the migration set after restoring an earlier
-- schema_migrations checkpoint. Keep the table DDL safe to replay.
CREATE TABLE IF NOT EXISTS external_broker (
    task_id BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    ledger JSONB NOT NULL CHECK (jsonb_typeof(ledger) = 'object')
);
