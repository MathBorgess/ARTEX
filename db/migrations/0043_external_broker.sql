-- 0042 is reserved for task control_mode. This bounded, per-task ledger is
-- deliberately separate from task exports (no credentials in archives).
-- Do not record version 43 out of order on a standalone broker branch.
SELECT control_mode FROM tasks WHERE FALSE;

CREATE TABLE external_broker (
    task_id BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    ledger JSONB NOT NULL CHECK (jsonb_typeof(ledger) = 'object')
);
