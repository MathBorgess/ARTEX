-- The owner of inference is independent of the completion strategy (task_mode).
-- Existing tasks, including archived rows, retain the internal engine.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS control_mode TEXT NOT NULL DEFAULT 'internal'
    CHECK (control_mode IN ('internal', 'external'))
    CHECK (control_mode <> 'external' OR (target_gate AND NOT target_gate_opt_out AND NOT turbo));
