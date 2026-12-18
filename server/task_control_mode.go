package server

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// Only omission means legacy/internal. Reject null, empty, unknown and
// duplicate mode fields rather than accidentally enabling the autonomous loop.
type requestControlMode string

func (m *requestControlMode) UnmarshalJSON(raw []byte) error {
	var mode string
	if *m != "" || json.Unmarshal(raw, &mode) != nil || (mode != db.ControlModeInternal && mode != db.ControlModeExternal) {
		return db.ErrControlModeInvalid
	}
	*m = requestControlMode(mode)
	return nil
}

// The zero value is retained for legacy in-memory tasks. Unknown modes never
// authorize internal inference.
func (t *Task) internalControl() bool {
	return t != nil && (t.ControlMode == "" || t.ControlMode == db.ControlModeInternal)
}

func (s *Server) checkExternalSandbox(ctx context.Context) error {
	if s.sandboxMode != sandbox.ModeRequired {
		return db.ErrExternalSandbox
	}
	return s.checkSandboxReady(ctx)
}
