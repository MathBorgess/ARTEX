package server

import (
	"context"
	"os"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/internal/external"
	actool "github.com/Autumn-27/norma/tool"
)

const externalSandboxExecProfilesEnv = "ARTEX_EXTERNAL_SANDBOX_EXEC_PROFILES"

// The first opt-in profile is intentionally fixed in code. A comma-separated
// executable allowlist or arbitrary argv would let a controller select an
// interpreter or network client without a reviewed argument validator.
func externalSandboxExecProfileEnabled() bool {
	return os.Getenv(externalSandboxExecProfilesEnv) == "fixture_printf"
}

func (s *Server) externalSandboxExactDomain(ctx context.Context, taskID int64, target string) bool {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return false
	}
	canonical, err := db.ValidInterceptDomain(target)
	if err != nil || canonical != target {
		return false
	}
	// The worker's refreshed sandbox scope must separately contain this root
	// alone. This check proves that the grant is an explicit exact-domain row,
	// which a normalized ScopeDomains slice cannot tell from a suffix grant.
	var exact bool
	err = s.m.pg.QueryRowContext(ctx, `SELECT count(*)=1 AND
  COALESCE(bool_and(kind='exact_domain' AND pattern=$2),false)
 FROM task_intercept_rules WHERE task_id=$1 AND enabled AND action='allow'`,
		taskID, target).Scan(&exact)
	return err == nil && exact
}

func (s *Server) externalSandboxExecTool(ctx context.Context, taskID int64, target string) actool.CoreTool {
	if !externalSandboxExecProfileEnabled() || !s.externalSandboxExactDomain(ctx, taskID, target) {
		return nil
	}
	return external.SandboxExecFixtureTool(target, func(callCtx context.Context) bool {
		return externalSandboxExecProfileEnabled() && s.externalSandboxExactDomain(callCtx, taskID, target)
	})
}
