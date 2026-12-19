package external

import (
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestExternalBrokerReadsFrozenCompanyGrant(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	companyID, _, _, _, _, err := pg.Companies().CreateCompanyWithScope(
		"External grant fixture", "", []db.ScopeInput{{Kind: "domain", Value: "company.example.test"}}, "fixture", true,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = pg.Exec(`DELETE FROM companies WHERE id=$1`, companyID) }()
	row, err := pg.CreateTaskWithOptions("company.example.test", "inspect fixture", db.TaskCreateOptions{
		ControlMode: db.ControlModeExternal, CompanyIDs: []int64{companyID},
		CheckExternalSandbox: func() error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.DeleteTask(row.ID) }()
	called := false
	if err := (postgres{db: pg.DB}).update(t.Context(), row.ID, func(scope task, _ *ledger) error {
		called = true
		if !scope.Scope["company.example.test"] {
			t.Errorf("frozen company grant missing from broker scope: %#v", scope.Scope)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("broker did not load the task")
	}
}

func TestExternalStartRechecksTaskAndGlobalBlocks(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	const target = "broker-block.example.test"
	row, err := pg.CreateTaskWithOptions(target, "inspect fixture", db.TaskCreateOptions{
		InterceptRules: []db.TaskInterceptRuleInput{{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: target}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.DeleteTask(row.ID) }()
	check := func(insert string, want error) {
		t.Helper()
		tx, err := pg.DB.BeginTx(t.Context(), &sql.TxOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if insert != "" {
			if _, err := tx.ExecContext(t.Context(), insert, row.ID, target); err != nil {
				t.Fatal(err)
			}
		}
		err = lockPolicyForStart(t.Context(), tx, row.ID, target)
		if !errors.Is(err, want) {
			t.Fatalf("block check = %v, want %v", err, want)
		}
	}
	check("", nil)
	check(`INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern) VALUES($1,true,'block','exact_domain',$2)`, errForbidden)
	check(`INSERT INTO asset_intercept_rules(enabled, kind, pattern) SELECT true,'exact_domain',$2 WHERE $1::bigint > 0`, errForbidden)

	// The start gate must wait for an in-flight operator edit, then see the
	// committed block. A mere snapshot query would race past this edit.
	reader, err := pg.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Rollback()
	var lockedID int64
	if err := reader.QueryRowContext(t.Context(), `SELECT id FROM tasks WHERE id=$1 FOR NO KEY UPDATE`, row.ID).Scan(&lockedID); err != nil || lockedID != row.ID {
		t.Fatalf("cannot lock task row: %v", err)
	}
	writer, err := pg.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback()
	var blockID int64
	if err := writer.QueryRowContext(t.Context(), `INSERT INTO task_intercept_rules(task_id,enabled,action,kind,pattern)
VALUES($1,true,'block','exact_domain',$2) RETURNING id`, row.ID, target).Scan(&blockID); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() {
		finished <- lockPolicyForStart(t.Context(), reader, row.ID, target)
	}()
	select {
	case err := <-finished:
		t.Fatalf("start bypassed an uncommitted block: %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-finished:
		if !errors.Is(err, errForbidden) {
			t.Fatalf("start after block commit = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("start remained blocked after operator commit")
	}
	if err := reader.Rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`DELETE FROM task_intercept_rules WHERE id=$1`, blockID); err != nil {
		t.Fatal(err)
	}
	// Editing an existing allow row must not invert the lock order with a
	// broker that already read its initial scope snapshot.
	var allowID int64
	if err := pg.QueryRow(`SELECT id FROM task_intercept_rules WHERE task_id=$1 AND action='allow'`, row.ID).Scan(&allowID); err != nil {
		t.Fatal(err)
	}
	reader, err = pg.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Rollback()
	if err := reader.QueryRowContext(t.Context(), `SELECT id FROM tasks WHERE id=$1 FOR NO KEY UPDATE`, row.ID).Scan(&lockedID); err != nil {
		t.Fatal(err)
	}
	var initial string
	if err := reader.QueryRowContext(t.Context(), `SELECT pattern FROM task_intercept_rules WHERE id=$1`, allowID).Scan(&initial); err != nil || initial != target {
		t.Fatalf("initial grant: %q, %v", initial, err)
	}
	writer, err = pg.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback()
	if _, err := writer.ExecContext(t.Context(), `UPDATE task_intercept_rules SET action='block' WHERE id=$1`, allowID); err != nil {
		t.Fatal(err)
	}
	finished = make(chan error, 1)
	go func() { finished <- lockPolicyForStart(t.Context(), reader, row.ID, target) }()
	select {
	case err := <-finished:
		t.Fatalf("start bypassed an uncommitted grant revocation: %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-finished:
		if !errors.Is(err, errForbidden) {
			t.Fatalf("start after grant revocation = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("start remained blocked after grant revocation")
	}
	if err := reader.Rollback(); err != nil {
		t.Fatal(err)
	}
}

func TestExternalSandboxStartRequiresExactDomainAllow(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	const target = "sandbox-fixture.example.test"
	row, err := pg.CreateTaskWithOptions(target, "inspect offline fixture", db.TaskCreateOptions{
		InterceptRules: []db.TaskInterceptRuleInput{{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: target}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.DeleteTask(row.ID) }()
	for _, tc := range []struct {
		name, edit string
		want       error
	}{
		{"exact", "", nil},
		{"suffix", `UPDATE task_intercept_rules SET kind='domain_suffix' WHERE task_id=$1 AND action='allow'`, errForbidden},
		{"second grant", `INSERT INTO task_intercept_rules(task_id,enabled,action,kind,pattern) VALUES($1,true,'allow','exact_domain','other.example.test')`, errForbidden},
		{"revoked", `UPDATE task_intercept_rules SET enabled=false WHERE task_id=$1 AND action='allow'`, errForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := pg.DB.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if tc.edit != "" {
				if _, err := tx.ExecContext(t.Context(), tc.edit, row.ID); err != nil {
					t.Fatal(err)
				}
			}
			if got := lockPolicyForStart(t.Context(), tx, row.ID, target, SandboxExec); !errors.Is(got, tc.want) {
				t.Fatalf("start gate = %v, want %v", got, tc.want)
			}
		})
	}
}
